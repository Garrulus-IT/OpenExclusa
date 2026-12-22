// SPDX-License-Identifier: AGPL-3.0-only

package server

// Welche Verbindungen OpenExclusa wünscht. Anbieten kann es keine: OpenExclusa
// hat keine Schnittstelle für andere Programme. Beschreibung: docs/handbuch.md, „Verbund“.

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/garrulus-it/openexclusa/internal/auth"
	"github.com/garrulus-it/openexclusa/internal/netzfreigabe"
	"github.com/garrulus-it/openexclusa/internal/verbund"
)

const (
	verbundProdukt = "openexclusa"
	verbundTitel   = "OpenExclusa"
)

func (s *Server) verbundDienst() *pgxpool.Pool { return s.svc }

func (s *Server) verbundAdmin(ctx context.Context, tx pgx.Tx, tenant string) error {
	return requireAdmin(ctx, tx, tenant)
}

func (s *Server) verbundWurzel() string {
	if s.cfg.HTTPS == nil {
		return ""
	}
	return string(s.cfg.HTTPS.caPEM())
}

func (s *Server) verbundNetzNachher(context.Context) {} // gilt ohne Weiteres sofort

var verbundArten []verbundArt

func init() {
	// ziel: Name in ad_anbindungen und in den Zusatzdaten des Schlüssels.
	art := func(name, partner, ziel string, pruefen func(context.Context, *Server, *linkRow) error) verbundArt {
		return verbundArt{Art: name, Rolle: verbundAntragsteller, Partner: []string{partner}, Extras: []verbundExtra{},
			Braucht: map[string]string{}, Netz: true,
			herstellen: func(ctx context.Context, s *Server, id, tenant, adresse string, g *verbund.Secret) error {
				if g.Value == "" {
					return badRequest("Die Antwort enthält keinen Schlüssel.")
				}
				if g.Tenant != "" && !uuidPattern.MatchString(g.Tenant) {
					return badRequest("Die Antwort nennt einen ungültigen Mandanten.")
				}
				box, err := auth.Seal(s.linkKey(), []byte(g.Value), linkAAD(tenant, ziel, adresse))
				if err != nil {
					return err
				}
				_, err = s.svc.Exec(ctx, `SELECT openexclusa.verbund_dienst_link($1, $2, $3)`, id, box, g.Tenant)
				return err
			},
			pruefen: func(ctx context.Context, s *Server, _, tenant string) error {
				l, err := s.loadLinks(ctx, tenant)
				if err != nil {
					return err
				}
				return pruefen(ctx, s, l)
			},
			zuruecknehmen: func(ctx context.Context, tx pgx.Tx, z *verbundZeile) error {
				// Von Hand auf eine andere Adresse gestellte Anbindungen bleiben.
				_, err := tx.Exec(ctx, `SELECT openexclusa.verbund_link_end($1, $2, $3)`, z.Mandant, z.Art, z.Adresse)
				return err
			}}
	}
	weg := errors.New("Die Anbindung ist abgeschaltet oder wurde von Hand entfernt.")
	verbundArten = []verbundArt{
		verbundUmschalter,
		art("tickets-person", "openpforte", "ticket", func(ctx context.Context, s *Server, l *linkRow) error {
			if !l.TicketAktiv {
				return weg
			}
			return s.pforteFor(l).Pruefen(ctx)
		}),
		art("geraete-person", "openinventar", "inventar", func(ctx context.Context, s *Server, l *linkRow) error {
			if !l.InvAktiv {
				return weg
			}
			return s.inventarFor(l).Pruefen(ctx)
		}),
		art("wissen-lesen", "openchronik", "wiki", func(ctx context.Context, s *Server, l *linkRow) error {
			if !l.WikiAktiv {
				return weg
			}
			return s.wikiFor(l).Pruefen(ctx)
		}),
	}
}

// verbundNetzFrei: Erreicht dieses Programm die Adresse laut Netzfreigabe?
func (s *Server) verbundNetzFrei(ctx context.Context, z *verbundZeile) bool {
	nets, err := s.outboundNetworks(ctx)
	if err != nil {
		return false
	}
	ips, err := verbundAdressen(ctx, z.netzAdresse())
	if err != nil {
		return false
	}
	g := netzfreigabe.NewGuard(nets)
	for _, ip := range ips {
		if !g.Allowed(ip) {
			return false
		}
	}
	return len(ips) > 0
}

func verbundAdressen(ctx context.Context, adresse string) ([]netip.Addr, error) {
	art, wert, ok := verbundZiel(adresse)
	if !ok {
		return nil, badRequest("Adresse ungültig.")
	}
	if art == "netz" {
		return []netip.Addr{netip.MustParsePrefix(wert).Addr()}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", wert)
	if err != nil || len(ips) == 0 {
		return nil, badRequest("Der Name „" + wert + "“ lässt sich nicht auflösen.")
	}
	for i := range ips {
		ips[i] = ips[i].Unmap()
		// Ein Name, der auf den Server selbst oder auf Metadaten-Dienste zeigt,
		// kommt nicht still in die Netzfreigabe; als IP-Adresse stünde das da.
		if ips[i].IsLoopback() || ips[i].IsLinkLocalUnicast() || ips[i].IsUnspecified() || ips[i].IsMulticast() {
			return nil, badRequest("Der Name „" + wert + "“ zeigt auf diesen Server selbst oder auf eine besondere Adresse. Bitte in der Netzfreigabe von Hand eintragen.")
		}
	}
	return ips, nil
}

// verbundNetzAufnehmen: genau die Adressen dieses einen Ziels. Die Netzfreigabe
// kennt hier nur Netze, keine Namen; das darf nur der Betreiber (prüft auch die
// Datenbank).
func (s *Server) verbundNetzAufnehmen(ctx context.Context, tx pgx.Tx, z *verbundZeile) error {
	if err := requireOperator(ctx, tx); errors.Is(err, errNotFound) {
		return &apiError{http.StatusForbidden, "Die Netzfreigabe bestätigt der Betreiber."}
	} else if err != nil {
		return err
	}
	ips, err := verbundAdressen(ctx, z.netzAdresse())
	if err != nil {
		return err
	}
	var netze []string
	if err := tx.QueryRow(ctx, `SELECT coalesce(array_agg(n::text), '{}') FROM openexclusa.settings, unnest(outbound_networks) n`).Scan(&netze); err != nil {
		return err
	}
	for _, ip := range ips {
		netze = append(netze, netip.PrefixFrom(ip, ip.BitLen()).String())
	}
	if len(netze) > 50 {
		return badRequest("Höchstens 50 Netze.")
	}
	_, err = tx.Exec(ctx, `UPDATE openexclusa.settings SET outbound_networks = (SELECT array_agg(DISTINCT n) FROM unnest($1::cidr[]) n)`, netze)
	return err
}
