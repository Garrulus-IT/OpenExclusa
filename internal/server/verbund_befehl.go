// SPDX-License-Identifier: AGPL-3.0-only

package server

// Der Befehl „verbund“ auf dem Server: derselbe Weg wie über die Oberfläche, für
// den Einrichter und für Skripte. Er stellt Anträge und trägt Dateien hin und
// her; bestätigen kann er nichts. Alles läuft über die Standardein- und
// -ausgabe, Geheimnisse gibt er nie aus.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/verbund"
)

const verbundHilfe = `verbund <befehl>
  karte                            Adresse und Wurzel dieses Programms (JSON)
  stand                            Karte, mögliche Verbindungen und Einträge (JSON)
  antrag -art <art> [-karte]       Antrag stellen (JSON); mit -karte kommt die Karte
                                   des anderen Programms über die Standardeingabe
    oder -an <programm>            statt der Karte nur der Name des Programms
  annehmen                         Antrag eines anderen Programms (Standardeingabe)
  antwort -id <id>                 verschlüsselte Antwort ausgeben, sobald bestätigt
  zustellen                        Antwort eines anderen Programms (Standardeingabe)
  pruefen -id <id>                 Verbindung prüfen (JSON)
Bestätigt wird nur in der Oberfläche: Verwaltung › Verbund.`

type verbundStandZeile struct {
	ID      string    `json:"id"`
	Rolle   string    `json:"rolle"`
	Art     string    `json:"art"`
	Produkt string    `json:"produkt"`
	Adresse *string   `json:"adresse"`
	Zustand string    `json:"zustand"`
	Antwort bool      `json:"antwort"`
	Ablauf  time.Time `json:"ablauf"`
	tenant  *string
}

func (s *Server) verbundStand(ctx context.Context) ([]verbundStandZeile, error) {
	rows, err := s.verbundDienst().Query(ctx, `SELECT id, role, kind, product, url, state, answered, expires_at, tenant_id::text FROM openexclusa.verbund_dienst_list()`)
	if err != nil {
		return nil, err
	}
	l, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (verbundStandZeile, error) {
		var z verbundStandZeile
		return z, r.Scan(&z.ID, &z.Rolle, &z.Art, &z.Produkt, &z.Adresse, &z.Zustand, &z.Antwort, &z.Ablauf, &z.tenant)
	})
	if l == nil {
		l = []verbundStandZeile{}
	}
	return l, err
}

// VerbundBefehl führt „verbund …“ aus.
func (s *Server) VerbundBefehl(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	err := s.verbundBefehl(ctx, args, in, out)
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		return errors.New(verbundMeldung(err))
	}
	return err
}

func (s *Server) verbundBefehl(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(verbundHilfe)
	}
	fs := flag.NewFlagSet("verbund "+args[0], flag.ContinueOnError)
	id := fs.String("id", "", "Kennung des Antrags")
	art := fs.String("art", "", "Art der Verbindung")
	an := fs.String("an", "", "anderes Programm")
	mitKarte := fs.Bool("karte", false, "Karte des anderen Programms über die Standardeingabe")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unerwartete Angabe %q", fs.Arg(0))
	}
	lesen := func() ([]byte, error) { return io.ReadAll(io.LimitReader(in, verbund.MaxSize+1)) }
	alsJSON := func(v any) error {
		e := json.NewEncoder(out)
		e.SetIndent("", "  ")
		return e.Encode(v)
	}
	switch args[0] {
	case "karte":
		b, err := verbund.NewCard(s.verbundSelbst())
		if err != nil {
			return errors.New("Dieses Programm hat noch keine HTTPS-Adresse (erst die Einrichtung abschließen)")
		}
		_, err = out.Write(b)
		return err
	case "stand":
		l, err := s.verbundStand(ctx)
		if err != nil {
			return err
		}
		return alsJSON(map[string]any{"vertrag": verbund.Version, "von": s.verbundSelbst(), "arten": verbundArten, "eintraege": l})
	case "antrag":
		partner := verbund.Party{Product: *an}
		if *mitKarte {
			b, err := lesen()
			if err != nil {
				return err
			}
			c, err := verbund.ParseCard(b)
			if err != nil {
				return verbundFehler(err)
			}
			partner = c.Party
			// Ein zweiter Lauf stellt keinen zweiten Antrag.
			l, err := s.verbundStand(ctx)
			if err != nil {
				return err
			}
			for _, z := range l {
				if z.Rolle != verbundAntragsteller || z.Art != *art || z.Produkt != partner.Product || z.Adresse == nil || *z.Adresse != partner.URL {
					continue
				}
				switch z.Zustand {
				case "verbunden":
					return badRequest("Diese Verbindung steht schon.")
				case "vorschlag", "bestaetigt":
					o, err := s.verbundOeffnen(ctx, z.ID)
					if err != nil {
						return err
					}
					_, err = io.WriteString(out, o.antrag)
					return err
				}
			}
		}
		r, err := s.verbundStellen(ctx, *art, partner, s.verbundPerBefehl)
		if err != nil {
			return err
		}
		_, err = out.Write(r.Bytes())
		return err
	case "annehmen":
		b, err := lesen()
		if err != nil {
			return err
		}
		// Derselbe unveränderte Antrag darf noch einmal kommen, solange niemand
		// entschieden hat; sonst gilt er als benutzt.
		if r, err := verbund.ParseRequest(b, s.now()); err == nil {
			if o, err := s.verbundOeffnen(ctx, r.ID); err == nil && o.rolle == verbundAnbieter && o.zustand == "vorschlag" && o.antrag == string(b) {
				return alsJSON(map[string]string{"id": r.ID, "zustand": "vorschlag"})
			}
		}
		r, err := s.verbundAnnehmen(ctx, b, s.verbundPerBefehl)
		if err != nil {
			return err
		}
		return alsJSON(map[string]string{"id": r.ID, "zustand": "vorschlag"})
	case "antwort":
		o, err := s.verbundOeffnen(ctx, strings.TrimSpace(*id))
		if err != nil {
			return err
		}
		if o.rolle != verbundAnbieter || o.zustand != "verbunden" || o.antwort == nil || o.abgelaufen {
			return badRequest("Für diesen Antrag liegt keine gültige Antwort bereit.")
		}
		_, err = io.WriteString(out, *o.antwort)
		return err
	case "zustellen":
		b, err := lesen()
		if err != nil {
			return err
		}
		id, err := s.verbundZustellen(ctx, b, func(a *verbund.Answer) error {
			_, err := s.verbundDienst().Exec(ctx, `SELECT openexclusa.verbund_dienst_answer($1, $2, $3, $4, $5, $6)`,
				a.ID, string(b), a.From.Product, a.From.Name, a.From.URL, a.From.Root)
			return err
		})
		if err != nil {
			return err
		}
		o, err := s.verbundOeffnen(ctx, id)
		if err != nil {
			return err
		}
		return alsJSON(map[string]string{"id": id, "zustand": o.zustand})
	case "pruefen":
		vid := strings.TrimSpace(*id)
		o, err := s.verbundOeffnen(ctx, vid)
		if err != nil {
			return err
		}
		if o.tenant == nil {
			return badRequest("Diese Verbindung steht nicht.")
		}
		err = s.verbundPruefen(ctx, vid, o.rolle, o.art, o.produkt, o.zustand, *o.tenant)
		var ae *apiError
		if errors.As(err, &ae) {
			return err
		}
		if err != nil {
			return alsJSON(map[string]any{"ok": false, "fehler": verbundMeldung(err)})
		}
		return alsJSON(map[string]any{"ok": true})
	}
	return errors.New(verbundHilfe)
}
