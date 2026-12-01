// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Betriebsart im Browser: HTTPS durch OpenExclusa (Vorgabe) oder hinter einem
// Reverse Proxy mit öffentlicher Adresse, Adresse zum Lauschen und den Netzen
// der vertrauten Proxies. Bisher ging das nur über die Startoptionen
// (OPENEXCLUSA_BASIS_URL, OPENEXCLUSA_ADRESSE, OPENEXCLUSA_VERTRAUTE_PROXIES);
// die gehen weiterhin vor.

// Betrieb ist die gespeicherte Betriebsart.
type Betrieb struct {
	ProxyURL         string   `json:"proxy_url"`
	ProxyAdresse     string   `json:"proxy_adresse"`
	VertrauteProxies []string `json:"vertraute_proxies"`
}

// ReadBetrieb liest die Betriebsart (Dienst-Rolle, beim Start).
func ReadBetrieb(ctx context.Context, svc *pgxpool.Pool) (Betrieb, error) {
	var b Betrieb
	var u, a *string
	err := svc.QueryRow(ctx, `SELECT proxy_url, proxy_adresse, vertraute_proxies FROM openexclusa.runtime_betrieb()`).Scan(&u, &a, &b.VertrauteProxies)
	if u != nil {
		b.ProxyURL = *u
	}
	if a != nil {
		b.ProxyAdresse = *a
	}
	return b, err
}

func (s *Server) handleBetriebGet(w http.ResponseWriter, r *http.Request) {
	s.handle(w, r, "installation", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireOperator(ctx, tx); err != nil {
			return 0, nil, err
		}
		var b Betrieb
		var u, a *string
		if err := tx.QueryRow(ctx, `SELECT proxy_url, proxy_adresse, coalesce((SELECT array_agg(n::text) FROM unnest(vertraute_proxies) n), '{}')
			FROM openexclusa.settings`).Scan(&u, &a, &b.VertrauteProxies); err != nil {
			return 0, nil, err
		}
		if u != nil {
			b.ProxyURL = *u
		}
		if a != nil {
			b.ProxyAdresse = *a
		}
		art := "proxy"
		if s.cfg.HTTPS != nil {
			art = "eigenes-https"
		}
		return http.StatusOK, map[string]any{"art": art, "aus_startoptionen": s.cfg.ModeFromEnv, "gespeichert": b,
			"adresse": s.cfg.BaseURL.String(), "neustart_moeglich": s.cfg.Restart != nil, "container": s.cfg.Container}, nil
	})
}

// handleBetriebPut: Betriebsart ändern, mit frischem Code aus der App. Leere
// proxy_url heißt HTTPS durch OpenExclusa. Der Server startet danach neu
// (unter systemd).
func (s *Server) handleBetriebPut(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Betrieb
		Code string `json:"code"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	fail := func(err error) { writeDBError(w, "installation", err) }
	if err := s.withUser(r.Context(), sessionFrom(r.Context()).UserID, func(tx pgx.Tx) error {
		return requireOperator(r.Context(), tx)
	}); err != nil {
		fail(err)
		return
	}
	in.ProxyURL = strings.TrimRight(strings.TrimSpace(in.ProxyURL), "/")
	in.ProxyAdresse = strings.TrimSpace(in.ProxyAdresse)
	if in.ProxyURL != "" {
		u, err := url.Parse(in.ProxyURL)
		if err != nil || CheckBaseURL(u) != nil {
			fail(badRequest("Öffentliche Adresse bitte als https://name (mit Pfad wie https://firma.example/konten)."))
			return
		}
		if in.ProxyAdresse == "" {
			in.ProxyAdresse = "127.0.0.1:8080"
		}
	}
	if in.ProxyAdresse != "" {
		host, port, err := net.SplitHostPort(in.ProxyAdresse)
		p, perr := strconv.Atoi(port)
		ip := net.ParseIP(host)
		if err != nil || perr != nil || p < 1 || p > 65535 || host == "" || (ip == nil && host != "localhost") {
			fail(badRequest("Adresse zum Lauschen bitte als IP:Port, z. B. 127.0.0.1:8080."))
			return
		}
		// Der Dienst darf keine Ports unter 1024 öffnen (systemd-Unit ohne
		// Sonderrechte); sonst startet er in einer Schleife neu.
		if p < 1024 {
			fail(badRequest("Bitte einen Port ab 1024 zum Lauschen, z. B. 127.0.0.1:8080; der Reverse Proxy nimmt 443 an."))
			return
		}
		if u, _ := url.Parse(in.ProxyURL); u != nil && u.Scheme == "http" && host != "localhost" && !ip.IsLoopback() {
			fail(badRequest("Mit http:// bitte nur auf 127.0.0.1 lauschen."))
			return
		}
	}
	nets := make([]netip.Prefix, 0, len(in.VertrauteProxies))
	for _, n := range in.VertrauteProxies {
		if n = strings.TrimSpace(n); n == "" {
			continue
		}
		p, err := netip.ParsePrefix(n)
		if err != nil {
			a, aerr := netip.ParseAddr(n)
			if aerr != nil {
				fail(badRequest("Vertraute Proxies bitte als Netz wie 10.0.0.0/24 oder einzelne Adresse."))
				return
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		nets = append(nets, p.Masked())
	}
	if len(nets) > 32 {
		fail(badRequest("Höchstens 32 vertraute Proxies."))
		return
	}
	if err := CheckTrustedProxies(nets); err != nil {
		fail(badRequest(err.Error()))
		return
	}
	if err := s.confirmCode(r, in.Code); err != nil {
		fail(err)
		return
	}
	txt := make([]string, len(nets))
	for i, n := range nets {
		txt[i] = n.String()
	}
	restart := s.cfg.Restart != nil && !s.cfg.ModeFromEnv
	if !s.handle(w, r, "installation", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if _, err := tx.Exec(ctx, `SELECT openexclusa.install_set_betrieb($1, $2, $3::cidr[])`, in.ProxyURL, in.ProxyAdresse, txt); err != nil {
			return 0, nil, err
		}
		return http.StatusOK, map[string]any{"neustart": restart}, nil
	}) {
		return
	}
	if restart {
		slog.Info("Betriebsart geändert, der Server startet neu")
		time.AfterFunc(time.Second, s.cfg.Restart)
	}
}

// CheckTrustedProxies lehnt zu weite Netze ab: Wer X-Forwarded-For aus
// einem vertrauten Netz schicken darf, bestimmt die Adresse für Drosselung,
// Sperren und Protokoll. Ein Proxy ist ein Rechner, kein halbes Internet.
func CheckTrustedProxies(nets []netip.Prefix) error {
	for _, n := range nets {
		if min := map[bool]int{true: 8, false: 32}[n.Addr().Is4()]; n.Bits() < min {
			return fmt.Errorf("Das Netz %s ist zu weit für vertraute Proxies (IPv4 höchstens /8, IPv6 höchstens /32); bitte die Adressen der Proxies angeben.", n)
		}
	}
	return nil
}
