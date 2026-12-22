// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/auth"
	"github.com/garrulus-it/openexclusa/internal/verbund"
)

// totp richtet für die Person einen zweiten Faktor ein und liefert eine
// Funktion für frische Codes (der verbrauchte Zeitschritt wird zurückgesetzt).
func (f *fixture) totp(t *testing.T, who string) func() string {
	t.Helper()
	ctx := context.Background()
	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	enc, err := auth.Seal(f.srv.boxKey, secret, []byte(f.users[who]))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.exec(ctx, `UPDATE openexclusa.users SET totp_enabled = true, totp_secret_enc = $2, totp_last_step = 0 WHERE id = $1`, f.users[who], enc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.exec(ctx, `UPDATE openexclusa.users SET totp_enabled = false, totp_secret_enc = NULL, totp_last_step = 0 WHERE id = $1`, f.users[who])
	})
	return func() string {
		f.exec(ctx, `UPDATE openexclusa.users SET totp_last_step = 0 WHERE id = $1`, f.users[who])
		return auth.TOTPCode(secret, auth.TOTPStep(time.Now()))
	}
}

// verbundFall: womit verbund_test.go den Weg in diesem Programm prüft.
type verbundFall struct {
	art, partner         string // bietet dieses Programm an
	zusatz               []string
	angaben              func(f *fixture) map[string]string
	anfang               string // Anfang des Schlüssels
	wirkt                func(t *testing.T, f *fixture, g *verbund.Secret, soll bool)
	gestellt, gestelltAn string // wünscht dieses Programm
	antwort              func(von verbund.Party) verbund.Secret
	steht                func(t *testing.T, f *fixture) bool

	unter, unterAdmin, geschwister, geschwisterMandant, betreiber, keinAdmin string
}

func verbundProbe(*fixture) verbundFall {
	return verbundFall{ // OpenExclusa bietet nichts an
		angaben:  func(*fixture) map[string]string { return nil },
		gestellt: "tickets-person", gestelltAn: "openpforte",
		antwort: func(verbund.Party) verbund.Secret { return verbund.Secret{Value: "opt1." + strings.Repeat("a", 43)} },
		steht: func(t *testing.T, f *fixture) bool {
			l, err := f.srv.loadLinks(context.Background(), f.tenants["IT"])
			if err != nil {
				t.Fatal(err)
			}
			return l.TicketAktiv && l.TicketURL == "https://openpforte.firma.example" && f.srv.pforteFor(l).Schluessel == "opt1."+strings.Repeat("a", 43)
		},
		unter: "IT", unterAdmin: "A", geschwister: "G", geschwisterMandant: "Werkstatt", betreiber: "B", keinAdmin: "V",
	}
}

func verbundAufraeumen(f *fixture) {
	f.exec(context.Background(), `DELETE FROM openexclusa.ad_anbindungen`)
	f.exec(context.Background(), `UPDATE openexclusa.settings SET outbound_networks = '{}'`)
}

func (f *fixture) verbundSchluesselZahl(t *testing.T) (n int) {
	t.Helper()
	if err := f.owner.QueryRow(context.Background(), `SELECT count(*) FROM openexclusa.ad_anbindungen
		WHERE coalesce(ticket_schluessel_enc, inventar_schluessel_enc, wiki_schluessel_enc) IS NOT NULL`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Alle drei Arten: Netzfreigabe nur vom Betreiber und nur das eine Ziel, prüfen
// meldet Ausfälle, eine vorhandene Anbindung und die übrigen Angaben bleiben.
func TestVerbundAlleArten(t *testing.T) {
	f := verbundVorbereiten(t)
	ctx := context.Background()
	h := f.login("H")
	code := f.totp(t, "H")
	b := f.tenants["IT"]
	// Was schon eingestellt ist (DMS), darf sich nicht ändern.
	f.exec(ctx, `INSERT INTO openexclusa.ad_anbindungen (tenant_id, dms_url, dms_kategorie, wiki_suche) VALUES ($1, 'https://dms.firma.example', 'Personal', '{titel}')`, b)

	for i, x := range []struct{ art, partner, pfad string }{
		{"tickets-person", "openpforte", "/api/ext/v1/tickets"},
		{"geraete-person", "openinventar", "/api/ext/v1/personen/00000000-0000-0000-0000-000000000000/geraete"},
		{"wissen-lesen", "openchronik", "/api/v1/wissen/"},
	} {
		var pfad, schluessel string
		ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			pfad, schluessel = r.URL.Path, r.Header.Get("Authorization")
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"tickets":[],"geraete":[],"mandanten":[],"treffer":[]}`))
		}))
		ts.StartTLS()
		von := verbund.Party{Product: x.partner, Name: x.partner, URL: ts.URL, Root: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}))}
		stellen := func(wert string) *verbund.Request {
			t.Helper()
			karte, err := verbund.NewCard(von)
			if err != nil {
				t.Fatal(err)
			}
			out, err := f.verbundCLI(t, karte, "antrag", "-art", x.art, "-karte")
			if err != nil {
				t.Fatal(err)
			}
			r, err := verbund.ParseRequest(out, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			a, _ := r.Seal(von, verbund.Secret{Value: wert, Tenant: f.tenants["Haupt"]})
			if out, err := f.verbundCLI(t, a, "zustellen"); err != nil {
				t.Fatalf("%v %s", err, out)
			}
			return r
		}
		r := stellen("probe-" + x.art)
		e := verbundEintrag(r.ID, b, nil, nil)
		if i == 0 {
			if _, a := h.do(http.MethodGet, vWeg, nil); !strings.Contains(a, `"netz_fehlt":true`) {
				t.Error("fehlende Netzfreigabe nicht gemeldet")
			}
			e["netz"] = true
			if c, _ := h.do(http.MethodPost, vWeg+"/bestaetigen", verbundOK(code(), e)); c != http.StatusForbidden {
				t.Errorf("Netzfreigabe ohne Betreiber: %d", c)
			}
			f.exec(ctx, `UPDATE openexclusa.users SET platform_operator = true WHERE id = $1`, f.users["H"])
			t.Cleanup(func() {
				f.exec(ctx, `UPDATE openexclusa.users SET platform_operator = false WHERE id = $1`, f.users["H"])
			})
		}
		if c, a := h.do(http.MethodPost, vWeg+"/bestaetigen", verbundOK(code(), e)); c != http.StatusOK || !strings.Contains(a, `"fehler":{}`) {
			t.Fatalf("%s: %d %s", x.art, c, a)
		}
		var netze string
		f.owner.QueryRow(ctx, `SELECT outbound_networks::text FROM openexclusa.settings`).Scan(&netze)
		if netze != "{127.0.0.1/32}" {
			t.Errorf("Netzfreigabe: %q", netze)
		}
		if c, a := h.do(http.MethodPost, vWeg+"/"+r.ID+"/pruefen", nil); c != http.StatusOK || !strings.Contains(a, `"ok":true`) || !strings.HasPrefix(pfad, x.pfad) || schluessel != "Bearer probe-"+x.art {
			t.Errorf("%s: prüfen %d %s, Aufruf %s", x.art, c, a, pfad)
		}
		ts.Close()
		if _, a := h.do(http.MethodPost, vWeg+"/"+r.ID+"/pruefen", nil); !strings.Contains(a, `"ok":false`) {
			t.Errorf("%s: Ausfall nicht gemeldet: %s", x.art, a)
		}
		if x.art == "wissen-lesen" {
			// Von Hand umgestellt: Trennen lässt die Anbindung stehen.
			f.exec(ctx, `UPDATE openexclusa.ad_anbindungen SET wiki_url = 'https://anders.firma.example'`)
		}
		if c, a := h.do(http.MethodPost, vWeg+"/"+r.ID+"/trennen", nil); c != http.StatusNoContent {
			t.Errorf("%s: trennen %d %s", x.art, c, a)
		}
	}
	// Direkt an der Datenbank entfernt der Admin eines Geschwistermandanten nichts.
	err := f.asUser(ctx, "G", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT openexclusa.verbund_link_end($1, 'wissen-lesen', 'https://anders.firma.example')`, b)
		return err
	})
	if err == nil {
		t.Error("fremder Admin entfernt eine Anbindung")
	}
	// Von Hand eingetragen: Eine Verbindung überschreibt das nicht.
	von := fremd("openchronik")
	karte, _ := verbund.NewCard(von)
	out, err := f.verbundCLI(t, karte, "antrag", "-art", "wissen-lesen", "-karte")
	if err != nil {
		t.Fatal(err)
	}
	r, _ := verbund.ParseRequest(out, time.Now())
	a, _ := r.Seal(von, verbund.Secret{Value: "zweiter"})
	f.verbundCLI(t, a, "zustellen")
	if _, a := h.do(http.MethodPost, vWeg+"/bestaetigen", verbundOK(code(), verbundEintrag(r.ID, b, nil, nil))); !strings.Contains(a, "schon eine Anbindung") {
		t.Errorf("überschreibt die Anbindung von Hand: %s", a)
	}
	var dms, kat, suche, ticket, inv, wiki string
	var rest int
	f.owner.QueryRow(ctx, `SELECT dms_url, dms_kategorie, wiki_suche, ticket_url, inventar_url, wiki_url,
		num_nonnulls(ticket_schluessel_enc, inventar_schluessel_enc) FROM openexclusa.ad_anbindungen WHERE tenant_id = $1`, b).
		Scan(&dms, &kat, &suche, &ticket, &inv, &wiki, &rest)
	if dms != "https://dms.firma.example" || kat != "Personal" || suche != "{titel}" || ticket != "" || inv != "" || rest != 0 || wiki != "https://anders.firma.example" {
		t.Errorf("nach dem Trennen: %q %q %q %q %q %q %d", dms, kat, suche, ticket, inv, wiki, rest)
	}
}

// Ein Name, der auf den Server selbst zeigt, kommt nicht in die Netzfreigabe.
func TestVerbundNetzOhneSichSelbst(t *testing.T) {
	if _, err := verbundAdressen(context.Background(), "https://localhost:8443"); err == nil || !strings.Contains(err.Error(), "diesen Server selbst") {
		t.Errorf("localhost: %v", err)
	}
	if ips, err := verbundAdressen(context.Background(), "https://10.20.0.5:8443"); err != nil || len(ips) != 1 || ips[0].String() != "10.20.0.5" {
		t.Errorf("Adresse: %v %v", ips, err)
	}
}

// OpenExclusa bietet nichts an: Kein Antrag eines anderen Programms kommt herein,
// weder über den Befehl noch als Datei.
func TestVerbundBietetNichtsAn(t *testing.T) {
	f := verbundVorbereiten(t)
	h := f.login("H")
	for _, x := range [][2]string{{"wissen-lesen", "openchronik"}, {"tickets-person", "openpforte"}, {"personen-lesen", "openwacht"}} {
		r, _, err := verbund.NewRequest(x[0], verbundProdukt, fremd(x[1]), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.verbundCLI(t, r.Bytes(), "annehmen"); err == nil {
			t.Errorf("%s von %s angenommen", x[0], x[1])
		}
		if c, _ := h.do(http.MethodPost, vWeg+"/datei", map[string]any{"mandant": f.tenants["IT"], "datei": string(r.Bytes())}); c != http.StatusBadRequest {
			t.Errorf("%s von %s als Datei: %d", x[0], x[1], c)
		}
	}
}
