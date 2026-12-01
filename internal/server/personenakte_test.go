// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// Nachgebautes OpenPforte (mit Bezug auf Personen), OpenInventar und
// OpenChronik für die Personenakte.
type fakeAkte struct {
	mu        sync.Mutex
	pforte    *httptest.Server
	inventar  *httptest.Server
	wiki      *httptest.Server
	tickets   []map[string]any
	suche     []string
	inventarQ []string
}

func newFakeAkte(t *testing.T) *fakeAkte {
	g := &fakeAkte{}
	ok := func(w http.ResponseWriter, r *http.Request, key string) bool {
		if r.Header.Get("Authorization") != "Bearer "+key {
			w.WriteHeader(http.StatusUnauthorized)
			return false
		}
		return true
	}
	pf := http.NewServeMux()
	pf.HandleFunc("GET /api/ext/v1/tickets", func(w http.ResponseWriter, r *http.Request) {
		if !ok(w, r, "opt1.akte") {
			return
		}
		p := r.URL.Query().Get("person")
		if p == "" {
			w.WriteHeader(http.StatusForbidden) // Schlüssel ohne „lesen“
			return
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		list := []map[string]any{}
		for i, tk := range g.tickets {
			if pp, _ := tk["person"].(map[string]any); pp != nil && pp["kennung"] == p {
				list = append(list, map[string]any{"nummer": 7000 + i, "betreff": tk["betreff"], "zustand": "new", "team": "Eingang",
					"adresse": "https://pforte.example/tickets/" + itoa(int64(7000+i))})
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"tickets": list, "person": p})
	})
	pf.HandleFunc("POST /api/ext/v1/tickets", func(w http.ResponseWriter, r *http.Request) {
		if !ok(w, r, "opt1.akte") {
			return
		}
		var m map[string]any
		json.NewDecoder(r.Body).Decode(&m)
		g.mu.Lock()
		g.tickets = append(g.tickets, m)
		n := 7000 + len(g.tickets) - 1
		g.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"nummer":` + itoa(int64(n)) + `,"adresse":"https://pforte.example/tickets/` + itoa(int64(n)) + `"}`))
	})
	inv := http.NewServeMux()
	inv.HandleFunc("GET /api/ext/v1/personen/{kennung}/geraete", func(w http.ResponseWriter, r *http.Request) {
		if !ok(w, r, "oi_akte") {
			return
		}
		k := r.PathValue("kennung")
		g.mu.Lock()
		g.inventarQ = append(g.inventarQ, k)
		g.mu.Unlock()
		if strings.HasPrefix(k, "00000000") {
			w.Write([]byte(`{"bekannt":false,"offen":0,"geraete":[]}`))
			return
		}
		w.Write([]byte(`{"bekannt":true,"offen":1,"geraete":[{"id":"g1","nummer":"NB-0042","modell":"T14","kategorie":"Notebook",` +
			`"ausgegeben":"2026-11-02T08:00:00Z","zurueck":null,"adresse":"https://inventar.example/geraete/g1"},{"id":"g2","nummer":"MON-7",` +
			`"modell":"P27","kategorie":"Monitor","ausgegeben":"2026-01-02T08:00:00Z","zurueck":"2026-06-01T08:00:00Z","adresse":"https://inventar.example/geraete/g2"}]}`))
	})
	wk := http.NewServeMux()
	wk.HandleFunc("GET /api/v1/wissen/mandanten", func(w http.ResponseWriter, r *http.Request) {
		if ok(w, r, "oc_akte") {
			w.Write([]byte(`{"mandanten":[]}`))
		}
	})
	wk.HandleFunc("GET /api/v1/wissen/suche", func(w http.ResponseWriter, r *http.Request) {
		if !ok(w, r, "oc_akte") {
			return
		}
		g.mu.Lock()
		g.suche = append(g.suche, r.URL.Query().Get("q"))
		g.mu.Unlock()
		w.Write([]byte(`{"treffer":[{"titel":"Einarbeitung in der Einheit","bereich":"IT","adresse":"https://wiki.example/s/9","auszug":"Erste Schritte"}]}`))
	})
	g.pforte, g.inventar, g.wiki = httptest.NewTLSServer(pf), httptest.NewTLSServer(inv), httptest.NewTLSServer(wk)
	t.Cleanup(g.pforte.Close)
	t.Cleanup(g.inventar.Close)
	t.Cleanup(g.wiki.Close)
	return g
}

// Personenakte gegen das Test-AD: Ticket mit Bezug auf die Person, Geräte
// aus OpenInventar im Austrittsprotokoll, Akte nur für Admins und Verwalter
// mit Audit-Eintrag, Löschfrist der Protokolle.
func TestPersonenakteAD(t *testing.T) {
	env := os.Getenv("OPENEXCLUSA_TEST_AD")
	if env == "" {
		t.Skip("OPENEXCLUSA_TEST_AD nicht gesetzt")
	}
	f := shared(t)
	ctx := context.Background()
	base, ous, _ := setupTestAD(t, f, env)
	tenant := f.tenants["IT"]
	admin, verw, leser := f.login("A"), f.login("V"), f.login("L")
	g := newFakeAkte(t)
	f.srv.writes = newWriteGate()
	t.Cleanup(func() {
		f.exec(ctx, `DELETE FROM openexclusa.ad_protokolle WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_anbindungen WHERE tenant_id = $1`, tenant)
	})

	anb := map[string]any{
		"ticket_aktiv": true, "ticket_url": g.pforte.URL, "ticket_ca_pem": caOf(g.pforte), "ticket_schluessel": "opt1.akte",
		"ticket_arten":   []string{"eintritt", "austritt"},
		"inventar_aktiv": true, "inventar_url": g.inventar.URL, "inventar_ca_pem": caOf(g.inventar), "inventar_schluessel": "oi_akte",
		"wiki_aktiv": true, "wiki_url": g.wiki.URL, "wiki_ca_pem": caOf(g.wiki), "wiki_schluessel": "oc_akte", "wiki_suche": "Einarbeitung {einheit}",
		"akte_frist_monate": 6,
	}
	for _, bad := range []map[string]any{{"inventar_aktiv": true}, {"wiki_url": "http://wiki.example"}, {"akte_frist_monate": 500},
		{"wiki_mandant": "ein mandant"}} {
		if code, _ := admin.do(http.MethodPut, base+"/anbindungen", bad); code != http.StatusBadRequest {
			t.Errorf("ungültig angenommen %v: %d", bad, code)
		}
	}
	if code, b := admin.do(http.MethodPut, base+"/anbindungen", anb); code != http.StatusOK {
		t.Fatalf("Anbindung speichern: %d %s", code, b)
	}
	f.expectAudit(t, "ad.anbindung.geaendert", g.inventar.URL, "akte_frist_monate")
	_, body := admin.get(base + "/anbindungen")
	if strings.Contains(body, "oi_akte") || strings.Contains(body, "oc_akte") || !strings.Contains(body, `"inventar_schluessel_da":true`) ||
		!strings.Contains(body, `"wiki_schluessel_da":true`) || !strings.Contains(body, `"akte_frist_monate":6`) {
		t.Fatalf("Anbindung lesen: %s", body)
	}
	for _, z := range []map[string]any{
		{"ziel": "inventar", "inventar_url": g.inventar.URL, "inventar_ca_pem": caOf(g.inventar)},
		{"ziel": "wiki", "wiki_url": g.wiki.URL, "wiki_ca_pem": caOf(g.wiki)},
		{"ziel": "ticket", "ticket_url": g.pforte.URL, "ticket_ca_pem": caOf(g.pforte)},
	} {
		if _, b := admin.do(http.MethodPost, base+"/anbindungen/pruefen", z); !strings.Contains(b, `"ok":true`) || strings.Contains(b, "darf der Schlüssel nicht") {
			t.Errorf("prüfen %v: %s", z["ziel"], b)
		}
	}
	if _, b := admin.do(http.MethodPost, base+"/anbindungen/pruefen", map[string]any{"ziel": "inventar", "inventar_url": g.inventar.URL,
		"inventar_ca_pem": caOf(g.inventar), "inventar_schluessel": "falsch"}); !strings.Contains(b, `"ok":false`) {
		t.Errorf("Inventar mit falschem Schlüssel: %s", b)
	}

	// Eintritt → Ticket mit Bezug auf die Person.
	code, body := verw.do(http.MethodPost, base+"/konten", map[string]any{"ou_id": ous["OU=Test,"], "vorname": "Akte", "nachname": "Probe",
		"anmeldename": "akte.probe", "upn_suffix": "bs.test", "aktiv": true})
	var neu struct{ Konto struct{ ID, DN string } }
	json.Unmarshal([]byte(body), &neu)
	if neu.Konto.DN != "" {
		t.Cleanup(func() { deleteTestAccount(t, strings.Split(env, "|"), neu.Konto.DN) })
	}
	if code != http.StatusCreated {
		t.Fatalf("Anlegen: %d %s", code, body)
	}
	if err := f.srv.DeliverProtocols(ctx); err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	if len(g.tickets) != 1 || g.tickets[0]["person"].(map[string]any)["kennung"] != strings.ToLower(neu.Konto.ID) ||
		g.tickets[0]["person"].(map[string]any)["name"] != "Akte Probe" {
		t.Fatalf("Ticket ohne Person: %v", g.tickets)
	}
	g.mu.Unlock()

	// Akte: Leser nicht; Verwalter ja, mit Audit-Eintrag; Wiki ohne Namen.
	akte := base + "/konten/" + neu.Konto.ID + "/akte"
	if code, _ := leser.get(akte); code != http.StatusForbidden {
		t.Errorf("Leser sieht die Akte: %d", code)
	}
	code, body = verw.get(akte)
	if code != http.StatusOK || !strings.Contains(body, "NB-0042") || !strings.Contains(body, `"offen":1`) || !strings.Contains(body, `"nummer":7000`) ||
		!strings.Contains(body, "Einarbeitung in der Einheit") || !strings.Contains(body, `"wissen_suche":"Einarbeitung Test"`) {
		t.Fatalf("Akte: %d %s", code, body)
	}
	f.expectAudit(t, "ad.personenakte.angesehen", "akte.probe", "inventar")
	g.mu.Lock()
	for _, q := range g.suche {
		if strings.Contains(q, "Akte") || strings.Contains(q, "Probe") || strings.Contains(q, "akte.probe") {
			t.Errorf("Name ans Wiki: %q", q)
		}
	}
	g.mu.Unlock()
	// Fremder Mandant: nichts.
	if code, _ := f.login("G").get(akte); code == http.StatusOK {
		t.Error("fremder Mandant sieht die Akte")
	}

	// Austritt: offene Geräte ins Protokoll und ins Ticket.
	today := time.Now().In(berlin()).Format(dayFormat)
	if code, b := verw.do(http.MethodPost, base+"/konten/"+neu.Konto.ID+"/austritt", map[string]any{"datum": today}); code != http.StatusOK {
		t.Fatalf("Austritt: %d %s", code, b)
	}
	var l struct{ Protokolle []struct{ ID string } }
	_, body = leser.get(base + "/protokolle?art=austritt&konto=" + neu.Konto.ID)
	json.Unmarshal([]byte(body), &l)
	if len(l.Protokolle) != 1 {
		t.Fatalf("Austrittsprotokoll: %s", body)
	}
	_, body = leser.get(base + "/protokolle/" + l.Protokolle[0].ID)
	if !strings.Contains(body, `"geraete_offen":["NB-0042 · Notebook · T14"]`) || strings.Contains(body, "MON-7") {
		t.Fatalf("Geräte im Protokoll: %s", body)
	}
	if code, pdf := leser.get(base + "/protokolle/" + l.Protokolle[0].ID + "/pdf"); code != http.StatusOK || len(pdf) < 1000 {
		t.Fatalf("PDF: %d", code)
	}
	if err := f.srv.DeliverProtocols(ctx); err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	if len(g.tickets) != 2 || !strings.Contains(g.tickets[1]["text"].(string), "noch nicht zurück: NB-0042") {
		t.Fatalf("Austrittsticket: %v", g.tickets)
	}
	g.mu.Unlock()

	// Löschfrist: Eintritt und Austritt vor sieben Monaten (Frist 6) → nur Nummern bleiben.
	f.exec(ctx, `UPDATE openexclusa.ad_protokolle SET stichtag = stichtag - interval '7 months' WHERE tenant_id = $1 AND konto_id = $2`, tenant, strings.ToLower(neu.Konto.ID))
	if err := f.srv.ExpireProtocols(ctx); err != nil {
		t.Fatal(err)
	}
	var name, login string
	var anon bool
	var n int
	f.owner.QueryRow(ctx, `SELECT count(*), min(konto_name), min(anmeldename), bool_and(inhalt ? 'anonymisiert') FROM openexclusa.ad_protokolle
		WHERE tenant_id = $1 AND konto_id = $2`, tenant, strings.ToLower(neu.Konto.ID)).Scan(&n, &name, &login, &anon)
	if n != 2 || name != "" || login != "" || !anon {
		t.Fatalf("Löschfrist: %d %q %q %v", n, name, login, anon)
	}
	f.expectAudit(t, "ad.protokoll.anonymisiert", `"monate": 6`, "")
	_, body = leser.get(base + "/protokolle?konto=" + neu.Konto.ID)
	if strings.Contains(body, "Akte Probe") || strings.Contains(body, "akte.probe") {
		t.Fatalf("nach Frist noch Namen: %s", body)
	}
}
