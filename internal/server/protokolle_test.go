// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// Nachgebautes DMS (DMS-App-API) und OpenPforte für die Protokolle.
type fakeGegenstellen struct {
	mu        sync.Mutex
	dmsSrv    *httptest.Server
	pforte    *httptest.Server
	blobs     [][]byte
	o2m       []map[string]any
	tickets   []map[string]string
	dmsKaputt bool
}

func newFakeGegenstellen(t *testing.T) *fakeGegenstellen {
	g := &fakeGegenstellen{}
	auth := func(w http.ResponseWriter, r *http.Request, key string) bool {
		if r.Header.Get("Authorization") != "Bearer "+key {
			w.WriteHeader(http.StatusUnauthorized)
			return false
		}
		return true
	}
	dmsMux := http.NewServeMux()
	dmsMux.HandleFunc("GET /dms/r/rep1/", func(w http.ResponseWriter, r *http.Request) {
		if auth(w, r, "dms-schluessel") {
			w.Write([]byte(`{}`))
		}
	})
	dmsMux.HandleFunc("POST /dms/r/rep1/blob/chunk/", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r, "dms-schluessel") {
			return
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.dmsKaputt {
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte(`{"reason":"Speicher voll"}`))
			return
		}
		b, _ := io.ReadAll(r.Body)
		g.blobs = append(g.blobs, b)
		w.Header().Set("Location", "/dms/r/rep1/blob/chunk/c1")
		w.WriteHeader(http.StatusCreated)
	})
	dmsMux.HandleFunc("POST /dms/r/rep1/o2m", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r, "dms-schluessel") {
			return
		}
		var m map[string]any
		json.NewDecoder(r.Body).Decode(&m)
		g.mu.Lock()
		g.o2m = append(g.o2m, m)
		g.mu.Unlock()
		w.Header().Set("Location", "/dms/r/rep1/o2m/P0000077?sourceId=x")
		w.WriteHeader(http.StatusCreated)
	})
	pf := http.NewServeMux()
	pf.HandleFunc("GET /api/ext/v1/tickets", func(w http.ResponseWriter, r *http.Request) {
		if auth(w, r, "opt1.pforte") {
			w.WriteHeader(http.StatusForbidden)
		}
	})
	pf.HandleFunc("POST /api/ext/v1/tickets", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r, "opt1.pforte") {
			return
		}
		var m map[string]string
		json.NewDecoder(r.Body).Decode(&m)
		g.mu.Lock()
		g.tickets = append(g.tickets, m)
		g.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"id":"t1","nummer":5150,"adresse":"https://pforte.example/tickets/5150"}`))
	})
	g.dmsSrv = httptest.NewTLSServer(dmsMux)
	g.pforte = httptest.NewTLSServer(pf)
	t.Cleanup(g.dmsSrv.Close)
	t.Cleanup(g.pforte.Close)
	return g
}

func caOf(s *httptest.Server) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
}

// Gegen das Test-AD: Protokoll bei Eintritt und Austritt, Ablage im DMS
// (DMS), Ticket in OpenPforte, Bearbeiten, erneut senden, Fehlerfall, Rechte.
func TestProtokolleAD(t *testing.T) {
	env := os.Getenv("OPENEXCLUSA_TEST_AD")
	if env == "" {
		t.Skip("OPENEXCLUSA_TEST_AD nicht gesetzt")
	}
	f := shared(t)
	ctx := context.Background()
	base, ous, _ := setupTestAD(t, f, env)
	tenant := f.tenants["IT"]
	admin, verw, leser := f.login("A"), f.login("V"), f.login("L")
	g := newFakeGegenstellen(t)
	f.srv.writes = newWriteGate()
	t.Cleanup(func() {
		f.exec(ctx, `DELETE FROM openexclusa.ad_protokolle WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_anbindungen WHERE tenant_id = $1`, tenant)
	})

	anb := map[string]any{
		"dms_aktiv": true, "dms_url": g.dmsSrv.URL, "dms_repo": "rep1", "dms_kategorie": "ITPROT", "dms_ca_pem": caOf(g.dmsSrv),
		"dms_schluessel": "dms-schluessel", "dms_arten": []string{"eintritt", "wechsel", "austritt"},
		"dms_felder":   map[string]string{"personalnummer": "PNR", "vorgang": "VORGANG", "anmeldename": "LOGIN", "ticket": "TICKET"},
		"ticket_aktiv": true, "ticket_url": g.pforte.URL, "ticket_ca_pem": caOf(g.pforte), "ticket_schluessel": "opt1.pforte",
		"ticket_arten": []string{"eintritt"}, "ticket_prioritaet": "high",
	}
	if code, _ := verw.do(http.MethodPut, base+"/anbindungen", anb); code != http.StatusForbidden {
		t.Fatalf("Verwalter speichert Anbindung: %d", code)
	}
	if code, _ := verw.get(base + "/anbindungen"); code != http.StatusForbidden {
		t.Fatalf("Verwalter liest Anbindung: %d", code)
	}
	bad := map[string]any{"dms_aktiv": true, "dms_url": "http://dms.example", "dms_repo": "r"}
	if code, _ := admin.do(http.MethodPut, base+"/anbindungen", bad); code != http.StatusBadRequest {
		t.Fatalf("http statt https angenommen: %d", code)
	}
	if code, b := admin.do(http.MethodPut, base+"/anbindungen", anb); code != http.StatusOK {
		t.Fatalf("Anbindung speichern: %d %s", code, b)
	}
	f.expectAudit(t, "ad.anbindung.geaendert", g.dmsSrv.URL, "")
	code, body := admin.get(base + "/anbindungen")
	if code != http.StatusOK || strings.Contains(body, "dms-schluessel") || strings.Contains(body, "opt1.pforte") ||
		!strings.Contains(body, `"dms_schluessel_da":true`) || !strings.Contains(body, `"ticket_schluessel_da":true`) {
		t.Fatalf("Anbindung lesen: %d %s", code, body)
	}
	// Prüfen mit gespeichertem Schlüssel (Formular ohne neuen) und mit falschem.
	probe := map[string]any{"ziel": "dms", "dms_url": g.dmsSrv.URL, "dms_repo": "rep1", "dms_ca_pem": caOf(g.dmsSrv)}
	if code, b := admin.do(http.MethodPost, base+"/anbindungen/pruefen", probe); code != http.StatusOK || !strings.Contains(b, `"ok":true`) {
		t.Fatalf("DMS prüfen: %d %s", code, b)
	}
	probe["dms_schluessel"] = "falsch"
	if _, b := admin.do(http.MethodPost, base+"/anbindungen/pruefen", probe); !strings.Contains(b, `"ok":false`) || !strings.Contains(b, "401") {
		t.Fatalf("DMS prüfen mit falschem Schlüssel: %s", b)
	}
	if _, b := admin.do(http.MethodPost, base+"/anbindungen/pruefen", map[string]any{"ziel": "ticket", "ticket_url": g.pforte.URL,
		"ticket_ca_pem": caOf(g.pforte)}); !strings.Contains(b, `"ok":true`) {
		t.Fatalf("Ticketsystem prüfen: %s", b)
	}
	// Adresse geändert ohne neuen Schlüssel: Schlüssel ist weg (gebunden).
	moved := map[string]any{}
	for k, v := range anb {
		moved[k] = v
	}
	delete(moved, "dms_schluessel")
	delete(moved, "ticket_schluessel")
	moved["dms_url"] = strings.Replace(g.dmsSrv.URL, "127.0.0.1", "localhost", 1)
	if code, b := admin.do(http.MethodPut, base+"/anbindungen", moved); code != http.StatusOK {
		t.Fatalf("Adresse ändern: %d %s", code, b)
	}
	if _, b := admin.get(base + "/anbindungen"); !strings.Contains(b, `"dms_schluessel_da":false`) || !strings.Contains(b, `"ticket_schluessel_da":true`) {
		t.Fatalf("Schlüssel nach Adresswechsel: %s", b)
	}
	if code, b := admin.do(http.MethodPut, base+"/anbindungen", anb); code != http.StatusOK {
		t.Fatalf("Anbindung zurück: %d %s", code, b)
	}

	// Eintritt → Protokoll.
	code, body = verw.do(http.MethodPost, base+"/konten", map[string]any{"ou_id": ous["OU=Test,"], "vorname": "Pro", "nachname": "Tokoll",
		"anmeldename": "pro.tokoll", "upn_suffix": "bs.test", "aktiv": true, "grund": "Neue Kollegin"})
	var neu struct{ Konto struct{ ID, DN string } }
	json.Unmarshal([]byte(body), &neu)
	kontoDN := neu.Konto.DN
	if kontoDN != "" {
		t.Cleanup(func() { deleteTestAccount(t, strings.Split(env, "|"), kontoDN) })
	}
	if code != http.StatusCreated {
		t.Fatalf("Anlegen: %d %s", code, body)
	}
	code, body = leser.get(base + "/protokolle?konto=" + neu.Konto.ID)
	var l struct {
		Protokolle []struct {
			ID, Art string
			DMS     string `json:"dms_status"`
			Ticket  string `json:"ticket_status"`
		}
	}
	json.Unmarshal([]byte(body), &l)
	if code != http.StatusOK || len(l.Protokolle) != 1 || l.Protokolle[0].Art != "eintritt" || l.Protokolle[0].DMS != "offen" || l.Protokolle[0].Ticket != "offen" {
		t.Fatalf("Protokolle: %d %s", code, body)
	}
	pid := l.Protokolle[0].ID
	f.expectAudit(t, "ad.protokoll.angelegt", "pro.tokoll", "")

	// Ticket sofort, DMS erst nach der Frist.
	if err := f.srv.DeliverProtocols(ctx); err != nil {
		t.Fatal(err)
	}
	if len(g.tickets) != 1 || len(g.blobs) != 0 {
		t.Fatalf("nach dem ersten Lauf: %d Tickets, %d Ablagen", len(g.tickets), len(g.blobs))
	}
	if tk := g.tickets[0]; !strings.Contains(tk["betreff"], "Eintritt") || !strings.Contains(tk["betreff"], "pro.tokoll") ||
		tk["prioritaet"] != "high" || !strings.Contains(tk["text"], "Konto angelegt in") || !strings.Contains(tk["text"], "/protokolle?mandant=") {
		t.Fatalf("Ticket: %v", tk)
	}
	code, body = leser.get(base + "/protokolle/" + pid)
	if code != http.StatusOK || !strings.Contains(body, `"ticket_nummer":5150`) || !strings.Contains(body, `"ticket":"5150"`) ||
		!strings.Contains(body, "https://pforte.example/tickets/5150") || !strings.Contains(body, `"grund":"Neue Kollegin"`) {
		t.Fatalf("Protokoll: %d %s", code, body)
	}

	// Bearbeiten: Leser nicht, Verwalter ja.
	if code, _ := leser.do(http.MethodPut, base+"/protokolle/"+pid, map[string]any{"ticket": "1", "personalnummer": "9"}); code != http.StatusForbidden {
		t.Fatalf("Leser bearbeitet: %d", code)
	}
	if code, _ := verw.do(http.MethodPut, base+"/protokolle/"+pid, map[string]any{"ticket": "mit leerzeichen"}); code != http.StatusBadRequest {
		t.Fatalf("ungültiges Ticket: %d", code)
	}
	if code, b := verw.do(http.MethodPut, base+"/protokolle/"+pid, map[string]any{"ticket": "5150", "personalnummer": "P-4711"}); code != http.StatusOK {
		t.Fatalf("bearbeiten: %d %s", code, b)
	}
	// Jetzt senden.
	if code, b := verw.do(http.MethodPost, base+"/protokolle/"+pid+"/senden", map[string]any{"ziel": "dms"}); code != http.StatusOK {
		t.Fatalf("senden: %d %s", code, b)
	}
	if err := f.srv.DeliverProtocols(ctx); err != nil {
		t.Fatal(err)
	}
	if len(g.blobs) != 1 || !strings.HasPrefix(string(g.blobs[0]), "%PDF-1.4") || len(g.o2m) != 1 {
		t.Fatalf("Ablage: %d Blobs, %d Dokumente", len(g.blobs), len(g.o2m))
	}
	o := g.o2m[0]
	props, _ := json.Marshal(o["sourceProperties"])
	if o["sourceCategory"] != "ITPROT" || o["sourceId"] != "/openexclusa/protokolle" || !strings.Contains(string(props), `"PNR","values":["P-4711"]`) ||
		!strings.Contains(string(props), `"VORGANG","values":["Eintritt"]`) || !strings.Contains(string(props), `"TICKET","values":["5150"]`) ||
		!strings.HasSuffix(o["filename"].(string), "-Eintritt-pro.tokoll.pdf") {
		t.Fatalf("o2m: %v %s", o, props)
	}
	code, body = leser.get(base + "/protokolle/" + pid)
	if !strings.Contains(body, `"dms_status":"gesendet"`) || !strings.Contains(body, `"dms_id":"P0000077"`) || !strings.Contains(body, `"dms_sha256":"`) {
		t.Fatalf("nach Ablage: %s", body)
	}
	f.expectAudit(t, "ad.protokoll.dms", "P0000077", "")
	if code, _ := verw.do(http.MethodPut, base+"/protokolle/"+pid, map[string]any{"ticket": "1"}); code != http.StatusBadRequest {
		t.Fatalf("Bearbeiten nach Ablage: %d", code)
	}
	// PDF für Leser.
	resp, err := leser.http.Get(f.ts.URL + base + "/protokolle/" + pid + "/pdf")
	if err != nil {
		t.Fatal(err)
	}
	pdf, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/pdf" || !strings.HasPrefix(string(pdf), "%PDF-1.4") ||
		!strings.Contains(resp.Header.Get("Content-Disposition"), "attachment") || string(pdf) != string(g.blobs[0]) {
		t.Fatalf("PDF: %d %q", resp.StatusCode, resp.Header)
	}
	// Fremder Mandant sieht nichts.
	if code, _ := f.login("G").get(base + "/protokolle/" + pid); code == http.StatusOK {
		t.Fatal("fremder Mandant liest Protokoll")
	}

	// Geplanter Wechsel: Protokoll erst beim Lauf am Stichtag, „automatisch“.
	later := time.Now().In(berlin()).AddDate(0, 0, 3).Format(dayFormat)
	code, body = verw.do(http.MethodPost, base+"/konten/"+neu.Konto.ID+"/wechsel", map[string]any{"ou_id": ous["OU=Zweite,"], "datum": later, "grund": "Umzug"})
	var plan struct{ Geplant string }
	json.Unmarshal([]byte(body), &plan)
	if code != http.StatusAccepted || plan.Geplant == "" {
		t.Fatalf("Wechsel planen: %d %s", code, body)
	}
	t.Cleanup(func() { f.exec(ctx, `DELETE FROM openexclusa.ad_vorgaenge WHERE tenant_id = $1`, tenant) })
	if _, b := leser.get(base + "/protokolle?art=wechsel&konto=" + neu.Konto.ID); strings.Contains(b, `"art":"wechsel"`) {
		t.Fatal("Protokoll schon beim Planen")
	}
	f.exec(ctx, `UPDATE openexclusa.ad_vorgaenge SET faellig_am = current_date - 1 WHERE id = $1`, plan.Geplant)
	if err := f.srv.RunOperations(ctx); err != nil {
		t.Fatal(err)
	}
	if _, b := verw.get(base + "/konten/" + neu.Konto.ID); true {
		var k struct{ Konto struct{ DN string } }
		json.Unmarshal([]byte(b), &k)
		if k.Konto.DN != "" {
			kontoDN = k.Konto.DN
		}
	}
	_, body = leser.get(base + "/protokolle?art=wechsel&konto=" + neu.Konto.ID)
	json.Unmarshal([]byte(body), &l)
	if len(l.Protokolle) != 1 {
		t.Fatalf("Wechselprotokoll: %s", body)
	}
	_, body = leser.get(base + "/protokolle/" + l.Protokolle[0].ID)
	if !strings.Contains(body, `"automatisch":true`) || !strings.Contains(body, "Zweite") || !strings.Contains(body, `"grund":"Umzug"`) {
		t.Fatalf("Wechselprotokoll Inhalt: %s", body)
	}
	if !strings.Contains(body, `"ticket_status":"aus"`) {
		t.Fatalf("Ticket bei Wechsel (nur bei Eintritt eingestellt): %s", body)
	}

	// Austritt heute → Protokoll; DMS kaputt → Fehler mit Wiederholung.
	g.mu.Lock()
	g.dmsKaputt = true
	g.mu.Unlock()
	today := time.Now().In(berlin()).Format(dayFormat)
	if code, b := verw.do(http.MethodPost, base+"/konten/"+neu.Konto.ID+"/austritt", map[string]any{"datum": today, "grund": "Ende der Befristung"}); code != http.StatusOK {
		t.Fatalf("Austritt: %d %s", code, b)
	}
	_, body = leser.get(base + "/protokolle?art=austritt&konto=" + neu.Konto.ID)
	json.Unmarshal([]byte(body), &l)
	if len(l.Protokolle) != 1 || l.Protokolle[0].Ticket != "aus" {
		t.Fatalf("Austrittsprotokoll (Ticket nur bei Eintritt): %s", body)
	}
	aid := l.Protokolle[0].ID
	verw.do(http.MethodPost, base+"/protokolle/"+aid+"/senden", map[string]any{"ziel": "dms"})
	if err := f.srv.DeliverProtocols(ctx); err != nil {
		t.Fatal(err)
	}
	_, body = leser.get(base + "/protokolle/" + aid)
	if !strings.Contains(body, `"dms_status":"fehler"`) || !strings.Contains(body, "Speicher voll") || !strings.Contains(body, "Konto deaktiviert") {
		t.Fatalf("Fehlerfall: %s", body)
	}
	if _, b := leser.get(base + "/protokolle?status=fehler"); !strings.Contains(b, aid) || strings.Contains(b, pid) {
		t.Fatalf("Filter Fehler: %s", b)
	}
	if code, _ := verw.do(http.MethodPost, base+"/protokolle/"+pid+"/senden", map[string]any{"ziel": "dms"}); code != http.StatusBadRequest {
		t.Fatalf("schon abgelegt erneut senden: %d", code)
	}

	// Vier Augen beim Anlegen: im Protokoll stehen beide Personen; ein
	// abgeschlossener Antrag kommt mit hinein.
	f.exec(ctx, `INSERT INTO openexclusa.ad_sicherheit (tenant_id, vier_augen, drossel_minute, drossel_stunde) VALUES ($1, '{anlegen}', 100, 1000)
		ON CONFLICT (tenant_id) DO UPDATE SET vier_augen = '{anlegen}'`, tenant)
	t.Cleanup(func() { f.exec(ctx, `DELETE FROM openexclusa.ad_sicherheit WHERE tenant_id = $1`, tenant) })
	code, body = verw.do(http.MethodPost, base+"/konten", map[string]any{"ou_id": ous["OU=Test,"], "vorname": "Vier", "nachname": "Augen",
		"anmeldename": "vier.augen", "upn_suffix": "bs.test", "aktiv": true})
	var wait struct{ Bestaetigung string }
	json.Unmarshal([]byte(body), &wait)
	if code != http.StatusAccepted || wait.Bestaetigung == "" {
		t.Fatalf("Anlegen mit vier Augen: %d %s", code, body)
	}
	code, body = admin.do(http.MethodPost, base+"/bestaetigungen/"+wait.Bestaetigung+"/ausfuehren", nil)
	var va struct{ Konto struct{ ID, DN string } }
	json.Unmarshal([]byte(body), &va)
	if va.Konto.DN != "" {
		t.Cleanup(func() { deleteTestAccount(t, strings.Split(env, "|"), va.Konto.DN) })
	}
	if code != http.StatusCreated || va.Konto.ID == "" {
		t.Fatalf("Bestätigen: %d %s", code, body)
	}
	if err := f.exec(ctx, `SELECT openexclusa.ad_protokoll_antrag($1, $2, 77, $3, $4, 'passt')`, tenant, va.Konto.ID, f.users["L"], f.users["A"]); err != nil {
		t.Fatal(err)
	}
	_, body = leser.get(base + "/protokolle?konto=" + va.Konto.ID)
	json.Unmarshal([]byte(body), &l)
	if len(l.Protokolle) != 1 {
		t.Fatalf("Protokoll nach Bestätigung: %s", body)
	}
	_, body = leser.get(base + "/protokolle/" + l.Protokolle[0].ID)
	if !strings.Contains(body, `"vier_augen":{"beantragt_von":"`) || !strings.Contains(body, `"antrag":{`) || !strings.Contains(body, `"nummer":77`) ||
		!strings.Contains(body, `"antwort":"passt"`) {
		t.Fatalf("Vier Augen und Antrag im Protokoll: %s", body)
	}
}
