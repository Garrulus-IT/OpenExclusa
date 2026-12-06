// SPDX-License-Identifier: AGPL-3.0-only

package protokoll

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func beispiel() Protokoll {
	return Protokoll{
		Nummer: 42, Art: "eintritt", KontoID: "0f8fad5b-d9cb-469f-a165-70867728950e", Name: "Jörg Müller-Lüdenscheidt",
		Anmeldename: "j.mueller", Personalnummer: "4711", Einheit: "Vertrieb › IT-Service", Stichtag: time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC),
		ErstelltAm: time.Date(2026, 12, 1, 9, 30, 0, 0, time.UTC), ErstelltVon: "Kim Berger", Ticket: "1234",
		Herausgeber: "Beispiel GmbH",
		Inhalt: Inhalt{Mandant: "Beispiel GmbH", Schritte: []string{"Konto angelegt in OU=Neu,DC=beispiel,DC=test", "Kennwort gesetzt (Wechsel bei nächster Anmeldung)"},
			GruppenDazu: []string{"GG-1511 Mitarbeitende", "Funktionspostfach buergerbuero"},
			Auftraege:   []Auftrag{{Nummer: 7, Dienstleister: "Rechenzentrum", Text: "Fachverfahren Meldewesen freischalten (lesen) – bitte bis Freitag €"}},
			Grund:       strings.Repeat("Neue Kollegin im Kundenservice. ", 160), VierAugen: &VierAug{BeantragtVon: "Kim Berger", BestaetigtVon: "Alex Admin"}},
	}
}

func TestPDF(t *testing.T) {
	p := beispiel()
	a, b := p.PDF(), p.PDF()
	if !bytes.Equal(a, b) {
		t.Fatal("PDF nicht reproduzierbar")
	}
	if !bytes.HasPrefix(a, []byte("%PDF-1.4")) || !bytes.HasSuffix(a, []byte("%%EOF\n")) {
		t.Fatal("kein PDF")
	}
	// xref-Einträge zeigen auf „n 0 obj“.
	xref := bytes.LastIndex(a, []byte("\nxref\n"))
	m := regexp.MustCompile(`(\d{10}) 00000 n`).FindAllSubmatch(a[xref:], -1)
	if len(m) < 7 {
		t.Fatalf("zu wenige Objekte: %d", len(m))
	}
	for i, x := range m {
		off, _ := strconv.Atoi(string(x[1]))
		want := strconv.Itoa(i+1) + " 0 obj"
		if !bytes.HasPrefix(a[off:], []byte(want)) {
			t.Fatalf("xref %d zeigt nicht auf %q", i+1, want)
		}
	}
	if !bytes.Contains(a, []byte("/Count 2")) {
		t.Fatal("langer Grund sollte eine zweite Seite ergeben")
	}
	// Inhalt entpacken: Umlaute als WinAnsi, Prüfsumme im Fuß.
	var alles []byte
	for _, s := range regexp.MustCompile(`(?s)stream\n(.*?)\nendstream`).FindAllSubmatch(a, -1) {
		r, err := zlib.NewReader(bytes.NewReader(s[1]))
		if err != nil {
			t.Fatal(err)
		}
		x, _ := io.ReadAll(r)
		alles = append(alles, x...)
	}
	for _, want := range []string{`J\366rg M\374ller`, "j.mueller", p.Pruefsumme(), `\200`, "Alex Admin"} {
		if !bytes.Contains(alles, []byte(want)) {
			t.Errorf("fehlt im Inhalt: %q", want)
		}
	}
	p.Ticket = "999"
	if p.Pruefsumme() == beispiel().Pruefsumme() {
		t.Fatal("Prüfsumme hängt nicht am Inhalt")
	}
	if p.Dateiname() != "Protokoll-42-Eintritt-j.mueller.pdf" {
		t.Fatal(p.Dateiname())
	}
}

func TestPdfString(t *testing.T) {
	if got := pdfString(`a(b)\c ä€☃` + "\x01"); got != `a\(b\)\\c \344\200??` {
		t.Fatal(got)
	}
}

func tlsZiel(t *testing.T, h http.Handler) (Ziel, *httptest.Server) {
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	addr := srv.Listener.Addr().String()
	return Ziel{URL: "https://" + addr, Schluessel: "geheim-123", CAPEM: string(ca),
		Waehler: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}}, srv
}

func TestDMSAblegen(t *testing.T) {
	var blob []byte
	var o2m map[string]any
	mux := http.NewServeMux()
	auth := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("Authorization") != "Bearer geheim-123" {
			w.WriteHeader(http.StatusUnauthorized)
			return false
		}
		return true
	}
	mux.HandleFunc("GET /dms/r/repo1/", func(w http.ResponseWriter, r *http.Request) {
		if auth(w, r) {
			w.Write([]byte(`{"id":"repo1"}`))
		}
	})
	mux.HandleFunc("POST /dms/r/repo1/blob/chunk/", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		if r.Header.Get("Origin") == "" || r.Header.Get("Content-Type") != "application/octet-stream" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		blob, _ = io.ReadAll(r.Body)
		w.Header().Set("Location", "/dms/r/repo1/blob/chunk/2026-12-01_abc")
		w.WriteHeader(http.StatusCreated)
	})
	mux.HandleFunc("POST /dms/r/repo1/o2m", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		json.NewDecoder(r.Body).Decode(&o2m)
		w.Header().Set("Location", "/dms/r/repo1/o2m/D0001234?sourceId=%2Fopenexclusa%2Fprotokolle")
		w.WriteHeader(http.StatusCreated)
	})
	z, _ := tlsZiel(t, mux)
	d := DMSApp{Ziel: z, Repo: "repo1", Quelle: "/openexclusa/protokolle", Kategorie: "ITPROT",
		Felder: map[string]string{"personalnummer": "PNR", "vorgang": "VORGANG", "ticket": ""}}
	if err := d.Pruefen(context.Background()); err != nil {
		t.Fatal(err)
	}
	pdf := beispiel().PDF()
	id, err := d.Ablegen(context.Background(), "p.pdf", pdf, map[string]string{"personalnummer": "4711", "vorgang": "Eintritt", "ticket": "1"})
	if err != nil {
		t.Fatal(err)
	}
	if id != "D0001234" || !bytes.Equal(blob, pdf) {
		t.Fatalf("id %q, blob %d", id, len(blob))
	}
	if o2m["contentLocationUri"] != "/dms/r/repo1/blob/chunk/2026-12-01_abc" || o2m["sourceCategory"] != "ITPROT" || o2m["sourceId"] != "/openexclusa/protokolle" {
		t.Fatalf("%v", o2m)
	}
	props := o2m["sourceProperties"].(map[string]any)["properties"].([]any)
	if len(props) != 2 {
		t.Fatalf("Eigenschaften: %v", props)
	}
	d.Schluessel = "falsch"
	if err := d.Pruefen(context.Background()); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("falscher Schlüssel: %v", err)
	}
	// Ohne eigene CA: Zertifikat nicht vertrauenswürdig.
	d.Schluessel, d.CAPEM = "geheim-123", ""
	if err := d.Pruefen(context.Background()); err == nil || !strings.Contains(err.Error(), "Zertifikat") {
		t.Fatalf("ohne CA: %v", err)
	}
}

func TestPforte(t *testing.T) {
	var got map[string]any
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/ext/v1/tickets", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer geheim-123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusForbidden) // Schlüssel nur zum Anlegen
	})
	mux.HandleFunc("POST /api/ext/v1/tickets", func(w http.ResponseWriter, r *http.Request) {
		got = nil
		json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"id":"x","nummer":815,"adresse":"https://pforte.example/tickets/815"}`))
	})
	z, _ := tlsZiel(t, mux)
	p := Pforte{Ziel: z, Prioritaet: "high"}
	if err := p.Pruefen(context.Background()); err != nil {
		t.Fatal(err)
	}
	tk, err := p.Anlegen(context.Background(), "Eintritt Erika Muster", "Text", &Person{Kennung: "1b4e28ba-2fa1-11d2-883f-0016d3cca427", Name: "Erika Muster"})
	if err != nil || tk.Nummer != 815 || tk.Adresse == "" {
		t.Fatalf("%v %v", tk, err)
	}
	if got["quelle"] != "OpenExclusa" || got["prioritaet"] != "high" || got["betreff"] != "Eintritt Erika Muster" ||
		got["person"].(map[string]any)["kennung"] != "1b4e28ba-2fa1-11d2-883f-0016d3cca427" {
		t.Fatalf("%v", got)
	}
	if p.PruefenPerson(context.Background()) == nil {
		t.Fatal("Schlüssel ohne person_lesen als gültig zum Lesen gemeldet")
	}
	p.Schluessel = "x"
	if err := p.Pruefen(context.Background()); err == nil {
		t.Fatal("falscher Schlüssel angenommen")
	}
}

func TestUmbrechen(t *testing.T) {
	z := umbrechen("ein sehr "+strings.Repeat("x", 300)+" ende", 200, 10, false)
	for _, s := range z {
		if textBreite(s, 10, false) > 200 {
			t.Fatalf("zu breit: %q", s)
		}
	}
	if z[len(z)-1] == "" {
		t.Fatal("leere letzte Zeile")
	}
}

// Ältere OpenPforte: lehnt das Feld person mit 400 ab (Ticket geht ohne
// Bezug hinaus) und übergeht ?person= (Antwort ohne Echo wird abgelehnt).
func TestPforteAlt(t *testing.T) {
	var bodies []map[string]any
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/ext/v1/tickets", func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		json.NewDecoder(r.Body).Decode(&in)
		bodies = append(bodies, in)
		if _, ok := in["person"]; ok {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"nummer":9,"adresse":"https://pforte.example/tickets/9"}`))
	})
	mux.HandleFunc("GET /api/ext/v1/tickets", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"tickets":[{"nummer":1,"betreff":"fremd"}]}`))
	})
	z, _ := tlsZiel(t, mux)
	p := Pforte{Ziel: z}
	tk, err := p.Anlegen(context.Background(), "Austritt", "Text", &Person{Kennung: "1b4e28ba-2fa1-11d2-883f-0016d3cca427", Name: "Erika"})
	if err != nil || tk.Nummer != 9 || len(bodies) != 2 || bodies[1]["person"] != nil {
		t.Fatalf("%v %v %v", tk, err, bodies)
	}
	if _, err := p.ZuPerson(context.Background(), "1b4e28ba-2fa1-11d2-883f-0016d3cca427"); err == nil || !strings.Contains(err.Error(), "neuere OpenPforte") {
		t.Fatalf("ohne Echo: %v", err)
	}
}

func TestPforteZuPerson(t *testing.T) {
	const k = "1b4e28ba-2fa1-11d2-883f-0016d3cca427"
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/ext/v1/tickets", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("person") != k {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Write([]byte(`{"tickets":[{"nummer":42,"betreff":"Geräte zurück","zustand":"open","adresse":"https://pforte.example/tickets/42"},` +
			`{"nummer":43,"betreff":"x","adresse":"javascript:alert(1)"}],"person":"` + k + `"}`))
	})
	z, _ := tlsZiel(t, mux)
	l, err := Pforte{Ziel: z}.ZuPerson(context.Background(), k)
	if err != nil || len(l) != 2 || l[0].Nummer != 42 || l[1].Adresse != "" {
		t.Fatalf("%v %v", l, err)
	}
}

func TestInventar(t *testing.T) {
	const k = "1b4e28ba-2fa1-11d2-883f-0016d3cca427"
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/ext/v1/personen/{kennung}/geraete", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Authorization") == "Bearer ohne-recht":
			w.WriteHeader(http.StatusForbidden)
		case r.PathValue("kennung") == k:
			w.Write([]byte(`{"bekannt":true,"offen":1,"geraete":[` +
				`{"id":"a","nummer":"NB-0042","modell":"T14","kategorie":"Notebook","ausgegeben":"2026-01-02T08:00:00Z","zurueck":null,"adresse":"https://inv.example/geraete/a"},` +
				`{"id":"b","nummer":"MON-7","modell":"P27","kategorie":"Monitor","ausgegeben":"2025-01-02T08:00:00Z","zurueck":"2026-01-02T08:00:00Z","adresse":"http://x"}]}`))
		default:
			w.Write([]byte(`{"bekannt":false,"offen":0,"geraete":[]}`))
		}
	})
	z, _ := tlsZiel(t, mux)
	i := Inventar{Ziel: z}
	if err := i.Pruefen(context.Background()); err != nil {
		t.Fatal(err)
	}
	g, err := i.Personengeraete(context.Background(), k)
	if err != nil || !g.Bekannt || g.Offen != 1 || len(g.Liste) != 2 || g.Liste[1].Adresse != "" {
		t.Fatalf("%v %v", g, err)
	}
	if o := g.OffeneText(); len(o) != 1 || o[0] != "NB-0042 · Notebook · T14" {
		t.Fatalf("%v", o)
	}
	i.Schluessel = "ohne-recht"
	if err := i.Pruefen(context.Background()); err == nil || !strings.Contains(err.Error(), "Personen abfragen") {
		t.Fatalf("ohne Recht: %v", err)
	}
}

func TestChronik(t *testing.T) {
	var q, mandant string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/wissen/mandanten", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"mandanten":[]}`)) })
	mux.HandleFunc("GET /api/v1/wissen/suche", func(w http.ResponseWriter, r *http.Request) {
		q, mandant = r.URL.Query().Get("q"), r.URL.Query().Get("mandant")
		w.Write([]byte(`{"treffer":[{"titel":"Neue Kollegen im Vertrieb","bereich":"IT","adresse":"https://wiki.example/s/1","auszug":"Schritte"},` +
			`{"titel":"b"},{"titel":"c"},{"titel":"d"},{"titel":"e"},{"titel":"f"}]}`))
	})
	z, _ := tlsZiel(t, mux)
	c := Chronik{Ziel: z, Mandant: "firma"}
	if err := c.Pruefen(context.Background()); err != nil {
		t.Fatal(err)
	}
	l, err := c.Suche(context.Background(), "Vertrieb", 5)
	if err != nil || len(l) != 5 || l[0].Adresse == "" || q != "Vertrieb" || mandant != "firma" {
		t.Fatalf("%v %v %q %q", l, err, q, mandant)
	}
}

func TestPDFMitMitteilung(t *testing.T) {
	p := beispiel()
	p.Inhalt.Antrag = &Antrag{Nummer: 7, GestelltVon: "Pia Personal", EntschiedenVon: "Sam Service", Mitteilung: 3, Quelle: "maske (E-Mail vom 03.12.)",
		ErfasstVon: "Pia Personal", EingereichtVon: "Eva Fuchs", AngenommenVon: "Sam Service",
		Angenommen: []string{"Laufwerk Vertrieb", "Funktionspostfach Vertrieb"}, Gestrichen: []string{"CRM: kommt über die Vorlage"}}
	a := p.PDF()
	if !bytes.Equal(a, p.PDF()) {
		t.Fatal("PDF nicht reproduzierbar")
	}
	var alles []byte
	for _, s := range regexp.MustCompile(`(?s)stream\n(.*?)\nendstream`).FindAllSubmatch(a, -1) {
		r, err := zlib.NewReader(bytes.NewReader(s[1]))
		if err != nil {
			t.Fatal(err)
		}
		x, _ := io.ReadAll(r)
		alles = append(alles, x...)
	}
	for _, s := range []string{`Eintrittsmeldung Nr. 3 \(Erfassung \(E-Mail vom 03.12.\)\)`, "Gestrichen: CRM", "Eingereicht von Eva Fuchs"} {
		if !bytes.Contains(alles, []byte(s)) {
			t.Errorf("fehlt im PDF: %s", s)
		}
	}
}
