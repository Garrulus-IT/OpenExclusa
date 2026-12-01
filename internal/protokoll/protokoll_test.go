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

func TestD3Ablegen(t *testing.T) {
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
	var got map[string]string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/ext/v1/tickets", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer geheim-123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusForbidden) // Schlüssel nur zum Anlegen
	})
	mux.HandleFunc("POST /api/ext/v1/tickets", func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"id":"x","nummer":815,"adresse":"https://pforte.example/tickets/815"}`))
	})
	z, _ := tlsZiel(t, mux)
	p := Pforte{Ziel: z, Prioritaet: "high"}
	if err := p.Pruefen(context.Background()); err != nil {
		t.Fatal(err)
	}
	tk, err := p.Anlegen(context.Background(), "Eintritt Erika Muster", "Text")
	if err != nil || tk.Nummer != 815 || tk.Adresse == "" {
		t.Fatalf("%v %v", tk, err)
	}
	if got["quelle"] != "OpenExclusa" || got["prioritaet"] != "high" || got["betreff"] != "Eintritt Erika Muster" {
		t.Fatalf("%v", got)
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
