// SPDX-License-Identifier: AGPL-3.0-only

package server

// Verbund: der ganze Weg mit allen Negativfällen. Das andere Programm spielt
// der Test selbst (Paket verbund).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/verbund"
)

const verbundEigen = "https://exclusa.firma.example"

// verbundVorbereiten gibt dem Testserver eine HTTPS-Adresse und räumt danach auf.
func verbundVorbereiten(t *testing.T) *fixture {
	t.Helper()
	f := shared(t)
	alt := f.srv.cfg.BaseURL
	f.srv.cfg.BaseURL, _ = url.Parse(verbundEigen)
	// Ein Admin des Geschwistermandanten, nur für diese Tests.
	p := verbundProbe(f)
	bruder := []any{f.users[p.geschwister], f.tenants[p.geschwisterMandant]}
	neu := f.exec(context.Background(), `INSERT INTO openexclusa.role_assignments (user_id, tenant_id, role) VALUES ($1, $2, 'admin')`, bruder...) == nil
	t.Cleanup(func() {
		f.srv.cfg.BaseURL = alt
		if neu {
			f.exec(context.Background(), `DELETE FROM openexclusa.role_assignments WHERE user_id = $1 AND tenant_id = $2 AND role = 'admin'`, bruder...)
		}
		f.exec(context.Background(), `DELETE FROM openexclusa.verbund`)
		verbundAufraeumen(f)
	})
	return f
}

func fremd(produkt string) verbund.Party {
	return verbund.Party{Product: produkt, Name: produkt + " Probe", URL: "https://" + produkt + ".firma.example"}
}

func (f *fixture) verbundCLI(t *testing.T, in []byte, args ...string) ([]byte, error) {
	t.Helper()
	var out bytes.Buffer
	err := f.srv.VerbundBefehl(context.Background(), args, bytes.NewReader(in), &out)
	return out.Bytes(), err
}

func (f *fixture) verbundAuftrag(t *testing.T, art, von string) (*verbund.Request, []byte) {
	t.Helper()
	r, private, err := verbund.NewRequest(art, verbundProdukt, fremd(von), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if out, err := f.verbundCLI(t, r.Bytes(), "annehmen"); err != nil {
		t.Fatalf("annehmen: %v %s", err, out)
	}
	return r, private
}

// verbundVorschlag legt einen offenen Vorschlag an: als Anbieter oder, wenn
// dieses Programm nichts anbietet, als Antragsteller.
func (f *fixture) verbundVorschlag(t *testing.T, p verbundFall) string {
	t.Helper()
	if p.art != "" {
		r, _ := f.verbundAuftrag(t, p.art, p.partner)
		return r.ID
	}
	karte, _ := verbund.NewCard(fremd(p.gestelltAn))
	out, err := f.verbundCLI(t, karte, "antrag", "-art", p.gestellt, "-karte")
	if err != nil {
		t.Fatal(err)
	}
	r, err := verbund.ParseRequest(out, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return r.ID
}

func verbundEintrag(id, mandant string, zusatz []string, angaben map[string]string) map[string]any {
	return map[string]any{"id": id, "mandant": mandant, "zusatz": zusatz, "angaben": angaben}
}

func verbundOK(code string, e ...map[string]any) map[string]any {
	return map[string]any{"code": code, "eintraege": e}
}

func (f *fixture) verbundZustand(t *testing.T, id string) string {
	t.Helper()
	var s string
	if err := f.owner.QueryRow(context.Background(), `SELECT state FROM openexclusa.verbund WHERE id = $1`, id).Scan(&s); err != nil {
		return ""
	}
	return s
}

const vWeg = "/api/v1/verbund"

// Eine offene Art („*“) gilt nur beim Anbieter, nur für genau diese Art und nie
// für den Einrichter.
func TestVerbundOffeneArt(t *testing.T) {
	alt := verbundArten
	t.Cleanup(func() { verbundArten = alt })
	verbundArten = []verbundArt{
		{Art: "offen-lesen", Rolle: verbundAnbieter, Partner: []string{"beispiela", "*"}},
		{Art: "eng-lesen", Rolle: verbundAnbieter, Partner: []string{"beispiela"}},
		{Art: "fragt-offen", Rolle: verbundAntragsteller, Partner: []string{"*"}},
	}
	for _, c := range []struct {
		rolle, art, partner string
		soll                bool
	}{
		{verbundAnbieter, "offen-lesen", "beispiela", true}, {verbundAnbieter, "offen-lesen", "beispielb", true},
		{verbundAnbieter, "offen-lesen", "einrichter", false}, {verbundAnbieter, "eng-lesen", "beispielb", false},
		{verbundAntragsteller, "offen-lesen", "beispielb", false}, {verbundAntragsteller, "fragt-offen", "beispielb", false},
	} {
		if _, ok := verbundArtZu(c.rolle, c.art, c.partner); ok != c.soll {
			t.Errorf("%s %s %s: %v", c.rolle, c.art, c.partner, ok)
		}
	}
}

// Ohne Bestätigung, ohne Code, falsche Person, falscher Mandant: kein Schlüssel.
func TestVerbundBestaetigungNoetig(t *testing.T) {
	f := verbundVorbereiten(t)
	p := verbundProbe(f)
	h, sub := f.login("H"), f.login(p.unterAdmin)
	codeH, codeSub := f.totp(t, "H"), f.totp(t, p.unterAdmin)
	vorher := f.verbundSchluesselZahl(t)

	id := f.verbundVorschlag(t, p)
	if _, err := f.verbundCLI(t, nil, "antwort", "-id", id); err == nil {
		t.Error("Antwort ohne Bestätigung")
	}
	gut := verbundEintrag(id, f.tenants[p.unter], p.zusatz, p.angaben(f))

	// Nicht angemeldet, nicht Admin.
	req, _ := http.NewRequest(http.MethodGet, f.ts.URL+vWeg, nil)
	if res, err := http.DefaultClient.Do(req); err != nil || res.StatusCode != http.StatusUnauthorized {
		t.Errorf("ohne Anmeldung: %v %v", res, err)
	}
	if c, b := f.login(p.keinAdmin).do(http.MethodGet, vWeg, nil); c != http.StatusNotFound {
		t.Errorf("Liste ohne Adminrecht: %d %s", c, b)
	}
	// Ein Vorschlag vom Server gehört noch keinem Mandanten: Der Untermandant sieht ihn nicht.
	if _, b := sub.do(http.MethodGet, vWeg, nil); strings.Contains(b, id) {
		t.Error("Untermandant sieht einen nicht zugeordneten Vorschlag")
	}
	if c, _ := sub.do(http.MethodPost, vWeg+"/bestaetigen", verbundOK(codeSub(), gut)); c != http.StatusNotFound {
		t.Errorf("Untermandant bestätigt Fremdes: %d", c)
	}
	// Ohne Code, falscher Code.
	for _, code := range []string{"", "000000"} {
		if c, _ := h.do(http.MethodPost, vWeg+"/bestaetigen", verbundOK(code, gut)); c < 400 {
			t.Errorf("Code %q angenommen", code)
		}
	}
	// Fehlende und erfundene Rechte.
	ungueltig := map[string]map[string]any{
		"unbekanntes Recht": verbundEintrag(id, f.tenants[p.unter], append([]string{"alles"}, p.zusatz...), p.angaben(f)),
		"ohne Mandant":      verbundEintrag(id, "", p.zusatz, p.angaben(f)),
		"Mandant als Name":  verbundEintrag(id, p.unter, p.zusatz, p.angaben(f)),
		"fremder Mandant":   verbundEintrag(id, newID(), p.zusatz, p.angaben(f)),
		"fremde Angabe":     verbundEintrag(id, f.tenants[p.unter], p.zusatz, map[string]string{"rolle": "admin"}),
	}
	if len(p.zusatz) > 0 {
		ungueltig["Pflicht fehlt"] = verbundEintrag(id, f.tenants[p.unter], nil, nil)
	}
	for name, e := range ungueltig {
		if c, b := h.do(http.MethodPost, vWeg+"/bestaetigen", verbundOK(codeH(), e)); c < 400 {
			t.Errorf("%s angenommen: %d %s", name, c, b)
		}
	}
	// Einer von zweien ungültig: Es entsteht für keinen ein Schlüssel.
	if c, _ := h.do(http.MethodPost, vWeg+"/bestaetigen", verbundOK(codeH(), gut, verbundEintrag(strings.Repeat("A", 22), f.tenants[p.unter], nil, nil))); c != http.StatusNotFound {
		t.Errorf("teilweise ungültig: %d", c)
	}
	if n := f.verbundSchluesselZahl(t); n != vorher || f.verbundZustand(t, id) != "vorschlag" {
		t.Fatalf("Schlüssel ohne gültige Bestätigung: %d → %d, %s", vorher, n, f.verbundZustand(t, id))
	}
}

// Der Anbieter stellt aus; die Antwort liest nur der Antragsteller.
func TestVerbundAnbieter(t *testing.T) {
	f := verbundVorbereiten(t)
	p := verbundProbe(f)
	if p.art == "" {
		t.Skip("bietet nichts an")
	}
	h := f.login("H")
	code := f.totp(t, "H")
	r, private := f.verbundAuftrag(t, p.art, p.partner)
	c1 := code()
	if c, b := h.do(http.MethodPost, vWeg+"/bestaetigen", verbundOK(c1, verbundEintrag(r.ID, f.tenants[p.unter], p.zusatz, p.angaben(f)))); c != http.StatusOK || strings.Contains(b, p.anfang) {
		t.Fatalf("bestätigen: %d %s", c, b)
	}
	datei, err := f.verbundCLI(t, nil, "antwort", "-id", r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(datei, []byte(p.anfang)) {
		t.Fatal("Schlüssel im Klartext in der Antwort")
	}
	a, err := verbund.ParseAnswer(datei)
	if err != nil {
		t.Fatal(err)
	}
	g, err := r.Open(private, a, time.Now())
	if err != nil || !strings.HasPrefix(g.Value, p.anfang) || a.From.URL != verbundEigen {
		t.Fatalf("Antwort: %v %+v", err, g)
	}
	// Mit fremdem Schlüssel und zu einem anderen Antrag: nichts.
	r2, private2, _ := verbund.NewRequest(p.art, verbundProdukt, fremd(p.partner), time.Now())
	if _, err := r.Open(private2, a, time.Now()); err == nil {
		t.Error("fremder Schlüssel öffnet die Antwort")
	}
	if _, err := r2.Open(private2, a, time.Now()); err == nil {
		t.Error("Antwort zu einem anderen Antrag geöffnet")
	}
	// Der Schlüssel wirkt, und nur für den gewählten Mandanten.
	p.wirkt(t, f, g, true)
	// Kein Klartext in der Oberfläche, in der Datenbank oder im Audit-Log.
	if _, b := h.do(http.MethodGet, vWeg, nil); strings.Contains(b, g.Value) || !strings.Contains(b, r.Mark()) {
		t.Error("Liste nennt den Schlüssel oder kein Kennzeichen")
	}
	var klar int
	f.owner.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM openexclusa.audit_log WHERE details::text LIKE '%' || $1 || '%')
		+ (SELECT count(*) FROM openexclusa.verbund v WHERE v::text LIKE '%' || $1 || '%')`, g.Value).Scan(&klar)
	if klar != 0 {
		t.Error("Schlüssel im Klartext gespeichert")
	}
	// Einmal verwendbar.
	if _, err := f.verbundCLI(t, r.Bytes(), "annehmen"); err == nil || !strings.Contains(err.Error(), "schon benutzt") {
		t.Errorf("zweimal angenommen: %v", err)
	}
	if c, _ := h.do(http.MethodPost, vWeg+"/bestaetigen", verbundOK(code(), verbundEintrag(r.ID, f.tenants[p.unter], p.zusatz, p.angaben(f)))); c < 400 {
		t.Error("zweimal bestätigt")
	}
	// Trennen nimmt den Schlüssel sofort zurück; ein zweites Mal geht es nicht.
	if c, _ := f.login(p.geschwister).do(http.MethodPost, vWeg+"/"+r.ID+"/trennen", nil); c != http.StatusNotFound {
		t.Errorf("Geschwistermandant trennt: %d", c)
	}
	if c, b := h.do(http.MethodPost, vWeg+"/"+r.ID+"/trennen", nil); c != http.StatusNoContent {
		t.Fatalf("trennen: %d %s", c, b)
	}
	p.wirkt(t, f, g, false)
	if c, _ := h.do(http.MethodPost, vWeg+"/"+r.ID+"/trennen", nil); c != http.StatusBadRequest {
		t.Errorf("zweimal getrennt: %d", c)
	}
	if _, err := f.verbundCLI(t, nil, "antwort", "-id", r.ID); err == nil {
		t.Error("Antwort nach dem Trennen noch da")
	}
	for _, a := range []string{"verbund.vorschlag", "verbund.bestaetigt", "verbund.getrennt"} {
		var n int
		f.owner.QueryRow(context.Background(), `SELECT count(*) FROM openexclusa.audit_log WHERE action = $1 AND details->>'id' = $2`, a, r.ID).Scan(&n)
		if n != 1 {
			t.Errorf("Audit-Log %s: %d", a, n)
		}
	}
}

func TestVerbundAntragUngueltig(t *testing.T) {
	f := verbundVorbereiten(t)
	p := verbundProbe(f)
	if p.art == "" {
		t.Skip("bietet nichts an")
	}
	alt, _, _ := verbund.NewRequest(p.art, verbundProdukt, fremd(p.partner), time.Now().Add(-25*time.Hour))
	falsch, _, _ := verbund.NewRequest("alles-lesen", verbundProdukt, fremd(p.partner), time.Now())
	fremder, _, _ := verbund.NewRequest(p.art, verbundProdukt, fremd("openfremd"), time.Now())
	anderer, _, _ := verbund.NewRequest(p.art, "openfremd", fremd(p.partner), time.Now())
	ok, _, _ := verbund.NewRequest(p.art, verbundProdukt, fremd(p.partner), time.Now())
	for name, b := range map[string][]byte{
		"abgelaufen":          alt.Bytes(),
		"falsche Art":         falsch.Bytes(),
		"falsches Programm":   fremder.Bytes(),
		"an anderes Programm": anderer.Bytes(),
		"zusätzliches Recht":  bytes.Replace(ok.Bytes(), []byte("{"), []byte(`{"rechte":["alles"],`), 1),
		"leer":                nil,
	} {
		if _, offen := verbundArtZu(verbundAnbieter, p.art, "openfremd"); offen && name == "falsches Programm" {
			// Offene Art: angenommen, aber nur als Vorschlag, und nie vom Einrichter.
			if out, err := f.verbundCLI(t, b, "annehmen"); err != nil || f.verbundZustand(t, fremder.ID) != "vorschlag" {
				t.Errorf("offene Art: %v %s", err, out)
			}
			fremder, _, _ = verbund.NewRequest(p.art, verbundProdukt, fremd("einrichter"), time.Now())
			b = fremder.Bytes()
		}
		if out, err := f.verbundCLI(t, b, "annehmen"); err == nil {
			t.Errorf("%s angenommen: %s", name, out)
		}
	}
	// Abgelaufen zwischen Annehmen und Bestätigen.
	r, _ := f.verbundAuftrag(t, p.art, p.partner)
	f.exec(context.Background(), `UPDATE openexclusa.verbund SET expires_at = now() - interval '1 second' WHERE id = $1`, r.ID)
	h := f.login("H")
	if c, b := h.do(http.MethodPost, vWeg+"/bestaetigen", verbundOK(f.totp(t, "H")(), verbundEintrag(r.ID, f.tenants[p.unter], p.zusatz, p.angaben(f)))); c != http.StatusBadRequest || !strings.Contains(b, "abgelaufen") {
		t.Errorf("abgelaufener Vorschlag bestätigt: %d %s", c, b)
	}
	// Derselbe unveränderte Antrag noch einmal, solange offen: kein zweiter Eintrag.
	r, _ = f.verbundAuftrag(t, p.art, p.partner)
	if _, err := f.verbundCLI(t, r.Bytes(), "annehmen"); err != nil {
		t.Errorf("wiederholt: %v", err)
	}
	if c, _ := h.do(http.MethodPost, vWeg+"/"+r.ID+"/ablehnen", nil); c != http.StatusNoContent {
		t.Errorf("ablehnen: %d", c)
	}
	if _, err := f.verbundCLI(t, r.Bytes(), "annehmen"); err == nil {
		t.Error("abgelehnter Antrag kommt wieder")
	}
}

// Untermandanten-Admins: nur eigene Mandanten und nur mit Freigabe des Betreibers.
func TestVerbundUntermandant(t *testing.T) {
	f := verbundVorbereiten(t)
	p := verbundProbe(f)
	sub, betr, bruder := f.login(p.unterAdmin), f.login(p.betreiber), f.login(p.geschwister)
	code := f.totp(t, p.unterAdmin)
	// Als Datei: ein fremder Antrag oder, wenn dieses Programm nichts anbietet,
	// die Antwort auf einen eigenen.
	var id string
	var inhalt []byte
	datei := func(m string) map[string]any {
		return map[string]any{"mandant": f.tenants[m], "datei": string(inhalt)}
	}
	if p.art != "" {
		r, _, _ := verbund.NewRequest(p.art, verbundProdukt, fremd(p.partner), time.Now())
		id, inhalt = r.ID, r.Bytes()
	} else {
		c, b := sub.do(http.MethodPost, vWeg+"/antrag", map[string]any{"mandant": f.tenants[p.unter], "art": p.gestellt, "partner": p.gestelltAn})
		var neu struct{ Datei string }
		if json.Unmarshal([]byte(b), &neu); c != http.StatusCreated {
			t.Fatalf("Antrag: %d %s", c, b)
		}
		r, err := verbund.ParseRequest([]byte(neu.Datei), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		von := fremd(p.gestelltAn)
		id = r.ID
		if inhalt, err = r.Seal(von, p.antwort(von)); err != nil {
			t.Fatal(err)
		}
	}
	// Eltern- und Geschwistermandant.
	for _, m := range []string{"Haupt", p.geschwisterMandant} {
		if c, _ := sub.do(http.MethodPost, vWeg+"/datei", datei(m)); c != http.StatusForbidden && c != http.StatusNotFound {
			t.Errorf("Datei für %s: %d", m, c)
		}
		if p.gestellt == "" {
			continue
		}
		if c, _ := sub.do(http.MethodPost, vWeg+"/antrag", map[string]any{"mandant": f.tenants[m], "art": p.gestellt, "partner": p.gestelltAn}); c != http.StatusForbidden && c != http.StatusNotFound {
			t.Errorf("Antrag für %s: %d", m, c)
		}
	}
	if c, b := sub.do(http.MethodPost, vWeg+"/datei", datei(p.unter)); c != http.StatusCreated {
		t.Fatalf("Datei: %d %s", c, b)
	}
	eintrag := verbundEintrag(id, f.tenants[p.unter], p.zusatz, p.angaben(f))
	if c, b := sub.do(http.MethodPost, vWeg+"/bestaetigen", verbundOK(code(), eintrag)); c != http.StatusBadRequest || !strings.Contains(b, "Betreiber") {
		t.Fatalf("ohne Freigabe: %d %s", c, b)
	}
	if _, b := bruder.do(http.MethodGet, vWeg, nil); strings.Contains(b, id) {
		t.Error("Geschwistermandant sieht den Antrag")
	}
	for _, weg := range []string{"ablehnen", "trennen", "pruefen"} {
		if c, _ := bruder.do(http.MethodPost, vWeg+"/"+id+"/"+weg, nil); c != http.StatusNotFound {
			t.Errorf("Geschwistermandant %s: %d", weg, c)
		}
	}
	if c, _ := bruder.do(http.MethodGet, vWeg+"/"+id+"/datei", nil); c != http.StatusNotFound {
		t.Errorf("Geschwistermandant holt die Datei: %d", c)
	}
	// Freigeben kann nur der Betreiber, nicht der Admin selbst.
	frei := map[string]any{"mandant": f.tenants[p.unter]}
	if c, _ := sub.do(http.MethodPost, vWeg+"/"+id+"/freigeben", frei); c != http.StatusForbidden {
		t.Errorf("Admin gibt sich selbst frei: %d", c)
	}
	// Freigabe für einen anderen Mandanten zählt hier nicht.
	if c, b := betr.do(http.MethodPost, vWeg+"/"+id+"/freigeben", map[string]any{"mandant": f.tenants[p.geschwisterMandant]}); c != http.StatusNoContent {
		t.Fatalf("freigeben: %d %s", c, b)
	}
	if c, _ := sub.do(http.MethodPost, vWeg+"/bestaetigen", verbundOK(code(), eintrag)); c != http.StatusNotFound {
		t.Errorf("für anderen Mandanten freigegeben: %d", c)
	}
	betr.do(http.MethodPost, vWeg+"/"+id+"/freigeben", frei)
	if c, b := sub.do(http.MethodPost, vWeg+"/bestaetigen", verbundOK(code(), eintrag)); c != http.StatusOK {
		t.Fatalf("mit Freigabe: %d %s", c, b)
	}
	if p.art == "" {
		if !p.steht(t, f) {
			t.Error("Verbindung steht nicht")
		}
		return
	}
	if c, b := sub.do(http.MethodGet, vWeg+"/"+id+"/datei", nil); c != http.StatusOK || !strings.Contains(b, "chiffrat") {
		t.Errorf("Antwort als Datei: %d %s", c, b)
	}
}

// Dieses Programm stellt den Antrag; Antwort und Bestätigung in beiden Reihenfolgen.
func TestVerbundAntragsteller(t *testing.T) {
	f := verbundVorbereiten(t)
	p := verbundProbe(f)
	if p.gestellt == "" {
		t.Skip("stellt keine Anträge")
	}
	h := f.login("H")
	code := f.totp(t, "H")
	von := fremd(p.gestelltAn)
	karte, _ := verbund.NewCard(von)
	stellen := func() *verbund.Request {
		out, err := f.verbundCLI(t, karte, "antrag", "-art", p.gestellt, "-karte")
		if err != nil {
			t.Fatal(err)
		}
		r, err := verbund.ParseRequest(out, time.Now())
		if err != nil || r.From.URL != verbundEigen {
			t.Fatalf("Antrag: %v %+v", err, r)
		}
		return r
	}
	eintrag := func(r *verbund.Request) map[string]any { return verbundEintrag(r.ID, f.tenants[p.unter], nil, nil) }

	r := stellen()
	if r2 := stellen(); r2.ID != r.ID {
		t.Error("zweiter Lauf stellt einen zweiten Antrag")
	}
	geheim := p.antwort(von)
	gut, err := r.Seal(von, geheim)
	if err != nil {
		t.Fatal(err)
	}
	// Antwort von anderer Adresse, mit anderer Wurzel, verändert, zu fremdem Antrag.
	boese := von
	boese.URL = "https://boese.example"
	andere, _ := r.Seal(boese, geheim)
	x, _, _ := verbund.NewRequest(p.gestellt, p.gestelltAn, fremd(verbundProdukt), time.Now())
	zuX, _ := x.Seal(von, geheim)
	var m map[string]any
	json.Unmarshal(gut, &m)
	m["antrag"] = strings.Repeat("A", 22)
	umgehaengt, _ := json.Marshal(m)
	for name, b := range map[string][]byte{"andere Adresse": andere, "fremder Antrag": zuX, "umgehängt": umgehaengt, "kein JSON": []byte("x")} {
		if out, err := f.verbundCLI(t, b, "zustellen"); err == nil {
			t.Errorf("%s zugestellt: %s", name, out)
		}
	}
	// Erst die Antwort: Sie bewirkt ohne Bestätigung nichts.
	if out, err := f.verbundCLI(t, gut, "zustellen"); err != nil || !strings.Contains(string(out), "vorschlag") {
		t.Fatalf("zustellen: %v %s", err, out)
	}
	if p.steht(t, f) {
		t.Fatal("Verbindung ohne Bestätigung")
	}
	if _, err := f.verbundCLI(t, gut, "zustellen"); err == nil {
		t.Error("Antwort zweimal zugestellt")
	}
	if c, b := h.do(http.MethodPost, vWeg+"/bestaetigen", verbundOK(code(), eintrag(r))); c != http.StatusOK || !strings.Contains(b, `"fehler":{}`) {
		t.Fatalf("bestätigen: %d %s", c, b)
	}
	if !p.steht(t, f) || f.verbundZustand(t, r.ID) != "verbunden" {
		t.Fatal("Verbindung steht nicht")
	}
	var rest int
	f.owner.QueryRow(context.Background(), `SELECT count(*) FROM openexclusa.verbund WHERE id = $1 AND (private_enc IS NOT NULL OR answer IS NOT NULL)`, r.ID).Scan(&rest)
	if rest != 0 {
		t.Error("privater Schlüssel des Antrags oder Antwort bleiben liegen")
	}
	if _, err := f.verbundCLI(t, karte, "antrag", "-art", p.gestellt, "-karte"); err == nil || !strings.Contains(err.Error(), "steht schon") {
		t.Errorf("zweite Verbindung: %v", err)
	}
	if c, _ := h.do(http.MethodPost, vWeg+"/"+r.ID+"/trennen", nil); c != http.StatusNoContent || p.steht(t, f) {
		t.Errorf("trennen: %d", c)
	}

	// Erst bestätigen, dann die Antwort.
	r = stellen()
	if c, b := h.do(http.MethodPost, vWeg+"/bestaetigen", verbundOK(code(), eintrag(r))); c != http.StatusOK || p.steht(t, f) {
		t.Fatalf("bestätigen vor der Antwort: %d %s", c, b)
	}
	gut, _ = r.Seal(von, geheim)
	if out, err := f.verbundCLI(t, gut, "zustellen"); err != nil || !strings.Contains(string(out), "verbunden") || !p.steht(t, f) {
		t.Fatalf("zustellen: %v %s", err, out)
	}
	h.do(http.MethodPost, vWeg+"/"+r.ID+"/trennen", nil)

	// Derselbe Weg nur mit Dateien über die Oberfläche.
	c, b := h.do(http.MethodPost, vWeg+"/antrag", map[string]any{"mandant": f.tenants[p.unter], "art": p.gestellt, "partner": p.gestelltAn})
	var neu struct{ ID, Datei string }
	if json.Unmarshal([]byte(b), &neu); c != http.StatusCreated {
		t.Fatalf("Antrag: %d %s", c, b)
	}
	r, err = verbund.ParseRequest([]byte(neu.Datei), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Ohne Adresse des anderen Programms gibt es nichts zu bestätigen.
	if c, _ := h.do(http.MethodPost, vWeg+"/bestaetigen", verbundOK(code(), eintrag(r))); c != http.StatusBadRequest {
		t.Errorf("ohne Adresse bestätigt: %d", c)
	}
	gut, _ = r.Seal(von, geheim)
	if c, b := h.do(http.MethodPost, vWeg+"/datei", map[string]any{"mandant": f.tenants[p.unter], "datei": string(gut)}); c != http.StatusCreated {
		t.Fatalf("Antwort als Datei: %d %s", c, b)
	}
	if c, b := h.do(http.MethodPost, vWeg+"/bestaetigen", verbundOK(code(), eintrag(r))); c != http.StatusOK || !p.steht(t, f) {
		t.Fatalf("bestätigen: %d %s", c, b)
	}
	if c, _ := h.do(http.MethodPost, vWeg+"/"+r.ID+"/trennen", nil); c != http.StatusNoContent {
		t.Error("trennen")
	}
}

// Direkt an der Datenbank, am Server vorbei: ohne die richtige Rolle nichts.
func TestVerbundDatenbank(t *testing.T) {
	f := verbundVorbereiten(t)
	p := verbundProbe(f)
	ctx := context.Background()
	id := f.verbundVorschlag(t, p)
	it := f.tenants[p.unter]
	for name, q := range map[string]string{
		"entscheiden":   fmt.Sprintf(`SELECT openexclusa.verbund_decide('%s', '%s', '{}', '{}')`, id, it),
		"ausgestellt":   fmt.Sprintf(`SELECT openexclusa.verbund_issued('%s', 'x', NULL)`, id),
		"freigeben":     fmt.Sprintf(`SELECT openexclusa.verbund_release('%s', '%s')`, id, it),
		"trennen":       fmt.Sprintf(`SELECT openexclusa.verbund_disconnect('%s')`, id),
		"einfügen":      `SELECT openexclusa.verbund_insert('A','anbieter','x','y',NULL,NULL,NULL,'','',now(),NULL,true,'befehl')`,
		"Dienst öffnen": fmt.Sprintf(`SELECT * FROM openexclusa.verbund_dienst_open('%s')`, id),
		"privat lesen":  `SELECT private_enc FROM openexclusa.verbund`,
		"ändern":        `UPDATE openexclusa.verbund SET state = 'bestaetigt'`,
		"löschen":       `DELETE FROM openexclusa.verbund`,
	} {
		err := f.asUser(ctx, p.unterAdmin, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, q); return err })
		if err == nil {
			t.Errorf("%s: erlaubt", name)
		}
	}
	// Auch der Hauptadmin stellt nur in der Transaktion der Bestätigung aus.
	err := f.asUser(ctx, "H", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT openexclusa.verbund_issued($1, 'x', NULL)`, id)
		return err
	})
	if err == nil {
		t.Error("ausgestellt ohne Bestätigung")
	}
	// Eine Adresse unter einer anderen zählt nicht als dieselbe.
	for ziel, ok := range map[string]bool{"https://a.example/x": true, "https://a.example.boese.example/x": false, "https://a.example": false, "https://a.example/x/../../y": false} {
		if verbundUnter("https://a.example", ziel) != ok {
			t.Errorf("%s: %v", ziel, !ok)
		}
	}
}

// Die Datenbank hält jede Regel auch dann, wenn der Server eine Prüfung vergäße.
func TestVerbundDatenbankRegeln(t *testing.T) {
	f := verbundVorbereiten(t)
	p := verbundProbe(f)
	ctx := context.Background()
	als := func(who, sql string, args ...any) error {
		return f.asUser(ctx, who, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err })
	}
	unter, bruder := f.tenants[p.unter], f.tenants[p.geschwisterMandant]
	verboten := func(name string, err error) {
		t.Helper()
		if err == nil {
			t.Errorf("%s: erlaubt", name)
		}
	}
	// Vorschlag für einen fremden Mandanten.
	verboten("fremder Mandant", als(p.unterAdmin, `SELECT openexclusa.verbund_add($1, 'anbieter', $2, $3, 'x', 'https://x.example', '', '{}', NULL, now() + interval '1 hour', $4)`,
		strings.Repeat("B", 22), firstVerbund(p.art, "x-lesen"), firstVerbund(p.partner, "openfremd"), bruder))

	id := f.verbundVorschlag(t, p)
	decide := `SELECT openexclusa.verbund_decide($1, $2, '{}', '{}')`
	verboten("Mandant fehlt", als("H", `SELECT openexclusa.verbund_decide($1, NULL, '{}', '{}')`, id))
	if err := als("H", decide, id, unter); err != nil {
		t.Fatal(err)
	}
	verboten("zweimal entschieden", als("H", decide, id, bruder))
	// Ausstellen nur in der Transaktion der Bestätigung und nur einmal.
	verboten("nachträglich ausgestellt", als("H", `SELECT openexclusa.verbund_issued($1, 'x', NULL)`, id))
	f.exec(ctx, `DELETE FROM openexclusa.verbund`)
	id = f.verbundVorschlag(t, p)
	err := f.asUser(ctx, "H", func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, decide, id, unter); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `SELECT openexclusa.verbund_reject($1)`, id); err != nil {
			t.Fatal(err)
		}
		_, err := tx.Exec(ctx, `SELECT openexclusa.verbund_issued($1, 'x', NULL)`, id)
		return err
	})
	verboten("abgelehnt und doch ausgestellt", err)
	// Der Betreiber sieht alles, trennen darf er nur als Admin des Mandanten.
	f.exec(ctx, `UPDATE openexclusa.verbund SET state = 'verbunden', tenant_id = $2 WHERE id = $1`, id, unter)
	verboten("Betreiber trennt", als(p.betreiber, `SELECT openexclusa.verbund_disconnect($1)`, id))

	// Antragsteller: Antwort ohne Bestätigung, andere Wurzel.
	if p.gestellt != "" {
		f.exec(ctx, `DELETE FROM openexclusa.verbund`)
		f.verbundRegelnAntragsteller(t, p, unter, verboten)
	}

	// Mandanten zur Auswahl: Admins sehen nur ihre, der Betreiber die Namen aller.
	namen := func(who string) (n int, fremd bool) {
		f.asUser(ctx, who, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*), coalesce(bool_or(id = $1), false) FROM openexclusa.verbund_tenants()`, bruder).Scan(&n, &fremd)
		})
		return
	}
	if n, fremd := namen(p.unterAdmin); n == 0 || fremd {
		t.Errorf("Admin sieht %d Mandanten, fremden: %v", n, fremd)
	}
	if n, _ := namen(p.keinAdmin); n != 0 {
		t.Errorf("ohne Adminrecht %d Mandanten", n)
	}
	if _, fremd := namen(p.betreiber); !fremd {
		t.Error("Betreiber kann keinen Mandanten zuordnen")
	}
}

func firstVerbund(a, b string) string {
	if a == "" {
		return b
	}
	return a
}

func (f *fixture) verbundRegelnAntragsteller(t *testing.T, p verbundFall, unter string, verboten func(string, error)) {
	t.Helper()
	ctx := context.Background()
	von := fremd(p.gestelltAn)
	karte, _ := verbund.NewCard(von)
	out, err := f.verbundCLI(t, karte, "antrag", "-art", p.gestellt, "-karte")
	if err != nil {
		t.Fatal(err)
	}
	q, _ := verbund.ParseRequest(out, time.Now())
	antwort := `SELECT openexclusa.verbund_dienst_answer($1, 'x', $2, $3, $4, $5)`
	dienst := func(sql string, args ...any) error {
		_, err := f.srv.verbundDienst().Exec(ctx, sql, args...)
		return err
	}
	verboten("andere Wurzel", dienst(antwort, q.ID, von.Product, von.Name, von.URL, "-----BEGIN CERTIFICATE-----"))
	verboten("anderes Programm", dienst(antwort, q.ID, "openfremd", von.Name, von.URL, ""))
	if err := dienst(antwort, q.ID, von.Product, von.Name, von.URL, ""); err != nil {
		t.Fatal(err)
	}
	verboten("zweite Antwort", dienst(antwort, q.ID, von.Product, von.Name, von.URL, ""))
	f.exec(ctx, `UPDATE openexclusa.verbund SET tenant_id = $2 WHERE id = $1`, q.ID, unter)
	if _, err := f.owner.Exec(ctx, `SELECT openexclusa.verbund_take($1)`, q.ID); err == nil {
		t.Error("verbunden ohne Bestätigung")
	}
}

// --- Vorschläge des Einrichters ---------------------------------------------------

func einrichter() verbund.Party {
	return verbund.Party{Product: "einrichter", Name: "Einrichter", URL: "https://einrichter.firma.example:8480"}
}

// verbundAngebot: Antrag an den Einrichter und seine Antwort, wie er sie zustellt.
func (f *fixture) verbundAngebot(t *testing.T, art string, g verbund.Secret) string {
	t.Helper()
	out, err := f.verbundCLI(t, nil, "antrag", "-art", art, "-an", "einrichter")
	if err != nil {
		t.Fatal(err)
	}
	r, err := verbund.ParseRequest(out, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.Seal(einrichter(), g)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := f.verbundCLI(t, b, "zustellen"); err != nil {
		t.Fatalf("zustellen: %v %s", err, out)
	}
	if out, err := f.verbundCLI(t, b, "zustellen"); err == nil {
		t.Errorf("Antwort zweimal zugestellt: %s", out)
	}
	return r.ID
}

type verbundAufrufer interface {
	do(method, path string, body any) (int, string)
}

// verbundBestaetigt meldet den Fehler, mit dem das Einrichten scheiterte.
func verbundBestaetigt(t *testing.T, c verbundAufrufer, code, id, mandant string) (int, string) {
	t.Helper()
	st, b := c.do(http.MethodPost, vWeg+"/bestaetigen", verbundOK(code, verbundEintrag(id, mandant, nil, nil)))
	var r struct {
		Fehler map[string]string `json:"fehler"`
	}
	if st == http.StatusOK {
		if err := json.Unmarshal([]byte(b), &r); err != nil {
			t.Fatal(err)
		}
		return st, r.Fehler[id]
	}
	return st, b
}

func TestVerbundUmschalter(t *testing.T) {
	f := verbundVorbereiten(t)
	p := verbundProbe(f)
	h, sub, bruder := f.login("H"), f.login(p.unterAdmin), f.login(p.geschwister)
	codeH, codeSub := f.totp(t, "H"), f.totp(t, p.unterAdmin)
	unter := f.tenants[p.unter]
	verweise := func(c verbundAufrufer) string { _, b := c.do(http.MethodGet, vWeg+"/verweise", nil); return b }
	andere := map[string]string{"openandere": "Open Andere https://andere.firma.example/unter", verbundProdukt: "Selbst " + verbundEigen}

	if b := verweise(sub); !strings.Contains(b, `"verweise":[]`) {
		t.Fatalf("ohne Umschalter: %s", b)
	}
	if req, _ := http.NewRequest(http.MethodGet, f.ts.URL+vWeg+"/verweise", nil); req != nil {
		if res, err := http.DefaultClient.Do(req); err != nil || res.StatusCode != http.StatusUnauthorized {
			t.Errorf("Verweise ohne Anmeldung: %v %v", res, err)
		}
	}
	id := f.verbundAngebot(t, "umschalter", verbund.Secret{Data: andere})
	if _, b := h.do(http.MethodGet, vWeg, nil); !strings.Contains(b, "https://andere.firma.example/unter") {
		t.Errorf("Inhalt des Vorschlags fehlt: %s", b)
	}
	if b := verweise(sub); strings.Contains(b, "andere") {
		t.Error("Vorschlag wirkt ohne Bestätigung")
	}
	// Ohne Code, durch den Untermandanten ohne Freigabe, durch Nicht-Admins: nichts.
	if c, _ := verbundBestaetigt(t, h, "", id, unter); c < 400 {
		t.Errorf("ohne Code: %d", c)
	}
	if c, _ := verbundBestaetigt(t, sub, codeSub(), id, unter); c < 400 {
		t.Errorf("Untermandant ohne Freigabe: %d", c)
	}
	if c, _ := verbundBestaetigt(t, f.login(p.keinAdmin), "123456", id, unter); c < 400 {
		t.Errorf("ohne Adminrecht: %d", c)
	}
	if c, err := verbundBestaetigt(t, h, codeH(), id, unter); c != http.StatusOK || err != "" || f.verbundZustand(t, id) != "verbunden" {
		t.Fatalf("bestätigen: %d %s (%s)", c, err, f.verbundZustand(t, id))
	}
	if b := verweise(sub); !strings.Contains(b, `"Open Andere"`) || strings.Contains(b, "Selbst") {
		t.Errorf("Umschalter: %s", b)
	}
	if b := verweise(bruder); strings.Contains(b, "andere") {
		t.Errorf("Geschwistermandant sieht den Umschalter: %s", b)
	}
	if c, b := h.do(http.MethodPost, vWeg+"/"+id+"/pruefen", nil); c != http.StatusOK || !strings.Contains(b, `"ok":true`) {
		t.Errorf("prüfen: %d %s", c, b)
	}
	// Zweimal verwendet.
	if c, _ := verbundBestaetigt(t, h, codeH(), id, unter); c < 400 {
		t.Errorf("zweimal bestätigt: %d", c)
	}
	// Unbrauchbarer Inhalt: abgelehnt, der Vorschlag bleibt offen und der alte Umschalter steht.
	for name, g := range map[string]verbund.Secret{
		"mit Geheimnis": {Value: "abc", Data: andere},
		"kein https":    {Data: map[string]string{"openandere": "Andere http://andere.firma.example"}},
		"Skript":        {Data: map[string]string{"openandere": "Andere javascript:alert(1)"}},
		"Anmeldedaten":  {Data: map[string]string{"openandere": "Andere https://a:b@andere.firma.example"}},
		"ohne Name":     {Data: map[string]string{"openandere": "https://andere.firma.example"}},
		"nur selbst":    {Data: map[string]string{verbundProdukt: "Selbst " + verbundEigen}},
		"leer":          {},
	} {
		x := f.verbundAngebot(t, "umschalter", g)
		if c, err := verbundBestaetigt(t, h, codeH(), x, unter); c != http.StatusOK || err == "" || f.verbundZustand(t, x) != "vorschlag" {
			t.Errorf("%s: %d %q (%s)", name, c, err, f.verbundZustand(t, x))
		}
	}
	if b := verweise(sub); !strings.Contains(b, `"Open Andere"`) {
		t.Errorf("alter Umschalter weg: %s", b)
	}
	// Ein neuer löst den alten ab.
	neu := f.verbundAngebot(t, "umschalter", verbund.Secret{Data: map[string]string{"opendritte": "Dritte https://dritte.firma.example"}})
	if c, err := verbundBestaetigt(t, h, codeH(), neu, unter); c != http.StatusOK || err != "" {
		t.Fatalf("zweiter Umschalter: %d %s", c, err)
	}
	if b := verweise(sub); strings.Contains(b, "Andere") || !strings.Contains(b, "Dritte") || f.verbundZustand(t, id) != "getrennt" {
		t.Errorf("abgelöst: %s (%s)", b, f.verbundZustand(t, id))
	}
	// Den Weg über den Dienst gibt es für Vorschläge nicht, auch nicht an der Datenbank vorbei.
	offen := f.verbundAngebot(t, "umschalter", verbund.Secret{Data: andere})
	if err := f.srv.verbundHerstellen(context.Background(), offen); err == nil {
		t.Error("Vorschlag ohne Bestätigung hergestellt")
	}
	for _, sql := range []string{`SELECT openexclusa.verbund_finish($1, NULL, '{}')`} {
		if err := f.asUser(context.Background(), "H", func(tx pgx.Tx) error { _, err := tx.Exec(context.Background(), sql, offen); return err }); err == nil {
			t.Error("abgeschlossen ohne Bestätigung")
		}
	}
	// Abgelaufen.
	f.exec(context.Background(), `UPDATE openexclusa.verbund SET expires_at = now() - interval '1 minute' WHERE id = $1`, offen)
	if c, _ := verbundBestaetigt(t, h, codeH(), offen, unter); c < 400 {
		t.Errorf("abgelaufen bestätigt: %d", c)
	}
	// Trennen durch den Geschwistermandanten geht nicht, durch den eigenen Admin schon.
	if c, _ := bruder.do(http.MethodPost, vWeg+"/"+neu+"/trennen", nil); c != http.StatusNotFound {
		t.Errorf("fremd getrennt: %d", c)
	}
	if c, b := sub.do(http.MethodPost, vWeg+"/"+neu+"/trennen", nil); c != http.StatusNoContent {
		t.Errorf("trennen: %d %s", c, b)
	}
	if b := verweise(sub); !strings.Contains(b, `"verweise":[]`) {
		t.Errorf("nach dem Trennen: %s", b)
	}
}
