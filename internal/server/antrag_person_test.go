// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/garrulus-it/openexclusa/internal/ad"
)

// Weiterleiten an eine Person: Suche nur für die IT und nur unter Konten mit
// Rolle im Mandanten; die Person sieht und bearbeitet genau diesen einen
// Vorgang und bekommt sonst nichts dazu.
func TestWeiterleitenAnPerson(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	tenant := f.tenants["IT"]
	f.aufraeumenMitteilungen(t, "IT")
	f.person(t, "P", "IT", "personal")
	f.person(t, "C15", "IT", "antrag")
	f.person(t, "Z", "IT", "antrag")
	f.leitung(t, "IT", dnVertrieb, "C15", "2020-01-01", "")
	f.leitung(t, "IT", dnLogistik, "X", "2020-01-01", "")
	t.Cleanup(func() {
		f.exec(ctx, `DELETE FROM openexclusa.ad_leitungen WHERE tenant_id = $1 AND dn = $2`, tenant, dnLogistik)
	}) // Leitung mit gesperrtem Konto: gilt als keine Leitung
	pa, verw, admin, leser, chef, ziel, fremd := f.login("P"), f.login("V"), f.login("A"), f.login("L"), f.login("C15"), f.login("Z"), f.login("G")
	base, antraege := "/api/v1/mitteilungen/"+tenant, "/api/v1/antraege/"+tenant

	// Suche: nur Verwalter und Admins.
	for who, c := range map[string]*client{"P": pa, "L": leser, "C15": chef, "Z": ziel, "G": fremd} {
		if code, b := c.get(antraege + "/personen?q=person"); code != http.StatusNotFound {
			t.Errorf("%s sucht Personen: %d %s", who, code, b)
		}
	}
	code, body := verw.get(antraege + "/personen?q=Person")
	var liste struct {
		Personen []struct{ ID, Name, Email, Rolle string }
	}
	json.Unmarshal([]byte(body), &liste)
	if code != http.StatusOK || len(liste.Personen) == 0 || len(liste.Personen) > 20 {
		t.Fatalf("Suche: %d %s", code, body)
	}
	gefunden := map[string]string{}
	for _, p := range liste.Personen {
		gefunden[p.ID] = p.Rolle
	}
	if gefunden[f.users["Z"]] != "antrag" || gefunden[f.users["H"]] != "admin" {
		t.Errorf("Person mit Rolle fehlt: %s", body)
	}
	for _, wer := range []string{"X", "G", "B"} { // gesperrt, fremder Mandant, ohne Rolle
		if _, ok := gefunden[f.users[wer]]; ok {
			t.Errorf("%s steht in der Suche: %s", wer, body)
		}
	}
	for _, feld := range []string{"password", "totp", "tenant", "disabled", "platform"} {
		if strings.Contains(body, feld) {
			t.Errorf("Suche liefert mehr als Name, Mail und Rolle: %s", body)
		}
	}
	if code, b := admin.get(antraege + "/personen?q=x"); code != http.StatusOK || !strings.Contains(b, `"personen":[]`) {
		t.Errorf("Suche mit einem Zeichen: %d %s", code, b)
	}
	// Höchstens 20 Treffer, auch wenn mehr passen.
	for i := 0; i < 23; i++ {
		f.person(t, fmt.Sprintf("Viele%02d", i), "IT", "antrag")
	}
	code, body = verw.get(antraege + "/personen?q=viele")
	json.Unmarshal([]byte(body), &liste)
	if code != http.StatusOK || len(liste.Personen) != 20 {
		t.Errorf("Suche mit vielen Treffern: %d, %d Personen", code, len(liste.Personen))
	}
	if code, _ := verw.get(antraege + "/personen?q=" + strings.Repeat("a", 101)); code != http.StatusBadRequest {
		t.Errorf("Suche mit überlangem Text: %d", code)
	}
	if code, b := fremd.get("/api/v1/antraege/" + f.tenants["Werkstatt"] + "/personen?q=person"); code != http.StatusOK || strings.Contains(b, f.users["Z"]) {
		t.Errorf("fremder Admin findet Personen dieses Mandanten: %d %s", code, b)
	}

	// Ein Vorgang bei der Leitung und ein zweiter, den die Person nicht sehen soll.
	neu := func(vor, nach string, tage int, dn string) (string, string) {
		t.Helper()
		code, body := verw.do(http.MethodPost, base, map[string]any{"daten": map[string]any{"vorname": vor, "nachname": nach, "beginn": tag(tage)},
			"einheit_id": ad.GUIDString(guidFor(dn))})
		var m struct {
			ID     string `json:"id"`
			Antrag string `json:"antrag_id"`
		}
		json.Unmarshal([]byte(body), &m)
		if code != http.StatusCreated || m.ID == "" {
			t.Fatalf("Mitteilung: %d %s", code, body)
		}
		return m.ID, m.Antrag
	}
	_, eins := neu("Wanda", "Weiter", 20, dnVertrieb)
	_, zwei := neu("Xaver", "Anders", 60, dnVertrieb)
	if code, _ := ziel.get(antraege + "/" + eins); code != http.StatusNotFound {
		t.Fatalf("die Person sieht den Vorgang schon vorher: %d", code)
	}
	// Weiterleiten: nur die IT, nur an Personen mit Rolle im Mandanten, nur mit Grund.
	for who, c := range map[string]*client{"P": pa, "L": leser, "C15": chef, "Z": ziel, "G": fremd} {
		if code, _ := c.do(http.MethodPost, antraege+"/"+eins+"/weiterleiten", map[string]any{"person_id": f.users["Z"], "grund": "bitte übernehmen"}); code != http.StatusNotFound {
			t.Errorf("%s leitet weiter: %d", who, code)
		}
	}
	for name, wer := range map[string]string{"gesperrt": "X", "fremder Mandant": "G", "ohne Rolle": "B"} {
		if code, b := verw.do(http.MethodPost, antraege+"/"+eins+"/weiterleiten", map[string]any{"person_id": f.users[wer], "grund": "bitte übernehmen"}); code != http.StatusBadRequest {
			t.Errorf("weiterleiten an %s: %d %s", name, code, b)
		}
	}
	if code, _ := verw.do(http.MethodPost, antraege+"/"+eins+"/weiterleiten", map[string]any{"person_id": f.users["Z"], "grund": ""}); code != http.StatusBadRequest {
		t.Errorf("weiterleiten ohne Grund: %d", code)
	}
	if code, b := verw.do(http.MethodPost, antraege+"/"+eins+"/weiterleiten", map[string]any{"person_id": f.users["Z"], "grund": "Leitung ist im Urlaub"}); code != http.StatusOK {
		t.Fatalf("weiterleiten: %d %s", code, b)
	}
	f.expectAudit(t, "antrag.weitergeleitet", eins, f.users["Z"])
	// Die Person sieht genau diesen Vorgang, sein Formular und seinen Verlauf.
	if code, b := ziel.get(antraege + "/" + eins); code != http.StatusOK || !strings.Contains(b, "Weiter") {
		t.Errorf("die Person liest den Vorgang: %d %s", code, b)
	}
	if code, b := ziel.get(antraege + "/" + eins + "/formular"); code != http.StatusOK {
		t.Errorf("die Person liest das Formular: %d %s", code, b)
	}
	if code, _ := ziel.get(antraege + "/" + zwei); code != http.StatusNotFound {
		t.Errorf("die Person liest einen anderen Vorgang: %d", code)
	}
	if code, b := ziel.get(antraege); code != http.StatusOK || strings.Contains(b, "Anders") || !strings.Contains(b, "Weiter") {
		t.Errorf("Liste der Person: %d %s", code, b)
	}
	// Sonst bekommt sie nichts dazu: keine Mitteilungen, kein Verzeichnis, nichts, was nur die IT darf.
	for _, p := range []string{base, base + "/einheiten", base + "/kennungen", "/api/v1/ad/" + tenant + "/konten", antraege + "/personen?q=person"} {
		if code, _ := ziel.get(p); code != http.StatusNotFound && code != http.StatusForbidden {
			t.Errorf("die Person liest %s: %d", p, code)
		}
	}
	for pfad, b := range map[string]map[string]any{
		"/annehmen":     {"entscheidungen": []any{}},
		"/rueckfrage":   {"text": "Frage an mich selbst"},
		"/weiterleiten": {"person_id": f.users["C15"], "grund": "zurück damit"},
		"/entscheiden":  {"status": "abgelehnt", "antwort": "nein"},
	} {
		if code, body := ziel.do(http.MethodPost, antraege+"/"+eins+pfad, b); code < 400 {
			t.Errorf("die Person ruft %s: %d %s", pfad, code, body)
		}
	}
	// Die Leitung der Einheit bleibt daneben zuständig; die Person reicht ein.
	if code, _ := chef.get(antraege + "/" + eins); code != http.StatusOK {
		t.Errorf("die Leitung sieht den Vorgang nicht mehr: %d", code)
	}
	if code, b := ziel.do(http.MethodPost, antraege+"/"+eins+"/einreichen", map[string]any{"daten": map[string]any{}, "positionen": []any{}, "sonderwuensche": []any{}}); code != http.StatusOK && code != http.StatusNoContent {
		t.Errorf("die Person reicht ein: %d %s", code, b)
	}

	// „Zu klären: keine Leitung“ an eine Person.
	ohne, antrag := neu("Yara", "Ohne", 25, dnLogistik)
	if antrag != "" {
		t.Fatalf("Logistik hat doch eine Leitung")
	}
	for who, c := range map[string]*client{"P": pa, "L": leser, "C15": chef, "Z": ziel, "G": fremd} {
		if code, _ := c.do(http.MethodPost, base+"/"+ohne+"/an-person", map[string]any{"person_id": f.users["Z"], "grund": "keine Leitung da"}); code != http.StatusNotFound {
			t.Errorf("%s gibt eine Mitteilung an eine Person: %d", who, code)
		}
	}
	if code, _ := fremd.do(http.MethodPost, "/api/v1/mitteilungen/"+f.tenants["Werkstatt"]+"/"+ohne+"/an-person", map[string]any{"person_id": f.users["G"], "grund": "über meinen Mandanten"}); code != http.StatusNotFound {
		t.Errorf("fremder Admin über seinen Mandanten: %d", code)
	}
	for name, b := range map[string]map[string]any{
		"gesperrt":        {"person_id": f.users["X"], "grund": "keine Leitung da"},
		"fremder Mandant": {"person_id": f.users["G"], "grund": "keine Leitung da"},
		"ohne Rolle":      {"person_id": f.users["B"], "grund": "keine Leitung da"},
		"ohne Grund":      {"person_id": f.users["Z"], "grund": " "},
		"ohne Person":     {"grund": "keine Leitung da"},
	} {
		if code, body := verw.do(http.MethodPost, base+"/"+ohne+"/an-person", b); code != http.StatusBadRequest {
			t.Errorf("an Person (%s): %d %s", name, code, body)
		}
	}
	// Ohne Einheit geht es nicht: Aus ihr kommt das Angebot im Formular.
	code, body = verw.do(http.MethodPost, base, map[string]any{"daten": map[string]any{"vorname": "Zoe", "nachname": "Ziellos", "beginn": tag(26), "einheit_text": "irgendwo"}})
	var ziellos struct{ ID string }
	json.Unmarshal([]byte(body), &ziellos)
	if code, b := verw.do(http.MethodPost, base+"/"+ziellos.ID+"/an-person", map[string]any{"person_id": f.users["Z"], "grund": "keine Leitung da"}); code != http.StatusBadRequest || !strings.Contains(b, "Einheit") {
		t.Errorf("an Person ohne Einheit: %d %s", code, b)
	}
	// Eine mögliche Dublette muss erst geklärt sein.
	dub, _ := neu("yara", "ohne", 30, dnLogistik)
	if code, b := verw.do(http.MethodPost, base+"/"+dub+"/an-person", map[string]any{"person_id": f.users["Z"], "grund": "keine Leitung da"}); code != http.StatusBadRequest {
		t.Errorf("Dublette an Person: %d %s", code, b)
	}
	code, body = verw.do(http.MethodPost, base+"/"+ohne+"/an-person", map[string]any{"person_id": f.users["Z"], "grund": "Logistik hat keine Leitung"})
	var res struct {
		Antrag string `json:"antrag_id"`
	}
	json.Unmarshal([]byte(body), &res)
	if code != http.StatusOK || res.Antrag == "" {
		t.Fatalf("an Person: %d %s", code, body)
	}
	if code, _ := verw.do(http.MethodPost, base+"/"+ohne+"/an-person", map[string]any{"person_id": f.users["Z"], "grund": "noch einmal"}); code != http.StatusNotFound {
		t.Errorf("zweimal an eine Person: %d", code)
	}
	var status, zust string
	f.owner.QueryRow(ctx, `SELECT m.status, a.zustaendig_user::text FROM openexclusa.ad_mitteilungen m JOIN openexclusa.ad_antraege a ON a.mitteilung_id = m.id WHERE m.id = $1`, ohne).Scan(&status, &zust)
	if status != "zugeordnet" || zust != f.users["Z"] {
		t.Errorf("Zustand: %s %s", status, zust)
	}
	f.expectAudit(t, "antrag.weitergeleitet", ohne, f.users["Z"])
	if code, b := ziel.get(antraege + "/" + res.Antrag + "/formular"); code != http.StatusOK || !strings.Contains(b, "Ohne") {
		t.Errorf("die Person liest das Formular des neuen Vorgangs: %d %s", code, b)
	}
	if code, b := ziel.get(antraege + "/" + res.Antrag + "/verlauf"); code != http.StatusOK || !strings.Contains(b, "Logistik hat keine Leitung") {
		t.Errorf("Verlauf: %d %s", code, b)
	}
	if code, _ := chef.get(antraege + "/" + res.Antrag); code != http.StatusNotFound {
		t.Errorf("fremde Leitung sieht den Vorgang: %d", code)
	}
}
