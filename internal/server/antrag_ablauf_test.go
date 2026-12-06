// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/garrulus-it/openexclusa/internal/ad"
)

func TestAntragAblaufAPI(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	f.aufraeumenMitteilungen(t, "IT")
	f.person(t, "P", "IT", "personal")
	f.person(t, "C15", "IT", "antrag")
	f.person(t, "C151", "IT", "antrag")
	f.person(t, "C20", "IT", "antrag")
	f.leitung(t, "IT", dnVertrieb, "C15", "2020-01-01", "")
	f.leitung(t, "IT", dnAbt, "C151", "2020-01-01", "")
	f.leitung(t, "IT", dnTechnik, "C20", "2020-01-01", "")
	lw := f.katalogEintragAnlegen(t, "IT", "Laufwerk 151", dnAbt)
	prog := f.katalogEintragAnlegen(t, "IT", "CRM", dnSG)
	fremd := f.katalogEintragAnlegen(t, "IT", "Laufwerk Technik", dnTechnik)
	pa, verw, chef, abt, nachbar, leser := f.login("P"), f.login("V"), f.login("C15"), f.login("C151"), f.login("C20"), f.login("L")

	code, body := pa.do(http.MethodPost, "/api/v1/mitteilungen/"+f.tenants["IT"], map[string]any{"daten": map[string]any{"vorname": "Mia", "nachname": "Muster",
		"beginn": tag(30), "titel": "Bauingenieurin", "personalnummer": "9001"}, "einheit_id": ad.GUIDString(guidFor(dnSG))})
	if code != http.StatusCreated {
		t.Fatalf("Mitteilung: %d %s", code, body)
	}
	var m struct {
		ID     string `json:"id"`
		Antrag string `json:"antrag_id"`
	}
	json.Unmarshal([]byte(body), &m)
	base := "/api/v1/antraege/" + f.tenants["IT"] + "/" + m.Antrag

	// Abteilungsleitung (zuständig) sieht das Formular mit Angebot, ohne Gruppen.
	code, body = abt.get(base + "/formular")
	if code != http.StatusOK || !strings.Contains(body, "Laufwerk 151") || !strings.Contains(body, "CRM") ||
		strings.Contains(body, "Laufwerk Technik") || strings.Contains(body, "CN=") || strings.Contains(body, "9001") || !strings.Contains(body, `"handeln":true`) {
		t.Fatalf("Formular: %d %s", code, body)
	}
	for who, c := range map[string]*client{"C20": nachbar, "P": pa, "L": leser, "G": f.login("G")} {
		for _, p := range []string{"/formular", "/verlauf", ""} {
			if code, _ := c.get(base + p); code != http.StatusNotFound {
				t.Errorf("%s liest %s: %d", who, p, code)
			}
		}
		if code, _ := c.do(http.MethodPost, base+"/einreichen", map[string]any{"positionen": []string{}}); code != http.StatusNotFound {
			t.Errorf("%s reicht ein: %d", who, code)
		}
	}
	// Liste der Leitung zeigt den Vorgang.
	if code, body := abt.get("/api/v1/antraege/" + f.tenants["IT"]); code != http.StatusOK || !strings.Contains(body, m.Antrag) {
		t.Fatalf("Liste Leitung: %d %s", code, body)
	}

	// Feste Felder ändern, fremde Position, unbekanntes Feld: abgelehnt, nichts gespeichert.
	for name, in := range map[string]map[string]any{
		"fest":      {"daten": map[string]any{"nachname": "Anders"}, "positionen": []string{lw}},
		"fremd":     {"positionen": []string{lw, fremd}},
		"unbekannt": {"daten": map[string]any{"kennwort": "x"}},
		"sonder":    {"sonderwuensche": []map[string]string{{"text": "Laufwerk", "begruendung": "kurz"}}},
		"link":      {"sonderwuensche": []map[string]string{{"text": "http://x.example", "begruendung": "braucht das unbedingt"}}},
	} {
		if code, body := abt.do(http.MethodPost, base+"/einreichen", in); code != http.StatusBadRequest && code != http.StatusForbidden {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	var n int
	f.owner.QueryRow(ctx, `SELECT count(*) FROM openexclusa.ad_antrag_positionen WHERE antrag_id = $1`, m.Antrag).Scan(&n)
	if n != 0 {
		t.Fatalf("nach Fehlern gespeichert: %d", n)
	}
	in := map[string]any{"daten": map[string]any{"telefon": "0123 456-789", "bemerkung": "Start im Projekt Nord", "nachname": "Muster"},
		"positionen": []string{lw, prog}, "sonderwuensche": []map[string]string{{"text": "Laufwerk Planung", "begruendung": "Abstimmung mit der Planung"}}}
	// Zweimal gleichzeitig einreichen: genau einer gewinnt.
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := range codes {
		wg.Add(1)
		go func(i int) { defer wg.Done(); codes[i], _ = abt.do(http.MethodPost, base+"/einreichen", in) }(i)
	}
	wg.Wait()
	if !((codes[0] == 200) != (codes[1] == 200)) {
		t.Fatalf("gleichzeitig einreichen: %v", codes)
	}
	f.expectAudit(t, "antrag.offen", m.Antrag, "")

	// IT: Rückfrage, Leitung antwortet, interne Notiz bleibt intern.
	if code, _ := chef.do(http.MethodPost, base+"/rueckfrage", map[string]any{"text": "Warum?"}); code != http.StatusNotFound {
		t.Fatalf("Leitung stellt Rückfrage: %d", code)
	}
	if code, body := verw.do(http.MethodPost, base+"/rueckfrage", map[string]any{"text": "Welches Projekt genau?"}); code != http.StatusOK {
		t.Fatalf("Rückfrage: %d %s", code, body)
	}
	if code, _ := verw.do(http.MethodPost, base+"/notiz", map[string]any{"text": "intern: mit Planung telefoniert"}); code != http.StatusOK {
		t.Fatal("Notiz")
	}
	if code, body := abt.get(base + "/verlauf"); code != http.StatusOK || !strings.Contains(body, "Welches Projekt") || strings.Contains(body, "intern:") {
		t.Fatalf("Verlauf Leitung: %d %s", code, body)
	}
	if code, body := verw.get(base + "/verlauf"); code != http.StatusOK || !strings.Contains(body, "intern:") {
		t.Fatalf("Verlauf IT: %d %s", code, body)
	}
	if code, _ := abt.do(http.MethodPost, base+"/einreichen", in); code != http.StatusBadRequest {
		t.Fatalf("Antwort ohne Text: %d", code)
	}
	in["text"] = "Projekt Nord, Abschnitt 2"
	if code, body := abt.do(http.MethodPost, base+"/einreichen", in); code != http.StatusOK {
		t.Fatalf("Antwort: %d %s", code, body)
	}

	// Annehmen: jede Position entscheiden; gestrichen braucht Notiz, Sonderwunsch Zustimmung.
	_, body = verw.get(base + "/verlauf")
	var hist struct {
		Positionen []positionOut `json:"positionen"`
	}
	json.Unmarshal([]byte(body), &hist)
	if len(hist.Positionen) != 3 {
		t.Fatalf("Positionen: %s", body)
	}
	dec := func(notiz, zust string, skip bool) []map[string]any {
		var out []map[string]any
		for i, p := range hist.Positionen {
			if skip && i == 0 {
				continue
			}
			d := map[string]any{"id": p.ID, "entscheidung": "gestrichen", "notiz": notiz}
			if p.Herkunft == "sonderwunsch" {
				d = map[string]any{"id": p.ID, "entscheidung": "angenommen", "zustimmung": zust}
			}
			out = append(out, d)
		}
		return out
	}
	if code, _ := verw.do(http.MethodPost, base+"/annehmen", map[string]any{"positionen": dec("nicht nötig", "Planung, Frau B.", true)}); code != http.StatusBadRequest {
		t.Fatalf("ohne alle Positionen: %d", code)
	}
	if code, _ := verw.do(http.MethodPost, base+"/annehmen", map[string]any{"positionen": dec("", "Planung, Frau B.", false)}); code != http.StatusBadRequest {
		t.Fatalf("Streichung ohne Notiz: %d", code)
	}
	if code, _ := verw.do(http.MethodPost, base+"/annehmen", map[string]any{"positionen": dec("nicht nötig", "", false)}); code != http.StatusBadRequest {
		t.Fatalf("Sonderwunsch ohne Zustimmung: %d", code)
	}
	if code, _ := chef.do(http.MethodPost, base+"/annehmen", map[string]any{"positionen": dec("nicht nötig", "Planung", false)}); code != http.StatusNotFound {
		t.Fatalf("Leitung nimmt an: %d", code)
	}
	if code, body := verw.do(http.MethodPost, base+"/annehmen", map[string]any{"positionen": dec("kommt über die Vorlage", "Planung, Frau B., 05.12.", false),
		"antwort": "passt"}); code != http.StatusOK {
		t.Fatalf("annehmen: %d %s", code, body)
	}
	f.expectAudit(t, "antrag.angenommen", m.Antrag, "")
	if code, _ := abt.do(http.MethodPost, base+"/einreichen", in); code != http.StatusNotFound && code != http.StatusBadRequest {
		t.Fatalf("Leitung nach Annahme: %d", code)
	}
	// Konto angelegt (der Weg über das Verzeichnis prüft der Test mit Samba):
	// Abschluss im Namen der IT.
	f.srv.finishRequestAfterCreate(ctx, f.users["V"], f.tenants["IT"], m.Antrag, "01234567-89ab-cdef-0123-456789abcdef", false)
	if code, body := verw.get("/api/v1/antraege/" + f.tenants["IT"] + "/" + m.Antrag); code != http.StatusOK || !strings.Contains(body, `"status":"erledigt"`) {
		t.Fatalf("erledigt: %d %s", code, body)
	}

	// Zweiter Vorgang: Abteilung gibt nach oben ab, IT leitet an Person weiter.
	code, body = pa.do(http.MethodPost, "/api/v1/mitteilungen/"+f.tenants["IT"], map[string]any{"daten": map[string]any{"vorname": "Bo", "nachname": "Bote",
		"beginn": tag(60)}, "einheit_id": ad.GUIDString(guidFor(dnSG))})
	json.Unmarshal([]byte(body), &m)
	base = "/api/v1/antraege/" + f.tenants["IT"] + "/" + m.Antrag
	if code, body := abt.do(http.MethodPost, base+"/abgeben", map[string]any{"wohin": "hoeher", "grund": "Bereichsleitung entscheidet"}); code != http.StatusOK {
		t.Fatalf("abgeben: %d %s", code, body)
	}
	if code, body := chef.get(base + "/formular"); code != http.StatusOK || !strings.Contains(body, "OU=Vertrieb") {
		t.Fatalf("nach Abgabe: %d %s", code, body)
	}
	if code, _ := chef.do(http.MethodPost, base+"/weiterleiten", map[string]any{"person_id": f.users["C20"], "grund": "Vertretung"}); code != http.StatusNotFound {
		t.Fatalf("Leitung leitet an Person weiter: %d", code)
	}
	if code, body := verw.do(http.MethodPost, base+"/weiterleiten", map[string]any{"person_id": f.users["C20"], "grund": "Vertretung im Urlaub"}); code != http.StatusOK {
		t.Fatalf("weiterleiten: %d %s", code, body)
	}
	if code, body := nachbar.get(base + "/formular"); code != http.StatusOK || !strings.Contains(body, `"handeln":true`) {
		t.Fatalf("benannte Person: %d %s", code, body)
	}
	f.expectAudit(t, "antrag.weitergeleitet", m.Antrag, "it")
	if code, body := nachbar.do(http.MethodPost, base+"/abgeben", map[string]any{"wohin": "it", "grund": "Person kenne ich nicht"}); code != http.StatusOK {
		t.Fatalf("zurück an IT: %d %s", code, body)
	}
	if code, body := verw.get("/api/v1/mitteilungen/" + f.tenants["IT"] + "/" + m.ID); code != http.StatusOK || !strings.Contains(body, "zurueck_von_leitung") {
		t.Fatalf("Mitteilung zurück: %d %s", code, body)
	}
}
