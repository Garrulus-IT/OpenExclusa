// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/garrulus-it/openexclusa/internal/ad"
)

func TestMitteilungenAPI(t *testing.T) {
	f := shared(t)
	f.aufraeumenMitteilungen(t, "IT")
	f.person(t, "P", "IT", "personal")
	f.person(t, "C15", "IT", "antrag")
	f.leitung(t, "IT", dnVertrieb, "C15", "2020-01-01", "")
	pa, verw, admin, leser, chef, fremd := f.login("P"), f.login("V"), f.login("A"), f.login("L"), f.login("C15"), f.login("G")
	base := "/api/v1/mitteilungen/" + f.tenants["IT"]

	// Einheiten aus der Datenbank: die Einheit der Leitung ist bekannt.
	code, body := pa.get(base + "/einheiten")
	if code != http.StatusOK || !strings.Contains(body, "Vertrieb") {
		t.Fatalf("Einheiten: %d %s", code, body)
	}
	einheit := ad.GUIDString(guidFor(dnVertrieb))
	for who, c := range map[string]*client{"L": leser, "C15": chef, "G": fremd} {
		for _, p := range []string{base, base + "/einheiten", base + "/einstellungen"} {
			if code, _ := c.get(p); code != http.StatusNotFound {
				t.Errorf("%s liest %s: %d", who, p, code)
			}
		}
		if code, _ := c.do(http.MethodPost, base, map[string]any{"daten": map[string]any{"vorname": "A", "nachname": "B", "beginn": tag(5)}}); code != http.StatusNotFound {
			t.Errorf("%s erfasst: %d", who, code)
		}
	}

	ok := map[string]any{"vorname": "Lena", "nachname": "Lustig-Groß", "beginn": tag(20), "befristet_bis": tag(400),
		"personalnummer": "P-4711", "titel": "Sachbearbeitung (Bau)", "hinweis": "Kommt aus Bonn\nmit Laptop"}
	for name, bad := range map[string]map[string]any{
		"ohne Name":      {"vorname": "Lena", "beginn": tag(20)},
		"Link im Namen":  {"vorname": "Lena", "nachname": "http://boese.example", "beginn": tag(20)},
		"Mail im Namen":  {"vorname": "a@b.c", "nachname": "X", "beginn": tag(20)},
		"www im Titel":   {"vorname": "A", "nachname": "B", "beginn": tag(20), "titel": "www.boese"},
		"Zeilenumbruch":  {"vorname": "A\nBcc: x", "nachname": "B", "beginn": tag(20)},
		"Befristung":     {"vorname": "A", "nachname": "B", "beginn": tag(20), "befristet_bis": tag(10)},
		"zu alt":         {"vorname": "A", "nachname": "B", "beginn": tag(-90)},
		"zu weit":        {"vorname": "A", "nachname": "B", "beginn": tag(800)},
		"Datum":          {"vorname": "A", "nachname": "B", "beginn": "01.02.2027"},
		"Personalnummer": {"vorname": "A", "nachname": "B", "beginn": tag(20), "personalnummer": "1 2;3"},
		"unbekannt":      {"vorname": "A", "nachname": "B", "beginn": tag(20), "kennwort": "x"},
		"Zahl":           {"vorname": "A", "nachname": "B", "beginn": tag(20), "titel": 7},
	} {
		if code, body := pa.do(http.MethodPost, base, map[string]any{"daten": bad, "einheit_id": einheit}); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	if code, _ := pa.do(http.MethodPost, base, map[string]any{"daten": ok, "einheit_id": ad.GUIDString(guidFor("OU=Fremd,DC=x"))}); code != http.StatusBadRequest {
		t.Errorf("unbekannte Einheit: %d", code)
	}
	code, body = pa.do(http.MethodPost, base, map[string]any{"daten": ok, "einheit_id": einheit, "quelle_vermerk": "soll ignoriert werden"})
	if code != http.StatusCreated || !strings.Contains(body, `"status":"zugeordnet"`) {
		t.Fatalf("erfassen: %d %s", code, body)
	}
	var neu struct {
		ID     string `json:"id"`
		Antrag string `json:"antrag_id"`
	}
	json.Unmarshal([]byte(body), &neu)
	if code, body := pa.get(base + "/" + neu.ID); code != http.StatusOK || strings.Contains(body, "Bonn") || strings.Contains(body, "antrag_id") ||
		strings.Contains(body, "soll ignoriert") || !strings.Contains(body, `"vorgang":"bei_leitung"`) {
		t.Fatalf("HR liest: %d %s", code, body)
	}
	if code, body := verw.get(base + "/" + neu.ID); code != http.StatusOK || !strings.Contains(body, "Bonn") || !strings.Contains(body, neu.Antrag) ||
		!strings.Contains(body, "Person P") {
		t.Fatalf("IT liest: %d %s", code, body)
	}
	if code, _ := fremd.get(base + "/" + neu.ID); code != http.StatusNotFound {
		t.Fatalf("fremd liest: %d", code)
	}
	if code, _ := f.login("G").get("/api/v1/mitteilungen/" + f.tenants["Werkstatt"] + "/" + neu.ID); code != http.StatusNotFound {
		t.Fatalf("über anderen Mandanten: %d", code)
	}

	// Ohne Einheit: zu klären; IT erfasst im Auftrag mit Vermerk und ordnet zu.
	code, body = verw.do(http.MethodPost, base, map[string]any{"daten": map[string]any{"vorname": "Ole", "nachname": "Ohne", "beginn": tag(15),
		"einheit_text": "Vertrieb"}, "quelle_vermerk": "E-Mail vom 03.12."})
	if code != http.StatusCreated || !strings.Contains(body, `"status":"zu_klaeren"`) {
		t.Fatalf("ohne Einheit: %d %s", code, body)
	}
	var ohne struct{ ID string }
	json.Unmarshal([]byte(body), &ohne)
	if code, _ := pa.do(http.MethodPost, base+"/"+ohne.ID+"/zuordnen", map[string]any{"einheit_id": einheit}); code != http.StatusNotFound {
		t.Fatalf("HR ordnet zu: %d", code)
	}
	if code, body := verw.do(http.MethodPost, base+"/"+ohne.ID+"/zuordnen", map[string]any{"einheit_id": einheit}); code != http.StatusOK || !strings.Contains(body, "zugeordnet") {
		t.Fatalf("zuordnen: %d %s", code, body)
	}
	if code, body := verw.get(base + "?status=zugeordnet"); code != http.StatusOK || !strings.Contains(body, "E-Mail vom 03.12.") {
		t.Fatalf("Liste: %d %s", code, body)
	}

	// Dublette: beide nebeneinander.
	code, body = pa.do(http.MethodPost, base, map[string]any{"daten": map[string]any{"vorname": "lena", "nachname": "lustig-groß", "beginn": tag(25)}, "einheit_id": einheit})
	var dub struct{ ID string }
	json.Unmarshal([]byte(body), &dub)
	if code != http.StatusCreated || !strings.Contains(body, "zu_klaeren") {
		t.Fatalf("Dublette: %d %s", code, body)
	}
	if code, body := verw.get(base + "/" + dub.ID); code != http.StatusOK || !strings.Contains(body, `"dublette"`) || !strings.Contains(body, `"klaerung":"dublette"`) {
		t.Fatalf("Dublette ansehen: %d %s", code, body)
	}
	if code, _ := verw.do(http.MethodPost, base+"/"+dub.ID+"/verwerfen", map[string]any{"grund": ""}); code != http.StatusBadRequest {
		t.Fatalf("verwerfen ohne Grund: %d", code)
	}
	if code, _ := verw.do(http.MethodPost, base+"/"+dub.ID+"/verwerfen", map[string]any{"grund": "dieselbe Person"}); code != http.StatusOK {
		t.Fatalf("verwerfen: %d", code)
	}

	// Berichtigen und stornieren.
	upd := map[string]any{"vorname": "Lena", "nachname": "Lustig", "beginn": tag(20)}
	if code, body := pa.do(http.MethodPut, base+"/"+neu.ID, map[string]any{"daten": upd}); code != http.StatusOK {
		t.Fatalf("berichtigen: %d %s", code, body)
	}
	if code, _ := verw.do(http.MethodPut, base+"/"+neu.ID, map[string]any{"daten": upd}); code != http.StatusBadRequest {
		t.Fatalf("IT berichtigt ohne Grund: %d", code)
	}
	if code, _ := pa.do(http.MethodPut, base+"/"+neu.ID, map[string]any{"daten": map[string]any{"vorname": "L", "nachname": "x://y", "beginn": tag(20)}}); code != http.StatusBadRequest {
		t.Fatalf("berichtigen mit Link: %d", code)
	}
	if code, _ := pa.do(http.MethodPost, base+"/"+ohne.ID+"/stornieren", map[string]any{"grund": "Bewerber hat abgesagt"}); code != http.StatusOK {
		t.Fatalf("stornieren: %d", code)
	}
	if code, _ := pa.do(http.MethodPost, base+"/"+ohne.ID+"/stornieren", map[string]any{"grund": "nochmal"}); code != http.StatusNotFound {
		t.Fatalf("zweimal stornieren: %d", code)
	}

	// Einstellungen: Verwalter liest, nur Admin schreibt.
	es := map[string]any{"pruefung_durch_it": true, "eintritt_ohne_mitteilung": true, "frist_tage": 4, "vorlauf_tage": 7, "erinnerung_tage": 2,
		"eskalation": true, "frist_mitteilung_tage": 90, "frist_verworfen_tage": 30, "frist_antrag_monate": 12}
	if code, _ := verw.do(http.MethodPut, base+"/einstellungen", es); code != http.StatusForbidden && code != http.StatusNotFound {
		t.Fatalf("Verwalter schreibt Einstellungen: %d", code)
	}
	if code, _ := pa.get(base + "/einstellungen"); code != http.StatusNotFound {
		t.Fatalf("HR liest Einstellungen: %d", code)
	}
	if code, body := admin.do(http.MethodPut, base+"/einstellungen", es); code != http.StatusOK {
		t.Fatalf("Admin schreibt: %d %s", code, body)
	}
	if code, body := verw.get(base + "/einstellungen"); code != http.StatusOK || !strings.Contains(body, `"frist_tage":4`) || !strings.Contains(body, `"eigene":true`) {
		t.Fatalf("Einstellungen: %d %s", code, body)
	}
	f.expectAudit(t, "mitteilung.einstellungen", "", `"frist_tage": 4`)
	bad := map[string]any{}
	for k, v := range es {
		bad[k] = v
	}
	bad["frist_tage"] = 99
	if code, _ := admin.do(http.MethodPut, base+"/einstellungen", bad); code != http.StatusBadRequest {
		t.Fatalf("Grenze: %d", code)
	}
	// Mit „Prüfung durch IT“ landet eine Mitteilung von HR zuerst bei der IT.
	code, body = pa.do(http.MethodPost, base, map[string]any{"daten": map[string]any{"vorname": "Pia", "nachname": "Prüfung", "beginn": tag(30)}, "einheit_id": einheit})
	if code != http.StatusCreated || !strings.Contains(body, "zu_klaeren") {
		t.Fatalf("Prüfung durch IT: %d %s", code, body)
	}
}
