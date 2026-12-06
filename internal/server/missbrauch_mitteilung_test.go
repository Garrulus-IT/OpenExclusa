// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"encoding/json"
	"net/http"
	"sync"
	"testing"

	"github.com/garrulus-it/openexclusa/internal/ad"
)

// Missbrauchsfälle der Eintrittsmeldung, die nicht schon in den Tests
// des Ablaufs stehen (Nummern wie im Etappen-Prompt).
func TestMissbrauchMitteilung(t *testing.T) {
	f := shared(t)
	f.aufraeumenMitteilungen(t, "IT")
	f.person(t, "P", "IT", "personal")
	f.person(t, "C15", "IT", "antrag")
	f.leitung(t, "IT", dnVertrieb, "C15", "2020-01-01", "")
	pa, verw, chef, fremd := f.login("P"), f.login("V"), f.login("C15"), f.login("G")
	it := f.tenants["IT"]
	code, body := pa.do(http.MethodPost, "/api/v1/mitteilungen/"+it, map[string]any{"daten": map[string]any{"vorname": "Max",
		"nachname": "Muster", "beginn": tag(30)}, "einheit_id": ad.GUIDString(guidFor(dnVertrieb))})
	if code != http.StatusCreated {
		t.Fatalf("Mitteilung: %d %s", code, body)
	}
	var m struct {
		ID     string `json:"id"`
		Antrag string `json:"antrag_id"`
	}
	json.Unmarshal([]byte(body), &m)

	// 5: HR liest weder AD noch Antrag, Positionen, Verlauf oder Katalog.
	for _, p := range []string{"/api/v1/ad/" + it, "/api/v1/ad/" + it + "/konten?q=a", "/api/v1/ad/" + it + "/katalog",
		"/api/v1/antraege/" + it + "/" + m.Antrag, "/api/v1/antraege/" + it + "/" + m.Antrag + "/formular",
		"/api/v1/antraege/" + it + "/" + m.Antrag + "/verlauf", "/api/v1/ad/" + it + "/gruppen"} {
		if code, _ := pa.get(p); code != http.StatusNotFound && code != http.StatusForbidden {
			t.Errorf("5: HR liest %s: %d", p, code)
		}
	}
	if code, body := pa.get("/api/v1/antraege/" + it); code == http.StatusOK && len(body) > 0 && json.Valid([]byte(body)) {
		var l struct{ Antraege []any }
		json.Unmarshal([]byte(body), &l)
		if len(l.Antraege) != 0 {
			t.Errorf("5: HR sieht Anträge: %s", body)
		}
	}

	// 7: anderer Mandant, alle neuen Routen.
	gets := []string{"/api/v1/mitteilungen/" + it, "/api/v1/mitteilungen/" + it + "/einheiten", "/api/v1/mitteilungen/" + it + "/einstellungen",
		"/api/v1/mitteilungen/" + it + "/" + m.ID, "/api/v1/antraege/" + it + "/" + m.Antrag + "/formular",
		"/api/v1/antraege/" + it + "/" + m.Antrag + "/verlauf", "/api/v1/ad/" + it + "/katalog"}
	for _, p := range gets {
		if code, _ := fremd.get(p); code != http.StatusNotFound && code != http.StatusForbidden {
			t.Errorf("7: fremder Admin liest %s: %d", p, code)
		}
	}
	posts := map[string]any{
		"/api/v1/mitteilungen/" + it + "/" + m.ID + "/stornieren":                   map[string]any{"grund": "fremd"},
		"/api/v1/mitteilungen/" + it + "/" + m.ID + "/zuordnen":                     map[string]any{},
		"/api/v1/mitteilungen/" + it + "/" + m.ID + "/verwerfen":                    map[string]any{"grund": "fremd"},
		"/api/v1/antraege/" + it + "/" + m.Antrag + "/einreichen":                   map[string]any{},
		"/api/v1/antraege/" + it + "/" + m.Antrag + "/rueckfrage":                   map[string]any{"text": "fremd"},
		"/api/v1/antraege/" + it + "/" + m.Antrag + "/annehmen":                     map[string]any{"positionen": []any{}},
		"/api/v1/antraege/" + it + "/" + m.Antrag + "/notiz":                        map[string]any{"text": "fremd"},
		"/api/v1/antraege/" + it + "/" + m.Antrag + "/abgeben":                      map[string]any{"wohin": "it", "grund": "fremd"},
		"/api/v1/antraege/" + it + "/" + m.Antrag + "/weiterleiten":                 map[string]any{"person_id": f.users["G"], "grund": "fremd"},
		"/api/v1/antraege/" + f.tenants["Werkstatt"] + "/" + m.Antrag + "/formular": nil,
	}
	for p, b := range posts {
		method := http.MethodPost
		if b == nil {
			method = http.MethodGet
		}
		if code, _ := fremd.do(method, p, b); code != http.StatusNotFound && code != http.StatusForbidden && code != http.StatusBadRequest {
			t.Errorf("7: fremder Admin %s: %d", p, code)
		}
	}
	if code, _ := fremd.do(http.MethodPut, "/api/v1/mitteilungen/"+it+"/einstellungen", map[string]any{"frist_tage": 5, "vorlauf_tage": 7,
		"erinnerung_tage": 3, "frist_mitteilung_tage": 90, "frist_verworfen_tage": 30, "frist_antrag_monate": 12}); code != http.StatusForbidden && code != http.StatusNotFound {
		t.Errorf("7: fremder Admin schreibt Einstellungen: %d", code)
	}

	// 10: zweimal gleichzeitig annehmen, genau einer gewinnt.
	if code, body := chef.do(http.MethodPost, "/api/v1/antraege/"+it+"/"+m.Antrag+"/einreichen", map[string]any{}); code != http.StatusOK {
		t.Fatalf("einreichen: %d %s", code, body)
	}
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i], _ = verw.do(http.MethodPost, "/api/v1/antraege/"+it+"/"+m.Antrag+"/annehmen", map[string]any{"positionen": []any{}})
		}(i)
	}
	wg.Wait()
	if (codes[0] == http.StatusOK) == (codes[1] == http.StatusOK) {
		t.Errorf("10: gleichzeitig annehmen: %v", codes)
	}

	// 14: Drosselung beim Erfassen.
	got429 := false
	for i := 0; i < 40 && !got429; i++ {
		code, _ := pa.do(http.MethodPost, "/api/v1/mitteilungen/"+it, map[string]any{"daten": map[string]any{"vorname": "X"}})
		got429 = code == http.StatusTooManyRequests
	}
	if !got429 {
		t.Error("14: keine Drosselung beim Erfassen")
	}
}
