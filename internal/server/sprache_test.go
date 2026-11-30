// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Meldungen des Servers kommen in der Sprache der Oberfläche (X-Sprache),
// ohne Kopf nach Accept-Language, sonst deutsch; auch hinter dem Basis-Pfad.
func TestFehlerInSpracheDerOberflaeche(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "Nicht gefunden.")
	})
	s := &Server{base: "/inventar"}
	for _, h := range []http.Handler{withLanguage(inner), withLanguage(s.stripBase(inner))} {
		cases := []struct {
			kopf map[string]string
			want string
		}{
			{map[string]string{"X-Sprache": "en"}, "Not found."},
			{map[string]string{"X-Sprache": "de", "Accept-Language": "en"}, "Nicht gefunden."},
			{map[string]string{"Accept-Language": "en-GB,en;q=0.9"}, "Not found."},
			{map[string]string{"X-Sprache": "fr"}, "Nicht gefunden."},
			{nil, "Nicht gefunden."},
		}
		for _, c := range cases {
			req := httptest.NewRequest("GET", "/inventar/api/v1/x", nil)
			for k, v := range c.kopf {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			var body map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("keine JSON-Antwort: %q", rec.Body.String())
			}
			if body["fehler"] != c.want {
				t.Errorf("%v: fehler = %q, erwartet %q", c.kopf, body["fehler"], c.want)
			}
		}
	}
	// Ohne Middleware (z. B. in Tests einzelner Handler) bleibt es deutsch.
	rec := httptest.NewRecorder()
	writeError(rec, http.StatusBadRequest, "Ungültige ID.")
	if want := `{"fehler":"Ungültige ID."}`; rec.Body.String() != want+"\n" {
		t.Errorf("ohne Sprache: %q", rec.Body.String())
	}
}
