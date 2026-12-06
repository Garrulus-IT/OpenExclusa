// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/ad"
)

// TestEintrittMitAuswahl: Die Leitung kreuzt im Formular „Eintritt melden“
// an, was ihre Einheit vergibt; Fremdes lehnt der Server ab; die IT
// entscheidet je Position. „Rechte wie bei“ sucht nur für Leitung und IT.
func TestEintrittMitAuswahl(t *testing.T) {
	f := shared(t)
	f.aufraeumenMitteilungen(t, "IT")
	f.person(t, "P", "IT", "personal")
	f.person(t, "C151", "IT", "antrag")
	f.person(t, "C20", "IT", "antrag")
	f.leitung(t, "IT", dnAbt, "C151", "2020-01-01", "")
	f.leitung(t, "IT", dnTechnik, "C20", "2020-01-01", "")
	lw := f.katalogEintragAnlegen(t, "IT", "Laufwerk Innendienst", dnAbt)
	fremd := f.katalogEintragAnlegen(t, "IT", "Laufwerk Technik", dnTechnik)
	admin, verw, abt, nachbar, pa := f.login("A"), f.login("V"), f.login("C151"), f.login("C20"), f.login("P")
	tenant := f.tenants["IT"]
	es := map[string]any{"pruefung_durch_it": false, "eintritt_ohne_mitteilung": true, "frist_tage": 5, "vorlauf_tage": 5, "erinnerung_tage": 2,
		"eskalation": true, "frist_mitteilung_tage": 90, "frist_verworfen_tage": 30, "frist_antrag_monate": 12}
	if code, body := admin.do(http.MethodPut, "/api/v1/mitteilungen/"+tenant+"/einstellungen", es); code != http.StatusOK {
		t.Fatalf("Einstellungen: %d %s", code, body)
	}
	base := "/api/v1/antraege/" + tenant
	ctx := context.Background()
	count := func(sql string, args ...any) int {
		var n int
		if err := f.owner.QueryRow(ctx, sql, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	call := func(who, sql string, args ...any) error {
		return f.asUser(ctx, who, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err })
	}

	// Angebot: eigene Einheit ja, fremde nein, keine Gruppen.
	code, body := abt.get(base + "/angebot")
	if code != http.StatusOK || !strings.Contains(body, lw) || strings.Contains(body, fremd) || strings.Contains(body, "CN=") {
		t.Fatalf("Angebot der Leitung: %d %s", code, body)
	}
	if code, body := pa.get(base + "/angebot"); code != http.StatusOK || strings.Contains(body, lw) {
		t.Fatalf("HR sieht Angebot: %d %s", code, body)
	}
	if code, body := verw.get(base + "/angebot"); code != http.StatusOK || !strings.Contains(body, lw) || !strings.Contains(body, fremd) {
		t.Fatalf("IT sieht nicht alles: %d %s", code, body)
	}

	daten := map[string]any{"vorname": "Ole", "nachname": "Ostwind", "beginn": tag(20), "ou_id": ad.GUIDString(guidFor(dnAbt)), "wie_konto": "h.muster", "wie_name": "Helga Muster"}
	// Fremde Position: abgelehnt, und es entsteht kein Antrag.
	vorher := count(`SELECT count(*) FROM openexclusa.ad_antraege WHERE tenant_id = $1`, tenant)
	if code, body := abt.do(http.MethodPost, base, map[string]any{"art": "eintritt", "daten": daten, "positionen": []string{fremd}}); code != http.StatusBadRequest {
		t.Fatalf("fremde Position: %d %s", code, body)
	}
	if code, _ := abt.do(http.MethodPost, base, map[string]any{"art": "austritt", "daten": map[string]any{"name": "X", "letzter_tag": tag(3)}, "positionen": []string{lw}}); code != http.StatusBadRequest {
		t.Fatalf("Positionen beim Austritt: %d", code)
	}
	if n := count(`SELECT count(*) FROM openexclusa.ad_antraege WHERE tenant_id = $1`, tenant); n != vorher {
		t.Fatalf("Antrag trotz Fehler angelegt: %d → %d", vorher, n)
	}
	code, body = abt.do(http.MethodPost, base, map[string]any{"art": "eintritt", "daten": daten, "positionen": []string{lw, lw}})
	if code != http.StatusCreated {
		t.Fatalf("Eintritt mit Auswahl: %d %s", code, body)
	}
	var neu struct {
		ID string `json:"id"`
	}
	json.Unmarshal([]byte(body), &neu)
	if n := count(`SELECT count(*) FROM openexclusa.ad_antrag_positionen WHERE antrag_id = $1`, neu.ID); n != 1 {
		t.Fatalf("Positionen: %d", n)
	}
	// Ein zweites Mal Positionen anhängen geht nicht, auch nicht über SQL.
	if err := call("C151", `SELECT openexclusa.ad_antrag_auswahl($1, $2)`, neu.ID, `["`+lw+`"]`); err == nil {
		t.Fatal("zweite Auswahl angenommen")
	}
	if err := call("C20", `SELECT openexclusa.ad_antrag_auswahl($1, '[]')`, neu.ID); err == nil {
		t.Fatal("fremde Leitung ändert Auswahl")
	}

	// IT öffnet den Vorgang und muss über die Position entscheiden.
	code, body = verw.get(base)
	if code != http.StatusOK || !strings.Contains(body, `"positionen":1`) {
		t.Fatalf("Liste: %d %s", code, body)
	}
	code, body = verw.get(base + "/" + neu.ID + "/formular")
	if code != http.StatusOK || !strings.Contains(body, "Laufwerk Innendienst") {
		t.Fatalf("Formular der IT: %d %s", code, body)
	}
	var form struct {
		Positionen []struct {
			ID string `json:"id"`
		} `json:"positionen"`
	}
	json.Unmarshal([]byte(body), &form)
	if code, _ := verw.do(http.MethodPost, base+"/"+neu.ID+"/annehmen", map[string]any{"positionen": []any{}}); code != http.StatusBadRequest {
		t.Fatalf("Annahme ohne Entscheidung: %d", code)
	}
	if code, body := verw.do(http.MethodPost, base+"/"+neu.ID+"/annehmen", map[string]any{"positionen": []map[string]any{{"id": form.Positionen[0].ID, "entscheidung": "gestrichen", "notiz": "kommt über die Vorlage"}}}); code != http.StatusOK {
		t.Fatalf("Annahme: %d %s", code, body)
	}
	if code, _ := nachbar.get(base + "/" + neu.ID + "/formular"); code != http.StatusNotFound {
		t.Fatalf("fremde Leitung liest: %d", code)
	}

	// Rechte wie bei: zu kurz leer, HR darf nicht suchen.
	if code, body := abt.get(base + "/kollegen?q=h"); code != http.StatusOK || !strings.Contains(body, `"kollegen":[]`) {
		t.Fatalf("kurze Suche: %d %s", code, body)
	}
	if code, _ := pa.get(base + "/kollegen?q=hel"); code != http.StatusForbidden {
		t.Fatalf("HR sucht Kollegen: %d", code)
	}
	if code, _ := abt.get(base + "/kollegen?q=" + strings.Repeat("x", 80)); code != http.StatusBadRequest {
		t.Fatalf("langer Suchtext: %d", code)
	}
}
