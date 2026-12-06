// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestAntraege(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	tenant := f.tenants["IT"]
	if err := f.exec(ctx, `INSERT INTO openexclusa.role_assignments (user_id, tenant_id, role) VALUES ($1, $2, 'antrag')`, f.users["B"], tenant); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.exec(ctx, `DELETE FROM openexclusa.role_assignments WHERE user_id = $1 AND role = 'antrag'`, f.users["B"])
	})
	chef, verw, leser, fremd := f.login("B"), f.login("V"), f.login("L"), f.login("G")
	base := "/api/v1/antraege/" + tenant

	// Wer nur Anträge stellt, sieht den Mandanten, aber nichts aus dem AD.
	if code, body := chef.get("/api/v1/ich"); code != http.StatusOK || !strings.Contains(body, `"rolle":"antrag"`) {
		t.Fatalf("ich: %d %s", code, body)
	}
	if code, _ := chef.get("/api/v1/ad/" + tenant); code != http.StatusNotFound {
		t.Fatalf("Antragsteller sieht AD: %d", code)
	}

	code, body := chef.do(http.MethodPost, base, map[string]any{"art": "eintritt", "daten": map[string]any{"vorname": "Nina", "nachname": "Neu",
		"beginn": "2027-01-04", "abteilung": "Bau", "bemerkung": "Laufwerk Projekte\nbitte"}})
	if code != http.StatusCreated {
		t.Fatalf("Antrag: %d %s", code, body)
	}
	var neu struct{ ID string }
	json.Unmarshal([]byte(body), &neu)
	f.expectAudit(t, "antrag.gestellt", neu.ID, "eintritt")

	for _, bad := range []map[string]any{
		{"art": "eintritt", "daten": map[string]any{"vorname": "A", "nachname": "B"}},
		{"art": "eintritt", "daten": map[string]any{"vorname": "A", "nachname": "B", "beginn": "04.01.2027"}},
		{"art": "eintritt", "daten": map[string]any{"vorname": "A", "nachname": "B", "beginn": "2027-01-04", "kennwort": "x"}},
		{"art": "loeschen", "daten": map[string]any{}},
		{"art": "austritt", "daten": map[string]any{"name": "A", "letzter_tag": "2027-01-04", "gruppen_entfernen": "ja"}},
	} {
		if code, body := chef.do(http.MethodPost, base, bad); code != http.StatusBadRequest {
			t.Errorf("ungültiger Antrag %v: %d %s", bad, code, body)
		}
	}
	if code, _ := fremd.do(http.MethodPost, base, map[string]any{"art": "aenderung", "daten": map[string]any{"name": "X", "text": "y"}}); code != http.StatusForbidden && code != http.StatusNotFound {
		t.Fatalf("fremder Mandant stellt Antrag: %d", code)
	}

	if code, body := leser.get(base); code != http.StatusOK || strings.Contains(body, "Nina") {
		t.Fatalf("Leser sieht Antrag: %d %s", code, body)
	}
	if code, body := fremd.get(base); code != http.StatusOK || strings.Contains(body, "Nina") {
		t.Fatalf("fremder Mandant sieht Antrag: %d %s", code, body)
	}
	if code, body := verw.get(base + "?status=offen"); code != http.StatusOK || !strings.Contains(body, "Nina") || !strings.Contains(body, `"von":"Person B"`) {
		t.Fatalf("Verwalter: %d %s", code, body)
	}
	if code, _ := chef.do(http.MethodPost, base+"/"+neu.ID+"/entscheiden", map[string]any{"status": "erledigt"}); code != http.StatusForbidden {
		t.Fatalf("Antragsteller entscheidet: %d", code)
	}
	// Ein Eintritt wird erst angenommen, dann erledigt (0.10.0).
	if code, _ := verw.do(http.MethodPost, base+"/"+neu.ID+"/entscheiden", map[string]any{"status": "erledigt", "antwort": "angelegt",
		"konto_id": "01234567-89ab-cdef-0123-456789abcdef"}); code != http.StatusBadRequest {
		t.Fatalf("Eintritt erledigt ohne Annahme: %d", code)
	}
	if err := f.asUser(ctx, "V", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_antrag_annehmen($1, '[]', '')`, neu.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if code, body := verw.do(http.MethodPost, base+"/"+neu.ID+"/entscheiden", map[string]any{"status": "erledigt", "antwort": "angelegt",
		"konto_id": "01234567-89ab-cdef-0123-456789abcdef"}); code != http.StatusOK {
		t.Fatalf("Entscheiden: %d %s", code, body)
	}
	f.expectAudit(t, "antrag.erledigt", neu.ID, "angelegt")
	if code, _ := chef.do(http.MethodPost, base+"/"+neu.ID+"/zurueckziehen", map[string]any{}); code != http.StatusNotFound {
		t.Fatalf("Zurückziehen nach Erledigt: %d", code)
	}
	if code, body := chef.get(base + "/" + neu.ID); code != http.StatusOK || !strings.Contains(body, `"status":"erledigt"`) || !strings.Contains(body, `"bearbeiter":"Person V"`) {
		t.Fatalf("eigener Antrag: %d %s", code, body)
	}

	code, body = chef.do(http.MethodPost, base, map[string]any{"art": "austritt", "daten": map[string]any{"name": "Olaf Alt", "letzter_tag": "2027-03-31", "gruppen_entfernen": true}})
	if code != http.StatusCreated {
		t.Fatalf("Austritt: %d %s", code, body)
	}
	json.Unmarshal([]byte(body), &neu)
	if code, _ := verw.do(http.MethodPost, base+"/"+neu.ID+"/zurueckziehen", map[string]any{}); code != http.StatusNotFound {
		t.Fatalf("Fremder zieht zurück: %d", code)
	}
	if code, body := chef.do(http.MethodPost, base+"/"+neu.ID+"/zurueckziehen", map[string]any{}); code != http.StatusOK {
		t.Fatalf("Zurückziehen: %d %s", code, body)
	}
	if code, body := chef.get(base + "/ziele"); code != http.StatusOK {
		t.Fatalf("Ziele: %d %s", code, body)
	}
}
