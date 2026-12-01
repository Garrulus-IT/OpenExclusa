// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRenderLogin(t *testing.T) {
	for _, c := range []struct {
		muster, vor, nach string
		nr                int64
		want              string
	}{
		{"{vorname}.{nachname}", "Ännchen", "Müller-Lüdenscheidt", -1, "aennchen.mueller-lue"},
		{"{v}{nachname}{nr}", "Zoë", "Ørsted", 7, "zorsted007"},
		{"{nachname}{v}", "José", "García", -1, "garciaj"},
		{"x{nr}", "", "", 42, "x042"},
		{"{vorname}.{nachname}", "<script>", "a;b", -1, "script.ab"},
	} {
		if got := renderLogin(c.muster, c.vor, c.nach, c.nr, 3); got != c.want {
			t.Errorf("%s %s %s: %q, erwartet %q", c.muster, c.vor, c.nach, got, c.want)
		}
	}
}

// Gegen das Test-AD: Namensregel, Wechsel mit Gruppenabgleich, Austritt in
// der Zukunft (Hintergrundlauf), geplanten Wechsel abbrechen.
func TestLebenszyklusAD(t *testing.T) {
	env := os.Getenv("OPENEXCLUSA_TEST_AD")
	if env == "" {
		t.Skip("OPENEXCLUSA_TEST_AD nicht gesetzt")
	}
	f := shared(t)
	ctx := context.Background()
	base, ous, groups := setupTestAD(t, f, env)
	tenant := f.tenants["IT"]
	admin, verw, leser := f.login("A"), f.login("V"), f.login("L")
	t.Cleanup(func() {
		f.exec(ctx, `DELETE FROM openexclusa.ad_vorlagen WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_vorgaenge WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_namensregel WHERE tenant_id = $1`, tenant)
	})

	// Namensregel mit Nummernkreis.
	if code, _ := verw.do(http.MethodPut, base+"/namensregel", map[string]any{"muster": "{v}{nachname}{nr}", "stellen": 2, "naechste_nummer": 5}); code != http.StatusNotFound {
		t.Fatalf("Verwalter ändert Namensregel: %d", code)
	}
	if code, _ := admin.do(http.MethodPut, base+"/namensregel", map[string]any{"muster": "{v}{nachname}{nr}*", "stellen": 2}); code != http.StatusBadRequest {
		t.Fatalf("ungültiges Muster: %d", code)
	}
	if code, b := admin.do(http.MethodPut, base+"/namensregel", map[string]any{"muster": "{v}{nachname}{nr}", "stellen": 2, "naechste_nummer": 5}); code != http.StatusNoContent {
		t.Fatalf("Namensregel: %d %s", code, b)
	}
	f.expectAudit(t, "ad.namensregel.geaendert", "{v}{nachname}{nr}", "")
	code, body := verw.do(http.MethodPost, base+"/anmeldename", map[string]any{"vorname": "Ännchen", "nachname": "Wechsel"})
	var vs struct {
		Anmeldename string
		Nummer      int64
	}
	json.Unmarshal([]byte(body), &vs)
	if code != http.StatusOK || vs.Anmeldename != "awechsel05" || vs.Nummer != 5 {
		t.Fatalf("Vorschlag: %d %s", code, body)
	}

	// Vorlagen: Test gibt Projekte, Zweite gibt Archiv.
	for _, v := range []map[string]any{
		{"ou_id": ous["OU=Test,"], "gruppen": []string{groups["Laufwerk Projekte"]}, "wechseln": true, "aktiv": true},
		{"ou_id": ous["OU=Zweite,"], "gruppen": []string{groups["Laufwerk Archiv"]}, "wechseln": true, "aktiv": true},
	} {
		if code, b := admin.do(http.MethodPut, base+"/vorlagen", v); code != http.StatusOK {
			t.Fatalf("Vorlage: %d %s", code, b)
		}
	}
	code, body = verw.do(http.MethodPost, base+"/konten", map[string]any{"ou_id": ous["OU=Test,"], "vorname": "Ännchen", "nachname": "Wechsel",
		"anmeldename": vs.Anmeldename, "upn_suffix": "bs.test", "aktiv": true, "wechseln": true, "gruppen": []string{groups["Laufwerk Projekte"]},
		"nummer": vs.Nummer})
	if code != http.StatusCreated {
		t.Fatalf("Anlegen: %d %s", code, body)
	}
	var neu struct{ Konto struct{ ID, DN string } }
	json.Unmarshal([]byte(body), &neu)
	id := neu.Konto.ID
	p := strings.Split(env, "|")
	t.Cleanup(func() {
		_, b := admin.get(base + "/konten/" + id)
		var k struct{ Konto struct{ DN string } }
		json.Unmarshal([]byte(b), &k)
		deleteTestAccount(t, p, k.Konto.DN)
	})
	var next int64
	f.owner.QueryRow(ctx, `SELECT naechste_nummer FROM openexclusa.ad_namensregel WHERE tenant_id = $1`, tenant).Scan(&next)
	if next != 6 {
		t.Fatalf("Nummernkreis nicht weitergezählt: %d", next)
	}

	// Wechsel: nicht in eine Lese-OU, nicht als Leser.
	if code, _ := leser.do(http.MethodPost, base+"/konten/"+id+"/wechsel", map[string]any{"ou_id": ous["OU=Zweite,"]}); code != http.StatusForbidden {
		t.Fatalf("Leser wechselt: %d", code)
	}
	if code, _ := verw.do(http.MethodPost, base+"/konten/"+id+"/wechsel", map[string]any{"ou_id": ous["OU=Mitarbeitende,"]}); code != http.StatusForbidden {
		t.Fatalf("Wechsel in Lese-OU: %d", code)
	}
	code, body = verw.do(http.MethodPost, base+"/konten/"+id+"/wechsel", map[string]any{"ou_id": ous["OU=Zweite,"], "gruppen_abgleichen": true, "grund": "Umzug"})
	if code != http.StatusOK || !strings.Contains(body, "OU=Zweite") || !strings.Contains(body, "Laufwerk Archiv") || strings.Contains(body, "Laufwerk Projekte") {
		t.Fatalf("Wechsel: %d %s", code, body)
	}
	f.expectAudit(t, "ad.konto.wechsel", "awechsel05", "Umzug")

	// Austritt in zehn Tagen: sofort nur Ablaufdatum, am Tag der Rest.
	later := time.Now().In(berlin()).AddDate(0, 0, 10).Format(dayFormat)
	code, body = verw.do(http.MethodPost, base+"/konten/"+id+"/austritt", map[string]any{"datum": later, "gruppen_entfernen": true, "grund": "Vertragsende"})
	if code != http.StatusOK || !strings.Contains(body, `"geplant":"`) || !strings.Contains(body, `"deaktiviert":false`) || !strings.Contains(body, "Laufwerk Archiv") {
		t.Fatalf("Austritt geplant: %d %s", code, body)
	}
	_, before := verw.get(base + "/konten/" + id)
	other := time.Now().In(berlin()).AddDate(0, 0, 20).Format(dayFormat)
	if code, _ := verw.do(http.MethodPost, base+"/konten/"+id+"/austritt", map[string]any{"datum": other}); code != http.StatusConflict {
		t.Fatalf("zweiter geplanter Austritt: %d", code)
	}
	// Abgelehnt, bevor sich im Verzeichnis etwas ändert.
	if _, after := verw.get(base + "/konten/" + id); laeuftAb(after) != laeuftAb(before) || laeuftAb(after) == "" {
		t.Fatalf("Ablaufdatum trotz Konflikt geändert: %s → %s", laeuftAb(before), laeuftAb(after))
	}
	if code, body := leser.get(base + "/vorgaenge?konto=" + id); code != http.StatusOK || !strings.Contains(body, `"status":"geplant"`) || !strings.Contains(body, later) {
		t.Fatalf("Vorgänge: %d %s", code, body)
	}
	if code, _ := f.login("G").get("/api/v1/ad/" + tenant + "/vorgaenge"); code != http.StatusNotFound {
		t.Fatalf("fremder Mandant sieht Vorgänge: %d", code)
	}
	// Noch nicht fällig: nichts passiert.
	if err := f.srv.RunOperations(ctx); err != nil {
		t.Fatal(err)
	}
	if _, body := verw.get(base + "/konten/" + id); !strings.Contains(body, `"deaktiviert":false`) {
		t.Fatalf("vor dem Tag ausgeführt: %s", body)
	}
	// Tag erreicht (Datum vorgezogen): Hintergrundlauf führt aus.
	f.exec(ctx, `UPDATE openexclusa.ad_vorgaenge SET faellig_am = current_date - 1 WHERE tenant_id = $1 AND art = 'austritt'`, tenant)
	if err := f.srv.RunOperations(ctx); err != nil {
		t.Fatal(err)
	}
	code, body = verw.get(base + "/konten/" + id)
	if !strings.Contains(body, `"deaktiviert":true`) || strings.Contains(body, "Laufwerk Archiv") {
		t.Fatalf("nach dem Lauf: %d %s", code, body)
	}
	if _, body := verw.get(base + "/vorgaenge?konto=" + id); !strings.Contains(body, `"status":"erledigt"`) {
		t.Fatalf("Vorgang nicht erledigt: %s", body)
	}
	f.expectAudit(t, "ad.konto.austritt", `"automatisch": true`, "")
	var actor *string
	f.owner.QueryRow(ctx, `SELECT actor_user_id::text FROM openexclusa.audit_log WHERE action = 'ad.konto.austritt' AND details->>'automatisch' = 'true'
		ORDER BY id DESC LIMIT 1`).Scan(&actor)
	if actor == nil || *actor != f.users["V"] {
		t.Fatalf("automatischer Austritt ohne die planende Person: %v", actor)
	}

	// Geplanter Wechsel, abgebrochen.
	code, body = verw.do(http.MethodPost, base+"/konten/"+id+"/wechsel", map[string]any{"ou_id": ous["OU=Test,"], "datum": later})
	var plan struct{ Geplant string }
	json.Unmarshal([]byte(body), &plan)
	if code != http.StatusAccepted || plan.Geplant == "" {
		t.Fatalf("Wechsel planen: %d %s", code, body)
	}
	if code, _ := leser.do(http.MethodDelete, base+"/vorgaenge/"+plan.Geplant, nil); code != http.StatusForbidden {
		t.Fatalf("Leser bricht ab: %d", code)
	}
	if code, b := verw.do(http.MethodDelete, base+"/vorgaenge/"+plan.Geplant, nil); code != http.StatusNoContent {
		t.Fatalf("abbrechen: %d %s", code, b)
	}
	f.expectAudit(t, "ad.vorgang.abgebrochen", plan.Geplant, "wechsel")

	// Die planende Person verliert die Rolle: Der Vorgang läuft nicht, er
	// endet als Fehler mit Begründung.
	f.srv.writes = newWriteGate()
	code, body = verw.do(http.MethodPost, base+"/konten/"+id+"/wechsel", map[string]any{"ou_id": ous["OU=Test,"], "datum": later})
	json.Unmarshal([]byte(body), &plan)
	if code != http.StatusAccepted {
		t.Fatalf("Wechsel planen: %d %s", code, body)
	}
	f.exec(ctx, `UPDATE openexclusa.role_assignments SET role = 'leser' WHERE user_id = $1 AND tenant_id = $2`, f.users["V"], tenant)
	t.Cleanup(func() {
		f.exec(ctx, `UPDATE openexclusa.role_assignments SET role = 'verwalter' WHERE user_id = $1 AND tenant_id = $2`, f.users["V"], tenant)
	})
	f.exec(ctx, `UPDATE openexclusa.ad_vorgaenge SET faellig_am = current_date - 1 WHERE id = $1`, plan.Geplant)
	if err := f.srv.RunOperations(ctx); err != nil {
		t.Fatal(err)
	}
	var st, res string
	f.owner.QueryRow(ctx, `SELECT status, ergebnis::text FROM openexclusa.ad_vorgaenge WHERE id = $1`, plan.Geplant).Scan(&st, &res)
	if st != "fehler" || !strings.Contains(res, "nicht mehr Admin oder Verwalter") {
		t.Fatalf("Vorgang trotz entzogener Rolle: %s %s", st, res)
	}
	if _, b := admin.get(base + "/konten/" + id); strings.Contains(b, "OU=Test,") {
		t.Fatalf("trotzdem verschoben: %s", b)
	}
	f.exec(ctx, `UPDATE openexclusa.role_assignments SET role = 'verwalter' WHERE user_id = $1 AND tenant_id = $2`, f.users["V"], tenant)

	// Abgeschaltete Anbindung: Vorgänge laufen nicht.
	code, body = verw.do(http.MethodPost, base+"/konten/"+id+"/wechsel", map[string]any{"ou_id": ous["OU=Test,"], "datum": later})
	json.Unmarshal([]byte(body), &plan)
	if code != http.StatusAccepted {
		t.Fatalf("Wechsel planen: %d %s", code, body)
	}
	f.exec(ctx, `UPDATE openexclusa.directories SET enabled = false WHERE tenant_id = $1`, tenant)
	t.Cleanup(func() { f.exec(ctx, `UPDATE openexclusa.directories SET enabled = true WHERE tenant_id = $1`, tenant) })
	f.exec(ctx, `UPDATE openexclusa.ad_vorgaenge SET faellig_am = current_date - 1 WHERE id = $1`, plan.Geplant)
	if err := f.srv.RunOperations(ctx); err != nil {
		t.Fatal(err)
	}
	f.owner.QueryRow(ctx, `SELECT status FROM openexclusa.ad_vorgaenge WHERE id = $1`, plan.Geplant).Scan(&st)
	f.exec(ctx, `UPDATE openexclusa.directories SET enabled = true WHERE tenant_id = $1`, tenant)
	if st != "fehler" {
		t.Fatalf("Vorgang trotz abgeschalteter Anbindung: %s", st)
	}
}

func laeuftAb(body string) string {
	var k struct {
		Konto struct {
			LaeuftAb string `json:"laeuft_ab"`
		}
	}
	json.Unmarshal([]byte(body), &k)
	return k.Konto.LaeuftAb
}
