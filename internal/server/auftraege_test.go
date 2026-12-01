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

// Gegen das Test-AD: Dienstleister-Aufträge bei Eintritt und von Hand,
// Abhaken, Funktionspostfächer.
func TestAuftraegeAD(t *testing.T) {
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
		f.exec(ctx, `DELETE FROM openexclusa.ad_auftraege WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_dienstleister WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_postfaecher WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.mail_outbox WHERE kind = 'auftrag'`)
	})
	rz := map[string]any{"name": "Rechenzentrum", "mail": "rz@dienst.example", "bei_eintritt": "Postfach anlegen und Lizenz zuweisen",
		"bei_austritt": "Postfach sperren", "aktiv": true}
	if code, _ := verw.do(http.MethodPost, base+"/dienstleister", rz); code != http.StatusNotFound {
		t.Fatalf("Verwalter legt Dienstleister an: %d", code)
	}
	if code, _ := admin.do(http.MethodPost, base+"/dienstleister", map[string]any{"name": "X", "mail": "kaputt"}); code != http.StatusBadRequest {
		t.Fatalf("ungültige Adresse: %d", code)
	}
	code, body := admin.do(http.MethodPost, base+"/dienstleister", rz)
	var p struct{ ID string }
	json.Unmarshal([]byte(body), &p)
	if code != http.StatusCreated {
		t.Fatalf("Dienstleister: %d %s", code, body)
	}
	f.expectAudit(t, "ad.dienstleister.angelegt", "Rechenzentrum", "")

	code, body = verw.do(http.MethodPost, base+"/konten", map[string]any{"ou_id": ous["OU=Test,"], "vorname": "Auf", "nachname": "Trag",
		"anmeldename": "auf.trag", "upn_suffix": "bs.test", "aktiv": true})
	var neu struct{ Konto struct{ ID, DN string } }
	json.Unmarshal([]byte(body), &neu)
	if code != http.StatusCreated {
		t.Fatalf("Anlegen: %d %s", code, body)
	}
	t.Cleanup(func() { deleteTestAccount(t, strings.Split(env, "|"), neu.Konto.DN) })
	code, body = leser.get(base + "/auftraege")
	if code != http.StatusOK || !strings.Contains(body, "Postfach anlegen") || !strings.Contains(body, `"anlass":"eintritt"`) || !strings.Contains(body, "auf.trag") {
		t.Fatalf("Aufträge: %d %s", code, body)
	}
	var subj, mbody string
	f.owner.QueryRow(ctx, `SELECT subject, body FROM openexclusa.mail_outbox WHERE kind = 'auftrag' AND recipient = 'rz@dienst.example'`).Scan(&subj, &mbody)
	if !strings.Contains(subj, "Eintritt") || !strings.Contains(mbody, "Postfach anlegen und Lizenz zuweisen") || !strings.Contains(mbody, "auf.trag") ||
		strings.Contains(mbody, "Kennwort:") {
		t.Fatalf("Auftragsmail: %q %q", subj, mbody)
	}
	var l struct{ Auftraege []struct{ ID string } }
	json.Unmarshal([]byte(body), &l)
	if code, _ := leser.do(http.MethodPost, base+"/auftraege/"+l.Auftraege[0].ID+"/erledigt", map[string]any{}); code != http.StatusForbidden {
		t.Fatalf("Leser hakt ab: %d", code)
	}
	if code, b := verw.do(http.MethodPost, base+"/auftraege/"+l.Auftraege[0].ID+"/erledigt", map[string]any{"notiz": "Ticket 12"}); code != http.StatusNoContent {
		t.Fatalf("abhaken: %d %s", code, b)
	}
	f.expectAudit(t, "ad.auftrag.erledigt", "Rechenzentrum", "Ticket 12")
	if code, _ := f.login("G").get("/api/v1/ad/" + f.tenants["Werkstatt"] + "/auftraege"); code != http.StatusOK {
		t.Fatalf("Werkstatt: %d", code)
	}
	if _, b := f.login("G").get("/api/v1/ad/" + tenant + "/auftraege"); strings.Contains(b, "Rechenzentrum") {
		t.Fatal("fremder Mandant sieht Aufträge")
	}

	// Von Hand: Funktionspostfach beim Dienstleister bestellen.
	if code, b := verw.do(http.MethodPost, base+"/auftraege", map[string]any{"dienstleister_id": p.ID, "text": "Funktionspostfach bau@ anlegen"}); code != http.StatusCreated {
		t.Fatalf("Auftrag von Hand: %d %s", code, b)
	}
	// Funktionspostfach mit Zugriffsgruppe.
	if code, _ := verw.do(http.MethodPost, base+"/postfaecher", map[string]any{"name": "Bau", "adresse": "bau@bs.test", "gruppe_id": groups["Abteilung Bau"]}); code != http.StatusForbidden {
		t.Fatalf("Verwalter legt Postfach an: %d", code)
	}
	if code, b := admin.do(http.MethodPost, base+"/postfaecher", map[string]any{"name": "Bau", "adresse": "bau@bs.test", "gruppe_id": groups["Abteilung Bau"]}); code != http.StatusCreated {
		t.Fatalf("Postfach: %d %s", code, b)
	}
	if code, b := leser.get(base + "/postfaecher"); code != http.StatusOK || !strings.Contains(b, "bau@bs.test") || !strings.Contains(b, "Abteilung Bau") {
		t.Fatalf("Postfächer: %d %s", code, b)
	}

	// Geplanter Austritt geht sofort als Auftrag hinaus; wird der Vorgang
	// abgebrochen, ist der Auftrag storniert und der Dienstleister erfährt es.
	f.srv.writes = newWriteGate()
	t.Cleanup(func() { f.exec(ctx, `DELETE FROM openexclusa.ad_vorgaenge WHERE tenant_id = $1`, tenant) })
	later := time.Now().In(berlin()).AddDate(0, 0, 10).Format(dayFormat)
	code, body = verw.do(http.MethodPost, base+"/konten/"+neu.Konto.ID+"/austritt", map[string]any{"datum": later})
	var plan struct{ Geplant string }
	json.Unmarshal([]byte(body), &plan)
	if code != http.StatusOK || plan.Geplant == "" {
		t.Fatalf("Austritt planen: %d %s", code, body)
	}
	if code, b := verw.do(http.MethodDelete, base+"/vorgaenge/"+plan.Geplant, nil); code != http.StatusNoContent {
		t.Fatalf("abbrechen: %d %s", code, b)
	}
	var offen, storniert int
	f.owner.QueryRow(ctx, `SELECT count(*) FILTER (WHERE anlass = 'austritt' AND status = 'offen'),
		count(*) FILTER (WHERE anlass = 'austritt' AND notiz LIKE 'storniert%') FROM openexclusa.ad_auftraege WHERE tenant_id = $1`, tenant).Scan(&offen, &storniert)
	if offen != 0 || storniert != 1 {
		t.Fatalf("Aufträge nach Abbruch: offen %d, storniert %d", offen, storniert)
	}
	var storno string
	f.owner.QueryRow(ctx, `SELECT body FROM openexclusa.mail_outbox WHERE kind = 'auftrag' AND body LIKE '%Storno%' LIMIT 1`).Scan(&storno)
	if !strings.Contains(storno, "entfällt") || !strings.Contains(storno, "auf.trag") {
		t.Fatalf("Storno-Mail: %q", storno)
	}
}
