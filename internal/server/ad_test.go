// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/garrulus-it/openexclusa/internal/auth"
)

// Kontenverwaltung über die API gegen ein echtes AD (Samba), nur mit
// OPENEXCLUSA_TEST_AD (siehe internal/ad/ad_test.go). Prüft Rollen,
// Freigaben, Schutz und Audit-Log.
func TestADUeberAPI(t *testing.T) {
	env := os.Getenv("OPENEXCLUSA_TEST_AD")
	if env == "" {
		t.Skip("OPENEXCLUSA_TEST_AD nicht gesetzt")
	}
	p := strings.Split(env, "|")
	f := shared(t)
	ctx := context.Background()
	tenant := f.tenants["IT"]
	if err := f.exec(ctx, `UPDATE openexclusa.settings SET outbound_networks = '{127.0.0.0/8}'`); err != nil {
		t.Fatal(err)
	}
	id := newID()
	enc, err := auth.Seal(f.srv.ldapKey(), []byte(p[2]), ldapAAD(id, tenant, p[0], p[1]))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.exec(ctx, `INSERT INTO openexclusa.directories (id, tenant_id, kind, name, url, ca_pem, bind_dn, bind_pass_enc, base_dn)
		VALUES ($1, $2, 'ldap', 'Test-AD', $3, $4, $5, $6, $7)`, id, tenant, p[0], os.Getenv("OPENEXCLUSA_TEST_AD_CA"), p[1], enc, p[3]); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.exec(ctx, `DELETE FROM openexclusa.directories WHERE id = $1`, id) })
	admin, verw, leser, fremd := f.login("A"), f.login("V"), f.login("L"), f.login("G")
	base := "/api/v1/ad/" + tenant

	if code, body := admin.get(base + "/konten"); code != http.StatusConflict {
		t.Fatalf("ohne Anbindung: %d %s", code, body)
	}
	if code, body := verw.do(http.MethodPut, base+"/anbindung", map[string]string{"verzeichnis_id": id}); code != http.StatusNotFound {
		t.Fatalf("Verwalter setzt Anbindung: %d %s", code, body)
	}
	if code, body := admin.do(http.MethodPut, base+"/anbindung", map[string]string{"verzeichnis_id": id}); code != http.StatusOK {
		t.Fatalf("Anbindung: %d %s", code, body)
	}
	if code, _ := fremd.get(base); code != http.StatusNotFound {
		t.Fatalf("fremder Mandant sieht Status: %d", code)
	}

	// OUs und Freigaben.
	code, body := admin.get(base + "/ous")
	if code != http.StatusOK {
		t.Fatalf("OUs: %d %s", code, body)
	}
	var ous struct {
		OUs []struct{ ID, DN string } `json:"ous"`
	}
	json.Unmarshal([]byte(body), &ous)
	find := func(prefix string) string {
		for _, o := range ous.OUs {
			if strings.HasPrefix(strings.ToLower(o.DN), strings.ToLower(prefix)) {
				return o.ID
			}
		}
		t.Fatalf("OU %s fehlt", prefix)
		return ""
	}
	testOU, mitOU, gruppenOU := find("OU=Test,"), find("OU=Mitarbeitende,"), find("OU=Gruppen,")
	if code, _ := verw.do(http.MethodPost, base+"/freigaben", map[string]string{"ou_id": testOU, "modus": "schreiben"}); code != http.StatusForbidden {
		t.Fatalf("Verwalter legt Freigabe an: %d", code)
	}
	for _, r := range []struct{ ou, mode string }{{testOU, "schreiben"}, {mitOU, "lesen"}, {gruppenOU, "lesen"}} {
		if code, body := admin.do(http.MethodPost, base+"/freigaben", map[string]string{"ou_id": r.ou, "modus": r.mode}); code != http.StatusCreated {
			t.Fatalf("Freigabe: %d %s", code, body)
		}
	}
	f.expectAudit(t, "ad.freigabe.angelegt", "OU=Test", "schreiben")
	t.Cleanup(func() { f.exec(ctx, `DELETE FROM openexclusa.ad_freigaben WHERE tenant_id = $1`, tenant) })

	// Suche nur in freigegebenen OUs: der Domänen-Administrator (CN=Users) fehlt.
	code, body = leser.get(base + "/konten")
	if code != http.StatusOK || !strings.Contains(body, "anna.berg") || strings.Contains(body, `"anmeldename":"Administrator"`) {
		t.Fatalf("Konten: %d %s", code, body)
	}
	var list struct {
		Konten []struct {
			ID         string `json:"id"`
			Login      string `json:"anmeldename"`
			Geschuetzt bool   `json:"geschuetzt"`
		} `json:"konten"`
	}
	json.Unmarshal([]byte(body), &list)
	idOf := func(login string) string {
		for _, k := range list.Konten {
			if k.Login == login {
				return k.ID
			}
		}
		t.Fatalf("%s fehlt", login)
		return ""
	}
	eva, anna, adm := idOf("eva.fuchs"), idOf("anna.berg"), idOf("adm-test")

	// Leser darf nicht ändern, Verwalter nur in „schreiben“, nie geschützte Konten.
	if code, _ := leser.do(http.MethodPost, base+"/konten/"+eva+"/deaktivieren", map[string]any{}); code != http.StatusForbidden {
		t.Fatalf("Leser deaktiviert: %d", code)
	}
	if code, body := verw.do(http.MethodPost, base+"/konten/"+anna+"/deaktivieren", map[string]any{}); code != http.StatusForbidden {
		t.Fatalf("Verwalter in Lese-OU: %d %s", code, body)
	}
	if code, body := verw.do(http.MethodPost, base+"/konten/"+adm+"/deaktivieren", map[string]any{}); code != http.StatusForbidden {
		t.Fatalf("geschütztes Konto: %d %s", code, body)
	}
	code, body = verw.do(http.MethodPost, base+"/konten/"+eva+"/deaktivieren", map[string]any{"grund": "Test"})
	if code != http.StatusOK || !strings.Contains(body, `"deaktiviert":true`) {
		t.Fatalf("Deaktivieren: %d %s", code, body)
	}
	f.expectAudit(t, "ad.konto.deaktiviert", "eva.fuchs", "Test")
	if code, body := verw.do(http.MethodPost, base+"/konten/"+eva+"/aktivieren", map[string]any{}); code != http.StatusOK {
		t.Fatalf("Aktivieren: %d %s", code, body)
	}
	code, body = verw.do(http.MethodPost, base+"/konten/"+eva+"/kennwort", map[string]any{"wechseln": true})
	if code != http.StatusOK || !strings.Contains(body, `"kennwort":"`) || !strings.Contains(body, `"kennwort_aendern":true`) {
		t.Fatalf("Kennwort: %d %s", code, body)
	}
	if code, body := leser.get(base + "/konten/" + adm); code != http.StatusOK || !strings.Contains(body, `"darf_aendern":false`) {
		t.Fatalf("Detail geschützt: %d %s", code, body)
	}
	// Fremde Kennung (nicht im Verzeichnis): nicht gefunden.
	if code, _ := verw.get(base + "/konten/01234567-89ab-cdef-0123-456789abcdef"); code != http.StatusNotFound {
		t.Fatalf("unbekannt: %d", code)
	}

	// Anlegen in der Test-OU mit Gruppe aus einer freigegebenen OU.
	code, body = verw.get(base + "/gruppen")
	if code != http.StatusOK || strings.Contains(body, "Domain Admins") {
		t.Fatalf("Gruppen: %d %s", code, body)
	}
	var gr struct {
		Gruppen []struct{ ID, Name string } `json:"gruppen"`
	}
	json.Unmarshal([]byte(body), &gr)
	var gid string
	for _, g := range gr.Gruppen {
		if g.Name == "Abteilung Bau" {
			gid = g.ID
		}
	}
	code, body = verw.do(http.MethodPost, base+"/konten", map[string]any{"ou_id": testOU, "vorname": "Api", "nachname": "Neuling",
		"anmeldename": "api.neuling", "upn_suffix": "bs.test", "wechseln": true, "aktiv": true, "gruppen": []string{gid}})
	if code != http.StatusCreated || !strings.Contains(body, `"kennwort":"`) {
		t.Fatalf("Anlegen: %d %s", code, body)
	}
	var created struct {
		Konto struct{ DN string } `json:"konto"`
	}
	json.Unmarshal([]byte(body), &created)
	t.Cleanup(func() { deleteTestAccount(t, p, created.Konto.DN) })
	f.expectAudit(t, "ad.konto.angelegt", "api.neuling", "OU=Test")
	if code, _ := verw.do(http.MethodPost, base+"/konten", map[string]any{"ou_id": mitOU, "vorname": "X", "nachname": "Y",
		"anmeldename": "x.y"}); code != http.StatusForbidden {
		t.Fatalf("Anlegen in Lese-OU: %d", code)
	}

	code, body = verw.get(base + "/rechte")
	if code != http.StatusOK || !strings.Contains(body, `"schreiben_gesperrt":false`) {
		t.Fatalf("Rechte: %d %s", code, body)
	}
	if code, _ := leser.get(base + "/rechte"); code != http.StatusForbidden {
		t.Fatalf("Leser Rechte: %d", code)
	}
	// Englische Meldung.
	req, _ := http.NewRequest(http.MethodGet, f.ts.URL+base+"/konten/01234567-89ab-cdef-0123-456789abcdeX", nil)
	req.Header.Set("Accept-Language", "en")
	resp, err := leser.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("ungültige ID: %d", resp.StatusCode)
	}
}
