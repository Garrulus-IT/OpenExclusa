// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"encoding/json"
	"strings"
	"testing"
)

// Mitglieder pflegen in der Gruppenansicht (A10): Wer darf, sieht es an der
// Antwort (darf_pflegen, entfernbar). Geschrieben wird über das Konto, dort
// prüft der Missbrauchstest „Gruppen“ und „Besitzer“ die Rechte.
func (f *fixture) probeVerteiler(t *testing.T, env, base string) {
	p := strings.Split(env, "|")
	admin, leser := f.login("A"), f.login("L")
	probe, _ := adObjekt(t, p, "(&(objectClass=group)(cn=Zugriff-Probe))")
	rolle, _ := adObjekt(t, p, "(&(objectClass=group)(cn=Rolle-Admins))")
	type mitglied struct {
		Name       string   `json:"name"`
		Login      string   `json:"anmeldename"`
		Art        string   `json:"art"`
		Ueber      []string `json:"ueber"`
		Entfernbar bool     `json:"entfernbar"`
	}
	type antwort struct {
		Darf       bool       `json:"darf_pflegen"`
		MitRolle   bool       `json:"mit_rolle"`
		Mitglieder []mitglied `json:"mitglieder"`
	}
	lies := func(c *client, id string) (int, antwort) {
		code, b := c.get(base + "/gruppen/" + id + "/mitglieder")
		var a antwort
		json.Unmarshal([]byte(b), &a)
		return code, a
	}
	code, a := lies(admin, probe)
	if code != 200 || !a.Darf {
		t.Fatalf("Admin pflegt Zugriff-Probe nicht: %d %+v", code, a)
	}
	seen := map[string]bool{}
	for _, m := range a.Mitglieder {
		seen[m.Login+m.Name] = true
		switch {
		case m.Login == "max.dachs" && !m.Entfernbar:
			t.Errorf("unmittelbares Konto nicht entfernbar: %+v", m)
		case m.Login == "ina.kranich" && m.Entfernbar:
			t.Errorf("Mitglied über eine verschachtelte Gruppe entfernbar: %+v", m)
		case m.Art == "gruppe" && m.Entfernbar:
			t.Errorf("Gruppe als Mitglied entfernbar: %+v", m)
		case m.Login == "Administrator" && m.Entfernbar:
			t.Errorf("Konto außerhalb der Freigabe „Ändern“ entfernbar: %+v", m)
		}
	}
	if !seen["max.dachsMax Dachs"] && !seen["max.dachs"] {
		t.Errorf("max.dachs fehlt: %+v", a.Mitglieder)
	}
	if code, a := lies(leser, probe); code != 200 || a.Darf {
		t.Errorf("Leser pflegt: %d %+v", code, a)
	} else {
		for _, m := range a.Mitglieder {
			if m.Entfernbar {
				t.Errorf("Leser sieht entfernbar: %+v", m)
			}
		}
	}
	// Zugriff-Probe liegt in OU=Gruppen, max.dachs in OU=Test.
	tenant := f.tenants["IT"]
	nurLesen := func(ou string) (int, antwort) {
		f.exec(t.Context(), `UPDATE openexclusa.ad_freigaben SET modus = 'lesen' WHERE tenant_id = $1 AND upper(dn) LIKE $2`, tenant, ou+",%")
		defer f.exec(t.Context(), `UPDATE openexclusa.ad_freigaben SET modus = 'schreiben' WHERE tenant_id = $1 AND upper(dn) LIKE $2`, tenant, ou+",%")
		return lies(admin, probe)
	}
	if code, a := nurLesen("OU=GRUPPEN"); code != 200 || a.Darf {
		t.Errorf("Gruppe in OU nur zum Lesen pflegbar: %d %+v", code, a)
	}
	if code, a := nurLesen("OU=TEST"); code != 200 || !a.Darf {
		t.Errorf("Zugriff-Probe: %d %+v", code, a)
	} else {
		for _, m := range a.Mitglieder {
			if m.Login == "max.dachs" && m.Entfernbar {
				t.Errorf("Mitglied in OU nur zum Lesen entfernbar: %+v", m)
			}
		}
	}
	// Gruppe mit Rolle: nie pflegbar.
	f.exec(t.Context(), `INSERT INTO openexclusa.directory_groups (directory_id, tenant_id, group_dn, target_kind, target_tenant, role)
		SELECT d.id, d.tenant_id, 'CN=Rolle-Admins,OU=Gruppen,DC=bs,DC=test', 'tenant_role', d.tenant_id, 'leser'
		  FROM openexclusa.directories d WHERE d.tenant_id = $1 AND d.ad_verwaltung LIMIT 1 ON CONFLICT DO NOTHING`, f.tenants["IT"])
	t.Cleanup(func() {
		f.exec(t.Context(), `DELETE FROM openexclusa.directory_groups WHERE tenant_id = $1 AND group_dn = 'CN=Rolle-Admins,OU=Gruppen,DC=bs,DC=test'`, f.tenants["IT"])
	})
	if code, a := lies(admin, rolle); code != 200 || a.Darf || !a.MitRolle {
		t.Errorf("Gruppe mit Rolle pflegbar: %d %+v", code, a)
	}
}
