// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// Gruppen ansehen („Wer hat Zugriff?“, „Warum hat die Person das?“, leere
// und ungenutzte Gruppen) gegen das Test-AD: nur lesend, nur innerhalb der
// Freigaben, was außerhalb liegt, wird gezählt, nicht genannt.
func (f *fixture) probeGruppenAnsicht(t *testing.T, env, base string, ous, groups map[string]string) {
	f.ohneDrossel(t)
	ctx := context.Background()
	p := strings.Split(env, "|")
	tenant := f.tenants["IT"]
	f.person(t, "GQ", "IT", "antrag")
	f.person(t, "GP", "IT", "personal")
	admin, leser, fremd, antrag, hr := f.login("A"), f.login("L"), f.login("G"), f.login("GQ"), f.login("GP")
	t.Cleanup(func() { f.exec(ctx, `DELETE FROM openexclusa.ad_vorlagen WHERE tenant_id = $1`, tenant) })
	guid := func(filter string) string {
		id, _ := adObjekt(t, p, filter)
		if id == "" {
			t.Fatalf("fehlt im Test-AD: %s", filter)
		}
		return id
	}
	probe, aussen, leer := guid("(&(objectClass=group)(cn=Zugriff-Probe))"), guid("(&(objectClass=group)(cn=Zugriff-Aussen))"), guid("(&(objectClass=group)(cn=Leer-Probe))")
	ina := guid("(sAMAccountName=ina.kranich)")

	// Wer darf: Leser ja, Antragsteller, HR und fremde Mandanten nicht.
	for who, c := range map[string]*client{"Antragsteller": antrag, "HR": hr, "fremder Admin": fremd} {
		for _, pfad := range []string{"/gruppen/uebersicht", "/gruppen/" + probe + "/mitglieder", "/konten/" + ina + "/gruppen-wege"} {
			if code, b := c.get(base + pfad); code < 400 {
				t.Errorf("%s liest %s: %d %s", who, pfad, code, b[:min(len(b), 120)])
			}
		}
	}

	// Mitglieder: verschachtelt mit Weg, außerhalb der Freigaben nur gezählt.
	code, b := leser.get(base + "/gruppen/" + probe + "/mitglieder")
	if code != http.StatusOK {
		t.Fatalf("Mitglieder: %d %s", code, b)
	}
	var m struct {
		Gruppe     struct{ Name string }
		Mitglieder []struct {
			Name, DN, Anmeldename, Art string
			Ueber                      []string
		}
		Ausserhalb, Verschachtelt int
		Gekuerzt                  bool
	}
	json.Unmarshal([]byte(b), &m)
	by := map[string][]string{}
	for _, x := range m.Mitglieder {
		by[x.Anmeldename] = x.Ueber
		if strings.Contains(strings.ToLower(x.DN), "cn=users,") {
			t.Errorf("Objekt außerhalb der Freigaben genannt: %s", x.DN)
		}
	}
	if m.Gruppe.Name != "Zugriff-Probe" || m.Gekuerzt {
		t.Errorf("Kopf: %+v", m)
	}
	if v, ok := by["max.dachs"]; !ok || len(v) != 0 {
		t.Errorf("max.dachs unmittelbar: %v %v", ok, v)
	}
	if v := by["ina.kranich"]; len(v) != 1 || v[0] != "Zugriff-Innen" {
		t.Errorf("ina.kranich über Zugriff-Innen: %v", v)
	}
	// anna.berg ist innerhalb (OU nur zum Lesen), ihre Gruppe aber nicht: Weg ohne Namen.
	if v, ok := by["anna.berg"]; !ok || len(v) != 1 || v[0] != "" {
		t.Errorf("anna.berg über eine Gruppe außerhalb: %v %v", ok, v)
	}
	if _, ok := by["Administrator"]; ok || m.Ausserhalb < 2 {
		t.Errorf("außerhalb: %d, Administrator genannt: %v", m.Ausserhalb, ok)
	}
	if strings.Contains(b, "Zugriff-Aussen") || strings.Contains(b, "Administrator") {
		t.Errorf("Name außerhalb der Freigaben in der Antwort: %s", b)
	}
	// Eine Gruppe außerhalb der Freigaben gibt es für OpenExclusa nicht.
	if code, _ := admin.get(base + "/gruppen/" + aussen + "/mitglieder"); code != http.StatusNotFound {
		t.Errorf("Gruppe außerhalb der Freigaben: %d", code)
	}
	if code, _ := admin.get(base + "/gruppen/nicht-gueltig/mitglieder"); code != http.StatusBadRequest {
		t.Errorf("ungültige ID: %d", code)
	}

	// Warum hat die Person das? ina.kranich ist über Zugriff-Innen in Zugriff-Probe.
	code, b = leser.get(base + "/konten/" + ina + "/gruppen-wege")
	var w struct {
		Gruppen []struct {
			Name       string
			Ueber      []string
			InFreigabe bool `json:"in_freigabe"`
		}
	}
	json.Unmarshal([]byte(b), &w)
	weg := map[string][]string{}
	for _, g := range w.Gruppen {
		weg[g.Name] = g.Ueber
	}
	if code != http.StatusOK || len(weg["Zugriff-Innen"]) != 0 || strings.Join(weg["Zugriff-Probe"], ">") != "Zugriff-Innen" {
		t.Errorf("Wege: %d %s", code, b)
	}
	if code, _ := leser.get(base + "/konten/" + guid("(sAMAccountName=Administrator)") + "/gruppen-wege"); code != http.StatusNotFound {
		t.Errorf("Wege eines Kontos außerhalb der Freigaben: %d", code)
	}

	// Übersicht: leer und ungenutzt; genutzt, sobald eine Vorlage die Gruppe vergibt.
	row := func(c *client, name string) map[string]any {
		code, b := c.get(base + "/gruppen/uebersicht")
		if code != http.StatusOK {
			t.Fatalf("Übersicht: %d %s", code, b)
		}
		var o struct{ Gruppen []map[string]any }
		json.Unmarshal([]byte(b), &o)
		for _, g := range o.Gruppen {
			if g["name"] == name {
				return g
			}
		}
		if strings.Contains(b, "Zugriff-Aussen") {
			t.Error("Gruppe außerhalb der Freigaben in der Übersicht")
		}
		return nil
	}
	if g := row(leser, "Leer-Probe"); g == nil || g["leer"] != true || g["ungenutzt"] != true || g["mitglieder"] != float64(0) {
		t.Errorf("Leer-Probe: %v", g)
	}
	if g := row(leser, "Zugriff-Probe"); g == nil || g["leer"] == true || g["ungenutzt"] == true || g["mitglieder"] != float64(4) || g["art"] != "sicherheit" {
		t.Errorf("Zugriff-Probe: %v", g)
	}
	if row(leser, "Zugriff-Aussen") != nil {
		t.Error("Zugriff-Aussen in der Übersicht")
	}
	if code, b := admin.do(http.MethodPut, base+"/vorlagen", map[string]any{"ou_id": ous["OU=Zweite,"], "gruppen": []string{leer}, "wechseln": true, "aktiv": true}); code >= 300 {
		t.Fatalf("Vorlage: %d %s", code, b)
	}
	if g := row(leser, "Leer-Probe"); g == nil || g["ungenutzt"] != false || !strings.Contains(strings.Join(toStrings(g["verwendet"]), ","), "vorlage") {
		t.Errorf("Leer-Probe in einer Vorlage: %v", g)
	}
	// Gruppen mit Rolle sind nie „ungenutzt“, auch wenn sie leer sind.
	var dir string
	f.owner.QueryRow(ctx, `SELECT id::text FROM openexclusa.directories WHERE tenant_id = $1 AND ad_verwaltung`, tenant).Scan(&dir)
	_, dn := adObjekt(t, p, "(&(objectClass=group)(cn=Leer-Probe))")
	f.exec(ctx, `DELETE FROM openexclusa.ad_vorlagen WHERE tenant_id = $1`, tenant)
	f.exec(ctx, `INSERT INTO openexclusa.directory_groups (directory_id, tenant_id, group_dn, target_kind, target_tenant, role)
		VALUES ($1, $2, $3, 'tenant_role', $2, 'leser')`, dir, tenant, dn)
	t.Cleanup(func() {
		f.exec(ctx, `DELETE FROM openexclusa.directory_groups WHERE directory_id = $1 AND group_dn = $2`, dir, dn)
	})
	if g := row(admin, "Leer-Probe"); g == nil || g["mit_rolle"] != true || g["ungenutzt"] != false {
		t.Errorf("leere Gruppe mit Rolle: %v", g)
	}
}

func toStrings(v any) []string {
	var out []string
	if l, ok := v.([]any); ok {
		for _, x := range l {
			s, _ := x.(string)
			out = append(out, s)
		}
	}
	return out
}
