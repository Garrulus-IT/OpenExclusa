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

// Eigene Rollen, Gruppen anlegen und Gruppen berechtigen, gegen das Test-AD:
// Eine eigene Rolle gibt genau ihre Aktionen in genau ihrem Bereich und
// sonst nichts; nur Admins legen Rollen und Gruppen an; eine berechtigte
// Gruppe ist ab dem Moment der Zuordnung für die Kontenverwaltung tabu.
func (f *fixture) probeEigeneRollen(t *testing.T, env, base string, ous, groups map[string]string) {
	f.ohneDrossel(t)
	ctx := context.Background()
	p := strings.Split(env, "|")
	tenant := f.tenants["IT"]
	f.person(t, "E", "IT", "leser")
	f.person(t, "E2", "IT", "leser")
	f.person(t, "P", "IT", "personal")
	admin, verw, leser, fremd, e, e2 := f.login("A"), f.login("V"), f.login("L"), f.login("G"), f.login("E"), f.login("E2")
	var dir string
	f.owner.QueryRow(ctx, `SELECT id::text FROM openexclusa.directories WHERE tenant_id = $1 AND ad_verwaltung`, tenant).Scan(&dir)
	t.Cleanup(func() {
		f.exec(ctx, `DELETE FROM openexclusa.directory_groups WHERE directory_id = $1`, dir)
		f.exec(ctx, `DELETE FROM openexclusa.ad_eigene_rollen WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_sicherheit WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_bestaetigungen WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_gruppen_einstellungen WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.users WHERE email = 'gruppe-sync@bs.test'`)
	})
	konto := func(q string) string {
		id, _ := adObjekt(t, p, "(sAMAccountName="+q+")")
		if id == "" {
			t.Fatalf("Konto %s fehlt", q)
		}
		return id
	}
	max, eva, dienst := konto("max.dachs"), konto("otto.zweit"), konto("svc-web")

	// Rollen pflegen: nur Admins.
	for who, c := range map[string]*client{"V": verw, "L": leser, "E": e, "G": fremd} {
		if code, _ := c.get(base + "/rollen"); code != http.StatusNotFound {
			t.Errorf("%s liest Rollen: %d", who, code)
		}
		if code, _ := c.do(http.MethodPost, base+"/rollen", map[string]any{"name": "Selbst", "aktionen": []string{"kennwort"}}); code != http.StatusNotFound {
			t.Errorf("%s legt eine Rolle an: %d", who, code)
		}
	}
	for name, bad := range map[string]map[string]any{
		"ohne Aktion":        {"name": "Leer", "aktionen": []string{}},
		"Anlegen":            {"name": "Zuviel", "aktionen": []string{"entsperren", "anlegen"}},
		"Austritt":           {"name": "Zuviel", "aktionen": []string{"austritt"}},
		"erfundene Aktion":   {"name": "Zuviel", "aktionen": []string{"admin"}},
		"ohne Name":          {"name": " ", "aktionen": []string{"entsperren"}},
		"Name fester Rolle":  {"name": "ADMIN", "aktionen": []string{"entsperren"}},
		"Steuerzeichen":      {"name": "A\nB", "aktionen": []string{"entsperren"}},
		"OU nur zum Lesen":   {"name": "Bereich", "aktionen": []string{"entsperren"}, "ou_ids": []string{ous["OU=Mitarbeitende,"]}},
		"OU nicht freigeben": {"name": "Bereich", "aktionen": []string{"entsperren"}, "ou_ids": []string{"11111111-2222-3333-4444-555555555555"}},
	} {
		if code, b := admin.do(http.MethodPost, base+"/rollen", bad); code != http.StatusBadRequest && code != http.StatusConflict {
			t.Errorf("Rolle %s: %d %s", name, code, b)
		}
	}
	code, b := admin.do(http.MethodPost, base+"/rollen", map[string]any{"name": "Empfang", "beschreibung": "nur entsperren und Kennwort",
		"aktionen": []string{"entsperren", "kennwort", "kennwort"}, "ou_ids": []string{ous["OU=Test,"]}})
	var rolle struct{ ID string }
	json.Unmarshal([]byte(b), &rolle)
	if code != http.StatusCreated || rolle.ID == "" {
		t.Fatalf("Rolle anlegen: %d %s", code, b)
	}
	f.expectAudit(t, "ad.rolle.angelegt", "Empfang", "kennwort")
	if code, b := admin.do(http.MethodPost, base+"/rollen", map[string]any{"name": "empfang", "aktionen": []string{"entsperren"}}); code != http.StatusConflict {
		t.Errorf("gleicher Name: %d %s", code, b)
	}

	// Ändern und löschen: nur Admins.
	for who, c := range map[string]*client{"V": verw, "L": leser, "E": e, "G": fremd} {
		if code, _ := c.do(http.MethodDelete, base+"/rollen/"+rolle.ID, nil); code != http.StatusNotFound {
			t.Errorf("%s löscht eine Rolle: %d", who, code)
		}
		if code, _ := c.do(http.MethodPut, base+"/rollen/"+rolle.ID, map[string]any{"name": "Empfang", "aktionen": []string{"gruppe"}}); code != http.StatusNotFound {
			t.Errorf("%s ändert eine Rolle: %d", who, code)
		}
	}
	if code, _ := fremd.do(http.MethodDelete, "/api/v1/ad/"+f.tenants["Werkstatt"]+"/rollen/"+rolle.ID, nil); code != http.StatusNotFound {
		t.Errorf("fremder Admin löscht die Rolle über seinen Mandanten: %d", code)
	}
	// Zuweisen: nur Admins; nicht sich selbst, nicht an Verwalter, nicht an Fremde, nicht an andere Rollen.
	for who, c := range map[string]*client{"V": verw, "L": leser, "E": e, "G": fremd} {
		if code, _ := c.do(http.MethodPost, base+"/rollen/"+rolle.ID+"/personen", map[string]any{"person_id": f.users["E"]}); code != http.StatusNotFound {
			t.Errorf("%s weist eine Rolle zu: %d", who, code)
		}
	}
	for name, wer := range map[string]string{"sich selbst": "A", "Verwalter": "V", "HR": "P"} {
		if code, b := admin.do(http.MethodPost, base+"/rollen/"+rolle.ID+"/personen", map[string]any{"person_id": f.users[wer]}); code != http.StatusBadRequest {
			t.Errorf("zuweisen an %s: %d %s", name, code, b)
		}
	}
	if code, b := admin.do(http.MethodPost, base+"/rollen/"+rolle.ID+"/personen", map[string]any{"person_id": f.users["G"]}); code != http.StatusNotFound {
		t.Errorf("zuweisen an fremden Admin: %d %s", code, b)
	}
	if code, _ := fremd.do(http.MethodPost, "/api/v1/ad/"+f.tenants["Werkstatt"]+"/rollen/"+rolle.ID+"/personen", map[string]any{"person_id": f.users["G"]}); code != http.StatusNotFound {
		t.Errorf("fremder Admin weist die Rolle über seinen Mandanten zu: %d", code)
	}
	// Vorher darf E nichts ändern.
	if code, _ := e.do(http.MethodPost, base+"/konten/"+max+"/entsperren", map[string]any{}); code != http.StatusForbidden {
		t.Fatalf("Leser ohne Rolle entsperrt: %d", code)
	}
	if code, b := admin.do(http.MethodPost, base+"/rollen/"+rolle.ID+"/personen", map[string]any{"person_id": f.users["E"]}); code != http.StatusNoContent {
		t.Fatalf("zuweisen: %d %s", code, b)
	}
	f.expectAudit(t, "ad.rolle.zugewiesen", "Empfang", "e-")

	// E darf genau das: entsperren und Kennwort setzen, in OU=Test.
	if code, b := e.get(base); code != http.StatusOK || !strings.Contains(b, `"aktionen":["entsperren","kennwort"]`) || !strings.Contains(b, `"rolle":"leser"`) {
		t.Errorf("Status für E: %d %s", code, b)
	}
	if code, b := e.do(http.MethodPost, base+"/konten/"+max+"/entsperren", map[string]any{}); code != http.StatusOK {
		t.Fatalf("E entsperrt: %d %s", code, b)
	}
	f.expectAudit(t, "ad.konto.entsperrt", "max.dachs", "")
	code, b = e.do(http.MethodPost, base+"/konten/"+max+"/kennwort", map[string]any{"kennwort": "Neu!Gesetzt-2026-xy", "wechseln": false})
	if code != http.StatusOK {
		t.Fatalf("E setzt ein Kennwort: %d %s", code, b)
	}
	f.expectAudit(t, "ad.konto.kennwort_gesetzt", "max.dachs", `"wechsel_erzwungen": true`)
	// Alles andere nicht.
	for name, c := range map[string]struct {
		pfad string
		body map[string]any
	}{
		"deaktivieren": {"/konten/" + max + "/deaktivieren", map[string]any{}},
		"aktivieren":   {"/konten/" + max + "/aktivieren", map[string]any{}},
		"Angaben":      {"/konten/" + max + "/angaben", map[string]any{"werte": map[string]string{"titel": "Chef"}}},
		"Ablauf":       {"/konten/" + max + "/ablauf", map[string]any{"datum": "2030-01-01"}},
		"Gruppe":       {"/konten/" + max + "/gruppen", map[string]any{"gruppe_id": groups["Laufwerk Projekte"], "aktion": "hinzu"}},
		"Wechsel":      {"/konten/" + max + "/wechsel", map[string]any{"ou_id": ous["OU=Zweite,"]}},
		"Austritt":     {"/konten/" + max + "/austritt", map[string]any{"grund": "weg"}},
		"Anlegen": {"/konten", map[string]any{"ou_id": ous["OU=Test,"], "vorname": "Erna", "nachname": "Eigen", "anmeldename": "erna.eigen",
			"upn_suffix": "bs.test", "aktiv": true}},
	} {
		if code, b := e.do(http.MethodPost, base+c.pfad, c.body); code != http.StatusForbidden && code != http.StatusNotFound {
			t.Errorf("E darf %s: %d %s", name, code, b)
		}
	}
	if id, dn := adObjekt(t, p, "(sAMAccountName=erna.eigen)"); id != "" {
		deleteTestAccount(t, p, dn)
		t.Error("E hat ein Konto angelegt")
	}
	for _, pfad := range []string{"/rollen", "/schutz", "/berechtigte-gruppen", "/gruppen-anlegen"} {
		if code, _ := e.get(base + pfad); code == http.StatusOK && pfad != "/schutz" {
			t.Errorf("E liest %s: %d", pfad, code)
		}
	}
	for _, pfad := range []string{"/api/v1/mitteilungen/" + tenant, "/api/v1/antraege/" + tenant + "/personen?q=person"} {
		if code, _ := e.get(pfad); code != http.StatusNotFound {
			t.Errorf("E liest %s: %d", pfad, code)
		}
	}
	// Außerhalb des Bereichs der Rolle und an geschützten Konten: nichts.
	if code, b := e.do(http.MethodPost, base+"/konten/"+eva+"/entsperren", map[string]any{}); code < 400 {
		t.Errorf("E entsperrt außerhalb des Bereichs (otto.zweit liegt in %s): %d %s", "OU=Zweite", code, b)
	}
	if code, b := e.do(http.MethodPost, base+"/konten/"+dienst+"/kennwort", map[string]any{"kennwort": "Neu!Gesetzt-2026-xy"}); code != http.StatusForbidden {
		t.Errorf("E setzt das Kennwort eines Dienstkontos: %d %s", code, b)
	}
	// Ein zweiter Leser ohne Rolle bleibt Leser.
	if code, _ := e2.do(http.MethodPost, base+"/konten/"+max+"/entsperren", map[string]any{}); code != http.StatusForbidden {
		t.Errorf("Leser ohne Rolle entsperrt: %d", code)
	}

	// Dieselbe Antwort gibt die Datenbank.
	darf := func(who, aktion string) bool {
		var ok bool
		f.asUser(ctx, who, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT openexclusa.ad_darf($1, $2)`, tenant, aktion).Scan(&ok)
		})
		return ok
	}
	for _, c := range []struct {
		who, aktion string
		want        bool
	}{{"E", "entsperren", true}, {"E", "kennwort", true}, {"E", "gruppe", false}, {"E", "anlegen", false}, {"E2", "entsperren", false},
		{"V", "gruppe", true}, {"A", "austritt", true}, {"L", "entsperren", false}, {"G", "entsperren", false}, {"P", "entsperren", false}} {
		if got := darf(c.who, c.aktion); got != c.want {
			t.Errorf("ad_darf(%s, %s) = %v", c.who, c.aktion, got)
		}
	}
	// Niemand außer Admins fasst die Tabellen und Funktionen an.
	for _, who := range []string{"E", "V", "L", "G"} {
		for _, sql := range []string{
			`INSERT INTO openexclusa.ad_eigene_rollen_personen (rolle_id, user_id, tenant_id) VALUES ('` + rolle.ID + `', '` + f.users[who] + `', '` + tenant + `')`,
			`UPDATE openexclusa.ad_eigene_rollen SET aktionen = '{gruppe}' WHERE id = '` + rolle.ID + `'`,
			`SELECT openexclusa.ad_eigene_rolle_zuweisen('` + rolle.ID + `', '` + f.users["E2"] + `')`,
			`SELECT openexclusa.ad_eigene_rolle_entziehen('` + rolle.ID + `', '` + f.users["E"] + `')`,
		} {
			err := f.asUser(ctx, who, func(tx pgx.Tx) error {
				tag, err := tx.Exec(ctx, sql)
				if err == nil && strings.HasPrefix(sql, "UPDATE") && tag.RowsAffected() == 0 {
					return pgx.ErrNoRows
				}
				return err
			})
			if err == nil {
				t.Errorf("%s: erlaubt: %s", who, sql[:60])
			}
		}
	}
	var aktionen string
	f.owner.QueryRow(ctx, `SELECT array_to_string(aktionen, ',') FROM openexclusa.ad_eigene_rollen WHERE id = $1`, rolle.ID).Scan(&aktionen)
	if aktionen != "entsperren,kennwort" {
		t.Errorf("Aktionen der Rolle verändert: %s", aktionen)
	}

	// Vier-Augen gilt auch für eigene Rollen; bestätigen kann E nicht.
	if code, b := admin.do(http.MethodPut, base+"/sicherheit", map[string]any{"vier_augen": []string{"kennwort"}, "drossel_minute": 500, "drossel_stunde": 5000}); code != http.StatusNoContent {
		t.Fatalf("Vier-Augen: %d %s", code, b)
	}
	code, b = e.do(http.MethodPost, base+"/konten/"+max+"/kennwort", map[string]any{"kennwort": "Neu!Gesetzt-2026-zz"})
	var wait struct{ Bestaetigung string }
	json.Unmarshal([]byte(b), &wait)
	if code != http.StatusAccepted || wait.Bestaetigung == "" {
		t.Fatalf("Vier-Augen für E: %d %s", code, b)
	}
	if code, _ := e.do(http.MethodPost, base+"/bestaetigungen/"+wait.Bestaetigung+"/ausfuehren", nil); code < 400 {
		t.Errorf("E bestätigt die eigene Anfrage: %d", code)
	}
	if code, _ := e2.do(http.MethodPost, base+"/bestaetigungen/"+wait.Bestaetigung+"/ausfuehren", nil); code < 400 {
		t.Errorf("anderer Leser bestätigt: %d", code)
	}
	if code, b := admin.do(http.MethodPost, base+"/bestaetigungen/"+wait.Bestaetigung+"/ausfuehren", nil); code != http.StatusOK {
		t.Errorf("Admin bestätigt die Anfrage von E: %d %s", code, b)
	}
	admin.do(http.MethodPut, base+"/sicherheit", map[string]any{"vier_augen": []string{}, "drossel_minute": 500, "drossel_stunde": 5000})

	// Rolle ändern wirkt sofort; entziehen auch.
	if code, b := admin.do(http.MethodPut, base+"/rollen/"+rolle.ID, map[string]any{"name": "Empfang", "aktionen": []string{"entsperren"}}); code != http.StatusOK {
		t.Fatalf("Rolle ändern: %d %s", code, b)
	}
	if code, _ := e.do(http.MethodPost, base+"/konten/"+max+"/kennwort", map[string]any{"kennwort": "Neu!Gesetzt-2026-ab"}); code != http.StatusForbidden {
		t.Errorf("E setzt nach der Änderung noch Kennwörter: %d", code)
	}
	// Ohne Bereich gilt die Rolle in allen OUs mit Freigabe „Ändern“.
	if code, b := e.do(http.MethodPost, base+"/konten/"+eva+"/entsperren", map[string]any{}); code != http.StatusOK {
		t.Errorf("E entsperrt ohne Bereich in einer anderen freigegebenen OU: %d %s", code, b)
	}
	if code, _ := admin.do(http.MethodDelete, base+"/rollen/"+rolle.ID+"/personen/"+f.users["E"], nil); code != http.StatusNoContent {
		t.Errorf("entziehen: %d", code)
	}
	f.expectAudit(t, "ad.rolle.entzogen", "Empfang", "")
	if code, _ := e.do(http.MethodPost, base+"/konten/"+max+"/entsperren", map[string]any{}); code != http.StatusForbidden {
		t.Errorf("E entsperrt nach dem Entziehen: %d", code)
	}

	// Gruppen anlegen: nur Admins, nur mit Präfix, nur in OUs mit Freigabe „Ändern“.
	name := "OE-Probe-" + newID()[:8]
	for who, c := range map[string]*client{"V": verw, "L": leser, "E": e, "G": fremd} {
		if code, _ := c.do(http.MethodPost, base+"/gruppen", map[string]any{"ou_id": ous["OU=Gruppen,"], "name": name}); code != http.StatusNotFound {
			t.Errorf("%s legt eine Gruppe an: %d", who, code)
		}
		if code, _ := c.do(http.MethodPut, base+"/gruppen-anlegen", map[string]any{"praefix": "X-"}); code != http.StatusNotFound {
			t.Errorf("%s ändert das Präfix: %d", who, code)
		}
	}
	for label, bad := range map[string]map[string]any{
		"ohne Präfix":    {"ou_id": ous["OU=Gruppen,"], "name": "Probe-" + newID()[:8]},
		"nur Präfix":     {"ou_id": ous["OU=Gruppen,"], "name": "OE-"},
		"Sonderzeichen":  {"ou_id": ous["OU=Gruppen,"], "name": "OE-a,CN=Users"},
		"Zeilenumbruch":  {"ou_id": ous["OU=Gruppen,"], "name": "OE-a\nb"},
		"zu lang":        {"ou_id": ous["OU=Gruppen,"], "name": "OE-" + strings.Repeat("x", 70)},
		"unbekannte Art": {"ou_id": ous["OU=Gruppen,"], "name": name, "art": "universal"},
	} {
		if code, b := admin.do(http.MethodPost, base+"/gruppen", bad); code != http.StatusBadRequest {
			t.Errorf("Gruppe %s: %d %s", label, code, b)
		}
	}
	// Die Freigabe entscheidet, nicht erst das Recht des Dienstkontos.
	if code, b := admin.do(http.MethodPost, base+"/gruppen", map[string]any{"ou_id": ous["OU=Mitarbeitende,"], "name": name}); code != http.StatusForbidden || !strings.Contains(b, "Freigabe") {
		t.Errorf("Gruppe in einer OU nur zum Lesen: %d %s", code, b)
	}
	if id, _ := adObjekt(t, p, "(&(objectClass=group)(cn="+name+"))"); id != "" {
		t.Fatal("abgelehnter Versuch hat eine Gruppe angelegt")
	}
	code, b = admin.do(http.MethodPost, base+"/gruppen", map[string]any{"ou_id": ous["OU=Gruppen,"], "name": name, "beschreibung": "für den Empfang"})
	var neu struct{ ID, DN string }
	json.Unmarshal([]byte(b), &neu)
	if code != http.StatusCreated || neu.ID == "" || !strings.Contains(neu.DN, "OU=Gruppen") {
		t.Fatalf("Gruppe anlegen: %d %s", code, b)
	}
	f.expectAudit(t, "ad.gruppe.angelegt", name, "OU=Gruppen")
	if code, b := admin.do(http.MethodPost, base+"/gruppen", map[string]any{"ou_id": ous["OU=Gruppen,"], "name": strings.ToLower(name)}); code != http.StatusConflict {
		t.Errorf("gleicher Name noch einmal: %d %s", code, b)
	}
	if code, b := admin.do(http.MethodPut, base+"/gruppen-anlegen", map[string]any{"praefix": "bad prefix!"}); code != http.StatusBadRequest {
		t.Errorf("Präfix mit Leerzeichen: %d %s", code, b)
	}
	// Die neue Gruppe ist eine gewöhnliche Gruppe: Der First Level vergibt sie.
	if code, b := verw.do(http.MethodPost, base+"/konten/"+max+"/gruppen", map[string]any{"gruppe_id": neu.ID, "aktion": "hinzu"}); code != http.StatusOK {
		t.Fatalf("neue Gruppe vergeben: %d %s", code, b)
	}
	if code, b := verw.do(http.MethodPost, base+"/konten/"+max+"/gruppen", map[string]any{"gruppe_id": neu.ID, "aktion": "weg"}); code != http.StatusOK {
		t.Fatalf("neue Gruppe entfernen: %d %s", code, b)
	}

	// Gruppe berechtigen: nur Admins; keine privilegierte Gruppe; danach ist sie tabu.
	for who, c := range map[string]*client{"V": verw, "L": leser, "E": e, "G": fremd} {
		if code, _ := c.do(http.MethodPost, base+"/berechtigte-gruppen", map[string]any{"gruppe_id": neu.ID, "rolle": "admin"}); code != http.StatusNotFound {
			t.Errorf("%s berechtigt eine Gruppe: %d", who, code)
		}
		if code, _ := c.get(base + "/berechtigte-gruppen"); code != http.StatusNotFound {
			t.Errorf("%s liest berechtigte Gruppen: %d", who, code)
		}
	}
	if code, b := admin.do(http.MethodPost, base+"/berechtigte-gruppen", map[string]any{"gruppe_id": groups["IT-Admins"], "rolle": "leser"}); code < 400 {
		t.Errorf("privilegierte Gruppe berechtigt: %d %s", code, b)
	}
	if fern, _ := adObjekt(t, p, "(&(objectClass=group)(cn=Domain Computers))"); fern == "" {
		t.Error("Gruppe außerhalb der Freigaben fehlt im Test-AD")
	} else if code, b := admin.do(http.MethodPost, base+"/berechtigte-gruppen", map[string]any{"gruppe_id": fern, "rolle": "leser"}); code != http.StatusForbidden || !strings.Contains(b, "freigegebenen") {
		t.Errorf("Gruppe außerhalb der Freigaben berechtigt: %d %s", code, b)
	}
	if code, b := admin.do(http.MethodPost, base+"/berechtigte-gruppen", map[string]any{"gruppe_id": neu.ID, "rolle": "betreiber"}); code != http.StatusBadRequest {
		t.Errorf("unbekannte Rolle: %d %s", code, b)
	}
	if code, b := admin.do(http.MethodPost, base+"/berechtigte-gruppen", map[string]any{"gruppe_id": neu.ID, "eigene_rolle_id": newID()}); code != http.StatusNotFound {
		t.Errorf("eigene Rolle, die es nicht gibt: %d %s", code, b)
	}
	code, b = admin.do(http.MethodPost, base+"/berechtigte-gruppen", map[string]any{"gruppe_id": neu.ID, "eigene_rolle_id": rolle.ID})
	var zu struct{ ID string }
	json.Unmarshal([]byte(b), &zu)
	if code != http.StatusCreated || zu.ID == "" {
		t.Fatalf("Gruppe berechtigen: %d %s", code, b)
	}
	f.expectAudit(t, "ad.gruppe.berechtigt", name, "leser")
	if code, b := admin.do(http.MethodPost, base+"/berechtigte-gruppen", map[string]any{"gruppe_id": neu.ID, "rolle": "verwalter"}); code != http.StatusConflict {
		t.Errorf("zweite Zuordnung derselben Gruppe: %d %s", code, b)
	}
	if code, b := admin.get(base + "/berechtigte-gruppen"); code != http.StatusOK || !strings.Contains(b, name) || !strings.Contains(b, `"eigene_rolle":"Empfang"`) {
		t.Errorf("Liste der berechtigten Gruppen: %d %s", code, b)
	}
	// Ab jetzt ändert OpenExclusa ihre Mitglieder nicht mehr, für niemanden.
	for who, c := range map[string]*client{"V": verw, "A": admin} {
		if code, b := c.do(http.MethodPost, base+"/konten/"+max+"/gruppen", map[string]any{"gruppe_id": neu.ID, "aktion": "hinzu"}); code != http.StatusForbidden {
			t.Errorf("%s nimmt jemanden in die berechtigte Gruppe auf: %d %s", who, code, b)
		}
	}
	if _, b := verw.get(base + "/gruppen"); strings.Contains(b, `"name":"`+name+`","privilegiert":false`) {
		t.Errorf("berechtigte Gruppe zur Auswahl angeboten: %s", b)
	}

	// Anmeldung über das Verzeichnis: Wer in der Gruppe ist, bekommt Leser und die eigene Rolle; wer herausfällt, verliert sie.
	var uid *string
	if err := f.svc.QueryRow(ctx, `SELECT openexclusa.directory_user_sync($1, 'ext-sync', 'gruppe-sync@bs.test', 'Gruppe Sync', $2, true)::text`,
		dir, []string{strings.ToUpper(neu.DN)}).Scan(&uid); err != nil || uid == nil {
		t.Fatalf("Abgleich: %v", err)
	}
	if _, err := f.svc.Exec(ctx, `SELECT openexclusa.directory_user_eigene_rollen($1, $2, $3)`, dir, *uid, []string{strings.ToUpper(neu.DN)}); err != nil {
		t.Fatal(err)
	}
	var feste, quelle string
	f.owner.QueryRow(ctx, `SELECT a.role, p.quelle FROM openexclusa.role_assignments a JOIN openexclusa.ad_eigene_rollen_personen p ON p.user_id = a.user_id
		WHERE a.user_id = $1 AND a.tenant_id = $2 AND p.rolle_id = $3`, *uid, tenant, rolle.ID).Scan(&feste, &quelle)
	if feste != "leser" || quelle != "verzeichnis" {
		t.Errorf("nach dem Abgleich: feste Rolle %q, eigene Rolle über %q", feste, quelle)
	}
	if err := f.asUser(ctx, "E", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT openexclusa.directory_user_eigene_rollen($1, $2, '{}')`, dir, *uid)
		return err
	}); err == nil {
		t.Error("eine angemeldete Person ruft den Abgleich")
	}
	if _, err := f.svc.Exec(ctx, `SELECT openexclusa.directory_user_eigene_rollen($1, $2, '{}')`, dir, *uid); err != nil {
		t.Fatal(err)
	}
	var n int
	f.owner.QueryRow(ctx, `SELECT count(*) FROM openexclusa.ad_eigene_rollen_personen WHERE user_id = $1`, *uid).Scan(&n)
	if n != 0 {
		t.Errorf("eigene Rolle bleibt nach dem Verlassen der Gruppe: %d", n)
	}

	// Zuordnung entfernen: Die Gruppe ist wieder eine gewöhnliche Gruppe.
	if code, _ := verw.do(http.MethodDelete, base+"/berechtigte-gruppen/"+zu.ID, nil); code != http.StatusNotFound {
		t.Errorf("Verwalter entfernt die Zuordnung: %d", code)
	}
	if code, b := admin.do(http.MethodDelete, base+"/berechtigte-gruppen/"+zu.ID, nil); code != http.StatusNoContent {
		t.Fatalf("Zuordnung entfernen: %d %s", code, b)
	}
	f.expectAudit(t, "ad.gruppe.entzogen", name, "")
	if code, b := verw.do(http.MethodPost, base+"/konten/"+max+"/gruppen", map[string]any{"gruppe_id": neu.ID, "aktion": "hinzu"}); code != http.StatusOK {
		t.Errorf("Gruppe nach dem Entfernen der Zuordnung vergeben: %d %s", code, b)
	}
	verw.do(http.MethodPost, base+"/konten/"+max+"/gruppen", map[string]any{"gruppe_id": neu.ID, "aktion": "weg"})

	// Rolle löschen nimmt Zuweisungen mit.
	admin.do(http.MethodPost, base+"/rollen/"+rolle.ID+"/personen", map[string]any{"person_id": f.users["E"]})
	if code, _ := admin.do(http.MethodDelete, base+"/rollen/"+rolle.ID, nil); code != http.StatusNoContent {
		t.Errorf("Rolle löschen: %d", code)
	}
	f.expectAudit(t, "ad.rolle.entfernt", "Empfang", "")
	if code, _ := e.do(http.MethodPost, base+"/konten/"+max+"/entsperren", map[string]any{}); code != http.StatusForbidden {
		t.Errorf("E entsperrt nach dem Löschen der Rolle: %d", code)
	}
}
