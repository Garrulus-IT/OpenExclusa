// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/json"
	"github.com/garrulus-it/openexclusa/internal/ad"
	"net/http"
	"strings"
	"testing"
)

// Befristete Mitgliedschaft gegen das Test-AD: nur Verwalter und Admins
// befristen; am Tag nach dem letzten Tag nimmt der Hintergrundlauf die
// Gruppe im Namen der planenden Person weg, mit allen Prüfungen des Schutzes.
func adObjektGUID(id string) ([]byte, error) { return ad.ParseGUID(id) }

func (f *fixture) probeBefristung(t *testing.T, env, base string, ous, groups map[string]string) {
	f.ohneDrossel(t)
	ctx := context.Background()
	p := strings.Split(env, "|")
	tenant := f.tenants["IT"]
	admin, verw, leser := f.login("A"), f.login("V"), f.login("L")
	var dir string
	f.owner.QueryRow(ctx, `SELECT id::text FROM openexclusa.directories WHERE tenant_id = $1 AND ad_verwaltung`, tenant).Scan(&dir)
	ina, inaDN := adObjekt(t, p, "(sAMAccountName=ina.kranich)")
	archiv, archivDN := adObjekt(t, p, "(&(objectClass=group)(cn=Laufwerk Archiv))")
	bau, _ := adObjekt(t, p, "(&(objectClass=group)(cn=Abteilung Bau))")
	if ina == "" || archiv == "" || bau == "" {
		t.Fatal("Test-AD unvollständig")
	}
	t.Cleanup(func() {
		f.exec(ctx, `DELETE FROM openexclusa.directory_groups WHERE directory_id = $1 AND group_dn = $2`, dir, archivDN)
		f.exec(ctx, `DELETE FROM openexclusa.ad_vorgaenge WHERE tenant_id = $1 AND art = 'gruppe_weg'`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_sicherheit WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_bestaetigungen WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_eigene_rollen WHERE tenant_id = $1`, tenant)
	})
	// Ausgangslage herstellen, auch nach einem abgebrochenen Lauf: Ina in
	// keiner der beiden Gruppen, keine Befristungen, keine Zuordnung.
	sauber := func() {
		f.exec(ctx, `DELETE FROM openexclusa.directory_groups WHERE directory_id = $1 AND group_dn = $2`, dir, archivDN)
		f.exec(ctx, `DELETE FROM openexclusa.ad_vorgaenge WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_sicherheit WHERE tenant_id = $1`, tenant)
		for _, g := range []string{archiv, bau} {
			admin.do(http.MethodPost, base+"/konten/"+ina+"/gruppen", map[string]any{"gruppe_id": g, "aktion": "weg"})
		}
	}
	sauber()
	t.Cleanup(sauber)
	today := todayBerlin()
	day := func(n int) string { return today.AddDate(0, 0, n).Format(dayFormat) }
	pfad := base + "/konten/" + ina + "/gruppen"
	member := func(group string) bool {
		_, b := admin.get(base + "/konten/" + ina)
		return strings.Contains(strings.ToLower(b), strings.ToLower("CN="+group+","))
	}
	type vorgang struct {
		ID, Status, Faellig string
		Daten               map[string]any
	}
	vorgaenge := func() []vorgang {
		rows, err := f.owner.Query(ctx, `SELECT id::text, status, faellig_am::text, daten FROM openexclusa.ad_vorgaenge
			WHERE tenant_id = $1 AND art = 'gruppe_weg' ORDER BY erstellt_am`, tenant)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []vorgang
		for rows.Next() {
			var v vorgang
			rows.Scan(&v.ID, &v.Status, &v.Faellig, &v.Daten)
			out = append(out, v)
		}
		return out
	}

	// Wer befristen darf: Leser nicht, eine eigene Rolle mit „Gruppen ändern“ auch nicht.
	if code, _ := leser.do(http.MethodPost, pfad, map[string]any{"gruppe_id": archiv, "aktion": "hinzu", "bis": day(5)}); code != http.StatusForbidden {
		t.Errorf("Leser befristet: %d", code)
	}
	f.person(t, "BE", "IT", "leser")
	code, b := admin.do(http.MethodPost, base+"/rollen", map[string]any{"name": "Gruppenpflege", "aktionen": []string{"gruppe"}})
	var rolle struct{ ID string }
	json.Unmarshal([]byte(b), &rolle)
	if code != http.StatusCreated {
		t.Fatalf("Rolle: %d %s", code, b)
	}
	admin.do(http.MethodPost, base+"/rollen/"+rolle.ID+"/personen", map[string]any{"person_id": f.users["BE"]})
	eigene := f.login("BE")
	if code, b := eigene.do(http.MethodPost, pfad, map[string]any{"gruppe_id": archiv, "aktion": "hinzu", "bis": day(5)}); code != http.StatusForbidden || !strings.Contains(b, "Befristen") {
		t.Errorf("eigene Rolle befristet: %d %s", code, b)
	}
	if member("Laufwerk Archiv") || len(vorgaenge()) != 0 {
		t.Fatal("abgelehnte Befristung hat etwas geändert")
	}

	// Ungültige Tage und Formen.
	for name, body := range map[string]map[string]any{
		"gestern":         {"gruppe_id": archiv, "aktion": "hinzu", "bis": day(-1)},
		"in vier Jahren":  {"gruppe_id": archiv, "aktion": "hinzu", "bis": day(4 * 366)},
		"deutsches Datum": {"gruppe_id": archiv, "aktion": "hinzu", "bis": today.Format("02.01.2006")},
		"beim Entfernen":  {"gruppe_id": archiv, "aktion": "weg", "bis": day(5)},
	} {
		if code, b := verw.do(http.MethodPost, pfad, body); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, code, b)
		}
	}
	if member("Laufwerk Archiv") || len(vorgaenge()) != 0 {
		t.Fatal("ungültige Befristung hat etwas geändert")
	}

	// Befristen bis heute: Mitglied jetzt, Vorgang für morgen.
	code, b = verw.do(http.MethodPost, pfad, map[string]any{"gruppe_id": archiv, "aktion": "hinzu", "bis": day(0), "grund": "Vertretung"})
	if code != http.StatusOK || !member("Laufwerk Archiv") {
		t.Fatalf("befristen: %d %s", code, b)
	}
	v := vorgaenge()
	if len(v) != 1 || v[0].Status != "geplant" || v[0].Faellig != day(1) || v[0].Daten["gruppe"] != strings.ToLower(archiv) || v[0].Daten["bis"] != day(0) {
		t.Fatalf("geplanter Vorgang: %+v", v)
	}
	f.expectAudit(t, "ad.konto.gruppe_hinzu", "Laufwerk Archiv", day(0))
	f.expectAudit(t, "ad.vorgang.geplant", "gruppe_weg", "Laufwerk Archiv")
	// Leser sehen den Vorgang, abbrechen können sie ihn nicht.
	if _, b := leser.get(base + "/vorgaenge?konto=" + ina); !strings.Contains(b, "gruppe_weg") {
		t.Errorf("Leser sieht die Befristung nicht: %s", b)
	}
	if code, _ := leser.do(http.MethodDelete, base+"/vorgaenge/"+v[0].ID, nil); code < 400 {
		t.Errorf("Leser bricht ab: %d", code)
	}
	// Ein zweites Ende für dieselbe Gruppe gibt es nicht.
	if code, b := verw.do(http.MethodPost, pfad, map[string]any{"gruppe_id": archiv, "aktion": "hinzu", "bis": day(3)}); code != http.StatusConflict || !strings.Contains(b, "schon ein Ende geplant") {
		t.Errorf("zweite Befristung: %d %s", code, b)
	}

	// Am Tag danach: Der Hintergrundlauf nimmt die Gruppe weg.
	f.exec(ctx, `UPDATE openexclusa.ad_vorgaenge SET faellig_am = current_date - 1 WHERE id = $1`, v[0].ID)
	if err := f.srv.RunOperations(ctx); err != nil {
		t.Fatal(err)
	}
	if v := vorgaenge(); v[0].Status != "erledigt" || member("Laufwerk Archiv") {
		t.Fatalf("nach dem Lauf: %+v, Mitglied: %v", v, member("Laufwerk Archiv"))
	}
	f.expectAudit(t, "ad.konto.gruppe_weg", "befristet_bis", day(0))

	// Von Hand vorher entfernt: Die Befristung ist abgebrochen.
	if code, b := verw.do(http.MethodPost, pfad, map[string]any{"gruppe_id": bau, "aktion": "hinzu", "bis": day(10)}); code != http.StatusOK {
		t.Fatalf("Bau befristen: %d %s", code, b)
	}
	if code, b := verw.do(http.MethodPost, pfad, map[string]any{"gruppe_id": bau, "aktion": "weg"}); code != http.StatusOK {
		t.Fatalf("Bau entfernen: %d %s", code, b)
	}
	if v := vorgaenge(); v[len(v)-1].Status != "abgebrochen" {
		t.Errorf("Befristung nach dem Entfernen: %+v", v[len(v)-1])
	}

	// Liegt die Gruppe am Tag nicht mehr in einer OU mit Freigabe „Ändern“, bleibt sie.
	if code, b := verw.do(http.MethodPost, pfad, map[string]any{"gruppe_id": bau, "aktion": "hinzu", "bis": day(0)}); code != http.StatusOK {
		t.Fatalf("Bau befristen: %d %s", code, b)
	}
	v = vorgaenge()
	bauPlan := v[len(v)-1]
	f.exec(ctx, `UPDATE openexclusa.ad_freigaben SET modus = 'lesen' WHERE tenant_id = $1 AND upper(dn) LIKE 'OU=GRUPPEN,%'`, tenant)
	f.exec(ctx, `UPDATE openexclusa.ad_vorgaenge SET faellig_am = current_date - 1 WHERE id = $1`, bauPlan.ID)
	err := f.srv.RunOperations(ctx)
	f.exec(ctx, `UPDATE openexclusa.ad_freigaben SET modus = 'schreiben' WHERE tenant_id = $1 AND upper(dn) LIKE 'OU=GRUPPEN,%'`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if v := vorgaenge(); v[len(v)-1].Status != "fehler" || !member("Abteilung Bau") {
		t.Errorf("Gruppe außerhalb der Freigaben: %+v, Mitglied %v", v[len(v)-1], member("Abteilung Bau"))
	}
	verw.do(http.MethodPost, pfad, map[string]any{"gruppe_id": bau, "aktion": "weg"})

	// Vier-Augen: Das Datum kommt mit; geplant wird bei der Bestätigung.
	admin.do(http.MethodPut, base+"/sicherheit", map[string]any{"vier_augen": []string{"gruppe"}, "drossel_minute": 500, "drossel_stunde": 5000})
	code, b = verw.do(http.MethodPost, pfad, map[string]any{"gruppe_id": archiv, "aktion": "hinzu", "bis": day(2)})
	var wait struct{ Bestaetigung string }
	json.Unmarshal([]byte(b), &wait)
	if code != http.StatusAccepted || member("Laufwerk Archiv") {
		t.Fatalf("Vier-Augen: %d %s", code, b)
	}
	if code, b := admin.do(http.MethodPost, base+"/bestaetigungen/"+wait.Bestaetigung+"/ausfuehren", nil); code != http.StatusOK {
		t.Fatalf("bestätigen: %d %s", code, b)
	}
	admin.do(http.MethodPut, base+"/sicherheit", map[string]any{"vier_augen": []string{}, "drossel_minute": 500, "drossel_stunde": 5000})
	v = vorgaenge()
	last := v[len(v)-1]
	if !member("Laufwerk Archiv") || last.Status != "geplant" || last.Faellig != day(3) {
		t.Fatalf("nach der Bestätigung: Mitglied %v, %+v", member("Laufwerk Archiv"), last)
	}

	// Wird die Gruppe inzwischen einer Rolle zugeordnet, fasst der Lauf sie nicht an.
	f.exec(ctx, `INSERT INTO openexclusa.directory_groups (directory_id, tenant_id, group_dn, target_kind, target_tenant, role)
		VALUES ($1, $2, $3, 'tenant_role', $2, 'leser')`, dir, tenant, archivDN)
	f.exec(ctx, `UPDATE openexclusa.ad_vorgaenge SET faellig_am = current_date - 1 WHERE id = $1`, last.ID)
	if err := f.srv.RunOperations(ctx); err != nil {
		t.Fatal(err)
	}
	v = vorgaenge()
	if v[len(v)-1].Status != "fehler" || !member("Laufwerk Archiv") {
		t.Errorf("Gruppe mit Rolle: %+v, Mitglied %v", v[len(v)-1], member("Laufwerk Archiv"))
	}
	f.expectAudit(t, "ad.konto.fehlgeschlagen.gruppe_weg", "ina.kranich", "fehler")
	// Aufräumen: Zuordnung weg, Gruppe weg.
	f.exec(ctx, `DELETE FROM openexclusa.directory_groups WHERE directory_id = $1 AND group_dn = $2`, dir, archivDN)
	if code, b := verw.do(http.MethodPost, pfad, map[string]any{"gruppe_id": archiv, "aktion": "weg"}); code != http.StatusOK {
		t.Errorf("aufräumen: %d %s", code, b)
	}
	// Die Datenbank sichert dasselbe: Befristung nur mit Gruppe und Tag,
	// beim Austritt weiter höchstens ein offener Vorgang je Konto.
	g, _ := adObjektGUID(ina)
	ins := func(art, daten string) error {
		_, err := f.owner.Exec(ctx, `INSERT INTO openexclusa.ad_vorgaenge (tenant_id, directory_id, konto_guid, konto_name, art, faellig_am, daten, erstellt_von)
			VALUES ($1, $2, $3, 'ina.kranich', $4, current_date + 30, $5::jsonb, $6)`, tenant, dir, g, art, daten, f.users["V"])
		return err
	}
	for name, daten := range map[string]string{"ohne Gruppe": `{"bis": "2030-01-01", "gruppe_dn": "CN=x"}`,
		"ohne Tag":         `{"gruppe": "` + strings.ToLower(archiv) + `", "gruppe_dn": "CN=x"}`,
		"Gruppe kein GUID": `{"gruppe": "CN=x", "gruppe_dn": "CN=x", "bis": "2030-01-01"}`} {
		if err := ins("gruppe_weg", daten); err == nil {
			t.Errorf("Befristung %s angenommen", name)
		}
	}
	if err := ins("austritt", `{}`); err != nil {
		t.Fatal(err)
	}
	if err := ins("austritt", `{"gruppe": "egal"}`); err == nil {
		t.Error("zweiter offener Austritt angenommen")
	}
	f.exec(ctx, `DELETE FROM openexclusa.ad_vorgaenge WHERE tenant_id = $1 AND art = 'austritt'`, tenant)
	// Höchstens 5000 offene Befristungen je Mandant.
	f.exec(ctx, `DELETE FROM openexclusa.ad_vorgaenge WHERE tenant_id = $1`, tenant)
	f.exec(ctx, `INSERT INTO openexclusa.ad_vorgaenge (tenant_id, directory_id, konto_guid, konto_name, art, faellig_am, daten, erstellt_von)
		SELECT $1, $2, $3, 'ina.kranich', 'gruppe_weg', current_date + 30,
		       jsonb_build_object('gruppe', gen_random_uuid()::text, 'gruppe_dn', 'CN=x', 'bis', '2030-01-01'), $4
		  FROM generate_series(1, 5000)`, tenant, dir, g, f.users["V"])
	if err := ins("gruppe_weg", `{"gruppe": "`+strings.ToLower(archiv)+`", "gruppe_dn": "CN=x", "bis": "2030-01-01"}`); err == nil || !strings.Contains(err.Error(), "5000") {
		t.Errorf("Befristung Nummer 5001: %v", err)
	}
	f.exec(ctx, `DELETE FROM openexclusa.ad_vorgaenge WHERE tenant_id = $1`, tenant)
	_ = inaDN
	_ = ous
	_ = groups
}
