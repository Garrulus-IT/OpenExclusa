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

// Gruppen mit Besitzer gegen das Test-AD: nur Admins tragen Besitzer ein;
// Aufnahmen von anderen werden zu Anfragen; nur ein Besitzer entscheidet,
// nie die anfragende Person; ausgeführt wird im Namen der anfragenden Person
// mit allen Prüfungen.
func (f *fixture) probeBesitzer(t *testing.T, env, base string, ous, groups map[string]string) {
	f.ohneDrossel(t)
	ctx := context.Background()
	p := strings.Split(env, "|")
	tenant := f.tenants["IT"]
	f.person(t, "BO", "IT", "antrag") // Leitung, ohne Zugriff aufs Verzeichnis
	f.person(t, "BO2", "IT", "antrag")
	admin, verw, leser, fremd, bo, bo2 := f.login("A"), f.login("V"), f.login("L"), f.login("G"), f.login("BO"), f.login("BO2")
	ina, _ := adObjekt(t, p, "(sAMAccountName=ina.kranich)")
	archiv, archivDN := adObjekt(t, p, "(&(objectClass=group)(cn=Laufwerk Archiv))")
	bau, _ := adObjekt(t, p, "(&(objectClass=group)(cn=Abteilung Bau))")
	rolle, _ := adObjekt(t, p, "(&(objectClass=group)(cn=IT-Admins))")
	aussen, _ := adObjekt(t, p, "(&(objectClass=group)(cn=Zugriff-Aussen))")
	var dir string
	f.owner.QueryRow(ctx, `SELECT id::text FROM openexclusa.directories WHERE tenant_id = $1 AND ad_verwaltung`, tenant).Scan(&dir)
	pfad := base + "/konten/" + ina + "/gruppen"
	member := func(group string) bool {
		_, b := admin.get(base + "/konten/" + ina)
		return strings.Contains(strings.ToLower(b), strings.ToLower("CN="+group+","))
	}
	sauber := func() {
		f.exec(ctx, `DELETE FROM openexclusa.ad_gruppen_anfragen WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_gruppen_besitzer WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_vorgaenge WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_sicherheit WHERE tenant_id = $1`, tenant)
		for _, g := range []string{archiv, bau} {
			admin.do(http.MethodPost, pfad, map[string]any{"gruppe_id": g, "aktion": "weg"})
		}
	}
	sauber()
	t.Cleanup(sauber)
	owner := func(c *client, group, person string) int {
		code, _ := c.do(http.MethodPost, base+"/gruppen/"+group+"/besitzer", map[string]any{"person_id": person})
		return code
	}

	// Besitzer eintragen: nur Admins, nur Personen des Mandanten, nur vergebbare Gruppen.
	for who, c := range map[string]*client{"V": verw, "L": leser, "BO": bo, "G": fremd} {
		if code := owner(c, archiv, f.users["BO"]); code < 400 {
			t.Errorf("%s trägt einen Besitzer ein: %d", who, code)
		}
	}
	if code := owner(admin, archiv, f.users["G"]); code != http.StatusBadRequest {
		t.Errorf("Besitzer aus fremdem Mandanten: %d", code)
	}
	if code := owner(admin, rolle, f.users["BO"]); code < 400 {
		t.Errorf("Besitzer einer geschützten Gruppe: %d", code)
	}
	if code := owner(admin, aussen, f.users["BO"]); code != http.StatusNotFound {
		t.Errorf("Besitzer einer Gruppe außerhalb der Freigaben: %d", code)
	}
	f.exec(ctx, `UPDATE openexclusa.ad_freigaben SET modus = 'lesen' WHERE tenant_id = $1 AND upper(dn) LIKE 'OU=GRUPPEN,%'`, tenant)
	code := owner(admin, bau, f.users["BO"])
	f.exec(ctx, `UPDATE openexclusa.ad_freigaben SET modus = 'schreiben' WHERE tenant_id = $1 AND upper(dn) LIKE 'OU=GRUPPEN,%'`, tenant)
	if code != http.StatusForbidden {
		t.Errorf("Besitzer einer Gruppe in einer OU nur zum Lesen: %d", code)
	}
	if code := owner(admin, archiv, f.users["BO"]); code != http.StatusNoContent {
		t.Fatalf("Besitzer eintragen: %d", code)
	}
	if code := owner(admin, archiv, f.users["BO"]); code != http.StatusConflict {
		t.Errorf("doppelt: %d", code)
	}
	f.expectAudit(t, "ad.gruppe.besitzer_eingetragen", "Laufwerk Archiv", f.users["BO"])
	if code, b := leser.get(base + "/gruppen/" + archiv + "/besitzer"); code != http.StatusOK || !strings.Contains(b, "bo-") && !strings.Contains(b, f.users["BO"]) {
		t.Errorf("Besitzer lesen: %d %s", code, b)
	}
	if code, _ := fremd.get(base + "/gruppen/" + archiv + "/besitzer"); code != http.StatusNotFound {
		t.Errorf("fremder Admin liest Besitzer: %d", code)
	}

	// Aufnehmen ohne Besitz: Anfrage, im Verzeichnis ändert sich nichts.
	var b string
	code, b = verw.do(http.MethodPost, pfad, map[string]any{"gruppe_id": archiv, "aktion": "hinzu", "grund": "Projekt"})
	var anfrage struct {
		Anfrage  string
		Besitzer []string
	}
	json.Unmarshal([]byte(b), &anfrage)
	if code != http.StatusAccepted || anfrage.Anfrage == "" || len(anfrage.Besitzer) != 1 || member("Laufwerk Archiv") {
		t.Fatalf("Anfrage: %d %s", code, b)
	}
	f.expectAudit(t, "ad.gruppe.anfrage_gestellt", "Laufwerk Archiv", "ina.kranich")
	if code, b := verw.do(http.MethodPost, pfad, map[string]any{"gruppe_id": archiv, "aktion": "hinzu"}); code != http.StatusConflict {
		t.Errorf("zweite Anfrage: %d %s", code, b)
	}
	// Wer was sieht.
	liste := func(c *client) map[string]string {
		code, b := c.get("/api/v1/besitz/" + tenant + "/anfragen")
		if code != http.StatusOK {
			t.Fatalf("Liste: %d %s", code, b)
		}
		var o struct {
			Anfragen []struct{ ID, Sicht, Status string }
		}
		json.Unmarshal([]byte(b), &o)
		out := map[string]string{}
		for _, a := range o.Anfragen {
			out[a.ID] = a.Sicht + "/" + a.Status
		}
		return out
	}
	if v := liste(bo)[anfrage.Anfrage]; v != "besitzer/offen" {
		t.Errorf("Besitzer sieht: %q", v)
	}
	if v := liste(verw)[anfrage.Anfrage]; v != "eigen/offen" {
		t.Errorf("Verwalter sieht: %q", v)
	}
	for who, c := range map[string]*client{"L": leser, "BO2": bo2} {
		if v, ok := liste(c)[anfrage.Anfrage]; ok {
			t.Errorf("%s sieht die Anfrage: %q", who, v)
		}
	}
	if code, _ := fremd.get("/api/v1/besitz/" + f.tenants["IT"] + "/anfragen"); code >= 300 {
		// Der fremde Admin bekommt eine leere Liste oder nichts; nie die Anfrage.
	} else if _, ok := liste(fremd)[anfrage.Anfrage]; ok {
		t.Error("fremder Admin sieht die Anfrage")
	}
	// Entscheiden: nur ein Besitzer.
	entscheide := func(c *client, id, was string) (int, string) {
		return c.do(http.MethodPost, "/api/v1/besitz/"+tenant+"/anfragen/"+id+"/"+was, map[string]any{"text": "ok"})
	}
	for who, c := range map[string]*client{"V": verw, "A": admin, "L": leser, "BO2": bo2, "G": fremd} {
		if code, _ := entscheide(c, anfrage.Anfrage, "zustimmen"); code < 400 {
			t.Errorf("%s stimmt zu: %d", who, code)
		}
	}
	if member("Laufwerk Archiv") {
		t.Fatal("Aufnahme ohne Zustimmung des Besitzers")
	}
	// Ablehnen.
	if code, b := entscheide(bo, anfrage.Anfrage, "ablehnen"); code != http.StatusOK {
		t.Fatalf("ablehnen: %d %s", code, b)
	}
	if code, _ := entscheide(bo, anfrage.Anfrage, "zustimmen"); code != http.StatusConflict || member("Laufwerk Archiv") {
		t.Errorf("Zustimmung nach Ablehnung: %d", code)
	}
	f.expectAudit(t, "ad.gruppe.anfrage_abgelehnt", "Laufwerk Archiv", "ina.kranich")

	// Zustimmen: ausgeführt im Namen der anfragenden Person, mit Befristung.
	code, b = verw.do(http.MethodPost, pfad, map[string]any{"gruppe_id": archiv, "aktion": "hinzu", "bis": todayBerlin().AddDate(0, 0, 5).Format(dayFormat)})
	json.Unmarshal([]byte(b), &anfrage)
	if code != http.StatusAccepted {
		t.Fatalf("zweite Anfrage: %d %s", code, b)
	}
	if code, b := entscheide(bo, anfrage.Anfrage, "zustimmen"); code != http.StatusOK || !member("Laufwerk Archiv") {
		t.Fatalf("zustimmen: %d %s", code, b)
	}
	f.expectAudit(t, "ad.konto.gruppe_hinzu", "zugestimmt_von", f.users["BO"])
	f.expectAudit(t, "ad.gruppe.anfrage_erledigt", "Laufwerk Archiv", "ina.kranich")
	var von string
	f.owner.QueryRow(ctx, `SELECT erstellt_von::text FROM openexclusa.ad_vorgaenge WHERE tenant_id = $1 AND art = 'gruppe_weg' AND status = 'geplant'`, tenant).Scan(&von)
	if von != f.users["V"] {
		t.Errorf("Befristung geplant von %q, erwartet die anfragende Person", von)
	}
	// Entfernen braucht keine Zustimmung (und bricht die Befristung ab).
	if code, b := verw.do(http.MethodPost, pfad, map[string]any{"gruppe_id": archiv, "aktion": "weg"}); code != http.StatusOK || member("Laufwerk Archiv") {
		t.Errorf("entfernen: %d %s", code, b)
	}

	// Hat die anfragende Person ihre Rolle verloren, wird nichts ausgeführt.
	code, b = verw.do(http.MethodPost, pfad, map[string]any{"gruppe_id": archiv, "aktion": "hinzu"})
	json.Unmarshal([]byte(b), &anfrage)
	f.exec(ctx, `UPDATE openexclusa.role_assignments SET role = 'leser' WHERE user_id = $1 AND tenant_id = $2`, f.users["V"], tenant)
	code, b = entscheide(bo, anfrage.Anfrage, "zustimmen")
	f.exec(ctx, `UPDATE openexclusa.role_assignments SET role = 'verwalter' WHERE user_id = $1 AND tenant_id = $2`, f.users["V"], tenant)
	if code < 400 || member("Laufwerk Archiv") {
		t.Errorf("Zustimmung nach Rollenverlust: %d %s", code, b)
	}
	if v := liste(bo)[anfrage.Anfrage]; v != "besitzer/fehler" {
		t.Errorf("Status nach Rollenverlust: %q", v)
	}

	// Wird die Gruppe vor der Zustimmung einer Rolle zugeordnet, bleibt sie unberührt.
	code, b = verw.do(http.MethodPost, pfad, map[string]any{"gruppe_id": archiv, "aktion": "hinzu"})
	json.Unmarshal([]byte(b), &anfrage)
	f.exec(ctx, `INSERT INTO openexclusa.directory_groups (directory_id, tenant_id, group_dn, target_kind, target_tenant, role)
		VALUES ($1, $2, $3, 'tenant_role', $2, 'leser')`, dir, tenant, archivDN)
	code, _ = entscheide(bo, anfrage.Anfrage, "zustimmen")
	f.exec(ctx, `DELETE FROM openexclusa.directory_groups WHERE directory_id = $1 AND group_dn = $2`, dir, archivDN)
	if code < 400 || member("Laufwerk Archiv") {
		t.Errorf("Zustimmung für eine Gruppe mit Rolle: %d", code)
	}

	// Liegt die Gruppe beim Zustimmen nicht mehr in einer OU mit Freigabe „Ändern“, bleibt alles.
	if code := owner(admin, bau, f.users["BO"]); code != http.StatusNoContent {
		t.Fatalf("Besitzer für Bau: %d", code)
	}
	code, b = verw.do(http.MethodPost, pfad, map[string]any{"gruppe_id": bau, "aktion": "hinzu"})
	json.Unmarshal([]byte(b), &anfrage)
	f.exec(ctx, `UPDATE openexclusa.ad_freigaben SET modus = 'lesen' WHERE tenant_id = $1 AND upper(dn) LIKE 'OU=GRUPPEN,%'`, tenant)
	code, _ = entscheide(bo, anfrage.Anfrage, "zustimmen")
	f.exec(ctx, `UPDATE openexclusa.ad_freigaben SET modus = 'schreiben' WHERE tenant_id = $1 AND upper(dn) LIKE 'OU=GRUPPEN,%'`, tenant)
	if code < 400 || member("Abteilung Bau") {
		t.Errorf("Zustimmung für eine Gruppe, die nicht mehr zum Ändern freigegeben ist: %d", code)
	}
	// Besitzer entfernen: nur Admins.
	for who, c := range map[string]*client{"V": verw, "BO": bo, "L": leser} {
		if code, _ := c.do(http.MethodDelete, base+"/gruppen/"+bau+"/besitzer/"+f.users["BO"], nil); code < 400 {
			t.Errorf("%s entfernt einen Besitzer: %d", who, code)
		}
	}
	if code, _ := admin.do(http.MethodDelete, base+"/gruppen/"+bau+"/besitzer/"+f.users["BO"], nil); code != http.StatusNoContent {
		t.Errorf("Admin entfernt einen Besitzer: %d", code)
	}
	f.expectAudit(t, "ad.gruppe.besitzer_entfernt", "Abteilung Bau", f.users["BO"])

	// Abgelaufen nach 14 Tagen.
	code, b = verw.do(http.MethodPost, pfad, map[string]any{"gruppe_id": archiv, "aktion": "hinzu"})
	json.Unmarshal([]byte(b), &anfrage)
	f.exec(ctx, `UPDATE openexclusa.ad_gruppen_anfragen SET beantragt_am = now() - interval '15 days' WHERE id = $1`, anfrage.Anfrage)
	if code, _ := entscheide(bo, anfrage.Anfrage, "zustimmen"); code != http.StatusGone || member("Laufwerk Archiv") {
		t.Errorf("abgelaufene Anfrage: %d", code)
	}

	// Wird die anfragende Person selbst Besitzer, entscheidet sie trotzdem
	// nicht über die eigene Anfrage.
	code, b = verw.do(http.MethodPost, pfad, map[string]any{"gruppe_id": archiv, "aktion": "hinzu"})
	json.Unmarshal([]byte(b), &anfrage)
	if code := owner(admin, archiv, f.users["V"]); code != http.StatusNoContent {
		t.Fatalf("Verwalter als zweiter Besitzer: %d", code)
	}
	if code, _ := entscheide(verw, anfrage.Anfrage, "zustimmen"); code != http.StatusForbidden || member("Laufwerk Archiv") {
		t.Errorf("Zustimmung zur eigenen Anfrage: %d", code)
	}
	admin.do(http.MethodDelete, base+"/gruppen/"+archiv+"/besitzer/"+f.users["V"], nil)
	verw.do(http.MethodPost, "/api/v1/besitz/"+tenant+"/anfragen/"+anfrage.Anfrage+"/zurueckziehen", nil)

	// Zurückziehen: nur die anfragende Person oder ein Admin.
	code, b = verw.do(http.MethodPost, pfad, map[string]any{"gruppe_id": archiv, "aktion": "hinzu"})
	json.Unmarshal([]byte(b), &anfrage)
	for who, c := range map[string]*client{"L": leser, "BO": bo, "G": fremd} {
		if code, _ := c.do(http.MethodPost, "/api/v1/besitz/"+tenant+"/anfragen/"+anfrage.Anfrage+"/zurueckziehen", nil); code < 400 {
			t.Errorf("%s zieht zurück: %d", who, code)
		}
	}
	if code, _ := verw.do(http.MethodPost, "/api/v1/besitz/"+tenant+"/anfragen/"+anfrage.Anfrage+"/zurueckziehen", nil); code != http.StatusNoContent {
		t.Errorf("zurückziehen: %d", code)
	}

	// Ein Besitzer mit Zugriff aufs Verzeichnis nimmt direkt auf.
	if code := owner(admin, bau, f.users["V"]); code != http.StatusNoContent {
		t.Fatalf("Verwalter als Besitzer: %d", code)
	}
	if code, b := verw.do(http.MethodPost, pfad, map[string]any{"gruppe_id": bau, "aktion": "hinzu"}); code != http.StatusOK || !member("Abteilung Bau") {
		t.Errorf("Besitzer nimmt auf: %d %s", code, b)
	}
	// Ohne Recht auf „Gruppen ändern“ entsteht auch keine Anfrage.
	f.person(t, "BX", "IT", "leser")
	code, b = admin.do(http.MethodPost, base+"/rollen", map[string]any{"name": "Nur entsperren", "aktionen": []string{"entsperren"}})
	var r struct{ ID string }
	json.Unmarshal([]byte(b), &r)
	admin.do(http.MethodPost, base+"/rollen/"+r.ID+"/personen", map[string]any{"person_id": f.users["BX"]})
	if code, b := f.login("BX").do(http.MethodPost, pfad, map[string]any{"gruppe_id": archiv, "aktion": "hinzu"}); code != http.StatusForbidden {
		t.Errorf("ohne Recht eine Anfrage: %d %s", code, b)
	}
	f.exec(ctx, `DELETE FROM openexclusa.ad_eigene_rollen WHERE tenant_id = $1`, tenant)

	// Die Datenbank allein: Leser stellen keine Anfrage, Verwalter entscheiden nicht.
	g, _ := adObjektGUID(archiv)
	k, _ := adObjektGUID(ina)
	if err := f.asUser(ctx, "L", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO openexclusa.ad_gruppen_anfragen (tenant_id, directory_id, gruppe_guid, gruppe_dn, konto_guid, konto_dn, konto_name, beantragt_von)
			VALUES ($1, $2, $3, 'CN=x', $4, 'CN=y', 'y', openexclusa.current_user_id())`, tenant, dir, g, k)
		return err
	}); err == nil {
		t.Error("Leser stellt eine Anfrage")
	}
	if err := f.asUser(ctx, "V", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT * FROM openexclusa.ad_gruppen_anfrage_entscheiden($1, true, '')`, anfrage.Anfrage)
		return err
	}); err == nil {
		t.Error("Verwalter entscheidet per SQL")
	}
	if err := f.asUser(ctx, "BO", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO openexclusa.ad_gruppen_besitzer (tenant_id, directory_id, gruppe_guid, gruppe_dn, user_id, erstellt_von)
			VALUES ($1, $2, $3, 'CN=x', openexclusa.current_user_id(), openexclusa.current_user_id())`, tenant, dir, g)
		return err
	}); err == nil {
		t.Error("Leitung trägt sich selbst als Besitzer ein")
	}
	// Das Ergebnis einer genehmigten Anfrage schreibt nur, wer zugestimmt hat.
	code, b = verw.do(http.MethodPost, pfad, map[string]any{"gruppe_id": archiv, "aktion": "hinzu"})
	json.Unmarshal([]byte(b), &anfrage)
	f.exec(ctx, `UPDATE openexclusa.ad_gruppen_anfragen SET status = 'genehmigt', entschieden_von = $2 WHERE id = $1`, anfrage.Anfrage, f.users["BO"])
	for _, who := range []string{"V", "A"} {
		if err := f.asUser(ctx, who, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `SELECT openexclusa.ad_gruppen_anfrage_ergebnis($1, true, '{}')`, anfrage.Anfrage)
			return err
		}); err == nil {
			t.Errorf("%s schreibt das Ergebnis einer fremden Zustimmung", who)
		}
	}
	_ = ous
	_ = groups
}
