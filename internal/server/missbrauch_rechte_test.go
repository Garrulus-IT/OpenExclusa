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

// Berechtigungsantrag für Bestandskonten gegen das Test-AD: eine Leitung nur
// für Konten und Katalogeinträge ihrer Einheiten; Besitzer stimmen zuerst zu;
// ausgeführt wird erst durch Verwalter oder Admins, mit ihren Rechten.
func (f *fixture) probeRechte(t *testing.T, env, base string, ous, groups map[string]string) {
	f.ohneDrossel(t)
	ctx := context.Background()
	p := strings.Split(env, "|")
	tenant := f.tenants["IT"]
	f.person(t, "RL", "IT", "antrag") // Leitung Abteilung A
	f.person(t, "RO", "IT", "antrag") // Besitzer von „Abteilung Bau“
	admin, verw, leser, fremd := f.login("A"), f.login("V"), f.login("L"), f.login("G")
	rl, ro := f.login("RL"), f.login("RO")
	ina, _ := adObjekt(t, p, "(sAMAccountName=ina.kranich)")
	eva, _ := adObjekt(t, p, "(sAMAccountName=eva.fuchs)")
	adm, _ := adObjekt(t, p, "(sAMAccountName=adm-test)")
	archiv, _ := adObjekt(t, p, "(&(objectClass=group)(cn=Laufwerk Archiv))")
	bau, _ := adObjekt(t, p, "(&(objectClass=group)(cn=Abteilung Bau))")
	projekte, _ := adObjekt(t, p, "(&(objectClass=group)(cn=Laufwerk Projekte))")
	innen, _ := adObjekt(t, p, "(&(objectClass=group)(cn=Zugriff-Innen))")
	abtA, test := ous["OU=Abteilung A,"], ous["OU=Test,"]
	pfad := base + "/konten/" + ina + "/gruppen"
	member := func(group string) bool {
		_, b := admin.get(base + "/konten/" + ina)
		return strings.Contains(strings.ToLower(b), strings.ToLower("CN="+group+","))
	}
	sauber := func() {
		f.exec(ctx, `DELETE FROM openexclusa.ad_rechteantraege WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_katalog WHERE tenant_id = $1 AND name LIKE 'Probe %'`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_gruppen_besitzer WHERE tenant_id = $1 AND user_id = $2`, tenant, f.users["RO"])
		f.exec(ctx, `DELETE FROM openexclusa.ad_leitungen WHERE tenant_id = $1 AND user_id = $2`, tenant, f.users["RL"])
		f.exec(ctx, `UPDATE openexclusa.ad_freigaben SET modus = 'schreiben' WHERE tenant_id = $1 AND upper(dn) LIKE 'OU=GRUPPEN,%'`, tenant)
		admin.do(http.MethodPost, pfad, map[string]any{"gruppe_id": archiv, "aktion": "weg"})
		admin.do(http.MethodPost, pfad, map[string]any{"gruppe_id": bau, "aktion": "weg"})
		admin.do(http.MethodPost, base+"/konten/"+eva+"/gruppen", map[string]any{"gruppe_id": archiv, "aktion": "weg"})
	}
	sauber()
	t.Cleanup(sauber)
	if code, b := admin.do(http.MethodPost, base+"/leitungen", map[string]any{"ou_id": abtA, "person_id": f.users["RL"], "gueltig_ab": "2026-01-01"}); code >= 300 {
		t.Fatalf("Leitung: %d %s", code, b)
	}
	katalog := func(name, gruppe, einheit string) string {
		code, b := admin.do(http.MethodPost, base+"/katalog", map[string]any{"art": "laufwerk", "name": name, "gruppe_id": gruppe, "einheit_id": einheit})
		var o struct{ ID string }
		json.Unmarshal([]byte(b), &o)
		if code >= 300 || o.ID == "" {
			t.Fatalf("Katalog %s: %d %s", name, code, b)
		}
		return o.ID
	}
	kArchiv := katalog("Probe Archiv", archiv, abtA)
	kBau := katalog("Probe Bau", bau, abtA)
	kProjekte := katalog("Probe Projekte", projekte, test)
	kInnen := katalog("Probe Innen", innen, test)
	if code, b := admin.do(http.MethodPost, base+"/gruppen/"+bau+"/besitzer", map[string]any{"person_id": f.users["RO"]}); code >= 300 {
		t.Fatalf("Besitzer: %d %s", code, b)
	}
	rpfad := "/api/v1/rechte/" + tenant
	stellen := func(c *client, konto string, ks ...string) (int, string) {
		return c.do(http.MethodPost, rpfad, map[string]any{"konto_id": konto, "katalog": ks, "grund": "Projekt Nord"})
	}

	// Stellen: Leitung nur in ihrer Einheit und nur mit Einträgen ihrer Einheit.
	code, b := stellen(rl, ina, kArchiv, kBau)
	if code != http.StatusCreated {
		t.Fatalf("stellen: %d %s", code, b)
	}
	f.expectAudit(t, "ad.rechteantrag.gestellt", "Probe Archiv", "Projekt Nord")
	for name, c := range map[string]func() (int, string){
		"Eintrag einer fremden Einheit": func() (int, string) { return stellen(rl, ina, kProjekte) },
		"Konto außerhalb der Einheit":   func() (int, string) { return stellen(rl, eva, kArchiv) },
		"geschütztes Konto (IT)":        func() (int, string) { return stellen(admin, adm, kProjekte) },
		"Leser":                         func() (int, string) { return stellen(leser, ina, kArchiv) },
		"fremder Mandant":               func() (int, string) { return stellen(fremd, ina, kArchiv) },
		"Besitzer ohne Leitung":         func() (int, string) { return stellen(ro, ina, kBau) },
	} {
		if code, b := c(); code < 400 {
			t.Errorf("%s: %d %s", name, code, b)
		}
	}
	if code, b := stellen(rl, ina, kArchiv); code != http.StatusConflict || !strings.Contains(b, "läuft schon") {
		t.Errorf("doppelt: %d %s", code, b)
	}
	if code, b := stellen(verw, ina, kInnen); code != http.StatusCreated || !strings.Contains(b, `"schon_mitglied":["Probe Innen"]`) || !strings.Contains(b, `"antraege":[]`) {
		t.Errorf("schon Mitglied: %d %s", code, b)
	}

	type antrag struct {
		ID     string `json:"id"`
		Sicht  string `json:"sicht"`
		Name   string `json:"katalog_name"`
		Status string `json:"status"`
		Fehler string `json:"fehler"`
	}
	liste := func(c *client) map[string]antrag {
		code, b := c.get(rpfad)
		if code != http.StatusOK {
			return nil
		}
		var o struct{ Antraege []antrag }
		json.Unmarshal([]byte(b), &o)
		out := map[string]antrag{}
		for _, a := range o.Antraege { // neueste zuerst
			if _, ok := out[a.Name]; !ok {
				out[a.Name] = a
			}
		}
		return out
	}
	mine := liste(rl)
	if mine["Probe Archiv"].Status != "offen" || mine["Probe Bau"].Status != "besitzer" || mine["Probe Bau"].Sicht != "eigen" {
		t.Fatalf("eigene Liste: %+v", mine)
	}
	if o := liste(ro); len(o) != 1 || o["Probe Bau"].Sicht != "besitzer" {
		t.Errorf("Liste des Besitzers: %+v", o)
	}
	if o := liste(verw); len(o) != 2 || o["Probe Archiv"].Sicht != "it" {
		t.Errorf("Liste der IT: %+v", o)
	}
	for who, c := range map[string]*client{"L": leser, "G": fremd} {
		if o := liste(c); len(o) != 0 {
			t.Errorf("%s sieht Anträge: %+v", who, o)
		}
	}
	idArchiv, idBau := mine["Probe Archiv"].ID, mine["Probe Bau"].ID

	// Besitzer: nur über die eigene Gruppe; die IT erst danach.
	besitzer := func(c *client, id string, ja bool) (int, string) {
		return c.do(http.MethodPost, rpfad+"/"+id+"/besitzer", map[string]any{"ja": ja, "text": "passt"})
	}
	entscheiden := func(c *client, id string, ja bool) (int, string) {
		return c.do(http.MethodPost, rpfad+"/"+id+"/entscheiden", map[string]any{"ja": ja, "text": "ok"})
	}
	if code, b := entscheiden(verw, idBau, true); code != http.StatusConflict || !strings.Contains(b, "nicht bei der IT") || member("Abteilung Bau") {
		t.Errorf("IT vor dem Besitzer: %d %s", code, b)
	}
	for who, c := range map[string]*client{"RL": rl, "V": verw, "L": leser} {
		if code, _ := besitzer(c, idBau, true); code != http.StatusNotFound {
			t.Errorf("%s stimmt als Besitzer zu: %d", who, code)
		}
	}
	if code, _ := besitzer(ro, idArchiv, true); code != http.StatusNotFound {
		t.Errorf("Besitzer einer anderen Gruppe: %d", code)
	}
	if code, b := besitzer(ro, idBau, true); code != http.StatusOK {
		t.Fatalf("Besitzer: %d %s", code, b)
	}
	if member("Abteilung Bau") {
		t.Fatal("die Zustimmung des Besitzers allein hat schon aufgenommen")
	}
	if code, _ := besitzer(ro, idBau, true); code != http.StatusConflict {
		t.Errorf("zweite Zustimmung: %d", code)
	}

	// IT: nur Verwalter und Admins; Ausführung mit ihren Rechten.
	for who, c := range map[string]*client{"L": leser, "RL": rl, "RO": ro, "G": fremd} {
		if code, _ := entscheiden(c, idArchiv, true); code < 400 {
			t.Errorf("%s entscheidet: %d", who, code)
		}
	}
	if member("Laufwerk Archiv") {
		t.Fatal("abgelehnte Entscheidung hat aufgenommen")
	}
	if code, b := entscheiden(verw, idArchiv, true); code != http.StatusOK || !strings.Contains(b, "erledigt") || !member("Laufwerk Archiv") {
		t.Fatalf("ausführen: %d %s", code, b)
	}
	f.expectAudit(t, "ad.konto.gruppe_hinzu", "rechteantrag", idArchiv)
	if code, _ := entscheiden(verw, idArchiv, true); code != http.StatusConflict {
		t.Errorf("zweimal ausführen: %d", code)
	}
	// Gruppe nicht mehr in einer OU mit Freigabe „Ändern“: Fehler, nichts geändert.
	f.exec(ctx, `UPDATE openexclusa.ad_freigaben SET modus = 'lesen' WHERE tenant_id = $1 AND upper(dn) LIKE 'OU=GRUPPEN,%'`, tenant)
	code, b = entscheiden(admin, idBau, true)
	f.exec(ctx, `UPDATE openexclusa.ad_freigaben SET modus = 'schreiben' WHERE tenant_id = $1 AND upper(dn) LIKE 'OU=GRUPPEN,%'`, tenant)
	if code != http.StatusOK || !strings.Contains(b, `"fehler"`) || member("Abteilung Bau") || liste(rl)["Probe Bau"].Status != "fehler" {
		t.Errorf("außerhalb der Freigabe: %d %s", code, b)
	}

	// Ablehnen, Zurückziehen, eigener Antrag.
	if code, b := stellen(rl, ina, kBau); code != http.StatusCreated {
		t.Fatalf("neu stellen: %d %s", code, b)
	}
	idBau = liste(rl)["Probe Bau"].ID
	if code, _ := rl.do(http.MethodPost, "/api/v1/rechte/00000000-0000-4000-8000-000000000001/"+idBau+"/zurueckziehen", nil); code != http.StatusNotFound ||
		liste(rl)["Probe Bau"].Status != "besitzer" {
		t.Errorf("Mandant in der Adresse vertauscht: %d", code)
	}
	for who, c := range map[string]*client{"RO": ro, "V": verw, "A": admin} {
		if code, _ := c.do(http.MethodPost, rpfad+"/"+idBau+"/zurueckziehen", nil); code != http.StatusNotFound {
			t.Errorf("%s zieht einen fremden Antrag zurück: %d", who, code)
		}
	}
	if code, _ := rl.do(http.MethodPost, rpfad+"/"+idBau+"/zurueckziehen", nil); code != http.StatusOK || liste(rl)["Probe Bau"].Status != "zurueckgezogen" {
		t.Errorf("zurückziehen: %d", code)
	}
	if code, _ := besitzer(ro, idBau, true); code != http.StatusConflict {
		t.Errorf("Zustimmung nach dem Zurückziehen: %d", code)
	}
	// eva.fuchs ist schon in „Laufwerk Projekte“; die IT beantragt „Archiv“.
	if code, b := stellen(verw, eva, kArchiv); code != http.StatusCreated || strings.Contains(b, `"antraege":[]`) {
		t.Fatalf("IT stellt: %d %s", code, b)
	}
	idProjekte := liste(verw)["Probe Archiv"].ID
	if code, b := entscheiden(verw, idProjekte, true); code != http.StatusForbidden || !strings.Contains(b, "andere Person") {
		t.Errorf("eigener Antrag: %d %s", code, b)
	}
	if code, b := entscheiden(admin, idProjekte, false); code != http.StatusOK || liste(verw)["Probe Archiv"].Status != "abgelehnt" {
		t.Errorf("ablehnen: %d %s", code, b)
	}

	// Die Datenbank allein.
	if err := f.asUser(ctx, "RL", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE openexclusa.ad_rechteantraege SET status = 'offen' WHERE id = $1`, idBau)
		return err
	}); err == nil {
		t.Error("Leitung ändert per SQL")
	}
	if err := f.asUser(ctx, "RL", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_rechteantrag_ergebnis($1, true, '')`, idArchiv)
		return err
	}); err == nil {
		t.Error("Leitung meldet ein Ergebnis per SQL")
	}
	if err := f.asUser(ctx, "RL", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_rechteantrag_stellen($1, $2, decode('00112233445566778899aabbccddeeff','hex'), 'CN=x,OU=Test,DC=bs,DC=test', 'x', 'x', '')`, tenant, kArchiv)
		return err
	}); err == nil {
		t.Error("Leitung stellt per SQL für ein Konto außerhalb ihrer Einheit")
	}
	var n int
	if err := f.asUser(ctx, "L", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM openexclusa.ad_rechteantraege`).Scan(&n)
	}); err != nil || n != 0 {
		t.Errorf("Leser liest Anträge per SQL: %d %v", n, err)
	}
	_ = groups
}
