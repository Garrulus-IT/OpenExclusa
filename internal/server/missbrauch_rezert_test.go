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

// Rezertifizierung gegen das Test-AD: nur Admins starten; jede Leitung sieht
// und entscheidet nur ihre Posten; entfernt wird erst, wenn Verwalter oder
// Admins ausführen; uneinige Leitungen entfernen nichts.
func (f *fixture) probeRezert(t *testing.T, env, base string, ous, groups map[string]string) {
	f.ohneDrossel(t)
	ctx := context.Background()
	p := strings.Split(env, "|")
	tenant := f.tenants["IT"]
	f.person(t, "RA", "IT", "antrag") // Leitung Abteilung A
	f.person(t, "RT", "IT", "antrag") // Leitung Test
	f.person(t, "RA2", "IT", "antrag")
	admin, verw, leser, fremd := f.login("A"), f.login("V"), f.login("L"), f.login("G")
	ra, rt, ra2 := f.login("RA"), f.login("RT"), f.login("RA2")
	ina, _ := adObjekt(t, p, "(sAMAccountName=ina.kranich)")
	archiv, _ := adObjekt(t, p, "(&(objectClass=group)(cn=Laufwerk Archiv))")
	innen, _ := adObjekt(t, p, "(&(objectClass=group)(cn=Zugriff-Innen))")
	bau, _ := adObjekt(t, p, "(&(objectClass=group)(cn=Abteilung Bau))")
	max, _ := adObjekt(t, p, "(sAMAccountName=max.dachs)")
	maxRaw, _ := adObjektGUID(max)
	abtA := ous["OU=Abteilung A,"]
	test := ous["OU=Test,"]
	if abtA == "" || test == "" {
		t.Fatalf("OUs fehlen: %v", ous)
	}
	pfad := base + "/konten/" + ina + "/gruppen"
	member := func(group string) bool {
		_, b := admin.get(base + "/konten/" + ina)
		return strings.Contains(strings.ToLower(b), strings.ToLower("CN="+group+","))
	}
	sauber := func() {
		f.exec(ctx, `DELETE FROM openexclusa.ad_rezert_runden WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_leitungen WHERE tenant_id = $1 AND user_id = ANY ($2)`, tenant, []string{f.users["RA"], f.users["RT"], f.users["RA2"]})
		f.exec(ctx, `DELETE FROM openexclusa.ad_schutz WHERE tenant_id = $1 AND object_guid = $2`, tenant, maxRaw)
		f.exec(ctx, `UPDATE openexclusa.ad_freigaben SET modus = 'schreiben' WHERE tenant_id = $1 AND upper(dn) LIKE 'OU=GRUPPEN,%'`, tenant)
		admin.do(http.MethodPost, pfad, map[string]any{"gruppe_id": archiv, "aktion": "weg"})
		admin.do(http.MethodPost, pfad, map[string]any{"gruppe_id": bau, "aktion": "weg"})
		admin.do(http.MethodPost, pfad, map[string]any{"gruppe_id": innen, "aktion": "hinzu"})
	}
	sauber()
	t.Cleanup(sauber)
	leitung := func(ou, who string) {
		if code, b := admin.do(http.MethodPost, base+"/leitungen", map[string]any{"ou_id": ou, "person_id": f.users[who], "gueltig_ab": "2026-01-01"}); code >= 300 {
			t.Fatalf("Leitung %s: %d %s", who, code, b)
		}
	}
	leitung(abtA, "RA")
	leitung(test, "RT")
	if code, b := admin.do(http.MethodPost, pfad, map[string]any{"gruppe_id": archiv, "aktion": "hinzu"}); code != http.StatusOK {
		t.Fatalf("Archiv: %d %s", code, b)
	}
	frist := todayBerlin().AddDate(0, 0, 14).Format(dayFormat)
	// max.dachs (Zugriff-Probe) steht auf der Schutzliste: nicht in der Runde.
	if code, b := admin.do(http.MethodPost, base+"/schutz", map[string]any{"objekt_id": max, "grund": "Probe"}); code != http.StatusCreated {
		t.Fatalf("Schutz: %d %s", code, b)
	}

	// Starten: nur Admins, Frist und Bereich geprüft.
	start := func(c *client, body map[string]any) (int, string) { return c.do(http.MethodPost, base+"/rezert", body) }
	for who, c := range map[string]*client{"V": verw, "L": leser, "RA": ra, "G": fremd} {
		if code, _ := start(c, map[string]any{"titel": "Q1", "frist": frist}); code < 400 {
			t.Errorf("%s startet eine Runde: %d", who, code)
		}
	}
	if code, b := start(verw, map[string]any{"titel": "Q1", "frist": frist}); code != http.StatusNotFound {
		t.Errorf("Verwalter startet: erwartet 404 vom Server, %d %s", code, b)
	}
	for name, body := range map[string]map[string]any{
		"Frist vorbei":     {"titel": "Q1", "frist": todayBerlin().AddDate(0, 0, -1).Format(dayFormat)},
		"Frist zu weit":    {"titel": "Q1", "frist": todayBerlin().AddDate(1, 1, 0).Format(dayFormat)},
		"ohne Titel":       {"titel": " ", "frist": frist},
		"OU nur zum Lesen": {"titel": "Q1", "frist": frist, "ou_ids": []string{ous["OU=Mitarbeitende,"]}},
	} {
		if code, b := start(admin, body); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, code, b)
		}
	}
	code, b := start(admin, map[string]any{"titel": "Quartal 1", "frist": frist})
	var runde struct {
		ID    string
		Daten map[string]any
	}
	json.Unmarshal([]byte(b), &runde)
	if code != http.StatusCreated || runde.ID == "" {
		t.Fatalf("starten: %d %s", code, b)
	}
	f.expectAudit(t, "ad.rezert.gestartet", "Quartal 1", frist)
	f.exec(ctx, `DELETE FROM openexclusa.ad_schutz WHERE tenant_id = $1 AND object_guid = $2`, tenant, maxRaw)

	// Jede Leitung sieht nur ihre Posten.
	type posten struct {
		ID, Anmeldename, GruppeDN string `json:"-"`
	}
	mine := func(c *client) map[string]string { // gruppe@konto → id
		code, b := c.get("/api/v1/rezert/" + tenant)
		if code != http.StatusOK {
			t.Fatalf("Liste: %d %s", code, b)
		}
		var o struct {
			Posten []struct {
				ID          string `json:"id"`
				Anmeldename string `json:"anmeldename"`
				Gruppe      string `json:"gruppe_dn"`
			}
		}
		json.Unmarshal([]byte(b), &o)
		out := map[string]string{}
		for _, x := range o.Posten {
			out[strings.SplitN(strings.TrimPrefix(x.Gruppe, "CN="), ",", 2)[0]+"@"+x.Anmeldename] = x.ID
		}
		return out
	}
	pa, pt := mine(ra), mine(rt)
	if pa["Laufwerk Archiv@ina.kranich"] == "" || pa["Zugriff-Innen@ina.kranich"] == "" {
		t.Fatalf("Posten der Leitung Abteilung A: %v", pa)
	}
	if pt["Laufwerk Projekte@eva.fuchs"] == "" {
		t.Errorf("Posten der Leitung Test: %v", pt)
	}
	for k := range pa {
		if strings.HasSuffix(k, "@eva.fuchs") {
			t.Errorf("Leitung Abteilung A sieht %s", k)
		}
	}
	for k := range pt {
		if strings.HasSuffix(k, "@ina.kranich") {
			t.Errorf("Leitung Test sieht %s (Ina gehört zu Abteilung A)", k)
		}
		if strings.HasSuffix(k, "@adm-test") || strings.HasSuffix(k, "@max.dachs") || strings.HasPrefix(k, "Domain Admins@") {
			t.Errorf("geschütztes Konto oder privilegierte Gruppe in der Runde: %s", k)
		}
	}
	for who, c := range map[string]*client{"L": leser, "RA2": ra2, "V": verw} {
		if len(mine(c)) != 0 {
			t.Errorf("%s sieht Posten", who)
		}
	}

	// Entscheiden: nur die eigene Leitung.
	decide := func(c *client, ids []string, was string) int {
		code, _ := c.do(http.MethodPost, "/api/v1/rezert/"+tenant+"/entscheiden", map[string]any{"posten": ids, "entscheidung": was, "kommentar": "geprüft"})
		return code
	}
	for who, c := range map[string]*client{"RT": rt, "V": verw, "A": admin, "L": leser} {
		if code := decide(c, []string{pa["Laufwerk Archiv@ina.kranich"]}, "entfernen"); code != http.StatusNotFound {
			t.Errorf("%s entscheidet fremde Posten: %d", who, code)
		}
	}
	if code := decide(ra, []string{pa["Laufwerk Archiv@ina.kranich"]}, "loeschen"); code != http.StatusBadRequest {
		t.Errorf("unbekannte Entscheidung: %d", code)
	}
	if code := decide(ra, []string{pa["Laufwerk Archiv@ina.kranich"]}, "entfernen"); code != http.StatusOK {
		t.Fatalf("entscheiden: %d", code)
	}
	if code := decide(ra, []string{pa["Zugriff-Innen@ina.kranich"]}, "behalten"); code != http.StatusOK {
		t.Fatalf("behalten: %d", code)
	}
	f.expectAudit(t, "ad.rezert.entschieden", "entfernen", runde.ID)
	if !member("Laufwerk Archiv") {
		t.Fatal("die Entscheidung der Leitung allein hat schon entfernt")
	}

	// Ausführen: nur Verwalter und Admins.
	run := func(c *client, id string) (int, string) {
		return c.do(http.MethodPost, base+"/rezert/"+id+"/ausfuehren", nil)
	}
	for who, c := range map[string]*client{"L": leser, "RA": ra, "G": fremd} {
		if code, _ := run(c, runde.ID); code < 400 {
			t.Errorf("%s führt aus: %d", who, code)
		}
	}
	if member("Laufwerk Archiv") == false {
		t.Fatal("abgelehnte Ausführung hat entfernt")
	}
	code, b = run(verw, runde.ID)
	if code != http.StatusOK || member("Laufwerk Archiv") || !member("Zugriff-Innen") {
		t.Fatalf("ausführen: %d %s", code, b)
	}
	f.expectAudit(t, "ad.konto.gruppe_weg", "rezertifizierung", runde.ID)
	// Zweites Ausführen tut nichts mehr.
	if code, b := run(verw, runde.ID); code != http.StatusOK || !strings.Contains(b, `"entfernt":0`) {
		t.Errorf("zweites Ausführen: %d %s", code, b)
	}
	if code, b := verw.get(base + "/rezert"); code != http.StatusOK || !strings.Contains(b, "Quartal 1") || !strings.Contains(b, `"entfernt":1`) {
		t.Errorf("Übersicht: %d %s", code, b)
	}
	for who, c := range map[string]*client{"L": leser, "RA": ra, "G": fremd} {
		if code, _ := c.get(base + "/rezert"); code < 400 {
			t.Errorf("%s liest die Übersicht: %d", who, code)
		}
	}

	// Abschließen: nur Admins; danach entscheidet niemand mehr.
	if code, _ := verw.do(http.MethodPost, base+"/rezert/"+runde.ID+"/abschliessen", nil); code < 400 {
		t.Errorf("Verwalter schließt ab: %d", code)
	}
	if code, _ := admin.do(http.MethodPost, base+"/rezert/"+runde.ID+"/abschliessen", nil); code != http.StatusNoContent {
		t.Fatalf("abschließen: %d", code)
	}
	f.expectAudit(t, "ad.rezert.abgeschlossen", "Quartal 1", "behalten")
	if code := decide(rt, []string{pt["Laufwerk Projekte@eva.fuchs"]}, "entfernen"); code != http.StatusNotFound {
		t.Errorf("Entscheidung nach dem Abschluss: %d", code)
	}

	// Zwei Leitungen derselben Einheit, uneinig: nichts wird entfernt.
	// Dazu: eine Gruppe, die beim Ausführen nicht mehr in einer OU mit
	// Freigabe „Ändern“ liegt, und eine Mitgliedschaft, die schon weg ist.
	leitung(abtA, "RA2")
	admin.do(http.MethodPost, pfad, map[string]any{"gruppe_id": archiv, "aktion": "hinzu"})
	if code, b := admin.do(http.MethodPost, pfad, map[string]any{"gruppe_id": bau, "aktion": "hinzu"}); code != http.StatusOK {
		t.Fatalf("Bau: %d %s", code, b)
	}
	code, b = start(admin, map[string]any{"titel": "Quartal 2", "frist": frist, "ou_ids": []string{test}})
	json.Unmarshal([]byte(b), &runde)
	if code != http.StatusCreated {
		t.Fatalf("zweite Runde: %d %s", code, b)
	}
	decide(ra, []string{mine(ra)["Laufwerk Archiv@ina.kranich"]}, "entfernen")
	decide(ra2, []string{mine(ra2)["Laufwerk Archiv@ina.kranich"]}, "behalten")
	if code := decide(ra, []string{mine(ra)["Abteilung Bau@ina.kranich"], mine(ra)["Zugriff-Innen@ina.kranich"]}, "entfernen"); code != http.StatusOK {
		t.Fatalf("entscheiden: %d", code)
	}
	admin.do(http.MethodPost, pfad, map[string]any{"gruppe_id": innen, "aktion": "weg"})
	f.exec(ctx, `UPDATE openexclusa.ad_freigaben SET modus = 'lesen' WHERE tenant_id = $1 AND upper(dn) LIKE 'OU=GRUPPEN,%'`, tenant)
	code, b = run(admin, runde.ID)
	f.exec(ctx, `UPDATE openexclusa.ad_freigaben SET modus = 'schreiben' WHERE tenant_id = $1 AND upper(dn) LIKE 'OU=GRUPPEN,%'`, tenant)
	if code != http.StatusOK || !member("Laufwerk Archiv") || !member("Abteilung Bau") ||
		!strings.Contains(b, `"entfernt":0`) || !strings.Contains(b, `"schon_weg":1`) || !strings.Contains(b, `"fehler":1`) {
		t.Errorf("ausgeführt: %d %s", code, b)
	}
	// Mit Freigabe wieder: der Fehler wird nachgeholt.
	if code, b := run(admin, runde.ID); code != http.StatusOK || member("Abteilung Bau") || !strings.Contains(b, `"entfernt":1`) {
		t.Errorf("nachgeholt: %d %s", code, b)
	}
	if _, b := admin.get(base + "/rezert"); !strings.Contains(b, `"uneinig":1`) {
		t.Errorf("Uneinigkeit nicht ausgewiesen: %s", b)
	}

	// Die Datenbank allein.
	for name, who := range map[string]string{"Leitung legt Posten an": "RA", "Verwalter legt Posten an": "V"} {
		if err := f.asUser(ctx, who, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO openexclusa.ad_rezert_posten (runde_id, tenant_id, leitung_id, einheit_dn, konto_guid, konto_dn, konto_name, anmeldename, gruppe_guid, gruppe_dn)
				VALUES ($1, $2, openexclusa.current_user_id(), 'x', decode('00112233445566778899aabbccddeeff','hex'), 'x', 'x', 'x', decode('00112233445566778899aabbccddeeff','hex'), 'x')`, runde.ID, tenant)
			return err
		}); err == nil {
			t.Errorf("%s per SQL", name)
		}
	}
	for who, q := range map[string]string{
		"L":  `SELECT count(*) FROM openexclusa.ad_rezert_posten`,
		"RT": `SELECT count(*) FROM openexclusa.ad_rezert_posten WHERE leitung_id <> openexclusa.current_user_id()`,
	} {
		var n int
		if err := f.asUser(ctx, who, func(tx pgx.Tx) error { return tx.QueryRow(ctx, q).Scan(&n) }); err != nil || n != 0 {
			t.Errorf("%s liest fremde Posten per SQL: %d %v", who, n, err)
		}
	}
	if err := f.asUser(ctx, "RA", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_rezert_ausgefuehrt($1, 'entfernt', '')`, mine(ra)["Laufwerk Archiv@ina.kranich"])
		return err
	}); err == nil {
		t.Error("Leitung meldet eine Ausführung per SQL")
	}
	if err := f.asUser(ctx, "V", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_rezert_abschliessen($1)`, runde.ID)
		return err
	}); err == nil {
		t.Error("Verwalter schließt per SQL ab")
	}
	_ = groups
}
