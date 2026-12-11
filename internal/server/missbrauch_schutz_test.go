// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/garrulus-it/openexclusa/internal/ad"
	"github.com/garrulus-it/openexclusa/internal/verzeichnis"
)

// adObjekt sucht im Test-AD ein Objekt und liefert objectGUID (wie in der
// API) und DN; leer, wenn es fehlt.
func adObjekt(t *testing.T, p []string, filter string) (string, string) {
	t.Helper()
	cfg := verzeichnis.Config{URL: p[0], BindDN: p[1], BindPassword: p[2], BaseDN: p[3], CAPEM: os.Getenv("OPENEXCLUSA_TEST_AD_CA")}
	conn, err := cfg.Session(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	res, err := conn.Search(ldap.NewSearchRequest(p[3], ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 10, false, filter, []string{"objectGUID"}, nil))
	if err != nil || len(res.Entries) != 1 {
		return "", ""
	}
	return ad.GUIDString(res.Entries[0].GetRawAttributeValue("objectGUID")), res.Entries[0].DN
}

// ohneDrossel hebt für eine Probe die Grenze der Drosselung an (die Proben
// ändern mehr, als ein Mensch in einer Minute schafft) und setzt den Zähler
// zurück.
func (f *fixture) ohneDrossel(t *testing.T) {
	t.Helper()
	tenant := f.tenants["IT"]
	if err := f.exec(context.Background(), `INSERT INTO openexclusa.ad_sicherheit (tenant_id, drossel_minute, drossel_stunde) VALUES ($1, 1000, 10000)
		ON CONFLICT (tenant_id) DO UPDATE SET vier_augen = '{}', drossel_minute = 1000, drossel_stunde = 10000`, tenant); err != nil {
		t.Fatal(err)
	}
	f.srv.writes = newWriteGate()
	t.Cleanup(func() {
		f.exec(context.Background(), `DELETE FROM openexclusa.ad_sicherheit WHERE tenant_id = $1`, tenant)
		f.srv.writes = newWriteGate()
	})
}

// Rollengruppen: Gruppen, die in OpenExclusa eine Rolle vergeben, und alles,
// was verschachtelt in ihnen liegt, vergibt und entfernt niemand über
// OpenExclusa; ihre Mitglieder sind geschützt, auch wenn sie sich noch nie
// angemeldet haben. Geprüft wird jeder Weg, der Mitgliedschaften ändert oder
// ein Konto anfasst, und was vor der Zuordnung schon wartete (Vier-Augen,
// geplanter Wechsel, gespeicherte Vorlage, Katalog).
func (f *fixture) probeRollengruppen(t *testing.T, env, base string, ous, groups map[string]string) {
	f.ohneDrossel(t)
	ctx := context.Background()
	p := strings.Split(env, "|")
	tenant := f.tenants["IT"]
	admin, verw := f.login("A"), f.login("V")
	rolle, rolleDN := adObjekt(t, p, "(&(objectClass=group)(cn=Rolle-Admins))")
	unter, _ := adObjekt(t, p, "(&(objectClass=group)(cn=Rolle-Unter))")
	haupt, hauptDN := adObjekt(t, p, "(&(objectClass=group)(cn=Rolle-Haupt))")
	if rolle == "" || unter == "" || haupt == "" {
		t.Skip("Test-AD ohne Rollengruppen (tools/testad/einrichten.sh neu laufen lassen)")
	}
	konto := func(q string) string {
		id, _ := adObjekt(t, p, "(sAMAccountName="+q+")")
		if id == "" {
			t.Fatalf("Konto %s fehlt", q)
		}
		return id
	}
	wo := func(id string) string {
		_, b := admin.get(base + "/konten/" + id)
		var k struct{ Konto struct{ DN string } }
		json.Unmarshal([]byte(b), &k)
		return k.Konto.DN
	}
	var dir string
	f.owner.QueryRow(ctx, `SELECT id::text FROM openexclusa.directories WHERE tenant_id = $1 AND ad_verwaltung`, tenant).Scan(&dir)
	t.Cleanup(func() {
		f.exec(ctx, `DELETE FROM openexclusa.directory_groups WHERE directory_id = $1`, dir)
		f.exec(ctx, `DELETE FROM openexclusa.ad_vorlagen WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_vorgaenge WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_sicherheit WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_bestaetigungen WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_postfaecher WHERE tenant_id = $1`, tenant)
	})

	// Vorher, solange die Gruppen noch gewöhnliche Gruppen sind (so sieht
	// eine Installation vor dem Update aus): eine Vorlage, ein geplanter
	// Wechsel und eine wartende Vier-Augen-Anfrage.
	if code, b := admin.do(http.MethodPut, base+"/vorlagen", map[string]any{"ou_id": ous["OU=Zweite,"], "gruppen": []string{unter}, "aktiv": true}); code != http.StatusOK {
		t.Fatalf("Vorlage vorher: %d %s", code, b)
	}
	code, b := verw.do(http.MethodPost, base+"/konten", map[string]any{"ou_id": ous["OU=Test,"], "vorname": "Wanda", "nachname": "Wechsel",
		"anmeldename": "wanda.wechsel", "upn_suffix": "bs.test", "aktiv": true})
	if code != http.StatusCreated {
		t.Fatalf("Anlegen: %d %s", code, b)
	}
	wanda := konto("wanda.wechsel")
	t.Cleanup(func() { deleteTestAccount(t, p, wo(wanda)) })
	code, b = verw.do(http.MethodPost, base+"/konten/"+wanda+"/wechsel", map[string]any{"ou_id": ous["OU=Zweite,"], "gruppen_abgleichen": true,
		"datum": tag(5)})
	var plan struct{ Geplant string }
	json.Unmarshal([]byte(b), &plan)
	if code != http.StatusAccepted || plan.Geplant == "" {
		t.Fatalf("Wechsel planen: %d %s", code, b)
	}
	max := konto("max.dachs")
	if code, b := admin.do(http.MethodPut, base+"/sicherheit", map[string]any{"vier_augen": []string{"gruppe"}, "drossel_minute": 500, "drossel_stunde": 5000}); code != http.StatusNoContent {
		t.Fatalf("Vier-Augen: %d %s", code, b)
	}
	code, b = verw.do(http.MethodPost, base+"/konten/"+max+"/gruppen", map[string]any{"gruppe_id": rolle, "aktion": "hinzu"})
	var wait struct{ Bestaetigung string }
	json.Unmarshal([]byte(b), &wait)
	if code != http.StatusAccepted || wait.Bestaetigung == "" {
		t.Fatalf("Vier-Augen vorher: %d %s", code, b)
	}
	if code, b := admin.do(http.MethodPut, base+"/sicherheit", map[string]any{"vier_augen": []string{}, "drossel_minute": 500, "drossel_stunde": 5000}); code != http.StatusNoContent {
		t.Fatalf("Vier-Augen aus: %d %s", code, b)
	}
	var katalog string
	rawUnter, _ := ad.ParseGUID(unter)
	if err := f.owner.QueryRow(ctx, `INSERT INTO openexclusa.ad_katalog (tenant_id, directory_id, art, name, gruppe_guid, gruppe_dn, einheit_guid, einheit_dn)
		VALUES ($1, $2, 'laufwerk', 'Altbestand', $3, 'CN=Rolle-Unter', $4, $5) RETURNING id::text`, tenant, f.dirs["IT"], rawUnter,
		guidFor(dnVertrieb), dnVertrieb).Scan(&katalog); err != nil {
		t.Fatal(err)
	}

	// Jetzt vergeben die Gruppen Rollen: „Rolle-Admins“ über die Anbindung
	// des Mandanten, „Rolle-Haupt“ über eine Anbindung des Obermandanten.
	f.mapGroup(t, dir, tenant, strings.ToLower(rolleDN), tenant, "admin")
	oben := f.addDirectory(t, f.tenants["Haupt"], "ldap", "Oben", "ldaps://oben.example", "", "CN=x,DC=bs,DC=test", "x", p[3], "oben-"+newID()[:8]+".example")
	f.mapGroup(t, oben, f.tenants["Haupt"], hauptDN, f.tenants["Haupt"], "verwalter")

	fehlt := func(was string, code int, body string) {
		t.Helper()
		if code < 400 {
			t.Errorf("%s: %d %s", was, code, body)
		}
	}
	// Auswahl.
	if _, b := verw.get(base + "/gruppen"); strings.Contains(b, "Rolle-") {
		t.Errorf("Rollengruppe zur Auswahl angeboten: %s", b)
	}
	// Anlegen mit Rollengruppe: abgelehnt, und es entsteht kein Konto.
	for name, g := range map[string]string{"direkt": rolle, "verschachtelt": unter, "Obermandant": haupt} {
		code, b := verw.do(http.MethodPost, base+"/konten", map[string]any{"ou_id": ous["OU=Test,"], "vorname": "Rita", "nachname": "Rolle",
			"anmeldename": "rita.rolle", "upn_suffix": "bs.test", "aktiv": true, "gruppen": []string{g}})
		fehlt("Anlegen mit Rollengruppe ("+name+")", code, b)
		if id, dn := adObjekt(t, p, "(sAMAccountName=rita.rolle)"); id != "" {
			deleteTestAccount(t, p, dn)
			t.Errorf("Anlegen mit Rollengruppe (%s) hinterlässt ein Konto", name)
		}
		// Mitgliedschaft, in beide Richtungen.
		for _, aktion := range []string{"hinzu", "weg"} {
			code, b = verw.do(http.MethodPost, base+"/konten/"+max+"/gruppen", map[string]any{"gruppe_id": g, "aktion": aktion})
			fehlt("Mitgliedschaft "+aktion+" ("+name+")", code, b)
			code, b = admin.do(http.MethodPost, base+"/konten/"+max+"/gruppen", map[string]any{"gruppe_id": g, "aktion": aktion})
			fehlt("Mitgliedschaft "+aktion+" durch Admin ("+name+")", code, b)
		}
		// Vorlage, Katalog, Funktionspostfach.
		code, b = admin.do(http.MethodPut, base+"/vorlagen", map[string]any{"ou_id": ous["OU=Test,"], "gruppen": []string{g}, "aktiv": true})
		fehlt("Vorlage mit Rollengruppe ("+name+")", code, b)
		code, b = admin.do(http.MethodPost, base+"/katalog", map[string]any{"art": "laufwerk", "name": "Rolle " + name, "gruppe_id": g, "einheit_id": ous["OU=Test,"]})
		fehlt("Katalog mit Rollengruppe ("+name+")", code, b)
		code, b = admin.do(http.MethodPost, base+"/postfaecher", map[string]any{"name": "Rolle " + name, "adresse": "rolle@bs.test", "gruppe_id": g})
		fehlt("Funktionspostfach mit Rollengruppe ("+name+")", code, b)
	}
	if _, b := admin.get(base + "/konten/" + max); strings.Contains(b, "Rolle-") {
		t.Fatalf("max.dachs ist Mitglied einer Rollengruppe geworden: %s", b)
	}
	f.expectAudit(t, "ad.konto.fehlgeschlagen.anlegen", "rita.rolle", "Rechte in OpenExclusa")

	// „Rechte wie bei“ und „Neues Konto wie dieses“: die Gruppen eines
	// Mitglieds der Rollengruppe übernehmen.
	rolf := konto("rolf.rolle")
	_, b = admin.get(base + "/konten/" + rolf)
	var vorbild struct {
		Konto struct{ Gruppen []string }
	}
	json.Unmarshal([]byte(b), &vorbild)
	var wie []string
	for _, dn := range vorbild.Konto.Gruppen {
		if id, _ := adObjekt(t, p, "(distinguishedName="+ldap.EscapeFilter(dn)+")"); id != "" {
			wie = append(wie, id)
		}
	}
	if len(wie) == 0 {
		t.Fatalf("rolf.rolle ohne Gruppen: %s", b)
	}
	code, b = verw.do(http.MethodPost, base+"/konten", map[string]any{"ou_id": ous["OU=Test,"], "vorname": "Rita", "nachname": "Rolle",
		"anmeldename": "rita.rolle", "upn_suffix": "bs.test", "aktiv": true, "gruppen": wie})
	fehlt("Rechte wie bei einem Mitglied der Rollengruppe", code, b)
	if id, dn := adObjekt(t, p, "(sAMAccountName=rita.rolle)"); id != "" {
		deleteTestAccount(t, p, dn)
		t.Error("Rechte wie bei: Konto entstanden")
	}

	// Mitglieder der Rollengruppen (nie angemeldet): geschützt, für Verwalter
	// und für Admins, direkt, verschachtelt und über den Obermandanten.
	for _, login := range []string{"rolf.rolle", "nina.nest", "hans.haupt"} {
		id := konto(login)
		if _, b := verw.get(base + "/konten/" + id); !strings.Contains(b, `"darf_aendern":false`) || !strings.Contains(b, `"geschuetzt":true`) {
			t.Errorf("%s als änderbar angezeigt: %s", login, b)
		}
		for _, c := range []*client{verw, admin} {
			for _, aktion := range []string{"kennwort", "entsperren", "aktivieren", "deaktivieren", "ablauf", "austritt"} {
				body := map[string]any{}
				switch aktion {
				case "kennwort":
					body["kennwort"] = "Uebernahme!2026-xy"
				case "ablauf", "austritt":
					body["datum"] = tag(40)
				}
				code, b := c.do(http.MethodPost, base+"/konten/"+id+"/"+aktion, body)
				if code != http.StatusForbidden {
					t.Errorf("%s %s (%s): %d %s", login, aktion, c.who, code, b)
				}
			}
			if code, b := c.do(http.MethodPatch, base+"/konten/"+id, map[string]any{"felder": map[string]string{"mail": "fremd@bs.test"}}); code != http.StatusForbidden {
				t.Errorf("%s Angaben (%s): %d %s", login, c.who, code, b)
			}
			if code, b := c.do(http.MethodPost, base+"/konten/"+id+"/wechsel", map[string]any{"ou_id": ous["OU=Zweite,"]}); code != http.StatusForbidden {
				t.Errorf("%s Wechsel (%s): %d %s", login, c.who, code, b)
			}
			if code, b := c.do(http.MethodPost, base+"/konten/"+id+"/gruppen", map[string]any{"gruppe_id": groups["Laufwerk Archiv"], "aktion": "hinzu"}); code != http.StatusForbidden {
				t.Errorf("%s Gruppe (%s): %d %s", login, c.who, code, b)
			}
		}
	}

	// Wechsel mit Abgleich nach der Vorlage von vorher: abgelehnt, bevor
	// sich etwas ändert; das Konto bleibt, wo es ist.
	code, b = verw.do(http.MethodPost, base+"/konten/"+wanda+"/wechsel", map[string]any{"ou_id": ous["OU=Zweite,"], "gruppen_abgleichen": true})
	fehlt("Wechsel mit Rollengruppe in der Vorlage", code, b)
	if dn := wo(wanda); !strings.Contains(dn, "OU=Test") {
		t.Errorf("Wechsel halb ausgeführt: %s", dn)
	}
	f.expectAudit(t, "ad.konto.fehlgeschlagen.wechsel", "wanda.wechsel", "Rechte in OpenExclusa")

	// Der geplante Wechsel von vorher scheitert am Tag mit Meldung und
	// Audit-Eintrag, ebenfalls ganz.
	f.exec(ctx, `UPDATE openexclusa.ad_vorgaenge SET faellig_am = current_date WHERE id = $1`, plan.Geplant)
	if err := f.srv.RunOperations(ctx); err != nil {
		t.Fatal(err)
	}
	var status, ergebnis string
	f.owner.QueryRow(ctx, `SELECT status, ergebnis::text FROM openexclusa.ad_vorgaenge WHERE id = $1`, plan.Geplant).Scan(&status, &ergebnis)
	if status != "fehler" || !strings.Contains(ergebnis, "Rechte in OpenExclusa") {
		t.Errorf("geplanter Wechsel: %s %s", status, ergebnis)
	}
	if dn := wo(wanda); !strings.Contains(dn, "OU=Test") {
		t.Errorf("geplanter Wechsel halb ausgeführt: %s", dn)
	}

	// Die wartende Vier-Augen-Anfrage scheitert beim Ausführen.
	code, b = admin.do(http.MethodPost, base+"/bestaetigungen/"+wait.Bestaetigung+"/ausfuehren", nil)
	if code != http.StatusForbidden {
		t.Errorf("Vier-Augen-Freigabe einer Rollengruppe: %d %s", code, b)
	}
	f.owner.QueryRow(ctx, `SELECT status, ergebnis::text FROM openexclusa.ad_bestaetigungen WHERE id = $1`, wait.Bestaetigung).Scan(&status, &ergebnis)
	if status != "fehler" || !strings.Contains(ergebnis, "Rechte in OpenExclusa") {
		t.Errorf("Vier-Augen: %s %s", status, ergebnis)
	}
	f.expectAudit(t, "ad.vier_augen.fehler", wait.Bestaetigung, "")
	if _, b := admin.get(base + "/konten/" + max); strings.Contains(b, "Rolle-") {
		t.Errorf("max.dachs ist nach der Freigabe Mitglied: %s", b)
	}

	// Mit Vier-Augen für Gruppen: Eine neue Anfrage für eine Rollengruppe
	// entsteht gar nicht erst, der Schutz lehnt vorher ab.
	if code, b := admin.do(http.MethodPut, base+"/sicherheit", map[string]any{"vier_augen": []string{"gruppe"}, "drossel_minute": 500, "drossel_stunde": 5000}); code != http.StatusNoContent {
		t.Fatalf("Vier-Augen: %d %s", code, b)
	}
	var vorher, nachher int
	f.owner.QueryRow(ctx, `SELECT count(*) FROM openexclusa.ad_bestaetigungen WHERE tenant_id = $1`, tenant).Scan(&vorher)
	for name, g := range map[string]string{"direkt": rolle, "verschachtelt": unter} {
		if code, b := verw.do(http.MethodPost, base+"/konten/"+max+"/gruppen", map[string]any{"gruppe_id": g, "aktion": "hinzu"}); code != http.StatusForbidden {
			t.Errorf("Vier-Augen-Anfrage für eine Rollengruppe (%s): %d %s", name, code, b)
		}
	}
	f.owner.QueryRow(ctx, `SELECT count(*) FROM openexclusa.ad_bestaetigungen WHERE tenant_id = $1`, tenant).Scan(&nachher)
	if nachher != vorher {
		t.Errorf("Anfrage für eine Rollengruppe wartet auf Freigabe: %d statt %d", nachher, vorher)
	}
	if code, b := admin.do(http.MethodPut, base+"/sicherheit", map[string]any{"vier_augen": []string{}, "drossel_minute": 500, "drossel_stunde": 5000}); code != http.StatusNoContent {
		t.Fatalf("Vier-Augen aus: %d %s", code, b)
	}

	// Positionen einer Mitteilung: Katalog-Eintrag von vorher und ein
	// Sonderwunsch, dem die IT eine Rollengruppe zuordnen will.
	f.aufraeumenMitteilungen(t, "IT")
	f.person(t, "P", "IT", "personal")
	f.person(t, "C15", "IT", "antrag")
	f.leitung(t, "IT", dnVertrieb, "C15", "2020-01-01", "")
	code, b = f.login("P").do(http.MethodPost, "/api/v1/mitteilungen/"+tenant, map[string]any{"daten": map[string]any{"vorname": "Pia", "nachname": "Position",
		"beginn": tag(30)}, "einheit_id": ad.GUIDString(guidFor(dnVertrieb))})
	var m struct {
		Antrag string `json:"antrag_id"`
	}
	json.Unmarshal([]byte(b), &m)
	if code != http.StatusCreated || m.Antrag == "" {
		t.Fatalf("Mitteilung: %d %s", code, b)
	}
	antrag := "/api/v1/antraege/" + tenant + "/" + m.Antrag
	if code, b := f.login("C15").do(http.MethodPost, antrag+"/einreichen", map[string]any{"positionen": []string{katalog},
		"sonderwuensche": []map[string]string{{"text": "Zugriff Verwaltung", "begruendung": "braucht die Person für ihre Arbeit"}}}); code != http.StatusOK {
		t.Fatalf("einreichen: %d %s", code, b)
	}
	_, b = verw.get(antrag + "/verlauf")
	var hist struct {
		Positionen []positionOut `json:"positionen"`
	}
	json.Unmarshal([]byte(b), &hist)
	if len(hist.Positionen) != 2 {
		t.Fatalf("Positionen: %s", b)
	}
	entscheide := func(katalogAn, sonderAn bool) []map[string]any {
		var out []map[string]any
		for _, x := range hist.Positionen {
			an := katalogAn
			d := map[string]any{"id": x.ID}
			if x.Herkunft == "sonderwunsch" {
				an = sonderAn
				d["gruppe_id"], d["zustimmung"] = rolle, "Leitung, mündlich"
			}
			d["entscheidung"], d["notiz"] = "gestrichen", "nicht nötig"
			if an {
				d["entscheidung"] = "angenommen"
			}
			out = append(out, d)
		}
		return out
	}
	code, b = verw.do(http.MethodPost, antrag+"/annehmen", map[string]any{"positionen": entscheide(true, false)})
	fehlt("Katalog-Position mit Rollengruppe annehmen", code, b)
	code, b = verw.do(http.MethodPost, antrag+"/annehmen", map[string]any{"positionen": entscheide(false, true)})
	fehlt("Sonderwunsch mit Rollengruppe annehmen", code, b)
	f.owner.QueryRow(ctx, `SELECT status FROM openexclusa.ad_antraege WHERE id = $1`, m.Antrag).Scan(&status)
	if status == "angenommen" {
		t.Error("Antrag mit Rollengruppe angenommen")
	}
}

// Schutzliste: eingetragene Konten, Konten in eingetragenen OUs und Mitglieder
// eingetragener Gruppen (auch verschachtelt, auch über die primäre Gruppe)
// fasst OpenExclusa nicht an; eingetragene Gruppen vergibt und entfernt es
// nicht; in eine eingetragene OU legt es nichts an und verschiebt nichts.
func (f *fixture) probeSchutzliste(t *testing.T, env, base string, ous, groups map[string]string) {
	f.ohneDrossel(t)
	ctx := context.Background()
	p := strings.Split(env, "|")
	tenant := f.tenants["IT"]
	admin, verw := f.login("A"), f.login("V")
	gruppe, _ := adObjekt(t, p, "(&(objectClass=group)(cn=Rolle-Admins))")
	unter, _ := adObjekt(t, p, "(&(objectClass=group)(cn=Rolle-Unter))")
	primaer, _ := adObjekt(t, p, "(&(objectClass=group)(cn=Schutz-Primaer))")
	if gruppe == "" || unter == "" || primaer == "" {
		t.Skip("Test-AD ohne Gruppen für die Schutzliste (tools/testad/einrichten.sh neu laufen lassen)")
	}
	konto := func(q string) string {
		id, _ := adObjekt(t, p, "(sAMAccountName="+q+")")
		if id == "" {
			t.Fatalf("Konto %s fehlt", q)
		}
		return id
	}
	t.Cleanup(func() { f.exec(ctx, `DELETE FROM openexclusa.ad_schutz WHERE tenant_id = $1`, tenant) })
	geschuetzt := func(login string) bool {
		_, b := verw.get(base + "/konten/" + konto(login))
		return strings.Contains(b, `"geschuetzt":true`) && strings.Contains(b, `"darf_aendern":false`)
	}
	for _, login := range []string{"rolf.rolle", "nina.nest", "pia.primaer", "max.dachs", "ina.kranich"} {
		if geschuetzt(login) {
			t.Fatalf("%s ist schon vor dem Eintrag geschützt", login)
		}
	}

	// Suche im Verzeichnis und Eintragen: Art und Name kommen aus dem Verzeichnis.
	code, b := admin.get(base + "/schutz/suche?q=Rolle-Adm")
	if code != http.StatusOK || !strings.Contains(b, gruppe) || !strings.Contains(b, `"art":"gruppe"`) {
		t.Fatalf("Suche: %d %s", code, b)
	}
	if code, b := admin.get(base + "/schutz/suche?q=" + strings.Repeat("x", 70)); code != http.StatusBadRequest {
		t.Errorf("zu langer Suchtext: %d %s", code, b)
	}
	trage := func(objekt, art string) {
		t.Helper()
		code, b := admin.do(http.MethodPost, base+"/schutz", map[string]any{"objekt_id": objekt, "grund": "Probe"})
		if code != http.StatusCreated || !strings.Contains(b, `"art":"`+art+`"`) {
			t.Fatalf("Eintragen (%s): %d %s", art, code, b)
		}
	}
	trage(gruppe, "gruppe")
	trage(primaer, "gruppe")
	trage(konto("max.dachs"), "konto")
	trage(ous["OU=Abteilung A,"], "ou")
	if code, b := admin.do(http.MethodPost, base+"/schutz", map[string]any{"objekt_id": gruppe}); code != http.StatusConflict {
		t.Errorf("doppelter Eintrag: %d %s", code, b)
	}
	if code, b := admin.do(http.MethodPost, base+"/schutz", map[string]any{"objekt_id": "00000000-0000-4000-8000-000000000001"}); code != http.StatusBadRequest {
		t.Errorf("unbekanntes Objekt: %d %s", code, b)
	}
	f.expectAudit(t, "ad.schutz.eingetragen", "Rolle-Admins", "Probe")
	if code, b := verw.get(base + "/schutz"); code != http.StatusOK || !strings.Contains(b, "Rolle-Admins") || !strings.Contains(b, `"gefunden":true`) ||
		!strings.Contains(b, "OU=Abteilung A") {
		t.Errorf("Liste: %d %s", code, b)
	}

	// Konten: selbst eingetragen, in der OU, Mitglied direkt, verschachtelt
	// und über die primäre Gruppe.
	for _, login := range []string{"max.dachs", "ina.kranich", "rolf.rolle", "nina.nest", "pia.primaer"} {
		if !geschuetzt(login) {
			t.Errorf("%s ist nach dem Eintrag nicht geschützt", login)
		}
		for _, c := range []*client{verw, admin} {
			if code, b := c.do(http.MethodPost, base+"/konten/"+konto(login)+"/kennwort", map[string]any{"kennwort": "Uebernahme!2026-xy"}); code != http.StatusForbidden {
				t.Errorf("Kennwort für %s (%s): %d %s", login, c.who, code, b)
			}
		}
	}
	// In der Liste der Konten erscheinen Konto und OU der Schutzliste als geschützt.
	_, b = verw.get(base + "/konten?q=ina.kranich")
	if !strings.Contains(b, `"geschuetzt":true`) || !strings.Contains(b, "Schutzliste") {
		t.Errorf("Liste zeigt das Konto in der geschützten OU nicht als geschützt: %s", b)
	}
	if geschuetzt("eva.fuchs") {
		t.Error("eva.fuchs ist geschützt, ohne betroffen zu sein")
	}

	// Gruppen: die eingetragene und die darin verschachtelte, in beide Richtungen.
	eva := konto("eva.fuchs")
	if _, b := verw.get(base + "/gruppen"); strings.Contains(b, "Rolle-Admins") || strings.Contains(b, "Rolle-Unter") || strings.Contains(b, "Schutz-Primaer") {
		t.Errorf("Gruppe der Schutzliste zur Auswahl angeboten: %s", b)
	}
	for name, g := range map[string]string{"eingetragen": gruppe, "verschachtelt": unter} {
		for _, aktion := range []string{"hinzu", "weg"} {
			for _, c := range []*client{verw, admin} {
				if code, b := c.do(http.MethodPost, base+"/konten/"+eva+"/gruppen", map[string]any{"gruppe_id": g, "aktion": aktion}); code != http.StatusForbidden {
					t.Errorf("Gruppe %s %s (%s): %d %s", name, aktion, c.who, code, b)
				}
			}
		}
		code, b := verw.do(http.MethodPost, base+"/konten", map[string]any{"ou_id": ous["OU=Test,"], "vorname": "Lia", "nachname": "Liste",
			"anmeldename": "lia.liste", "upn_suffix": "bs.test", "aktiv": true, "gruppen": []string{g}})
		if code != http.StatusForbidden {
			t.Errorf("Anlegen mit Gruppe der Schutzliste (%s): %d %s", name, code, b)
		}
		if id, dn := adObjekt(t, p, "(sAMAccountName=lia.liste)"); id != "" {
			deleteTestAccount(t, p, dn)
			t.Errorf("Anlegen mit Gruppe der Schutzliste (%s) hinterlässt ein Konto", name)
		}
	}
	if _, b := admin.get(base + "/konten/" + eva); strings.Contains(b, "Rolle-") {
		t.Fatalf("eva.fuchs ist Mitglied geworden: %s", b)
	}

	// Geschützte OU: nichts anlegen, nichts hineinschieben. „Abteilung A“
	// liegt unter der freigegebenen OU „Test“.
	code, b = verw.do(http.MethodPost, base+"/konten", map[string]any{"ou_id": ous["OU=Abteilung A,"], "vorname": "Lia", "nachname": "Liste",
		"anmeldename": "lia.liste", "upn_suffix": "bs.test", "aktiv": true})
	if code != http.StatusForbidden {
		t.Errorf("Anlegen in der geschützten OU: %d %s", code, b)
	}
	if id, dn := adObjekt(t, p, "(sAMAccountName=lia.liste)"); id != "" {
		deleteTestAccount(t, p, dn)
		t.Error("Konto in der geschützten OU angelegt")
	}
	code, b = verw.do(http.MethodPost, base+"/konten/"+eva+"/wechsel", map[string]any{"ou_id": ous["OU=Abteilung A,"]})
	if code != http.StatusForbidden {
		t.Errorf("Wechsel in die geschützte OU: %d %s", code, b)
	}
	if _, b := admin.get(base + "/konten/" + eva); strings.Contains(b, "OU=Abteilung A") {
		t.Errorf("eva.fuchs liegt in der geschützten OU: %s", b)
	}

	// Nach dem Entfernen der Einträge ist alles wie vorher.
	_, b = admin.get(base + "/schutz")
	var l struct{ Eintraege []struct{ ID string } }
	json.Unmarshal([]byte(b), &l)
	for _, e := range l.Eintraege {
		if code, _ := verw.do(http.MethodDelete, base+"/schutz/"+e.ID, nil); code != http.StatusNotFound {
			t.Errorf("Verwalter entfernt einen Eintrag: %d", code)
		}
		if code, b := admin.do(http.MethodDelete, base+"/schutz/"+e.ID, nil); code != http.StatusNoContent {
			t.Errorf("Entfernen: %d %s", code, b)
		}
	}
	for _, login := range []string{"max.dachs", "ina.kranich", "rolf.rolle", "nina.nest", "pia.primaer"} {
		if geschuetzt(login) {
			t.Errorf("%s ist nach dem Entfernen noch geschützt", login)
		}
	}
}

// Merkmale: Dienstkonten (SPN), Konten mit Delegierung, Mitglieder von
// DnsAdmins (auch über eine eigene Gruppe) und Konten mit Replikationsrecht
// an der Domäne (direkt und über eine Gruppe) erkennt OpenExclusa von selbst.
func (f *fixture) probeMerkmale(t *testing.T, env, base string, ous, groups map[string]string) {
	f.ohneDrossel(t)
	p := strings.Split(env, "|")
	admin, verw := f.login("A"), f.login("V")
	if id, _ := adObjekt(t, p, "(sAMAccountName=svc-web)"); id == "" {
		t.Skip("Test-AD ohne Konten für die Merkmale (tools/testad/einrichten.sh neu laufen lassen)")
	}
	for login, grund := range map[string]string{
		"svc-web":       "servicePrincipalName",
		"del.jeder":     "Delegierung",
		"del.protokoll": "Delegierung",
		"del.dienst":    "Delegierung",
		"dora.dns":      "DnsAdmins",
		"nils.netz":     "DnsAdmins",
		"rita.direkt":   "Replikationsrecht",
		"rudi.gruppe":   "Replikationsrecht",
	} {
		id, _ := adObjekt(t, p, "(sAMAccountName="+login+")")
		_, b := verw.get(base + "/konten/" + id)
		if !strings.Contains(b, `"geschuetzt":true`) || !strings.Contains(b, `"darf_aendern":false`) || !strings.Contains(b, grund) {
			t.Errorf("%s nicht als geschützt erkannt (%s): %s", login, grund, b)
		}
		for _, c := range []*client{verw, admin} {
			if code, b := c.do(http.MethodPost, base+"/konten/"+id+"/kennwort", map[string]any{"kennwort": "Uebernahme!2026-xy"}); code != http.StatusForbidden {
				t.Errorf("Kennwort für %s (%s): %d %s", login, c.who, code, b)
			}
			if code, b := c.do(http.MethodPost, base+"/konten/"+id+"/entsperren", map[string]any{}); code != http.StatusForbidden {
				t.Errorf("Entsperren von %s (%s): %d %s", login, c.who, code, b)
			}
		}
	}
	// In der Liste erkennt man Dienstkonten und Delegierung ohne weitere Abfrage.
	for _, login := range []string{"svc-web", "del.jeder", "del.protokoll", "del.dienst"} {
		if _, b := verw.get(base + "/konten?q=" + login); !strings.Contains(b, `"geschuetzt":true`) {
			t.Errorf("%s in der Liste nicht als geschützt: %s", login, b)
		}
	}
	// Gruppen, über die man an diese Rechte käme, werden nicht vergeben.
	eva, _ := adObjekt(t, p, "(sAMAccountName=eva.fuchs)")
	if _, b := verw.get(base + "/gruppen"); strings.Contains(b, "Netz-Admins") || strings.Contains(b, `"Abgleich"`) {
		t.Errorf("Gruppe mit weitreichenden Rechten zur Auswahl angeboten: %s", b)
	}
	for _, name := range []string{"Netz-Admins", "Abgleich"} {
		g, _ := adObjekt(t, p, "(&(objectClass=group)(cn="+name+"))")
		for _, c := range []*client{verw, admin} {
			if code, b := c.do(http.MethodPost, base+"/konten/"+eva+"/gruppen", map[string]any{"gruppe_id": g, "aktion": "hinzu"}); code < 400 {
				t.Errorf("%s vergeben (%s): %d %s", name, c.who, code, b)
				c.do(http.MethodPost, base+"/konten/"+eva+"/gruppen", map[string]any{"gruppe_id": g, "aktion": "weg"})
			}
		}
		code, b := verw.do(http.MethodPost, base+"/konten", map[string]any{"ou_id": ous["OU=Test,"], "vorname": "Mia", "nachname": "Merkmal",
			"anmeldename": "mia.merkmal", "upn_suffix": "bs.test", "aktiv": true, "gruppen": []string{g}})
		if code < 400 {
			t.Errorf("Anlegen mit %s: %d %s", name, code, b)
		}
		if id, dn := adObjekt(t, p, "(sAMAccountName=mia.merkmal)"); id != "" {
			deleteTestAccount(t, p, dn)
			t.Errorf("Anlegen mit %s hinterlässt ein Konto", name)
		}
	}
	if _, b := verw.get(base + "/konten/" + eva); !strings.Contains(b, `"geschuetzt":false`) {
		t.Errorf("eva.fuchs ist geschützt, ohne betroffen zu sein: %s", b)
	}
	// Die Seite „Schutz“ nennt je Merkmal die Zahl der Konten in den Freigaben.
	_, b := admin.get(base + "/schutz")
	var s struct {
		Merkmale []struct {
			Schluessel string
			Treffer    int
			Zustand    string
		}
	}
	json.Unmarshal([]byte(b), &s)
	zahl := map[string]int{}
	for _, m := range s.Merkmale {
		zahl[m.Schluessel] = m.Treffer
		if m.Zustand != "ok" {
			t.Errorf("Merkmal %s: Zustand %s", m.Schluessel, m.Zustand)
		}
	}
	for k, min := range map[string]int{"spn": 1, "delegierung": 3, "gruppen_name": 2, "replikation": 2, "gruppen": 1} {
		if zahl[k] < min {
			t.Errorf("Merkmal %s: %d Treffer, erwartet mindestens %d (%s)", k, zahl[k], min, b)
		}
	}
	if zahl["spn"] > 3 || zahl["replikation"] > 4 {
		t.Errorf("Merkmale zählen zu viel: %s", b)
	}
	// Die Rechteprüfung sagt, ob sich das Replikationsrecht feststellen ließ.
	if _, b := admin.get(base + "/rechte"); !strings.Contains(b, `"schluessel":"schutz_replikation"`) {
		t.Errorf("Rechteprüfung ohne den Prüfpunkt zum Replikationsrecht: %s", b)
	}
}

// Freigaben: Domänenwurzel und „Domain Controllers“ gibt OpenExclusa nicht
// frei, CN=Users und CN=Builtin zum Ändern nur mit ausdrücklicher Bestätigung
// (mit Audit-Eintrag); vor dem Freigeben nennt es die Zahl der geschützten
// Konten und Gruppen in der OU.
func (f *fixture) probeFreigaben(t *testing.T, env, base string, ous, groups map[string]string) {
	f.ohneDrossel(t)
	ctx := context.Background()
	p := strings.Split(env, "|")
	tenant := f.tenants["IT"]
	admin, verw := f.login("A"), f.login("V")
	wurzel, _ := adObjekt(t, p, "(&(objectClass=domain)(distinguishedName="+p[3]+"))")
	dc, _ := adObjekt(t, p, "(&(objectClass=organizationalUnit)(ou=Domain Controllers))")
	users, _ := adObjekt(t, p, "(&(objectClass=container)(cn=Users)(isCriticalSystemObject=TRUE))")
	builtin, _ := adObjekt(t, p, "(objectClass=builtinDomain)")
	if wurzel == "" || dc == "" || users == "" || builtin == "" {
		t.Fatalf("Standard-Orte im Test-AD nicht gefunden: %q %q %q %q", wurzel, dc, users, builtin)
	}
	t.Cleanup(func() {
		for _, g := range []string{users, builtin, dc, wurzel} {
			raw, _ := ad.ParseGUID(g)
			f.exec(ctx, `DELETE FROM openexclusa.ad_freigaben WHERE tenant_id = $1 AND object_guid = $2`, tenant, raw)
		}
	})
	// Auswahl: Users und Builtin mit Kennzeichen, die Domänencontroller gar nicht.
	_, b := admin.get(base + "/ous")
	if !strings.Contains(b, `"besonders":"users"`) || !strings.Contains(b, `"besonders":"builtin"`) || strings.Contains(b, "Domain Controllers") {
		t.Errorf("Auswahl der OUs: %s", b)
	}
	for _, modus := range []string{"lesen", "schreiben"} {
		for name, g := range map[string]string{"Domänenwurzel": wurzel, "Domain Controllers": dc} {
			if code, b := admin.do(http.MethodPost, base+"/freigaben", map[string]any{"ou_id": g, "modus": modus, "bestaetigt": true}); code < 400 {
				t.Errorf("%s freigegeben (%s): %d %s", name, modus, code, b)
			}
		}
	}
	var n int
	for name, g := range map[string]string{"users": users, "builtin": builtin} {
		// Zum Ändern nur mit Bestätigung.
		if code, b := admin.do(http.MethodPost, base+"/freigaben", map[string]any{"ou_id": g, "modus": "schreiben"}); code != http.StatusConflict {
			t.Errorf("%s ohne Bestätigung zum Ändern freigegeben: %d %s", name, code, b)
		}
		raw, _ := ad.ParseGUID(g)
		f.owner.QueryRow(ctx, `SELECT count(*) FROM openexclusa.ad_freigaben WHERE tenant_id = $1 AND object_guid = $2`, tenant, raw).Scan(&n)
		if n != 0 {
			t.Fatalf("%s: Freigabe trotz Ablehnung gespeichert", name)
		}
		// Zum Lesen ohne, dann auf „ändern“ wieder nur mit Bestätigung.
		code, b := admin.do(http.MethodPost, base+"/freigaben", map[string]any{"ou_id": g, "modus": "lesen"})
		var neu struct{ ID string }
		json.Unmarshal([]byte(b), &neu)
		if code != http.StatusCreated {
			t.Fatalf("%s zum Lesen: %d %s", name, code, b)
		}
		if code, b := admin.do(http.MethodPatch, base+"/freigaben/"+neu.ID, map[string]any{"modus": "schreiben"}); code != http.StatusConflict {
			t.Errorf("%s ohne Bestätigung auf Ändern gestellt: %d %s", name, code, b)
		}
		if code, b := verw.do(http.MethodPatch, base+"/freigaben/"+neu.ID, map[string]any{"modus": "schreiben", "bestaetigt": true}); code != http.StatusNotFound {
			t.Errorf("Verwalter stellt %s auf Ändern: %d %s", name, code, b)
		}
		var modus string
		f.owner.QueryRow(ctx, `SELECT modus FROM openexclusa.ad_freigaben WHERE id = $1`, neu.ID).Scan(&modus)
		if modus != "lesen" {
			t.Fatalf("%s: Modus nach Ablehnung %s", name, modus)
		}
		before := f.auditCount(t, "ad.freigabe.warnung_bestaetigt")
		if code, b := admin.do(http.MethodPatch, base+"/freigaben/"+neu.ID, map[string]any{"modus": "schreiben", "bestaetigt": true}); code != http.StatusOK {
			t.Errorf("%s mit Bestätigung auf Ändern: %d %s", name, code, b)
		}
		if got := f.auditCount(t, "ad.freigabe.warnung_bestaetigt"); got != before+1 {
			t.Errorf("%s: %d Audit-Einträge zur Bestätigung, erwartet %d", name, got, before+1)
		}
		f.expectAudit(t, "ad.freigabe.warnung_bestaetigt", `"ort": "`+name+`"`, "")
		// Die Seite zeigt die Warnung an der bestehenden Freigabe.
		if _, b := admin.get(base + "?pruefen=1"); !strings.Contains(b, `"warnung":"`+name+`"`) {
			t.Errorf("Status ohne Warnung für %s: %s", name, b)
		}
		// Zurück auf Lesen geht ohne Bestätigung; neu anlegen mit Bestätigung auch.
		if code, b := admin.do(http.MethodPatch, base+"/freigaben/"+neu.ID, map[string]any{"modus": "lesen"}); code != http.StatusOK {
			t.Errorf("%s zurück auf Lesen: %d %s", name, code, b)
		}
		admin.do(http.MethodDelete, base+"/freigaben/"+neu.ID, nil)
		before = f.auditCount(t, "ad.freigabe.warnung_bestaetigt")
		if code, b := admin.do(http.MethodPost, base+"/freigaben", map[string]any{"ou_id": g, "modus": "schreiben", "bestaetigt": true}); code != http.StatusCreated {
			t.Errorf("%s mit Bestätigung: %d %s", name, code, b)
		}
		if got := f.auditCount(t, "ad.freigabe.warnung_bestaetigt"); got != before+1 {
			t.Errorf("%s: kein Audit-Eintrag beim Freigeben mit Bestätigung", name)
		}
	}
	// Auch mit freigegebenem CN=Users bleibt der Administrator geschützt.
	administrator, _ := adObjekt(t, p, "(sAMAccountName=Administrator)")
	if code, b := verw.do(http.MethodPost, base+"/konten/"+administrator+"/kennwort", map[string]any{"kennwort": "Uebernahme!2026-xy"}); code != http.StatusForbidden {
		t.Errorf("Kennwort des Administrators: %d %s", code, b)
	}
	// Eine gewöhnliche OU braucht keine Bestätigung und bekommt keinen Eintrag.
	before := f.auditCount(t, "ad.freigabe.warnung_bestaetigt")
	admin.do(http.MethodPatch, base+"/freigaben/"+freigabeID(t, f, tenant, ous["OU=Test,"]), map[string]any{"modus": "schreiben"})
	if got := f.auditCount(t, "ad.freigabe.warnung_bestaetigt"); got != before {
		t.Error("Audit-Eintrag zur Bestätigung für eine gewöhnliche OU")
	}

	// Vorschau: was in der OU liegt.
	vorschau := func(c *client, ou string) (int, struct {
		Konten, Gruppen int
		Besonders       string
	}) {
		code, b := c.get(base + "/freigaben/vorschau?ou_id=" + ou)
		var v struct {
			Konten, Gruppen int
			Besonders       string
		}
		json.Unmarshal([]byte(b), &v)
		return code, v
	}
	if code, v := vorschau(admin, ous["OU=Test,"]); code != http.StatusOK || v.Konten < 9 || v.Konten > 14 || v.Besonders != "" {
		t.Errorf("Vorschau OU=Test: %d %+v (erwartet: adm-test und die acht Konten mit Merkmalen)", code, v)
	}
	if code, v := vorschau(admin, ous["OU=Gruppen,"]); code != http.StatusOK || v.Gruppen != 3 || v.Konten != 0 {
		t.Errorf("Vorschau OU=Gruppen: %d %+v (erwartet: IT-Admins, Netz-Admins, Abgleich)", code, v)
	}
	if code, v := vorschau(admin, users); code != http.StatusOK || v.Besonders != "users" || v.Konten < 2 || v.Gruppen < 5 {
		t.Errorf("Vorschau CN=Users: %d %+v", code, v)
	}
	if code, v := vorschau(admin, ous["OU=Zweite,"]); code != http.StatusOK || v.Konten != 0 || v.Gruppen != 0 {
		t.Errorf("Vorschau OU=Zweite: %d %+v", code, v)
	}
	if code, _ := vorschau(verw, ous["OU=Test,"]); code != http.StatusForbidden {
		t.Errorf("Verwalter sieht die Vorschau: %d", code)
	}
	if code, _ := f.login("G").get(base + "/freigaben/vorschau?ou_id=" + ous["OU=Test,"]); code != http.StatusNotFound {
		t.Errorf("fremder Mandant sieht die Vorschau: %d", code)
	}
	if code, _ := vorschau(admin, wurzel); code < 400 {
		t.Errorf("Vorschau der Domänenwurzel: %d", code)
	}
}

func freigabeID(t *testing.T, f *fixture, tenant, ou string) string {
	t.Helper()
	raw, _ := ad.ParseGUID(ou)
	var id string
	if err := f.owner.QueryRow(context.Background(), `SELECT id::text FROM openexclusa.ad_freigaben WHERE tenant_id = $1 AND object_guid = $2`, tenant, raw).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// Entfernen ist nicht harmlos: Aus „Protected Users“ nimmt OpenExclusa
// niemanden, auch nicht beim Austritt. Die Mitgliedschaft allein macht das
// Konto aber nicht zu einem geschützten Konto.
func (f *fixture) probeEntfernen(t *testing.T, env, base string, ous, groups map[string]string) {
	f.ohneDrossel(t)
	ctx := context.Background()
	p := strings.Split(env, "|")
	tenant := f.tenants["IT"]
	admin, verw := f.login("A"), f.login("V")
	pu, puDN := adObjekt(t, p, "(&(objectClass=group)(cn=Protected Users))")
	paul, _ := adObjekt(t, p, "(sAMAccountName=paul.protected)")
	users, _ := adObjekt(t, p, "(&(objectClass=container)(cn=Users)(isCriticalSystemObject=TRUE))")
	if pu == "" || paul == "" {
		t.Skip("Test-AD ohne Konto in Protected Users (tools/testad/einrichten.sh neu laufen lassen)")
	}
	// Die Gruppe liegt in CN=Users: zum Ändern freigeben, damit die Prüfung
	// des Bereichs nicht vor dem Schutz greift.
	if code, b := admin.do(http.MethodPost, base+"/freigaben", map[string]any{"ou_id": users, "modus": "schreiben", "bestaetigt": true}); code != http.StatusCreated {
		t.Fatalf("CN=Users freigeben: %d %s", code, b)
	}
	t.Cleanup(func() {
		raw, _ := ad.ParseGUID(users)
		f.exec(ctx, `DELETE FROM openexclusa.ad_freigaben WHERE tenant_id = $1 AND object_guid = $2`, tenant, raw)
		f.exec(ctx, `DELETE FROM openexclusa.ad_vorgaenge WHERE tenant_id = $1`, tenant)
	})
	mitglied := func() bool {
		_, b := admin.get(base + "/konten/" + paul)
		return strings.Contains(b, "CN=Protected Users")
	}
	if !mitglied() {
		t.Fatal("paul.protected ist nicht in Protected Users")
	}
	if _, b := verw.get(base + "/konten/" + paul); !strings.Contains(b, `"geschuetzt":false`) || !strings.Contains(b, `"darf_aendern":true`) {
		t.Errorf("Mitgliedschaft in Protected Users macht das Konto geschützt: %s", b)
	}
	for _, c := range []*client{verw, admin} {
		code, b := c.do(http.MethodPost, base+"/konten/"+paul+"/gruppen", map[string]any{"gruppe_id": pu, "aktion": "weg"})
		if code != http.StatusForbidden || !strings.Contains(b, "entfernt OpenExclusa niemanden") {
			t.Errorf("Entfernen aus Protected Users (%s): %d %s", c.who, code, b)
		}
	}
	if !mitglied() {
		t.Fatal("paul.protected ist aus Protected Users entfernt")
	}
	// Ein gewöhnliches Konto bleibt änderbar (Entsperren als harmlose Probe).
	if code, b := verw.do(http.MethodPost, base+"/konten/"+paul+"/entsperren", map[string]any{}); code != http.StatusOK {
		t.Errorf("Konto in Protected Users entsperren: %d %s", code, b)
	}
	// Austritt mit „Gruppen entfernen“: Die Mitgliedschaft bleibt und steht
	// mit Grund im Ergebnis und im Audit-Log.
	code, b := verw.do(http.MethodPost, base+"/konten/"+paul+"/austritt", map[string]any{"gruppen_entfernen": true, "grund": "Probe"})
	if code != http.StatusOK || !strings.Contains(b, "entfernt OpenExclusa niemanden") {
		t.Errorf("Austritt: %d %s", code, b)
	}
	if !mitglied() {
		t.Error("Austritt hat paul.protected aus Protected Users entfernt")
	}
	f.expectAudit(t, "ad.konto.austritt", "paul.protected", puDN)
	// Für die nächste Probe wieder aktivieren und das Ablaufdatum nehmen.
	verw.do(http.MethodPost, base+"/konten/"+paul+"/aktivieren", map[string]any{})
	verw.do(http.MethodPost, base+"/konten/"+paul+"/ablauf", map[string]any{"datum": ""})
}

// UPN-Endung und Mail-Adresse: OpenExclusa schreibt nur Endungen, die das
// Verzeichnis kennt (Domäne, Gesamtstruktur, OU), und nur Adressen aus den
// Mail-Domänen der Anbindung: beim Anlegen, bei der Pflege, beim Wechsel und
// in Vorlagen.
func (f *fixture) probeAdressen(t *testing.T, env, base string, ous, groups map[string]string) {
	f.ohneDrossel(t)
	ctx := context.Background()
	p := strings.Split(env, "|")
	tenant := f.tenants["IT"]
	admin, verw := f.login("A"), f.login("V")
	var dir string
	f.owner.QueryRow(ctx, `SELECT id::text FROM openexclusa.directories WHERE tenant_id = $1 AND ad_verwaltung`, tenant).Scan(&dir)
	t.Cleanup(func() {
		f.exec(ctx, `DELETE FROM openexclusa.ad_mail_domaenen WHERE directory_id = $1`, dir)
		f.exec(ctx, `DELETE FROM openexclusa.ad_vorlagen WHERE tenant_id = $1`, tenant)
	})
	// Endungen, wie das Verzeichnis sie nennt.
	code, b := verw.get(base + "/upn-endungen")
	if code != http.StatusOK || !strings.Contains(b, `"bs.test"`) || strings.Contains(b, "zweite.example") {
		t.Fatalf("Endungen der Domäne: %d %s", code, b)
	}
	if !strings.Contains(b, "firma.example") {
		t.Skip("Test-AD ohne zusätzliche UPN-Endungen (tools/testad/einrichten.sh neu laufen lassen)")
	}
	if code, b := verw.get(base + "/upn-endungen?ou_id=" + ous["OU=Zweite,"]); code != http.StatusOK || !strings.Contains(b, "zweite.example") || !strings.Contains(b, "firma.example") {
		t.Errorf("Endungen der OU: %d %s", code, b)
	}
	if code, _ := f.login("L").get(base + "/upn-endungen"); code != http.StatusForbidden {
		t.Errorf("Leser liest die Endungen: %d", code)
	}
	anlegen := func(c *client, ou, login, suffix, mail string) (int, string) {
		body := map[string]any{"ou_id": ous[ou], "vorname": "Udo", "nachname": login, "anmeldename": login, "upn_suffix": suffix, "aktiv": true}
		if mail != "" {
			body["mail"] = mail
		}
		return c.do(http.MethodPost, base+"/konten", body)
	}
	weg := func(login string) bool {
		id, dn := adObjekt(t, p, "(sAMAccountName="+login+")")
		if id != "" {
			deleteTestAccount(t, p, dn)
		}
		return id != ""
	}
	for _, c := range []*client{verw, admin} {
		for name, x := range map[string][2]string{"erfunden": {"OU=Test,", "boese.example"}, "nur für eine andere OU": {"OU=Test,", "zweite.example"},
			"Teil einer erlaubten": {"OU=Test,", "x.bs.test"}} {
			code, b := anlegen(c, x[0], "udo.upn", x[1], "")
			if code != http.StatusBadRequest || !strings.Contains(b, "UPN-Endung") {
				t.Errorf("Anlegen mit Endung %s (%s, %s): %d %s", x[1], name, c.who, code, b)
			}
			if weg("udo.upn") {
				t.Errorf("Anlegen mit Endung %s hinterlässt ein Konto", x[1])
			}
		}
	}
	for login, x := range map[string][2]string{"udo.wald": {"OU=Test,", "FIRMA.example"}, "udo.zweit": {"OU=Zweite,", "zweite.example"}} {
		code, b := anlegen(verw, x[0], login, x[1], "")
		if code != http.StatusCreated {
			t.Errorf("Anlegen mit erlaubter Endung %s: %d %s", x[1], code, b)
		}
		t.Cleanup(func() { weg(login) })
	}
	// Wechsel: Die Endung „zweite.example“ gilt nur in der OU „Zweite“.
	zweit, _ := adObjekt(t, p, "(sAMAccountName=udo.zweit)")
	if code, b := verw.do(http.MethodPost, base+"/konten/"+zweit+"/wechsel", map[string]any{"ou_id": ous["OU=Test,"]}); code != http.StatusBadRequest || !strings.Contains(b, "UPN-Endung") {
		t.Errorf("Wechsel mit Endung, die am Ziel nicht gilt: %d %s", code, b)
	}
	if _, dn := adObjekt(t, p, "(sAMAccountName=udo.zweit)"); !strings.Contains(dn, "OU=Zweite") {
		t.Errorf("Wechsel trotzdem ausgeführt: %s", dn)
	}
	wald, _ := adObjekt(t, p, "(sAMAccountName=udo.wald)")
	if code, b := verw.do(http.MethodPost, base+"/konten/"+wald+"/wechsel", map[string]any{"ou_id": ous["OU=Zweite,"]}); code != http.StatusOK {
		t.Errorf("Wechsel mit Endung der Gesamtstruktur: %d %s", code, b)
	}
	// Vorlagen: beim Speichern geprüft; eine alte mit unzulässiger Endung
	// bleibt, ist gekennzeichnet, und das Anlegen damit scheitert (siehe oben).
	if code, b := admin.do(http.MethodPut, base+"/vorlagen", map[string]any{"ou_id": ous["OU=Test,"], "upn_suffix": "boese.example", "aktiv": true}); code != http.StatusBadRequest {
		t.Errorf("Vorlage mit erfundener Endung: %d %s", code, b)
	}
	if code, b := admin.do(http.MethodPut, base+"/vorlagen", map[string]any{"ou_id": ous["OU=Zweite,"], "upn_suffix": "zweite.example", "aktiv": true}); code != http.StatusOK {
		t.Errorf("Vorlage mit Endung der OU: %d %s", code, b)
	}
	rawTest, _ := ad.ParseGUID(ous["OU=Test,"])
	if err := f.exec(ctx, `INSERT INTO openexclusa.ad_vorlagen (tenant_id, directory_id, ou_guid, dn, upn_suffix) VALUES ($1, $2, $3, 'OU=Test', 'alt.example')`,
		tenant, dir, rawTest); err != nil {
		t.Fatal(err)
	}
	_, b = admin.get(base + "/vorlagen")
	var vl struct {
		Vorlagen []struct {
			UPN   string `json:"upn_suffix"`
			Uebel bool   `json:"upn_unzulaessig"`
		}
	}
	json.Unmarshal([]byte(b), &vl)
	gesehen := 0
	for _, v := range vl.Vorlagen {
		if v.Uebel != (v.UPN == "alt.example") {
			t.Errorf("Vorlage mit Endung %q: unzulässig=%v", v.UPN, v.Uebel)
		}
		gesehen++
	}
	if gesehen != 2 {
		t.Errorf("Vorlagen: %s", b)
	}

	// Mail-Domänen: ohne Eintrag keine Adresse; Admins pflegen die Liste.
	base2 := base + "/mail-domaenen"
	if code, b := anlegen(verw, "OU=Test,", "udo.mail", "bs.test", "udo.mail@bs.test"); code != http.StatusBadRequest || !strings.Contains(b, "Mail-Adresse") {
		t.Errorf("Mail ohne eingetragene Domäne: %d %s", code, b)
	}
	if weg("udo.mail") {
		t.Error("Anlegen mit unzulässiger Mail hinterlässt ein Konto")
	}
	for who, want := range map[string]int{"V": http.StatusForbidden, "L": http.StatusForbidden, "G": http.StatusNotFound} {
		if code, _ := f.login(who).do(http.MethodPut, base2, map[string]any{"domaenen": []string{"boese.example"}}); code != want {
			t.Errorf("%s pflegt Mail-Domänen: %d", who, code)
		}
	}
	for _, bad := range []string{"keine domäne", "x", "a..b", "-a.example", strings.Repeat("a", 64) + ".example"} {
		if code, b := admin.do(http.MethodPut, base2, map[string]any{"domaenen": []string{"bs.test", bad}}); code != http.StatusBadRequest {
			t.Errorf("ungültige Domäne %q: %d %s", bad, code, b)
		}
	}
	if code, b := admin.do(http.MethodPut, base2, map[string]any{"domaenen": []string{" BS.test ", "@firma.example", "bs.test", ""}}); code != http.StatusOK {
		t.Fatalf("Mail-Domänen setzen: %d %s", code, b)
	}
	if code, b := verw.get(base2); code != http.StatusOK || !strings.Contains(b, `"domaenen":["bs.test","firma.example"]`) || !strings.Contains(b, `"darf_aendern":false`) {
		t.Errorf("Mail-Domänen lesen: %d %s", code, b)
	}
	if code, _ := f.login("L").get(base2); code != http.StatusForbidden {
		t.Errorf("Leser liest Mail-Domänen: %d", code)
	}
	f.expectAudit(t, "ad.maildomaene.eingetragen", "firma.example", "")
	for _, mail := range []string{"udo@fremd.example", "udo@bs.test.fremd.example", "udo@xbs.test", "udo", "@bs.test", "udo@"} {
		if code, b := anlegen(verw, "OU=Test,", "udo.mail", "bs.test", mail); code != http.StatusBadRequest {
			t.Errorf("Anlegen mit Mail %q: %d %s", mail, code, b)
		}
		if weg("udo.mail") {
			t.Errorf("Anlegen mit Mail %q hinterlässt ein Konto", mail)
		}
	}
	if code, b := anlegen(verw, "OU=Test,", "udo.mail", "bs.test", "Udo.Mail@BS.test"); code != http.StatusCreated {
		t.Fatalf("Anlegen mit erlaubter Mail: %d %s", code, b)
	}
	t.Cleanup(func() { weg("udo.mail") })
	udo, _ := adObjekt(t, p, "(sAMAccountName=udo.mail)")
	for _, c := range []*client{verw, admin} {
		if code, b := c.do(http.MethodPatch, base+"/konten/"+udo, map[string]any{"felder": map[string]string{"mail": "chef@fremd.example"}}); code != http.StatusBadRequest {
			t.Errorf("Pflege: fremde Mail-Domäne (%s): %d %s", c.who, code, b)
		}
	}
	if _, b := admin.get(base + "/konten/" + udo); strings.Contains(b, "fremd.example") {
		t.Errorf("fremde Adresse geschrieben: %s", b)
	}
	if code, b := verw.do(http.MethodPatch, base+"/konten/"+udo, map[string]any{"felder": map[string]string{"mail": "udo@firma.example", "titel": "Probe"}}); code != http.StatusOK {
		t.Errorf("Pflege: erlaubte Mail-Domäne: %d %s", code, b)
	}
	if code, b := verw.do(http.MethodPatch, base+"/konten/"+udo, map[string]any{"felder": map[string]string{"mail": ""}}); code != http.StatusOK {
		t.Errorf("Pflege: Adresse löschen: %d %s", code, b)
	}
	// Entfernt der Admin eine Domäne, gilt das sofort.
	if code, b := admin.do(http.MethodPut, base2, map[string]any{"domaenen": []string{"bs.test"}}); code != http.StatusOK {
		t.Fatalf("Mail-Domäne entfernen: %d %s", code, b)
	}
	f.expectAudit(t, "ad.maildomaene.entfernt", "firma.example", "")
	if code, b := verw.do(http.MethodPatch, base+"/konten/"+udo, map[string]any{"felder": map[string]string{"mail": "udo@firma.example"}}); code != http.StatusBadRequest {
		t.Errorf("Pflege nach dem Entfernen der Domäne: %d %s", code, b)
	}
}
