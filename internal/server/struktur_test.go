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

	"github.com/garrulus-it/openexclusa/internal/auth"
)

func day(s string) time.Time { t, _ := time.Parse(dayFormat, s); return t }

func TestWirksameVorlage(t *testing.T) {
	g := func(b byte) []byte { x := make([]byte, 16); x[0] = b; return x }
	rows := []vorlageRow{
		{OU: g(1), DN: "OU=Haus,DC=x", Gefunden: true, GueltigAb: alwaysDay, Gruppen: [][]byte{g(10), g(11)}, Abteilung: "Haus", Wechseln: true, Aktiv: true},
		{OU: g(2), DN: "OU=Bau,OU=Haus,DC=x", Gefunden: true, GueltigAb: alwaysDay, Gruppen: [][]byte{g(12)}, Titel: "Technik", Wechseln: true, Aktiv: true},
		{OU: g(2), DN: "OU=Bau,OU=Haus,DC=x", Gefunden: true, GueltigAb: day("2027-01-01"), Gruppen: [][]byte{g(13)}, GruppenOhne: [][]byte{g(10)},
			Abteilung: "Vertrieb", Wechseln: true, Aktiv: false},
		{OU: g(3), DN: "OU=Andere,DC=x", Gefunden: true, GueltigAb: alwaysDay, Gruppen: [][]byte{g(14)}},
		{OU: g(4), DN: "OU=Weg,OU=Haus,DC=x", Gefunden: false, GueltigAb: alwaysDay, Gruppen: [][]byte{g(15)}},
	}
	w := effectiveTemplate(rows, "OU=Team,OU=Bau,OU=Haus,DC=x", day("2026-12-01"))
	if len(w.Gruppen) != 3 || w.Felder["abteilung"].Wert != "Haus" || w.Felder["titel"].Herkunft != "OU=Bau,OU=Haus,DC=x" || !w.Aktiv || len(w.Ebenen) != 2 {
		t.Fatalf("vor dem Stichtag: %+v", w)
	}
	w = effectiveTemplate(rows, "OU=Team,OU=Bau,OU=Haus,DC=x", day("2027-01-01"))
	ids := []string{}
	for _, x := range w.Gruppen {
		ids = append(ids, x.ID[6:8]+"@"+x.Herkunft[:6])
	}
	if strings.Join(ids, " ") != "0b@OU=Hau 0d@OU=Bau" || w.Felder["abteilung"].Wert != "Vertrieb" || w.Felder["titel"].Wert != "" || w.Aktiv {
		t.Fatalf("ab Stichtag: %v %+v", ids, w)
	}
	if w := effectiveTemplate(rows, "OU=Fremd,DC=x", day("2027-01-01")); w.Vorhanden || len(w.Gruppen) != 0 {
		t.Fatalf("fremde OU: %+v", w)
	}
}

// Gegen das Test-AD: Vorlagen mit Stichtag und Vererbung, Leitungen und der
// Abgleich eines Antrags.
func TestStrukturAD(t *testing.T) {
	env := os.Getenv("OPENEXCLUSA_TEST_AD")
	if env == "" {
		t.Skip("OPENEXCLUSA_TEST_AD nicht gesetzt")
	}
	f := shared(t)
	ctx := context.Background()
	base, ous, groups := setupTestAD(t, f, env)
	tenant := f.tenants["IT"]
	admin, verw := f.login("A"), f.login("V")
	test, abtA := ous["OU=Test,"], ous["OU=Abteilung A,"]
	t.Cleanup(func() {
		f.exec(ctx, `DELETE FROM openexclusa.ad_vorlagen WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_leitungen WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.role_assignments WHERE user_id = $1 AND role = 'antrag'`, f.users["B"])
		f.exec(ctx, `DELETE FROM openexclusa.ad_antraege WHERE tenant_id = $1`, tenant)
	})
	put := func(body map[string]any) {
		t.Helper()
		if code, b := admin.do(http.MethodPut, base+"/vorlagen", body); code != http.StatusOK {
			t.Fatalf("Vorlage: %d %s", code, b)
		}
	}
	put(map[string]any{"ou_id": test, "gruppen": []string{groups["Laufwerk Projekte"]}, "abteilung": "Bau", "wechseln": true, "aktiv": true})
	put(map[string]any{"ou_id": abtA, "gueltig_ab": "2027-01-01", "gruppen": []string{groups["Laufwerk Archiv"]},
		"gruppen_ohne": []string{groups["Laufwerk Projekte"]}, "titel": "Sachbearbeitung", "wechseln": true, "aktiv": true})
	f.expectAudit(t, "ad.vorlage.angelegt", "Abteilung A", "2027-01-01")

	code, body := verw.get(base + "/vorlagen/wirksam?ou_id=" + abtA + "&stichtag=2026-12-15")
	if code != http.StatusOK || !strings.Contains(body, "Laufwerk Projekte") || strings.Contains(body, "Laufwerk Archiv") {
		t.Fatalf("vor Stichtag: %d %s", code, body)
	}
	code, body = verw.get(base + "/vorlagen/wirksam?ou_id=" + abtA + "&stichtag=2027-02-01")
	if code != http.StatusOK || strings.Contains(body, "Laufwerk Projekte") || !strings.Contains(body, "Laufwerk Archiv") ||
		!strings.Contains(body, `"titel":{"wert":"Sachbearbeitung"`) || !strings.Contains(body, `"abteilung":{"wert":"Bau","herkunft":"OU=Test`) {
		t.Fatalf("ab Stichtag: %d %s", code, body)
	}
	if code, _ := verw.get(base + "/vorlagen/wirksam?ou_id=" + abtA + "&stichtag=morgen"); code != http.StatusBadRequest {
		t.Fatalf("ungültiger Stichtag: %d", code)
	}

	// Leitungen: B darf nur für Abteilung A Anträge stellen.
	if err := f.exec(ctx, `INSERT INTO openexclusa.role_assignments (user_id, tenant_id, role) VALUES ($1, $2, 'antrag')`, f.users["B"], tenant); err != nil {
		t.Fatal(err)
	}
	if code, _ := verw.do(http.MethodPost, base+"/leitungen", map[string]any{"ou_id": abtA, "person_id": f.users["B"]}); code != http.StatusForbidden {
		t.Fatalf("Verwalter legt Leitung an: %d", code)
	}
	if code, _ := admin.do(http.MethodPost, base+"/leitungen", map[string]any{"ou_id": abtA, "person_id": f.users["G"]}); code != http.StatusForbidden && code != http.StatusNotFound {
		t.Fatalf("Leitung für Person ohne Rolle im Mandanten: %d", code)
	}
	if code, b := admin.do(http.MethodPost, base+"/leitungen", map[string]any{"ou_id": abtA, "person_id": f.users["B"], "gueltig_ab": "2026-01-01"}); code != http.StatusCreated {
		t.Fatalf("Leitung: %d %s", code, b)
	}
	f.expectAudit(t, "ad.leitung.angelegt", "Abteilung A", "")
	chef := f.login("B")
	if code, body := chef.get("/api/v1/antraege/" + tenant + "/ziele"); code != http.StatusOK || !strings.Contains(body, abtA) || strings.Contains(body, test) {
		t.Fatalf("Ziele: %d %s", code, body)
	}
	if code, body := chef.get(base + "/leitungen"); code != http.StatusNotFound && !(code == http.StatusOK && !strings.Contains(body, "personen")) {
		t.Fatalf("Antragsteller liest Leitungen: %d %s", code, body)
	}
	req := func(ou string) (int, string) {
		return chef.do(http.MethodPost, "/api/v1/antraege/"+tenant, map[string]any{"art": "eintritt", "daten": map[string]any{
			"vorname": "Lea", "nachname": "Lang", "beginn": "2027-02-01", "ou_id": ou, "titel": "Leitung Bau", "gruppen": "Laufwerk Projekte\nGibtsNicht",
			"wie_konto": "eva.fuchs"}})
	}
	if code, _ := req(test); code != http.StatusForbidden {
		t.Fatalf("Antrag für fremde Einheit: %d", code)
	}
	code, body = req(abtA)
	if code != http.StatusCreated {
		t.Fatalf("Antrag: %d %s", code, body)
	}
	var neu struct{ ID string }
	json.Unmarshal([]byte(body), &neu)

	// Abgleich: Titel weicht ab, Projekte ist ab Stichtag nicht in der
	// Vorlage (+), unbekannte Gruppe (!), Übernahme von eva.fuchs (+).
	if code, _ := chef.get("/api/v1/antraege/" + tenant + "/" + neu.ID + "/abgleich"); code != http.StatusNotFound && code != http.StatusForbidden {
		t.Fatalf("Antragsteller sieht Abgleich: %d", code)
	}
	code, body = verw.get("/api/v1/antraege/" + tenant + "/" + neu.ID + "/abgleich")
	var cmp struct {
		Zeilen []abgleichZeile
	}
	json.Unmarshal([]byte(body), &cmp)
	got := map[string]bool{}
	for _, z := range cmp.Zeilen {
		got[z.Zeichen+z.Feld+":"+z.Antrag+":"+z.Herkunft] = true
	}
	for _, want := range []string{"!titel:Leitung Bau:OU=Abteilung A,OU=Test,DC=bs,DC=test", "+gruppe:Laufwerk Projekte:", "!gruppe:GibtsNicht:"} {
		if !got[want] {
			t.Errorf("Abgleich ohne %q: %d %s", want, code, body)
		}
	}
	// Projekte steht schon im Antrag: keine zweite Zeile aus der Übernahme.
	if got["+gruppe:Laufwerk Projekte:wie:eva.fuchs"] {
		t.Errorf("doppelte Übernahme: %s", body)
	}
	// Ohne eigene Gruppen: Projekte kommt als Übernahme von eva.fuchs.
	_, body = chef.do(http.MethodPost, "/api/v1/antraege/"+tenant, map[string]any{"art": "eintritt", "daten": map[string]any{
		"vorname": "Ole", "nachname": "Ohm", "beginn": "2027-02-01", "ou_id": abtA, "wie_konto": "eva.fuchs"}})
	json.Unmarshal([]byte(body), &neu)
	_, body = verw.get("/api/v1/antraege/" + tenant + "/" + neu.ID + "/abgleich")
	if !strings.Contains(body, `"herkunft":"wie:eva.fuchs"`) {
		t.Errorf("Übernahme fehlt: %s", body)
	}
}

// setupTestAD bindet das Test-AD an IT und gibt Schreibrecht auf Test und
// Zweite, Lesen auf Mitarbeitende und Gruppen. Liefert die API-Basis, OUs
// (nach DN-Anfang) und Gruppen (nach Name).
func setupTestAD(t *testing.T, f *fixture, env string) (string, map[string]string, map[string]string) {
	t.Helper()
	p := strings.Split(env, "|")
	ctx := context.Background()
	tenant := f.tenants["IT"]
	f.exec(ctx, `UPDATE openexclusa.settings SET outbound_networks = '{127.0.0.0/8}'`)
	id := newID()
	enc, err := auth.Seal(f.srv.ldapKey(), []byte(p[2]), ldapAAD(id, tenant, p[0], p[1]))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.exec(ctx, `INSERT INTO openexclusa.directories (id, tenant_id, kind, name, url, ca_pem, bind_dn, bind_pass_enc, base_dn)
		VALUES ($1, $2, 'ldap', 'Test-AD', $3, $4, $5, $6, $7)`, id, tenant, p[0], os.Getenv("OPENEXCLUSA_TEST_AD_CA"), p[1], enc, p[3]); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.exec(context.Background(), `DELETE FROM openexclusa.ad_freigaben WHERE tenant_id = $1`, tenant)
		f.exec(context.Background(), `DELETE FROM openexclusa.directories WHERE id = $1`, id)
	})
	admin := f.login("A")
	base := "/api/v1/ad/" + tenant
	if code, body := admin.do(http.MethodPut, base+"/anbindung", map[string]string{"verzeichnis_id": id}); code != http.StatusOK {
		t.Fatalf("Anbindung: %d %s", code, body)
	}
	_, body := admin.get(base + "/ous")
	var o struct {
		OUs []struct{ ID, DN string } `json:"ous"`
	}
	json.Unmarshal([]byte(body), &o)
	ous := map[string]string{}
	for _, x := range o.OUs {
		if i := strings.Index(x.DN, ","); i > 0 {
			ous[x.DN[:i+1]] = x.ID
		}
	}
	for _, r := range []struct{ ou, mode string }{{"OU=Test,", "schreiben"}, {"OU=Zweite,", "schreiben"}, {"OU=Mitarbeitende,", "lesen"}, {"OU=Gruppen,", "schreiben"}} {
		if code, body := admin.do(http.MethodPost, base+"/freigaben", map[string]string{"ou_id": ous[r.ou], "modus": r.mode}); code != http.StatusCreated {
			t.Fatalf("Freigabe %s: %d %s", r.ou, code, body)
		}
	}
	_, body = admin.get(base + "/gruppen")
	var g struct {
		Gruppen []struct{ ID, Name string } `json:"gruppen"`
	}
	json.Unmarshal([]byte(body), &g)
	groups := map[string]string{}
	for _, x := range g.Gruppen {
		groups[x.Name] = x.ID
	}
	return base, ous, groups
}
