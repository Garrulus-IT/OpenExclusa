// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/ad"
)

// katalogEintragAnlegen schreibt einen Eintrag direkt (die Route prüft gegen
// das Verzeichnis; das prüft der Test mit Samba eigens).
func (f *fixture) katalogEintragAnlegen(t *testing.T, tenant, name, einheit string) string {
	t.Helper()
	id, err := f.id(context.Background(), `INSERT INTO openexclusa.ad_katalog (tenant_id, directory_id, art, name, gruppe_guid, gruppe_dn, einheit_guid, einheit_dn)
		VALUES ($1, $2, 'laufwerk', $3, $4, $5, $6, $7) RETURNING id::text`, f.tenants[tenant], f.dirs[tenant], name,
		guidFor("CN="+name+",OU=Gruppen,DC=firma,DC=example"), "CN="+name+",OU=Gruppen,DC=firma,DC=example", guidFor(einheit), einheit)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestKatalogUndAngebot(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	f.aufraeumenMitteilungen(t, "IT")
	f.person(t, "P", "IT", "personal")
	f.person(t, "C15", "IT", "antrag")
	f.person(t, "C151", "IT", "antrag")
	f.person(t, "C20", "IT", "antrag")
	f.leitung(t, "IT", dnVertrieb, "C15", "2020-01-01", "")
	f.leitung(t, "IT", dnAbt, "C151", "2020-01-01", "")
	f.leitung(t, "IT", dnTechnik, "C20", "2020-01-01", "")
	bereich := f.katalogEintragAnlegen(t, "IT", "Laufwerk Vertrieb", dnVertrieb)
	abt := f.katalogEintragAnlegen(t, "IT", "Laufwerk 151", dnAbt)
	sg := f.katalogEintragAnlegen(t, "IT", "Laufwerk 1511", dnSG)
	fremd := f.katalogEintragAnlegen(t, "IT", "Laufwerk Technik", dnTechnik)
	var postfach string
	if err := f.owner.QueryRow(ctx, `INSERT INTO openexclusa.ad_postfaecher (tenant_id, name, adresse, gruppe_guid, gruppe_dn, einheit_guid, einheit_dn)
		VALUES ($1, 'Kundenservice', 'service@example.com', $2, 'CN=FP Kundenservice,OU=Gruppen,DC=firma,DC=example', $3, $4) RETURNING id::text`,
		f.tenants["IT"], guidFor("fp"), guidFor(dnAbt), dnAbt).Scan(&postfach); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.exec(ctx, `DELETE FROM openexclusa.ad_postfaecher WHERE id = $1`, postfach) })

	m, err := f.mitteilungAnlegen(t, "P", "IT", map[string]any{"vorname": "Kai", "nachname": "Katalog", "beginn": tag(30)}, dnSG)
	if err != nil || m.Antrag == nil {
		t.Fatalf("%+v %v", m, err)
	}
	angebot := func(who string) map[string]bool {
		out := map[string]bool{}
		f.asUser(ctx, who, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `SELECT id::text FROM openexclusa.ad_angebot($1)`, *m.Antrag)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var id string
				rows.Scan(&id)
				out[id] = true
			}
			return nil
		})
		return out
	}
	// Bereichsleitung: alles unter Vertrieb, nicht Technik.
	if a := angebot("C15"); !a[bereich] || !a[abt] || !a[sg] || !a[postfach] || a[fremd] {
		t.Errorf("Angebot Bereichsleitung: %v", a)
	}
	// Abteilungsleitung: Innendienst und darunter, nicht der Bereich.
	if a := angebot("C151"); a[bereich] || !a[abt] || !a[sg] || !a[postfach] || a[fremd] {
		t.Errorf("Angebot Abteilung: %v", a)
	}
	// Nachbar-Einheit, HR, Leser: nichts.
	for _, who := range []string{"C20", "P", "L", "G"} {
		if a := angebot(who); len(a) != 0 {
			t.Errorf("Angebot %s: %v", who, a)
		}
	}
	// Einreichen mit fremder Position scheitert, ohne etwas zu speichern.
	call := func(who, sql string, args ...any) error {
		return f.asUser(ctx, who, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err })
	}
	if err := call("C151", `SELECT openexclusa.ad_antrag_einreichen($1, '{}', $2, '[]', '')`, *m.Antrag, `[{"eintrag":"`+bereich+`"}]`); err == nil {
		t.Fatal("Abteilung wählt Eintrag des Amts")
	}
	if err := call("C151", `SELECT openexclusa.ad_antrag_einreichen($1, '{}', $2, '[]', '')`, *m.Antrag, `[{"eintrag":"`+abt+`"},{"eintrag":"`+abt+`"}]`); err == nil {
		t.Fatal("doppelte Position")
	}
	if err := call("C151", `SELECT openexclusa.ad_antrag_einreichen($1, '{}', $2, '[]', '')`, *m.Antrag,
		`[{"eintrag":"`+abt+`"},{"eintrag":"`+postfach+`"}]`); err != nil {
		t.Fatalf("einreichen: %v", err)
	}
	var n int
	f.owner.QueryRow(ctx, `SELECT count(*) FROM openexclusa.ad_antrag_positionen WHERE antrag_id = $1`, *m.Antrag).Scan(&n)
	if n != 2 {
		t.Fatalf("Positionen: %d", n)
	}

	// Routen: lesen Admin, Verwalter, Leser; HR und Antragsteller nicht.
	base := "/api/v1/ad/" + f.tenants["IT"] + "/katalog"
	for who, want := range map[string]int{"A": 200, "V": 200, "L": 200, "P": 404, "C15": 404, "G": 404} {
		code, body := f.login(who).get(base)
		if code != want {
			t.Errorf("Katalog lesen %s: %d, erwartet %d", who, code, want)
		}
		if code == 200 && !strings.Contains(body, "Laufwerk 151") {
			t.Errorf("Katalog %s: %s", who, body)
		}
	}
	for _, who := range []string{"V", "L", "P", "C15"} {
		if code, _ := f.login(who).do(http.MethodPut, base+"/"+abt, map[string]any{"art": "laufwerk", "name": "X", "aktiv": false}); code != http.StatusForbidden && code != http.StatusNotFound {
			t.Errorf("%s ändert Katalog: %d", who, code)
		}
		if code, _ := f.login(who).do(http.MethodPost, base, map[string]any{"art": "laufwerk", "name": "X",
			"gruppe_id": ad.GUIDString(guidFor("x")), "einheit_id": ad.GUIDString(guidFor(dnAbt))}); code < 400 {
			t.Errorf("%s legt Katalog an: %d", who, code)
		}
	}
	admin := f.login("A")
	if code, body := admin.do(http.MethodPut, base+"/"+abt, map[string]any{"art": "programm", "name": "CRM", "beschreibung": "AVA", "aktiv": true}); code != http.StatusOK {
		t.Fatalf("Admin ändert: %d %s", code, body)
	}
	f.expectAudit(t, "ad.katalog.geaendert", abt, "CRM")
	if code, _ := admin.do(http.MethodPut, base+"/"+abt, map[string]any{"art": "rakete", "name": "X", "aktiv": true}); code != http.StatusBadRequest {
		t.Fatalf("unbekannte Art: %d", code)
	}
	if code, _ := f.login("G").do(http.MethodDelete, base+"/"+abt, nil); code != http.StatusNotFound && code != http.StatusForbidden {
		t.Fatalf("fremder Admin löscht: %d", code)
	}
	if code, _ := admin.do(http.MethodDelete, base+"/"+fremd, nil); code != http.StatusNoContent {
		t.Fatalf("Admin löscht: %d", code)
	}
	f.expectAudit(t, "ad.katalog.entfernt", fremd, "")
	// Postfach ohne Einheit: nur die IT; Leeren der Einheit geht ohne Verzeichnis.
	if code, body := admin.do(http.MethodPatch, "/api/v1/ad/"+f.tenants["IT"]+"/postfaecher/"+postfach, map[string]any{"einheit_id": ""}); code != http.StatusOK {
		t.Fatalf("Einheit leeren: %d %s", code, body)
	}
	f.expectAudit(t, "ad.postfach.geaendert", postfach, "")
	if a := angebot("C15"); a[postfach] {
		t.Error("Postfach ohne Einheit im Angebot")
	}
}
