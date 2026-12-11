// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// Schutzliste: wer sie sieht, wer sie pflegt, was ein Untermandant erbt. Ohne
// Verzeichnis (die Wirkung im AD prüft TestMissbrauchVerwalterAD).
func TestSchutzlisteRechte(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	it, labor, werkstatt := f.tenants["IT"], f.tenants["Labor"], f.tenants["Werkstatt"]
	// Die Anbindungen von IT und Werkstatt dienen der Kontenverwaltung.
	for _, k := range []string{"IT", "Werkstatt"} {
		if err := f.exec(ctx, `UPDATE openexclusa.directories SET ad_verwaltung = true WHERE id = $1`, f.dirs[k]); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		f.exec(ctx, `DELETE FROM openexclusa.ad_schutz WHERE tenant_id IN ($1, $2, $3)`, it, labor, werkstatt)
		f.exec(ctx, `UPDATE openexclusa.directories SET ad_verwaltung = false WHERE id IN ($1, $2)`, f.dirs["IT"], f.dirs["Werkstatt"])
	})
	insert := func(who, tenant, dir, name string, als string) error {
		return f.asUser(ctx, who, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO openexclusa.ad_schutz (tenant_id, directory_id, art, object_guid, name, grund, erstellt_von)
				VALUES ($1, $2, 'gruppe', $3, $4, 'Test', $5)`, tenant, dir, guidFor(name), name, f.users[als])
			return err
		})
	}
	// Eintragen: nur Admins des Mandanten (auch von oben), nur im eigenen
	// Namen, nur mit einer Anbindung des Mandanten.
	if err := insert("A", it, f.dirs["IT"], "Server-Admins", "A"); err != nil {
		t.Fatalf("Admin trägt ein: %v", err)
	}
	if err := insert("H", it, f.dirs["IT"], "Kasse", "H"); err != nil {
		t.Fatalf("Admin von oben trägt ein: %v", err)
	}
	if err := insert("G", werkstatt, f.dirs["Werkstatt"], "Werkstatt-Admins", "G"); err != nil {
		t.Fatalf("Admin der Werkstatt trägt ein: %v", err)
	}
	for name, err := range map[string]error{
		"Verwalter":                   insert("V", it, f.dirs["IT"], "x1", "V"),
		"Leser":                       insert("L", it, f.dirs["IT"], "x2", "L"),
		"Admin des Untermandanten":    insert("U", it, f.dirs["IT"], "x3", "U"),
		"Admin des Nachbarn":          insert("G", it, f.dirs["IT"], "x4", "G"),
		"Betreiber ohne Rolle":        insert("B", it, f.dirs["IT"], "x5", "B"),
		"gesperrtes Konto":            insert("X", it, f.dirs["IT"], "x6", "X"),
		"im Namen einer anderen":      insert("A", it, f.dirs["IT"], "x7", "H"),
		"fremde Anbindung":            insert("A", it, f.dirs["Werkstatt"], "x8", "A"),
		"Untermandant ohne Anbindung": insert("U", labor, f.dirs["IT"], "x9", "U"),
		"doppelt":                     insert("A", it, f.dirs["IT"], "Server-Admins", "A"),
	} {
		if err == nil {
			t.Errorf("%s trägt in die Schutzliste ein", name)
		}
	}
	// Sehen (Tabelle): Admins und Verwalter des Mandanten und von oben.
	for who, want := range map[string]int{"H": 3, "A": 2, "V": 2, "L": 0, "U": 0, "G": 1, "B": 0, "X": 0} {
		var n int
		f.asUser(ctx, who, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM openexclusa.ad_schutz`).Scan(&n)
		})
		if n != want {
			t.Errorf("%s sieht %d Einträge, erwartet %d", who, n, want)
		}
	}
	// Wirksam: Der Untermandant erbt, der Nachbar nicht; wer keine Rolle als
	// Admin oder Verwalter im Mandanten hat, bekommt nichts.
	wirksam := func(who, tenant string) (n, geerbt int) {
		f.asUser(ctx, who, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE geerbt) FROM openexclusa.ad_schutz_wirksam($1)`, tenant).Scan(&n, &geerbt)
		})
		return
	}
	for _, c := range []struct {
		who, tenant string
		n, geerbt   int
	}{{"A", it, 2, 0}, {"V", it, 2, 0}, {"L", it, 0, 0}, {"U", labor, 2, 2}, {"A", labor, 2, 2}, {"U", it, 0, 0}, {"G", it, 0, 0},
		{"G", werkstatt, 1, 0}, {"A", werkstatt, 0, 0}, {"B", it, 0, 0}, {"X", it, 0, 0}, {"H", werkstatt, 1, 0}} {
		if n, g := wirksam(c.who, c.tenant); n != c.n || g != c.geerbt {
			t.Errorf("wirksam für %s in %s: %d (%d geerbt), erwartet %d (%d)", c.who, tenantName(f, c.tenant), n, g, c.n, c.geerbt)
		}
	}
	// Der Dienst (ohne Benutzerkontext) liest für jeden Mandanten, und nur dessen Kette.
	for tenant, want := range map[string]int{it: 2, labor: 2, werkstatt: 1, f.tenants["Haupt"]: 0} {
		var n int
		if err := f.svc.QueryRow(ctx, `SELECT count(*) FROM openexclusa.ad_schutz_wirksam($1)`, tenant).Scan(&n); err != nil || n != want {
			t.Errorf("Dienst liest für %s: %d %v, erwartet %d", tenantName(f, tenant), n, err, want)
		}
	}
	// Ändern gibt es nicht, Entfernen nur für Admins des Mandanten.
	for _, who := range []string{"A", "H"} {
		err := f.asUser(ctx, who, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE openexclusa.ad_schutz SET name = 'anders'`)
			return err
		})
		if err == nil {
			t.Errorf("%s ändert einen Eintrag", who)
		}
	}
	for _, who := range []string{"V", "L", "U", "G", "B", "X"} {
		var n int64
		f.asUser(ctx, who, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `DELETE FROM openexclusa.ad_schutz WHERE tenant_id = $1`, it)
			n = tag.RowsAffected()
			return err
		})
		if n != 0 {
			t.Errorf("%s entfernt %d Einträge", who, n)
		}
	}
	f.expectAudit(t, "ad.schutz.eingetragen", "Server-Admins", "gruppe")

	// Dieselben Regeln über die API.
	base := "/api/v1/ad/" + it + "/schutz"
	var kasse string
	f.owner.QueryRow(ctx, `SELECT id::text FROM openexclusa.ad_schutz WHERE name = 'Kasse'`).Scan(&kasse)
	for who, want := range map[string]int{"A": http.StatusOK, "V": http.StatusOK, "H": http.StatusOK, "L": http.StatusForbidden,
		"G": http.StatusNotFound, "U": http.StatusNotFound, "B": http.StatusNotFound} {
		code, body := f.login(who).get(base)
		if code != want {
			t.Errorf("%s liest die Schutzliste: %d %s", who, code, body)
		}
		if code == http.StatusOK && (!strings.Contains(body, "Server-Admins") || strings.Contains(body, "Werkstatt-Admins")) {
			t.Errorf("%s: falsche Einträge: %s", who, body)
		}
		if who == "V" && !strings.Contains(body, `"darf_aendern":false`) {
			t.Errorf("Verwalter darf laut Antwort ändern: %s", body)
		}
	}
	if code, body := f.login("U").get("/api/v1/ad/" + labor + "/schutz"); code != http.StatusOK || !strings.Contains(body, "Server-Admins") ||
		!strings.Contains(body, `"geerbt":true`) || strings.Contains(body, `"geerbt":false`) || !strings.Contains(body, `"darf_aendern":false`) {
		t.Errorf("Untermandant sieht das Geerbte nicht: %d %s", code, body)
	}
	objekt := map[string]any{"objekt_id": "00000000-0000-4000-8000-000000000001", "grund": "Test"}
	for who, want := range map[string]int{"V": http.StatusForbidden, "L": http.StatusForbidden, "G": http.StatusNotFound, "U": http.StatusNotFound} {
		if code, body := f.login(who).do(http.MethodPost, base, objekt); code != want {
			t.Errorf("%s trägt über die API ein: %d %s", who, code, body)
		}
		if code, body := f.login(who).get(base + "/suche?q=admin"); code != want {
			t.Errorf("%s sucht im Verzeichnis: %d %s", who, code, body)
		}
		if code, _ := f.login(who).do(http.MethodDelete, base+"/"+kasse, nil); code != http.StatusNotFound {
			t.Errorf("%s entfernt über die API: %d", who, code)
		}
	}
	// Geerbtes entfernt der Untermandant nicht, auch nicht über seinen Pfad.
	if code, _ := f.login("U").do(http.MethodDelete, "/api/v1/ad/"+labor+"/schutz/"+kasse, nil); code != http.StatusNotFound {
		t.Errorf("Untermandant entfernt Geerbtes: %d", code)
	}
	if code, _ := f.login("A").do(http.MethodDelete, "/api/v1/ad/"+labor+"/schutz/"+kasse, nil); code != http.StatusNotFound {
		t.Errorf("Eintrag über den falschen Mandanten entfernt: %d", code)
	}
	var n int
	f.owner.QueryRow(ctx, `SELECT count(*) FROM openexclusa.ad_schutz WHERE tenant_id = $1`, it).Scan(&n)
	if n != 2 {
		t.Fatalf("nach den Versuchen %d Einträge", n)
	}
	if code, body := f.login("A").do(http.MethodDelete, base+"/"+kasse, nil); code != http.StatusNoContent {
		t.Fatalf("Admin entfernt: %d %s", code, body)
	}
	f.expectAudit(t, "ad.schutz.entfernt", "Kasse", "gruppe")
}

func tenantName(f *fixture, id string) string {
	for k, v := range f.tenants {
		if v == id {
			return k
		}
	}
	return id
}
