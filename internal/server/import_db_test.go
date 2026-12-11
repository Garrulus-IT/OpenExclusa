// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/ad"
)

// Die Regeln der Datenbank zum Import, ohne den Server davor: Wer die
// Tabellen und Funktionen direkt anspricht, kommt nicht weiter als über die
// API.
func TestImportDatenbank(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	tenant := f.tenants["IT"]
	f.aufraeumenMitteilungen(t, "IT")
	t.Cleanup(func() {
		f.exec(ctx, `DELETE FROM openexclusa.ad_einheit_kennungen WHERE tenant_id IN ($1, $2)`, tenant, f.tenants["Werkstatt"])
		f.exec(ctx, `DELETE FROM openexclusa.ad_importe WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_import_zuordnung WHERE tenant_id = $1`, tenant)
	})
	f.person(t, "P", "IT", "personal")
	f.person(t, "C15", "IT", "antrag")
	f.person(t, "Z", "IT", "antrag")
	f.leitung(t, "IT", dnVertrieb, "C15", "2020-01-01", "")
	f.leitung(t, "IT", dnLogistik, "X", "2020-01-01", "")
	t.Cleanup(func() {
		f.exec(ctx, `DELETE FROM openexclusa.ad_leitungen WHERE tenant_id = $1 AND dn = $2`, tenant, dnLogistik)
	})
	call := func(who, sql string, args ...any) error {
		return f.asUser(ctx, who, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, sql, args...)
			return err
		})
	}
	zahl := func(who, sql string, args ...any) int {
		t.Helper()
		var n int
		if err := f.asUser(ctx, who, func(tx pgx.Tx) error { return tx.QueryRow(ctx, sql, args...).Scan(&n) }); err != nil {
			t.Fatalf("%s %s: %v", who, sql, err)
		}
		return n
	}
	einfuegen := `INSERT INTO openexclusa.ad_einheit_kennungen (tenant_id, kennung, directory_id, ou_guid, ou_dn, erstellt_von) VALUES ($1, $2, $3, $4, $5, $6)`

	// Kennungen: Verwalter und Admins schreiben, und nur mit einer Anbindung des eigenen Mandanten und als sie selbst.
	if err := call("V", einfuegen, tenant, "40", f.dirs["IT"], guidFor(dnVertrieb), dnVertrieb, f.users["V"]); err != nil {
		t.Fatalf("Verwalter trägt ein: %v", err)
	}
	for name, c := range map[string]struct {
		who  string
		args []any
	}{
		"HR":                        {"P", []any{tenant, "41", f.dirs["IT"], guidFor(dnVertrieb), dnVertrieb, f.users["P"]}},
		"Leser":                     {"L", []any{tenant, "41", f.dirs["IT"], guidFor(dnVertrieb), dnVertrieb, f.users["L"]}},
		"Leitung":                   {"C15", []any{tenant, "41", f.dirs["IT"], guidFor(dnVertrieb), dnVertrieb, f.users["C15"]}},
		"fremder Admin":             {"G", []any{tenant, "41", f.dirs["IT"], guidFor(dnVertrieb), dnVertrieb, f.users["G"]}},
		"fremde Anbindung":          {"V", []any{tenant, "41", f.dirs["Werkstatt"], guidFor(dnVertrieb), dnVertrieb, f.users["V"]}},
		"im Namen eines anderen":    {"V", []any{tenant, "41", f.dirs["IT"], guidFor(dnVertrieb), dnVertrieb, f.users["A"]}},
		"gleiche Kennung, anders":   {"A", []any{tenant, " 40", f.dirs["IT"], guidFor(dnVertrieb), dnVertrieb, f.users["A"]}},
		"Kennung mit Zeilenumbruch": {"A", []any{tenant, "4\n1", f.dirs["IT"], guidFor(dnVertrieb), dnVertrieb, f.users["A"]}},
	} {
		if err := call(c.who, einfuegen, c.args...); err == nil {
			t.Errorf("Kennung eintragen (%s): erlaubt", name)
		}
	}
	if err := call("A", einfuegen, tenant, "40", f.dirs["IT"], guidFor(dnVertrieb), dnVertrieb, f.users["A"]); err == nil {
		t.Error("dieselbe Kennung zweimal")
	}
	if err := call("A", einfuegen, tenant, "KSt-1", f.dirs["IT"], guidFor(dnVertrieb), dnVertrieb, f.users["A"]); err != nil {
		t.Fatal(err)
	}
	if err := call("A", einfuegen, tenant, "kst-1", f.dirs["IT"], guidFor(dnVertrieb), dnVertrieb, f.users["A"]); err == nil {
		t.Error("dieselbe Kennung in anderer Schreibweise")
	}
	for who, want := range map[string]int{"V": 2, "A": 2, "P": 2, "L": 0, "C15": 0, "G": 0} {
		if n := zahl(who, `SELECT count(*) FROM openexclusa.ad_einheit_kennungen WHERE tenant_id = $1`, tenant); n != want {
			t.Errorf("%s sieht %d Kennungen statt %d", who, n, want)
		}
	}
	for _, who := range []string{"P", "L", "C15", "G"} {
		call(who, `DELETE FROM openexclusa.ad_einheit_kennungen WHERE tenant_id = $1`, tenant)
		if err := call(who, `UPDATE openexclusa.ad_einheit_kennungen SET kennung = 'x' WHERE tenant_id = $1`, tenant); err == nil {
			t.Errorf("%s ändert eine Kennung", who)
		}
	}
	if n := zahl("A", `SELECT count(*) FROM openexclusa.ad_einheit_kennungen WHERE tenant_id = $1 AND kennung = '40'`, tenant); n != 1 {
		t.Fatalf("Kennung nach fremden Löschversuchen: %d", n)
	}

	// Importe und gemerkte Zuordnung: niemand schreibt direkt; der Abschluss nur für Rollen der Maske.
	for _, who := range []string{"A", "V", "P"} {
		if err := call(who, `INSERT INTO openexclusa.ad_importe (tenant_id, sha256, angelegt, zu_klaeren, fehler, nicht_gewaehlt) VALUES ($1, sha256('x'), 0, 0, 0, 0)`, tenant); err == nil {
			t.Errorf("%s schreibt direkt in die Importe", who)
		}
		if err := call(who, `INSERT INTO openexclusa.ad_import_zuordnung (tenant_id, zuordnung) VALUES ($1, '{}')`, tenant); err == nil {
			t.Errorf("%s schreibt direkt in die Zuordnung", who)
		}
	}
	abschluss := `SELECT openexclusa.ad_import_abschliessen($1, sha256('datei'), 'x.csv', 1, 0, 0, 0, '{"felder": {}}')`
	if err := call("P", abschluss, tenant); err != nil {
		t.Errorf("HR schließt einen Import ab: %v", err)
	}
	for _, who := range []string{"P", "V", "A"} {
		if n := zahl(who, `SELECT (SELECT count(*) FROM openexclusa.ad_importe) + (SELECT count(*) FROM openexclusa.ad_import_zuordnung)`); n != 2 {
			t.Errorf("%s sieht %d statt 2 Einträge zu Importen", who, n)
		}
	}
	for _, who := range []string{"L", "C15", "G"} {
		if err := call(who, abschluss, tenant); err == nil {
			t.Errorf("%s schließt einen Import ab", who)
		}
		if err := call(who, `SELECT openexclusa.ad_mitteilung_vorab($1, '{"vorname": "A", "nachname": "B", "beginn": "2027-03-01"}', '')`, tenant); err == nil {
			t.Errorf("%s fragt die Vorschau", who)
		}
		if n := zahl(who, `SELECT (SELECT count(*) FROM openexclusa.ad_importe) + (SELECT count(*) FROM openexclusa.ad_import_zuordnung)`); n != 0 {
			t.Errorf("%s sieht Importe", who)
		}
	}
	if err := call("G", abschluss, tenant); err == nil {
		t.Error("fremder Admin schließt einen Import in diesem Mandanten ab")
	}
	// Die Quelle: nur Maske und Import.
	daten, _ := json.Marshal(map[string]any{"vorname": "Quelle", "nachname": "Test", "beginn": tag(20)})
	for _, q := range []string{"postfach", "api", "", "IMPORT"} {
		if err := call("P", `SELECT openexclusa.ad_mitteilung_anlegen($1, $2, '', $3, NULL, NULL, '')`, tenant, q, daten); err == nil {
			t.Errorf("Quelle %q angenommen", q)
		}
	}

	// Personen suchen und an eine Person geben: nur die IT, auch an der Datenbank.
	for _, who := range []string{"P", "L", "C15", "Z", "G"} {
		if err := call(who, `SELECT * FROM openexclusa.ad_personen_suche($1, 'person')`, tenant); err == nil {
			t.Errorf("%s sucht Personen", who)
		}
	}
	verw := f.login("V")
	code, body := verw.do(http.MethodPost, "/api/v1/mitteilungen/"+tenant, map[string]any{"daten": map[string]any{"vorname": "Dora", "nachname": "Direkt", "beginn": tag(22)},
		"einheit_id": ad.GUIDString(guidFor(dnLogistik))})
	var m struct{ ID string }
	json.Unmarshal([]byte(body), &m)
	if code != http.StatusCreated || m.ID == "" {
		t.Fatalf("Mitteilung: %d %s", code, body)
	}
	for _, who := range []string{"P", "L", "C15", "Z", "G"} {
		if err := call(who, `SELECT openexclusa.ad_mitteilung_an_person($1, $2, 'keine Leitung da')`, m.ID, f.users["Z"]); err == nil {
			t.Errorf("%s gibt eine Mitteilung an eine Person", who)
		}
	}
	for name, c := range map[string][]any{"gesperrt": {m.ID, f.users["X"], "keine Leitung da"}, "fremder Mandant": {m.ID, f.users["G"], "keine Leitung da"},
		"ohne Rolle": {m.ID, f.users["B"], "keine Leitung da"}, "ohne Grund": {m.ID, f.users["Z"], "  "}, "ohne Person": {m.ID, nil, "keine Leitung da"}} {
		if err := call("V", `SELECT openexclusa.ad_mitteilung_an_person($1, $2, $3)`, c...); err == nil {
			t.Errorf("an Person (%s): erlaubt", name)
		}
	}
	if n := zahl("A", `SELECT count(*) FROM openexclusa.ad_antraege WHERE mitteilung_id = $1`, m.ID); n != 0 {
		t.Errorf("abgelehnte Versuche haben %d Anträge angelegt", n)
	}
}

// Der Name einer Einheit führt nur zur Einheit, wenn er genau einmal vorkommt.
func TestImportEinheitNachNamen(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	tenant := f.tenants["IT"]
	f.aufraeumenMitteilungen(t, "IT")
	f.person(t, "C15", "IT", "antrag")
	doppelt := "OU=Innendienst," + dnTechnik
	f.leitung(t, "IT", dnVertrieb, "C15", "2020-01-01", "")
	f.leitung(t, "IT", dnAbt, "C15", "2020-01-01", "")
	f.leitung(t, "IT", doppelt, "C15", "2020-01-01", "")
	t.Cleanup(func() {
		f.exec(ctx, `DELETE FROM openexclusa.ad_leitungen WHERE tenant_id = $1 AND dn = $2`, tenant, doppelt)
	})
	f.srv.writes = newWriteGate()
	datei := fmt.Sprintf("Vorname;Nachname;Beginn;Einheit\nAnna;Eindeutig;%s;VERTRIEB\nBernd;Doppelt;%s;Innendienst\n", tag(30), tag(31))
	code, body := f.login("V").do(http.MethodPost, "/api/v1/mitteilungen/"+tenant+"/import/vorschau", importBody("x.csv", datei, nil))
	var v importAntwort
	json.Unmarshal([]byte(body), &v)
	if e, g, _ := v.zeile(2); code != http.StatusOK || e != "anlegen" || g != "" {
		t.Errorf("eindeutiger Name: %d %s", code, body)
	}
	if e, g, _ := v.zeile(3); e != "klaeren" || g != "einheit_unbekannt" {
		t.Errorf("doppelter Name: %s %s (%s)", e, g, body)
	}
}
