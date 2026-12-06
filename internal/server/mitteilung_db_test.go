// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/ad"
)

// Gemeinsame Fall-Liste: „liegt unter“ in Go (ad.IsUnder) und in SQL
// (openexclusa.dn_unter) müssen gleich entscheiden.
var dnUnterFaelle = []struct {
	dn, basis string
	want      bool
}{
	{"OU=Innendienst,OU=Vertrieb,DC=firma,DC=example", "OU=Vertrieb,DC=firma,DC=example", true},
	{"ou=innendienst,ou=vertrieb,dc=FIRMA,dc=example", "OU=Vertrieb,DC=firma,DC=example", true},
	{"OU=Vertrieb,DC=firma,DC=example", "OU=Vertrieb,DC=firma,DC=example", true},
	{"OU=Vertrieb,DC=firma,DC=example", "OU=Innendienst,OU=Vertrieb,DC=firma,DC=example", false},
	{"OU=Vertriebsplanung,DC=firma,DC=example", "OU=Vertrieb,DC=firma,DC=example", false},
	{"OU=X,OU=Vertrieb,DC=firma,DC=example", "Vertrieb,DC=firma,DC=example", false},
	{`OU=Bau\, Planung,OU=Vertrieb,DC=firma,DC=example`, "OU=Vertrieb,DC=firma,DC=example", true},
	{`OU=Planung,OU=Bau\, Planung,DC=firma,DC=example`, "OU=Bau,DC=firma,DC=example", false},
	{`OU=Planung,OU=Bau\, Planung,DC=firma,DC=example`, `OU=Bau\, Planung,DC=firma,DC=example`, true},
	{"OU=Innendienst, OU=Vertrieb, DC=firma, DC=example", "OU=Vertrieb,DC=firma,DC=example", true},
	{"OU=Innendienst,OU=Vertrieb,DC=firma,DC=example", "", false},
}

func TestDNUnterGoUndSQL(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	for _, c := range dnUnterFaelle {
		if got := ad.IsUnder(c.dn, c.basis); got != c.want {
			t.Errorf("Go IsUnder(%q, %q) = %v, erwartet %v", c.dn, c.basis, got, c.want)
		}
		var got bool
		if err := f.owner.QueryRow(ctx, `SELECT openexclusa.dn_unter($1, $2)`, c.dn, c.basis).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != c.want {
			t.Errorf("SQL dn_unter(%q, %q) = %v, erwartet %v", c.dn, c.basis, got, c.want)
		}
	}
	var g string
	raw := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	if err := f.owner.QueryRow(ctx, `SELECT openexclusa.guid_text($1)`, raw).Scan(&g); err != nil || g != ad.GUIDString(raw) {
		t.Fatalf("guid_text: %q %v, erwartet %q", g, err, ad.GUIDString(raw))
	}
	var back []byte
	if err := f.owner.QueryRow(ctx, `SELECT openexclusa.guid_bytes($1)`, g).Scan(&back); err != nil || string(back) != string(raw) {
		t.Fatalf("guid_bytes: %x %v", back, err)
	}
}

// Struktur für die Tests der Eintrittsmeldung (im Mandanten IT):
//
//	OU=Firma
//	├── OU=Vertrieb            Leitung: Bereichsleitung (heute)
//	│   └── OU=Innendienst           Leitung: Abteilungsleitung (heute, nur wenn eingetragen)
//	│       └── OU=Innendienst1
//	├── OU=Technik            Leitung erst ab einem künftigen Tag
//	├── OU=Einkauf            keine Leitung
//	└── OU=Logistik            Leitung mit gesperrtem Konto
const (
	dnFirma    = "OU=Firma,DC=firma,DC=example"
	dnVertrieb = "OU=Vertrieb," + dnFirma
	dnAbt      = "OU=Innendienst," + dnVertrieb
	dnSG       = "OU=Innendienst1," + dnAbt
	dnTechnik  = "OU=Technik," + dnFirma
	dnEinkauf  = "OU=Einkauf," + dnFirma
	dnLogistik = "OU=Logistik," + dnFirma
)

// guidFor: feste objectGUID je DN für die Tests.
func guidFor(dn string) []byte {
	g := make([]byte, 16)
	for i, c := range []byte(strings.ToLower(dn)) {
		g[i%16] ^= c + byte(i)
	}
	g[15] |= 1
	return g
}

// person legt eine Person mit Rolle im Mandanten an (Kürzel in f.users) und
// räumt sie am Ende wieder ab.
func (f *fixture) person(t *testing.T, key, tenant, role string) string {
	t.Helper()
	ctx := context.Background()
	id, err := f.id(ctx, `INSERT INTO openexclusa.users (tenant_id, email, display_name, password_hash)
		VALUES ($1, $2, $3, 'x') RETURNING id::text`, f.tenants[tenant], strings.ToLower(key)+"-"+newID()[:8]+"@example.com", "Person "+key)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.exec(ctx, `INSERT INTO openexclusa.role_assignments (user_id, tenant_id, role) VALUES ($1, $2, $3)`, id, f.tenants[tenant], role); err != nil {
		t.Fatal(err)
	}
	f.users[key] = id
	t.Cleanup(func() {
		f.exec(ctx, `DELETE FROM openexclusa.ad_leitungen WHERE user_id = $1`, id)
		f.exec(ctx, `UPDATE openexclusa.ad_mitteilungen SET erstellt_von = NULL, bearbeitet_von = NULL WHERE erstellt_von = $1 OR bearbeitet_von = $1`, id)
		f.exec(ctx, `DELETE FROM openexclusa.ad_antraege WHERE erstellt_von = $1`, id)
		f.exec(ctx, `DELETE FROM openexclusa.sessions WHERE user_id = $1`, id)
		f.exec(ctx, `DELETE FROM openexclusa.role_assignments WHERE user_id = $1`, id)
		f.exec(ctx, `DELETE FROM openexclusa.users WHERE id = $1`, id)
		delete(f.users, key)
	})
	return id
}

func (f *fixture) leitung(t *testing.T, tenant, dn, who string, ab, bis string) {
	t.Helper()
	var b any
	if bis != "" {
		b = bis
	}
	if err := f.exec(context.Background(), `INSERT INTO openexclusa.ad_leitungen (tenant_id, directory_id, ou_guid, dn, user_id, gueltig_ab, gueltig_bis)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`, f.tenants[tenant], f.dirs[tenant], guidFor(dn), dn, f.users[who], ab, b); err != nil {
		t.Fatal(err)
	}
}

// aufraeumenMitteilungen: Mitteilungen und Anträge des Mandanten entfernen.
func (f *fixture) aufraeumenMitteilungen(t *testing.T, tenant string) {
	t.Cleanup(func() {
		ctx := context.Background()
		f.exec(ctx, `DELETE FROM openexclusa.ad_antraege WHERE tenant_id = $1 AND mitteilung_id IS NOT NULL`, f.tenants[tenant])
		f.exec(ctx, `DELETE FROM openexclusa.ad_mitteilungen WHERE tenant_id = $1`, f.tenants[tenant])
		f.exec(ctx, `DELETE FROM openexclusa.ad_katalog WHERE tenant_id = $1`, f.tenants[tenant])
		f.exec(ctx, `DELETE FROM openexclusa.ad_mitteilung_einstellungen WHERE tenant_id = $1`, f.tenants[tenant])
	})
}

type mitteilungErgebnis struct {
	ID, Status string
	Antrag     *string
}

func (f *fixture) mitteilungAnlegen(t *testing.T, who, tenant string, daten map[string]any, dn string) (mitteilungErgebnis, error) {
	t.Helper()
	raw, _ := json.Marshal(daten)
	var r mitteilungErgebnis
	var guid []byte
	var dir any
	if dn != "" {
		guid, dir = guidFor(dn), f.dirs[tenant]
	}
	err := f.asUser(context.Background(), who, func(tx pgx.Tx) error {
		var n int64
		return tx.QueryRow(context.Background(), `SELECT id::text, nummer, status, antrag_id::text FROM openexclusa.ad_mitteilung_anlegen($1, 'maske', '', $2, $3, $4, $5)`,
			f.tenants[tenant], raw, dir, guid, dn).Scan(&r.ID, &n, &r.Status, &r.Antrag)
	})
	return r, err
}

// tag liefert ein Datum relativ zu heute, und zwar nach deutscher Zeit wie
// openexclusa.heute() in der Datenbank (zwischen 22 und 24 Uhr UTC ist dort
// schon morgen).
func tag(d int) string { return time.Now().In(berlin()).AddDate(0, 0, d).Format("2006-01-02") }

func TestMitteilungZuordnungUndZustaende(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	f.aufraeumenMitteilungen(t, "IT")
	f.person(t, "P", "IT", "personal")
	f.person(t, "C15", "IT", "antrag")
	f.person(t, "C151", "IT", "antrag")
	f.person(t, "C20", "IT", "antrag")
	f.person(t, "C40", "IT", "antrag")
	f.leitung(t, "IT", dnVertrieb, "C15", "2020-01-01", "")
	f.leitung(t, "IT", dnTechnik, "C20", tag(20), "")
	f.leitung(t, "IT", dnLogistik, "C40", "2020-01-01", "")
	f.exec(ctx, `UPDATE openexclusa.users SET disabled = true WHERE id = $1`, f.users["C40"])

	neu := func(vor, nach string, beginn int, dn string) mitteilungErgebnis {
		t.Helper()
		r, err := f.mitteilungAnlegen(t, "P", "IT", map[string]any{"vorname": vor, "nachname": nach, "beginn": tag(beginn)}, dn)
		if err != nil {
			t.Fatalf("anlegen %s: %v", nach, err)
		}
		return r
	}
	zustaendig := func(antrag string) string {
		var dn string
		if err := f.owner.QueryRow(ctx, `SELECT zustaendig_ou_dn FROM openexclusa.ad_antraege WHERE id = $1`, antrag).Scan(&dn); err != nil {
			t.Fatal(err)
		}
		return dn
	}
	klaerung := func(id string) string {
		var k string
		f.owner.QueryRow(ctx, `SELECT klaerung FROM openexclusa.ad_mitteilungen WHERE id = $1`, id).Scan(&k)
		return k
	}

	// Eigene Ebene ohne Leitung → nächsthöhere mit Leitung.
	m1 := neu("Nina", "Neu", 30, dnSG)
	if m1.Status != "zugeordnet" || m1.Antrag == nil || !strings.EqualFold(zustaendig(*m1.Antrag), dnVertrieb) {
		t.Fatalf("Zuordnung Vertrieb: %+v", m1)
	}
	f.expectAudit(t, "mitteilung.erfasst", m1.ID, "maske")
	f.expectAudit(t, "antrag.bei_leitung", *m1.Antrag, dnVertrieb)
	// Mit Leitung der Abteilung ist die Abteilung zuständig.
	f.leitung(t, "IT", dnAbt, "C151", "2020-01-01", "")
	m2 := neu("Otto", "Ober", 30, dnSG)
	if m2.Antrag == nil || !strings.EqualFold(zustaendig(*m2.Antrag), dnAbt) {
		t.Fatalf("Zuordnung 151: %+v", m2)
	}
	// Leitung erst zum ersten Arbeitstag.
	m3 := neu("Paula", "Plan", 40, dnTechnik)
	if m3.Antrag == nil || !strings.EqualFold(zustaendig(*m3.Antrag), dnTechnik) {
		t.Fatalf("Zuordnung künftige Leitung: %+v", m3)
	}
	// Leitung beginnt erst nach dem ersten Arbeitstag: keine Leitung.
	m4 := neu("Rita", "Rand", 10, dnTechnik)
	if m4.Status != "zu_klaeren" || klaerung(m4.ID) != "keine_leitung" {
		t.Fatalf("Leitung zu spät: %+v %s", m4, klaerung(m4.ID))
	}
	if m := neu("Sven", "Solo", 10, dnEinkauf); m.Status != "zu_klaeren" || klaerung(m.ID) != "keine_leitung" {
		t.Fatalf("ohne Leitung: %+v", m)
	}
	if m := neu("Tom", "Tot", 10, dnLogistik); m.Status != "zu_klaeren" || klaerung(m.ID) != "keine_leitung" {
		t.Fatalf("gesperrte Leitung: %+v", m)
	}
	if m := neu("Uwe", "Unbekannt", 10, ""); m.Status != "zu_klaeren" || klaerung(m.ID) != "einheit_unbekannt" {
		t.Fatalf("Einheit unbekannt: %+v", m)
	}
	// Dublette: gleicher Name (anders geschrieben), Beginn 20 Tage später.
	dub := neu("nina", "NEU ", 50, dnSG)
	if dub.Status != "zu_klaeren" || klaerung(dub.ID) != "dublette" {
		t.Fatalf("Dublette: %+v %s", dub, klaerung(dub.ID))
	}
	// Gleicher Name, aber weit auseinander: keine Dublette.
	if m := neu("Nina", "Neu", 200, dnSG); m.Status != "zugeordnet" {
		t.Fatalf("keine Dublette erwartet: %+v", m)
	}
	// Gleiche Personalnummer ist immer eine Dublette.
	if _, err := f.mitteilungAnlegen(t, "P", "IT", map[string]any{"vorname": "A", "nachname": "Eins", "beginn": tag(5), "personalnummer": "4711"}, dnSG); err != nil {
		t.Fatal(err)
	}
	if r, _ := f.mitteilungAnlegen(t, "P", "IT", map[string]any{"vorname": "B", "nachname": "Zwei", "beginn": tag(300), "personalnummer": "4711"}, dnSG); r.Status != "zu_klaeren" {
		t.Fatalf("Personalnummer: %+v", r)
	}

	// Rechte: Leser, Antragsteller und fremde Mandanten legen nichts an.
	for _, who := range []string{"L", "C15", "G", "B"} {
		if _, err := f.mitteilungAnlegen(t, who, "IT", map[string]any{"vorname": "X", "nachname": "Y", "beginn": tag(5)}, dnSG); err == nil {
			t.Errorf("%s legt Mitteilung an", who)
		}
	}
	// Sichtbarkeit: HR sieht Mitteilungen, aber keine Anträge.
	count := func(who, sql string, args ...any) int {
		var n int
		if err := f.asUser(ctx, who, func(tx pgx.Tx) error { return tx.QueryRow(ctx, sql, args...).Scan(&n) }); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for who, want := range map[string]bool{"P": true, "V": true, "A": true, "H": true, "L": false, "C15": false, "G": false, "U": false} {
		if got := count(who, `SELECT count(*) FROM openexclusa.ad_mitteilungen WHERE id = $1`, m1.ID) == 1; got != want {
			t.Errorf("%s sieht Mitteilung: %v, erwartet %v", who, got, want)
		}
	}
	for who, want := range map[string]bool{"P": false, "V": true, "C15": true, "C151": true, "L": false, "G": false, "C20": false} {
		if got := count(who, `SELECT count(*) FROM openexclusa.ad_antraege WHERE id = $1`, *m1.Antrag) == 1; got != want {
			t.Errorf("%s sieht Antrag zu Vertrieb: %v, erwartet %v", who, got, want)
		}
	}
	// Die Leitung der Abteilung über der neuen Person darf handeln, auch wenn
	// die Bereichsleitung zuständig ist; die Bereichsleitung sieht auch den Antrag, für den die Abteilung zuständig ist.
	if count("C15", `SELECT count(*) FROM openexclusa.ad_antraege WHERE id = $1`, *m2.Antrag) != 1 {
		t.Error("Bereichsleitung sieht Antrag der Abteilung nicht")
	}
	if count("C20", `SELECT count(*) FROM openexclusa.ad_antraege WHERE id = $1`, *m3.Antrag) != 1 {
		t.Error("künftige Leitung sieht Antrag nicht")
	}

	call := func(who, sql string, args ...any) error {
		return f.asUser(ctx, who, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err })
	}
	// Verbotene Übergänge.
	forbidden := []struct {
		who, sql string
		args     []any
	}{
		{"P", `SELECT openexclusa.ad_mitteilung_zuordnen($1, NULL, NULL, NULL)`, []any{dub.ID}},
		{"P", `SELECT openexclusa.ad_mitteilung_verwerfen($1, 'Dublette')`, []any{dub.ID}},
		{"V", `SELECT openexclusa.ad_mitteilung_zuordnen($1, NULL, NULL, NULL)`, []any{m1.ID}},
		{"V", `SELECT openexclusa.ad_antrag_rueckfrage($1, 'Warum?')`, []any{*m1.Antrag}},
		{"V", `SELECT openexclusa.ad_antrag_annehmen($1, '[]', '')`, []any{*m1.Antrag}},
		{"V", `SELECT openexclusa.ad_antrag_entscheiden($1, 'erledigt', '', '')`, []any{*m1.Antrag}},
		{"C15", `SELECT openexclusa.ad_antrag_rueckfrage($1, 'Warum?')`, []any{*m1.Antrag}},
		{"C15", `SELECT openexclusa.ad_antrag_weiterleiten($1, NULL, NULL, NULL, $2, 'weil so')`, []any{*m1.Antrag, f.users["C20"]}},
		{"C20", `SELECT openexclusa.ad_antrag_einreichen($1, '{}', '[]', '[]', '')`, []any{*m1.Antrag}},
		{"C20", `SELECT openexclusa.ad_antrag_abgeben($1, 'it', 'nicht meins')`, []any{*m1.Antrag}},
		{"G", `SELECT openexclusa.ad_mitteilung_stornieren($1, 'falsch')`, []any{m1.ID}},
		{"L", `SELECT openexclusa.ad_antrag_notiz($1, 'x')`, []any{*m1.Antrag}},
	}
	for _, c := range forbidden {
		if err := call(c.who, c.sql, c.args...); err == nil {
			t.Errorf("verboten, aber erlaubt: %s %s", c.who, c.sql)
		}
	}

	// Erlaubter Weg: HR berichtigt vor dem Einreichen.
	if err := call("P", `SELECT openexclusa.ad_mitteilung_berichtigen($1, $2, '')`, m1.ID,
		`{"vorname":"Nina","nachname":"Neumann","beginn":"`+tag(30)+`"}`); err != nil {
		t.Fatalf("berichtigen: %v", err)
	}
	f.expectAudit(t, "mitteilung.berichtigt", m1.ID, "nachname")
	var nach string
	f.owner.QueryRow(ctx, `SELECT daten->>'nachname' FROM openexclusa.ad_antraege WHERE id = $1`, *m1.Antrag).Scan(&nach)
	if nach != "Neumann" {
		t.Fatalf("Antrag zieht nicht mit: %q", nach)
	}
	// Leitung reicht ein (ohne Positionen), IT fragt zurück, Leitung antwortet,
	// IT nimmt an und erledigt.
	if err := call("C15", `SELECT openexclusa.ad_antrag_einreichen($1, '{"telefon":"123"}', '[]', '[{"text":"Laufwerk Bau","begruendung":"arbeitet im Projekt mit"}]', '')`, *m1.Antrag); err != nil {
		t.Fatalf("einreichen: %v", err)
	}
	if err := call("P", `SELECT openexclusa.ad_mitteilung_berichtigen($1, '{"vorname":"Nina","nachname":"X","beginn":"2027-01-01"}', '')`, m1.ID); err == nil {
		t.Fatal("HR berichtigt nach dem Einreichen")
	}
	if err := call("C15", `SELECT openexclusa.ad_antrag_einreichen($1, '{}', '[]', '[]', '')`, *m1.Antrag); err == nil {
		t.Fatal("zweimal eingereicht")
	}
	if err := call("V", `SELECT openexclusa.ad_antrag_rueckfrage($1, 'Welches Laufwerk genau?')`, *m1.Antrag); err != nil {
		t.Fatalf("rückfrage: %v", err)
	}
	if err := call("C15", `SELECT openexclusa.ad_antrag_einreichen($1, '{}', '[]', '[{"text":"Laufwerk Bau","begruendung":"arbeitet im Projekt mit"}]', '')`, *m1.Antrag); err == nil {
		t.Fatal("Antwort ohne Text")
	}
	if err := call("C15", `SELECT openexclusa.ad_antrag_einreichen($1, '{}', '[]', '[{"text":"Laufwerk P: Bau","begruendung":"arbeitet im Projekt mit"}]', 'Laufwerk P:')`, *m1.Antrag); err != nil {
		t.Fatalf("antwort: %v", err)
	}
	var pos string
	f.owner.QueryRow(ctx, `SELECT id::text FROM openexclusa.ad_antrag_positionen WHERE antrag_id = $1`, *m1.Antrag).Scan(&pos)
	if err := call("V", `SELECT openexclusa.ad_antrag_annehmen($1, $2, '')`, *m1.Antrag, `[{"id":"`+pos+`","entscheidung":"angenommen"}]`); err == nil {
		t.Fatal("Sonderwunsch ohne Zustimmung angenommen")
	}
	if err := call("V", `SELECT openexclusa.ad_antrag_annehmen($1, '[]', '')`, *m1.Antrag); err == nil {
		t.Fatal("ohne Entscheidung je Position angenommen")
	}
	if err := call("V", `SELECT openexclusa.ad_antrag_annehmen($1, $2, 'passt')`, *m1.Antrag,
		`[{"id":"`+pos+`","entscheidung":"angenommen","zustimmung":"Planung, Herr K., 05.12."}]`); err != nil {
		t.Fatalf("annehmen: %v", err)
	}
	if err := call("V", `SELECT openexclusa.ad_antrag_erledigen($1, $2, '01234567-89ab-cdef-0123-456789abcdef')`, *m1.Antrag, f.tenants["Werkstatt"]); err == nil {
		t.Fatal("erledigen mit falschem Mandanten")
	}
	if err := call("V", `SELECT openexclusa.ad_antrag_erledigen($1, $2, '01234567-89ab-cdef-0123-456789abcdef')`, *m1.Antrag, f.tenants["IT"]); err != nil {
		t.Fatalf("erledigen: %v", err)
	}
	for _, a := range []string{"antrag.offen", "antrag.rueckfrage", "antrag.angenommen", "antrag.erledigt"} {
		f.expectAudit(t, a, *m1.Antrag, "")
	}
	if err := call("P", `SELECT openexclusa.ad_mitteilung_stornieren($1, 'kommt nicht')`, m1.ID); err == nil {
		t.Fatal("Storno nach angelegtem Konto")
	}

	// Abgeben nach oben und zurück an die IT.
	if err := call("C151", `SELECT openexclusa.ad_antrag_abgeben($1, 'hoeher', 'Bereichsleitung entscheidet')`, *m2.Antrag); err != nil {
		t.Fatalf("abgeben: %v", err)
	}
	if !strings.EqualFold(zustaendig(*m2.Antrag), dnVertrieb) {
		t.Fatalf("nach oben: %s", zustaendig(*m2.Antrag))
	}
	if err := call("C15", `SELECT openexclusa.ad_antrag_abgeben($1, 'hoeher', 'noch höher')`, *m2.Antrag); err == nil {
		t.Fatal("über Vertrieb gibt es keine Leitung")
	}
	if err := call("C15", `SELECT openexclusa.ad_antrag_abgeben($1, 'it', 'Person kommt nicht zu uns')`, *m2.Antrag); err != nil {
		t.Fatalf("zurück an IT: %v", err)
	}
	if klaerung(m2.ID) != "zurueck_von_leitung" {
		t.Fatalf("Mitteilung nicht zurück: %s", klaerung(m2.ID))
	}
	// IT verwirft die Dublette, storniert m3.
	if err := call("V", `SELECT openexclusa.ad_mitteilung_verwerfen($1, 'dieselbe Person')`, dub.ID); err != nil {
		t.Fatalf("verwerfen: %v", err)
	}
	if err := call("P", `SELECT openexclusa.ad_mitteilung_stornieren($1, 'Einstellung abgesagt')`, m3.ID); err != nil {
		t.Fatalf("stornieren: %v", err)
	}
	var st string
	f.owner.QueryRow(ctx, `SELECT status FROM openexclusa.ad_antraege WHERE id = $1`, *m3.Antrag).Scan(&st)
	if st != "zurueckgezogen" {
		t.Fatalf("Antrag nach Storno: %s", st)
	}
	// Die IT ordnet die unbekannte Einheit zu.
	var unbekannt string
	f.owner.QueryRow(ctx, `SELECT id::text FROM openexclusa.ad_mitteilungen WHERE tenant_id = $1 AND klaerung = 'einheit_unbekannt'`, f.tenants["IT"]).Scan(&unbekannt)
	if err := call("V", `SELECT openexclusa.ad_mitteilung_zuordnen($1, $2, $3, $4)`, unbekannt, f.dirs["IT"], guidFor(dnAbt), dnAbt); err != nil {
		t.Fatalf("zuordnen: %v", err)
	}
	f.owner.QueryRow(ctx, `SELECT status FROM openexclusa.ad_mitteilungen WHERE id = $1`, unbekannt).Scan(&st)
	if st != "zugeordnet" {
		t.Fatalf("nach Zuordnung: %s", st)
	}
	// HR sieht den Stand seiner Mitteilungen über die Funktion, aber
	// keine Namen der Leitung oder Positionen.
	if count("P", `SELECT count(*) FROM openexclusa.ad_mitteilung_vorgaenge($1)`, f.tenants["IT"]) == 0 {
		t.Fatal("HR sieht keine Vorgänge")
	}
	if count("L", `SELECT count(*) FROM openexclusa.ad_mitteilung_vorgaenge($1)`, f.tenants["IT"]) != 0 {
		t.Fatal("Leser sieht Vorgänge")
	}
	if count("P", `SELECT count(*) FROM openexclusa.ad_antrag_positionen`) != 0 || count("P", `SELECT count(*) FROM openexclusa.ad_antrag_verlauf`) != 0 {
		t.Fatal("HR sieht Positionen oder Verlauf")
	}
}

func TestMitteilungFristenUndLoeschen(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	f.aufraeumenMitteilungen(t, "IT")
	f.person(t, "P", "IT", "personal")
	f.person(t, "C151", "IT", "antrag")
	f.person(t, "C15", "IT", "antrag")
	f.leitung(t, "IT", dnAbt, "C151", "2020-01-01", "")
	f.leitung(t, "IT", dnVertrieb, "C15", "2020-01-01", "")
	m, err := f.mitteilungAnlegen(t, "P", "IT", map[string]any{"vorname": "Frida", "nachname": "Frist", "beginn": tag(3)}, dnSG)
	if err != nil || m.Antrag == nil {
		t.Fatalf("%+v %v", m, err)
	}
	var faellig time.Time
	f.owner.QueryRow(ctx, `SELECT faellig_am FROM openexclusa.ad_antraege WHERE id = $1`, *m.Antrag).Scan(&faellig)
	if faellig.Format("2006-01-02") != tag(1) {
		t.Fatalf("Frist bei nahem Beginn: %s, erwartet morgen", faellig.Format("2006-01-02"))
	}
	lauf := func() []string {
		var out []string
		rows, err := f.svc.Query(ctx, `SELECT aktion FROM openexclusa.ad_antrag_fristen() WHERE antrag_id = $1`, *m.Antrag)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var a string
			rows.Scan(&a)
			out = append(out, a)
		}
		return out
	}
	if got := lauf(); len(got) != 0 {
		t.Fatalf("vor der Frist: %v", got)
	}
	f.exec(ctx, `UPDATE openexclusa.ad_antraege SET faellig_am = current_date - 1 WHERE id = $1`, *m.Antrag)
	if got := lauf(); len(got) != 1 || got[0] != "erinnerung" {
		t.Fatalf("erste Erinnerung: %v", got)
	}
	if got := lauf(); len(got) != 0 {
		t.Fatalf("gleich danach nichts: %v", got)
	}
	f.exec(ctx, `UPDATE openexclusa.ad_antraege SET erinnert_am = now() - interval '4 days' WHERE id = $1`, *m.Antrag)
	if got := lauf(); len(got) != 1 || got[0] != "erinnerung" {
		t.Fatalf("zweite Erinnerung: %v", got)
	}
	f.exec(ctx, `UPDATE openexclusa.ad_antraege SET erinnert_am = now() - interval '4 days' WHERE id = $1`, *m.Antrag)
	if got := lauf(); len(got) != 1 || got[0] != "eskalation" {
		t.Fatalf("Weitergabe: %v", got)
	}
	f.expectAudit(t, "antrag.eskaliert", *m.Antrag, dnVertrieb)

	// Löschfrist: abgeschlossene Mitteilung nach Frist ohne Inhalt.
	f.exec(ctx, `UPDATE openexclusa.ad_antraege SET status = 'abgelehnt', bearbeitet_am = now() - interval '400 days' WHERE id = $1`, *m.Antrag)
	if _, err := f.svc.Exec(ctx, `SELECT * FROM openexclusa.ad_mitteilungen_loeschen()`); err != nil {
		t.Fatal(err)
	}
	var daten, adaten string
	f.owner.QueryRow(ctx, `SELECT daten::text FROM openexclusa.ad_mitteilungen WHERE id = $1`, m.ID).Scan(&daten)
	f.owner.QueryRow(ctx, `SELECT daten::text FROM openexclusa.ad_antraege WHERE id = $1`, *m.Antrag).Scan(&adaten)
	if daten != "{}" || adaten != "{}" {
		t.Fatalf("nach Löschfrist: %s / %s", daten, adaten)
	}
	f.expectAudit(t, "mitteilung.anonymisiert", "", "")
}
