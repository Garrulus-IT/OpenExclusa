// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/garrulus-it/openexclusa/internal/ad"
)

type importAntwort struct {
	Trennzeichen string         `json:"trennzeichen"`
	Zeichensatz  string         `json:"zeichensatz"`
	Kopf         []string       `json:"kopf"`
	Zuordnung    map[string]int `json:"zuordnung"`
	Hinweis      string         `json:"hinweis"`
	Schon        string         `json:"schon_importiert_am"`
	Angelegt     int            `json:"angelegt"`
	ZuKlaeren    int            `json:"zu_klaeren"`
	Fehler       int            `json:"fehler"`
	Nicht        int            `json:"nicht_gewaehlt"`
	Zeilen       []struct {
		Zeile    int               `json:"zeile"`
		Werte    map[string]string `json:"werte"`
		Ergebnis string            `json:"ergebnis"`
		Grund    string            `json:"grund"`
		Meldung  string            `json:"meldung"`
		Einheit  string            `json:"einheit"`
		Nummer   int64             `json:"nummer"`
		ID       string            `json:"id"`
	} `json:"zeilen"`
}

func (a importAntwort) zeile(n int) (string, string, string) {
	for _, z := range a.Zeilen {
		if z.Zeile == n {
			return z.Ergebnis, z.Grund, z.Meldung
		}
	}
	return "fehlt", "", ""
}

func importBody(name, inhalt string, mehr map[string]any) map[string]any {
	b := map[string]any{"datei": name, "inhalt": base64.StdEncoding.EncodeToString([]byte(inhalt))}
	for k, v := range mehr {
		b[k] = v
	}
	return b
}

func TestImportAPI(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	tenant := f.tenants["IT"]
	f.aufraeumenMitteilungen(t, "IT")
	t.Cleanup(func() {
		f.exec(ctx, `DELETE FROM openexclusa.ad_einheit_kennungen WHERE tenant_id IN ($1, $2)`, tenant, f.tenants["Werkstatt"])
		f.exec(ctx, `DELETE FROM openexclusa.ad_importe WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_import_zuordnung WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_leitungen WHERE tenant_id = $1`, f.tenants["Werkstatt"])
	})
	f.person(t, "P", "IT", "personal")
	f.person(t, "C15", "IT", "antrag")
	f.person(t, "C20", "IT", "antrag")
	f.leitung(t, "IT", dnVertrieb, "C15", "2020-01-01", "")
	f.leitung(t, "IT", dnAbt, "C20", "2020-01-01", "")
	pa, verw, admin, leser, chef, fremd := f.login("P"), f.login("V"), f.login("A"), f.login("L"), f.login("C15"), f.login("G")
	base := "/api/v1/mitteilungen/" + tenant
	vertrieb := ad.GUIDString(guidFor(dnVertrieb))
	// Die Drosselung prüft der Test am Ende eigens; bis dahin stört sie nicht.
	imp := func(c *client, body map[string]any) (int, string) {
		f.srv.writes = newWriteGate()
		return c.do(http.MethodPost, base+"/import", body)
	}

	// Kennungen: Verwalter und Admins pflegen, HR liest, alle anderen sehen nichts.
	for who, c := range map[string]*client{"L": leser, "C15": chef, "G": fremd} {
		if code, _ := c.get(base + "/kennungen"); code != http.StatusNotFound {
			t.Errorf("%s liest Kennungen: %d", who, code)
		}
	}
	for who, c := range map[string]*client{"P": pa, "L": leser, "C15": chef, "G": fremd} {
		if code, _ := c.do(http.MethodPost, base+"/kennungen", map[string]any{"kennung": "99", "einheit_id": vertrieb}); code != http.StatusNotFound {
			t.Errorf("%s legt Kennung an: %d", who, code)
		}
	}
	for name, bad := range map[string]map[string]any{
		"leer":               {"kennung": " ", "einheit_id": vertrieb},
		"zu lang":            {"kennung": strings.Repeat("x", 65), "einheit_id": vertrieb},
		"Steuerzeichen":      {"kennung": "4\n0", "einheit_id": vertrieb},
		"ohne Einheit":       {"kennung": "40"},
		"unbekannte Einheit": {"kennung": "40", "einheit_id": ad.GUIDString(guidFor("OU=Fremd,DC=x"))},
	} {
		if code, b := verw.do(http.MethodPost, base+"/kennungen", bad); code != http.StatusBadRequest {
			t.Errorf("Kennung %s: %d %s", name, code, b)
		}
	}
	code, body := verw.do(http.MethodPost, base+"/kennungen", map[string]any{"kennung": "40", "einheit_id": vertrieb})
	var kennung struct{ ID string }
	json.Unmarshal([]byte(body), &kennung)
	if code != http.StatusCreated || kennung.ID == "" {
		t.Fatalf("Kennung: %d %s", code, body)
	}
	f.expectAudit(t, "mitteilung.kennung.eingetragen", `"40"`, "Vertrieb")
	if code, _ := admin.do(http.MethodPost, base+"/kennungen", map[string]any{"kennung": "KSt-4711", "einheit_id": ad.GUIDString(guidFor(dnAbt))}); code != http.StatusCreated {
		t.Fatalf("Kennung Admin: %d", code)
	}
	if code, b := verw.do(http.MethodPost, base+"/kennungen", map[string]any{"kennung": "kst-4711", "einheit_id": vertrieb}); code != http.StatusConflict {
		t.Errorf("gleiche Kennung in anderer Schreibweise: %d %s", code, b)
	}
	if code, b := pa.get(base + "/kennungen"); code != http.StatusOK || !strings.Contains(b, `"kennung":"40"`) || !strings.Contains(b, `"darf_aendern":false`) {
		t.Errorf("HR liest Kennungen: %d %s", code, b)
	}
	if code, _ := pa.do(http.MethodDelete, base+"/kennungen/"+kennung.ID, nil); code != http.StatusNotFound {
		t.Errorf("HR löscht Kennung: %d", code)
	}
	if code, _ := fremd.do(http.MethodDelete, "/api/v1/mitteilungen/"+f.tenants["Werkstatt"]+"/kennungen/"+kennung.ID, nil); code != http.StatusNotFound {
		t.Errorf("fremder Admin löscht Kennung über seinen Mandanten: %d", code)
	}
	// Ein fremder Mandant hat dieselbe Kennung für eine eigene Einheit: Sie gilt hier nicht.
	if err := f.exec(ctx, `INSERT INTO openexclusa.ad_leitungen (tenant_id, directory_id, ou_guid, dn, user_id, gueltig_ab)
		VALUES ($1, $2, $3, 'OU=Halle,DC=werk,DC=example', $4, '2020-01-01')`, f.tenants["Werkstatt"], f.dirs["Werkstatt"],
		guidFor("OU=Halle,DC=werk,DC=example"), f.users["G"]); err != nil {
		t.Fatal(err)
	}
	if code, b := fremd.do(http.MethodPost, "/api/v1/mitteilungen/"+f.tenants["Werkstatt"]+"/kennungen",
		map[string]any{"kennung": "W-1", "einheit_id": ad.GUIDString(guidFor("OU=Halle,DC=werk,DC=example"))}); code != http.StatusCreated {
		t.Fatalf("Kennung im anderen Mandanten: %d %s", code, b)
	}

	// Die Datei: Zeile 2 über Kennung, 3 über den Namen der Einheit, 4 unbekannte
	// Einheit, 5 Dublette zu Zeile 2, 6 bis 10 Fehler, 11 Kennung eines fremden
	// Mandanten, 12 Formel im Hinweis (bleibt Text).
	datei := fmt.Sprintf("Vorname;Name;Eintrittsdatum;Befristet bis;Pers.-Nr.;Stelle;Kostenstelle;Bemerkung\r\n"+
		"Ida;Import;%s;;P-100;Sachbearbeitung;40;\r\n"+
		"Jörg;Jäger;%s;%s;P-101;Technik (Bau);innendienst;kommt aus Bonn\r\n"+
		"Kai;Keller;%s;;;;Unbekannt 77;\r\n"+
		"ida;IMPORT;%s;;;;40;\r\n"+
		"=cmd|' /C calc'!A0;Formel;%s;;;;40;\r\n"+
		"Lea;http://boese.example;%s;;;;40;\r\n"+
		"Max;Muster;01.03.27;;;;40;\r\n"+
		"Nina;Neu;%s;;1 2;3;;40;\r\n"+
		";Ohne;%s;;;;40;\r\n"+
		"Otto;Ost;%s;;;;W-1;\r\n"+
		"Paula;Plus;%s;;;;40;=HYPERLINK(1) +SUMME(A1) -2 @x\r\n",
		germanDay(20), germanDay(21), germanDay(400), tag(22), germanDay(30), germanDay(20), germanDay(20), germanDay(20), germanDay(20),
		germanDay(23), germanDay(24))

	// Wer die Maske nicht benutzen darf, importiert nicht.
	for who, c := range map[string]*client{"L": leser, "C15": chef, "G": fremd} {
		for _, p := range []string{"/import/vorschau", "/import"} {
			f.srv.writes = newWriteGate()
			if code, b := c.do(http.MethodPost, base+p, importBody("x.csv", datei, nil)); code != http.StatusNotFound {
				t.Errorf("%s ruft %s: %d %s", who, p, code, b)
			}
		}
	}
	// Auch eine unlesbare Datei verrät ihnen nichts.
	if code, _ := leser.do(http.MethodPost, base+"/import/vorschau", importBody("x.csv", "\x00", nil)); code != http.StatusNotFound {
		t.Errorf("Leser mit unlesbarer Datei: %d", code)
	}

	// Vorschau ohne Zuordnung: Der Server schlägt sie aus den Überschriften vor.
	code, body = pa.do(http.MethodPost, base+"/import/vorschau", importBody(`C:\hr\eintritte märz.csv`, datei, nil))
	var v importAntwort
	json.Unmarshal([]byte(body), &v)
	if code != http.StatusOK || v.Trennzeichen != ";" || v.Zeichensatz != "utf-8" || len(v.Kopf) != 8 || len(v.Zeilen) != 11 {
		t.Fatalf("Vorschau: %d %s", code, body)
	}
	want := map[string]int{"vorname": 0, "nachname": 1, "beginn": 2, "befristet_bis": 3, "personalnummer": 4, "titel": 5, "einheit": 6, "hinweis": 7}
	for feld, i := range want {
		if got, ok := v.Zuordnung[feld]; !ok || got != i {
			t.Errorf("Vorschlag %s: %v", feld, v.Zuordnung)
		}
	}
	for zeile, erg := range map[int][2]string{2: {"anlegen", ""}, 3: {"anlegen", ""}, 4: {"klaeren", "einheit_unbekannt"}, 5: {"klaeren", "dublette_datei"},
		6: {"fehler", ""}, 7: {"fehler", ""}, 8: {"fehler", ""}, 9: {"fehler", ""}, 10: {"fehler", ""}, 11: {"klaeren", "einheit_unbekannt"}, 12: {"anlegen", ""}} {
		if e, g, m := v.zeile(zeile); e != erg[0] || g != erg[1] || (e == "fehler") != (m != "") {
			t.Errorf("Vorschau Zeile %d: %s %s %q", zeile, e, g, m)
		}
	}
	if _, _, m := v.zeile(8); !strings.Contains(m, "TT.MM.JJJJ") {
		t.Errorf("Meldung zum Datum: %q", m)
	}
	// Die Vorschau legt nichts an und schreibt nichts ins Audit-Log.
	var n int
	f.owner.QueryRow(ctx, `SELECT count(*) FROM openexclusa.ad_mitteilungen WHERE tenant_id = $1`, tenant).Scan(&n)
	if n != 0 {
		t.Fatalf("Vorschau hat %d Mitteilungen angelegt", n)
	}

	// Zuordnung prüfen: unbekanntes Feld, Spalte doppelt, Spalte außerhalb, Pflichtfeld fehlt.
	for name, z := range map[string]map[string]int{
		"unbekanntes Feld": {"vorname": 0, "nachname": 1, "beginn": 2, "kennwort": 3},
		"Spalte doppelt":   {"vorname": 0, "nachname": 0, "beginn": 2},
		"außerhalb":        {"vorname": 0, "nachname": 1, "beginn": 99},
		"Pflicht fehlt":    {"vorname": 0, "nachname": 1, "beginn": -1},
	} {
		for _, p := range []string{"/import/vorschau", "/import"} {
			f.srv.writes = newWriteGate()
			if code, b := pa.do(http.MethodPost, base+p, importBody("x.csv", datei, map[string]any{"zuordnung": z})); code != http.StatusBadRequest {
				t.Errorf("Zuordnung %s (%s): %d %s", name, p, code, b)
			}
		}
	}
	// Import ohne Zuordnung gibt es nicht.
	if code, _ := imp(pa, importBody("x.csv", datei, nil)); code != http.StatusBadRequest {
		t.Errorf("Import ohne Zuordnung: %d", code)
	}
	// Unlesbare Dateien: Meldung, nichts angelegt.
	for name, inhalt := range map[string]string{"Nullbytes": "a;b\n\x00;x\n", "leer": "", "501 Zeilen": "Vorname;Name;Beginn\n" + strings.Repeat("A;B;01.03.2027\n", 501),
		"über 1 MB": "Vorname;Name;Beginn\nA;B;01.03.2027\n" + strings.Repeat(" ", 1<<20)} {
		if code, b := imp(pa, importBody("x.csv", inhalt, map[string]any{"zuordnung": want})); code != http.StatusBadRequest {
			t.Errorf("Datei %s: %d %s", name, code, b)
		}
	}
	if code, b := imp(pa, map[string]any{"datei": "x.csv", "inhalt": "kein base64!", "zuordnung": want}); code != http.StatusBadRequest {
		t.Errorf("kein Base64: %d %s", code, b)
	}

	// Import mit Auswahl: nur die Zeilen 2, 3, 4, 5, 6 und 12; Zeile 6 hat einen Fehler und bleibt draußen.
	code, body = imp(pa, importBody(`C:\hr\eintritte märz.csv`, datei, map[string]any{"zuordnung": want, "zeilen": []int{2, 3, 4, 5, 6, 12}}))
	var r importAntwort
	json.Unmarshal([]byte(body), &r)
	if code != http.StatusOK || r.Angelegt != 3 || r.ZuKlaeren != 2 || r.Fehler != 5 || r.Nicht != 1 {
		t.Fatalf("Import: %d %s", code, body)
	}
	for zeile, erg := range map[int][2]string{2: {"angelegt", ""}, 3: {"angelegt", ""}, 4: {"klaeren", "einheit_unbekannt"}, 5: {"klaeren", "dublette"},
		6: {"fehler", ""}, 11: {"nicht_gewaehlt", ""}, 12: {"angelegt", ""}} {
		if e, g, _ := r.zeile(zeile); e != erg[0] || g != erg[1] {
			t.Errorf("Import Zeile %d: %s %s", zeile, e, g)
		}
	}
	f.owner.QueryRow(ctx, `SELECT count(*) FROM openexclusa.ad_mitteilungen WHERE tenant_id = $1 AND quelle = 'import'`, tenant).Scan(&n)
	if n != 5 {
		t.Fatalf("%d Mitteilungen statt 5", n)
	}
	// Wie aus der Maske: Quelle und Vermerk, Einheit über Kennung und über den Namen, Datum umgerechnet, Antrag bei der richtigen Leitung.
	var vermerk, ou, beginn, hinweis, zust string
	f.owner.QueryRow(ctx, `SELECT m.quelle_vermerk, m.ou_dn, m.daten->>'beginn', a.zustaendig_ou_dn FROM openexclusa.ad_mitteilungen m
		JOIN openexclusa.ad_antraege a ON a.mitteilung_id = m.id WHERE m.tenant_id = $1 AND m.daten->>'personalnummer' = 'P-100'`, tenant).
		Scan(&vermerk, &ou, &beginn, &zust)
	if vermerk != "Datei eintritte märz.csv, Zeile 2" || ou != dnVertrieb || beginn != tag(20) || zust != dnVertrieb {
		t.Errorf("Zeile 2: %q %q %q %q", vermerk, ou, beginn, zust)
	}
	f.owner.QueryRow(ctx, `SELECT m.ou_dn, a.zustaendig_ou_dn, a.daten->>'titel' FROM openexclusa.ad_mitteilungen m
		JOIN openexclusa.ad_antraege a ON a.mitteilung_id = m.id WHERE m.tenant_id = $1 AND m.daten->>'personalnummer' = 'P-101'`, tenant).Scan(&ou, &zust, &beginn)
	if ou != dnAbt || zust != dnAbt || beginn != "Technik (Bau)" {
		t.Errorf("Zeile 3: %q %q %q", ou, zust, beginn)
	}
	f.owner.QueryRow(ctx, `SELECT daten->>'einheit_text', klaerung FROM openexclusa.ad_mitteilungen WHERE tenant_id = $1 AND daten->>'nachname' = 'Keller'`, tenant).Scan(&ou, &zust)
	if ou != "Unbekannt 77" || zust != "einheit_unbekannt" {
		t.Errorf("Zeile 4: %q %q", ou, zust)
	}
	f.owner.QueryRow(ctx, `SELECT daten->>'hinweis' FROM openexclusa.ad_mitteilungen WHERE tenant_id = $1 AND daten->>'nachname' = 'Plus'`, tenant).Scan(&hinweis)
	if hinweis != "=HYPERLINK(1) +SUMME(A1) -2 @x" {
		t.Errorf("Hinweis verändert: %q", hinweis)
	}
	// HR sieht den Vermerk nicht, die IT schon.
	if code, b := pa.get(base); code != http.StatusOK || strings.Contains(b, "eintritte") || !strings.Contains(b, `"quelle":"import"`) {
		t.Errorf("HR liest Liste: %d %s", code, b)
	}
	if code, b := verw.get(base); code != http.StatusOK || !strings.Contains(b, "Datei eintritte märz.csv, Zeile 2") {
		t.Errorf("IT liest Liste: %d %s", code, b)
	}
	// Audit: ein Eintrag je Import mit Zahlen und Prüfsumme, ohne Inhalt der Datei.
	f.expectAudit(t, "mitteilung.import", "eintritte märz.csv", `"angelegt": 3`)
	var details string
	f.owner.QueryRow(ctx, `SELECT details::text FROM openexclusa.audit_log WHERE tenant_id = $1 AND action = 'mitteilung.import' AND details->>'datei' = 'eintritte märz.csv' ORDER BY id LIMIT 1`, tenant).Scan(&details)
	if strings.Contains(details, "Import") || strings.Contains(details, "Jäger") || strings.Contains(details, "hr\\") || !strings.Contains(details, `"sha256"`) ||
		!strings.Contains(details, `"fehler": 5`) || !strings.Contains(details, `"nicht_gewaehlt": 1`) {
		t.Errorf("Audit-Eintrag: %s", details)
	}

	// Dieselbe Datei noch einmal: Warnung, erst mit Bestätigung; die Zeilen sind dann Dubletten.
	code, body = pa.do(http.MethodPost, base+"/import/vorschau", importBody("x.csv", datei, nil))
	json.Unmarshal([]byte(body), &v)
	if code != http.StatusOK || v.Schon == "" {
		t.Errorf("Vorschau derselben Datei ohne Warnung: %d %s", code, body)
	}
	if e, g, _ := v.zeile(2); e != "klaeren" || g != "dublette" {
		t.Errorf("Vorschau gegen den Bestand: %s %s", e, g)
	}
	if code, b := imp(pa, importBody("x.csv", datei, map[string]any{"zuordnung": want, "zeilen": []int{2}})); code != http.StatusConflict {
		t.Errorf("dieselbe Datei ohne Bestätigung: %d %s", code, b)
	}
	code, body = imp(pa, importBody("x.csv", datei, map[string]any{"zuordnung": want, "zeilen": []int{2}, "bestaetigt": true}))
	json.Unmarshal([]byte(body), &r)
	if e, g, _ := r.zeile(2); code != http.StatusOK || e != "klaeren" || g != "dublette" || r.Angelegt != 0 || r.ZuKlaeren != 1 {
		t.Errorf("dieselbe Datei mit Bestätigung: %d %s", code, body)
	}

	// „IT prüft jede Mitteilung“ gilt für HR auch beim Import, für die IT nicht.
	if err := f.exec(ctx, `INSERT INTO openexclusa.ad_mitteilung_einstellungen (tenant_id, pruefung_durch_it) VALUES ($1, true)
		ON CONFLICT (tenant_id) DO UPDATE SET pruefung_durch_it = true`, tenant); err != nil {
		t.Fatal(err)
	}
	zwei := fmt.Sprintf("Vorname,Nachname,Beginn,Einheit\nQuirin,Quer,%s,40\nRosa,Rund,%s,KST-4711\n", tag(40), tag(41))
	kurz := map[string]int{"vorname": 0, "nachname": 1, "beginn": 2, "einheit": 3}
	code, body = pa.do(http.MethodPost, base+"/import/vorschau", importBody("zwei.csv", zwei, nil))
	json.Unmarshal([]byte(body), &v)
	if e, g, _ := v.zeile(2); code != http.StatusOK || v.Trennzeichen != "," || e != "klaeren" || g != "pruefung" {
		t.Errorf("Vorschau mit Prüfung: %d %s", code, body)
	}
	code, body = imp(pa, importBody("zwei.csv", zwei, map[string]any{"zuordnung": kurz, "zeilen": []int{2}}))
	json.Unmarshal([]byte(body), &r)
	if e, g, _ := r.zeile(2); code != http.StatusOK || e != "klaeren" || g != "pruefung" {
		t.Errorf("Import mit Prüfung: %d %s", code, body)
	}
	code, body = imp(verw, importBody("zwei.csv", zwei, map[string]any{"zuordnung": kurz, "zeilen": []int{3}, "bestaetigt": true}))
	json.Unmarshal([]byte(body), &r)
	if e, _, _ := r.zeile(3); code != http.StatusOK || e != "angelegt" {
		t.Errorf("Import der IT trotz Prüfung: %d %s", code, body)
	}
	// Die gemerkte Zuordnung kommt beim nächsten Mal als Vorschlag, auch bei ungewohnten Überschriften.
	var gemerkt string
	f.owner.QueryRow(ctx, `SELECT zuordnung::text FROM openexclusa.ad_import_zuordnung WHERE tenant_id = $1`, tenant).Scan(&gemerkt)
	if !strings.Contains(gemerkt, `"einheit": "Einheit"`) || strings.Contains(gemerkt, "Quirin") {
		t.Errorf("gemerkte Zuordnung: %s", gemerkt)
	}
	// Höchstens 50 Prüfsummen je Mandant.
	for i := 0; i < 55; i++ {
		f.exec(ctx, `INSERT INTO openexclusa.ad_importe (tenant_id, sha256, angelegt, zu_klaeren, fehler, nicht_gewaehlt, erstellt_am)
			VALUES ($1, sha256($2::text::bytea), 0, 0, 0, 0, now() - interval '1 day')`, tenant, fmt.Sprint(i))
	}
	drei := fmt.Sprintf("Vorname;Nachname;Beginn\nSven;Spät;%s\n", tag(50))
	if code, b := imp(verw, importBody("drei.csv", drei, map[string]any{"zuordnung": map[string]int{"vorname": 0, "nachname": 1, "beginn": 2}})); code != http.StatusOK {
		t.Fatalf("dritter Import: %d %s", code, b)
	}
	f.owner.QueryRow(ctx, `SELECT count(*) FROM openexclusa.ad_importe WHERE tenant_id = $1`, tenant).Scan(&n)
	if n != 50 {
		t.Errorf("%d gemerkte Importe statt 50", n)
	}

	// Kennung löschen: Danach ist die Einheit der Zeile unbekannt. Eine Kennung, deren Einheit es nicht mehr gibt, ist gekennzeichnet.
	if code, _ := verw.do(http.MethodDelete, base+"/kennungen/"+kennung.ID, nil); code != http.StatusNoContent {
		t.Errorf("Kennung löschen: %d", code)
	}
	f.expectAudit(t, "mitteilung.kennung.entfernt", `"40"`, "")
	f.exec(ctx, `DELETE FROM openexclusa.ad_leitungen WHERE tenant_id = $1 AND dn = $2`, tenant, dnAbt)
	if code, b := verw.get(base + "/kennungen"); code != http.StatusOK || !strings.Contains(b, `"unbekannt":true`) || strings.Contains(b, `"kennung":"40"`) {
		t.Errorf("Kennungen danach: %d %s", code, b)
	}
	code, body = verw.do(http.MethodPost, base+"/import/vorschau", importBody("vier.csv", fmt.Sprintf("Vorname;Nachname;Beginn;Einheit\nTom;Tal;%s;40\nUwe;Ufer;%s;KSt-4711\n", tag(60), tag(61)), nil))
	json.Unmarshal([]byte(body), &v)
	for _, z := range []int{2, 3} {
		if e, g, _ := v.zeile(z); e != "klaeren" || g != "einheit_unbekannt" {
			t.Errorf("Zeile %d nach dem Löschen: %s %s (%s)", z, e, g, body)
		}
	}

	// Drosselung: sechs Importe je Minute und Person, auch fehlgeschlagene.
	f.srv.writes = newWriteGate()
	for i := 0; i < 6; i++ {
		if code, _ := pa.do(http.MethodPost, base+"/import", importBody("x.csv", "", nil)); code != http.StatusBadRequest {
			t.Fatalf("Import %d: %d", i, code)
		}
	}
	if code, _ := pa.do(http.MethodPost, base+"/import", importBody("x.csv", "", nil)); code != http.StatusTooManyRequests {
		t.Errorf("siebter Import in einer Minute: %d", code)
	}
	f.srv.writes = newWriteGate()
}

func germanDay(d int) string {
	p := strings.Split(tag(d), "-")
	return p[2] + "." + p[1] + "." + p[0]
}
