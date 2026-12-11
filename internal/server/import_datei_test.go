// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"bytes"
	"strings"
	"testing"
)

func TestImportDateiLesen(t *testing.T) {
	// Semikolon, Überschriften, leere Zeile, Anführungszeichen mit Trennzeichen und Zeilenumbruch.
	in := "Vorname;Nachname;Eintritt;Bemerkung\r\nLena;Lustig;01.03.2027;\"kommt; mit\nLaptop\"\r\n\r\n;;;\r\nOle;Ohne;2027-03-01;\r\n"
	tab, err := readImportTable([]byte(in), "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	if tab.Delimiter != ";" || tab.Charset != "utf-8" || len(tab.Header) != 4 || len(tab.Rows) != 2 || tab.Columns != 4 {
		t.Fatalf("%+v", tab)
	}
	if tab.Rows[0][3] != "kommt; mit\nLaptop" || tab.Lines[0] != 2 || tab.Lines[1] != 6 || tab.Rows[1][0] != "Ole" {
		t.Errorf("Zeilen: %q %v", tab.Rows, tab.Lines)
	}
	// Ohne Überschriften ist die erste Zeile eine Datenzeile.
	if tab, err := readImportTable([]byte(in), "", "", false); err != nil || len(tab.Rows) != 3 || len(tab.Header) != 0 {
		t.Errorf("ohne Kopf: %+v %v", tab, err)
	}
	// Trennzeichen erkannt: Komma und Tabulator; ein Semikolon in Anführungszeichen zählt nicht.
	for want, text := range map[string]string{",": "a,b,\"x;y;z;\"\n1,2,3\n", "\t": "a\tb\tc\n1\t2\t3\n", ";": "nur eine Spalte\nwert\n"} {
		if tab, err := readImportTable([]byte(text), "", "", true); err != nil || tab.Delimiter != want {
			t.Errorf("Trennzeichen %q: %+v %v", want, tab, err)
		}
	}
	// Vorgabe schlägt Erkennung.
	if tab, err := readImportTable([]byte("a,b;c\n1,2;3\n"), ";", "", true); err != nil || tab.Columns != 2 {
		t.Errorf("Vorgabe: %+v %v", tab, err)
	}
	// BOM wird entfernt.
	if tab, err := readImportTable(append([]byte{0xEF, 0xBB, 0xBF}, "Vorname;Nachname\nA;B\n"...), "", "", true); err != nil || tab.Header[0] != "Vorname" {
		t.Errorf("BOM: %+v %v", tab, err)
	}
	// Windows-1252: Umlaute, Eurozeichen, typografischer Apostroph.
	win := []byte("Vorname;Nachname;Hinweis\nJ\xfcrgen;M\xfcller-L\xfcdenscheidt;10 \x80 und O\x92Brien\n")
	tab, err = readImportTable(win, "", "", true)
	if err != nil || tab.Charset != "windows-1252" || tab.Rows[0][0] != "Jürgen" || tab.Rows[0][1] != "Müller-Lüdenscheidt" || tab.Rows[0][2] != "10 € und O’Brien" {
		t.Errorf("Windows-1252: %+v %v", tab, err)
	}
	// Als UTF-8 erzwungen ist dieselbe Datei ein Fehler; ein in Windows-1252 nicht belegtes Byte auch.
	if _, err := readImportTable(win, "", "utf-8", true); err == nil {
		t.Error("ungültiges UTF-8 angenommen")
	}
	if _, err := readImportTable([]byte("a;b\n\x81\xfc;x\n"), "", "", true); err == nil {
		t.Error("unbelegtes Byte angenommen")
	}
	// UTF-8 als Windows-1252 gelesen bleibt lesbar (falsch, aber kein Absturz).
	if _, err := readImportTable([]byte("a;b\nMüller;x\n"), "", "windows-1252", true); err != nil {
		t.Errorf("erzwungenes Windows-1252: %v", err)
	}
}

func TestImportDateiGrenzen(t *testing.T) {
	zeilen := func(n int) []byte {
		var b bytes.Buffer
		b.WriteString("Vorname;Nachname;Beginn\n")
		for i := 0; i < n; i++ {
			b.WriteString("A;B;01.03.2027\n")
		}
		return b.Bytes()
	}
	if tab, err := readImportTable(zeilen(importMaxRows), "", "", true); err != nil || len(tab.Rows) != importMaxRows {
		t.Errorf("500 Zeilen: %v", err)
	}
	for name, data := range map[string][]byte{
		"leer":               {},
		"nur Kopf":           []byte("Vorname;Nachname\n"),
		"501 Zeilen":         zeilen(importMaxRows + 1),
		"1 MB plus 1":        append(zeilen(1), bytes.Repeat([]byte(" "), importMaxBytes)...),
		"Nullbyte":           []byte("a;b\nx\x00y;z\n"),
		"41 Spalten":         []byte(strings.Repeat("x;", 40) + "x\n" + strings.Repeat("1;", 40) + "1\n"),
		"lange Zelle":        []byte("a;b\n" + strings.Repeat("ä", importMaxCell+1) + ";x\n"),
		"offene Anführung":   []byte("a;b\n\"offen;x\n"),
		"Anführung im Feld":  []byte("a;b\nx\"y;z\n"),
		"gepackte Tabelle":   append([]byte("PK\x03\x04"), 0, 0, 0, 8),
		"falsches Trennz.":   nil,
		"falscher Zeichens.": nil,
	} {
		var err error
		switch name {
		case "falsches Trennz.":
			_, err = readImportTable(zeilen(1), "|", "", true)
		case "falscher Zeichens.":
			_, err = readImportTable(zeilen(1), "", "latin9", true)
		default:
			_, err = readImportTable(data, "", "", true)
		}
		if err == nil {
			t.Errorf("%s: angenommen", name)
		}
	}
	// Genau an der Grenze: 40 Spalten, 500 Zeichen.
	if _, err := readImportTable([]byte(strings.Repeat("x;", 39)+"x\n"+strings.Repeat("1;", 39)+"1\n"), "", "", true); err != nil {
		t.Errorf("40 Spalten: %v", err)
	}
	if _, err := readImportTable([]byte("a;b\n"+strings.Repeat("ä", importMaxCell)+";x\n"), "", "", true); err != nil {
		t.Errorf("500 Zeichen: %v", err)
	}
}

func TestImportDatum(t *testing.T) {
	for in, want := range map[string]string{"": "", "2027-03-01": "2027-03-01", "01.03.2027": "2027-03-01", "1.3.2027": "2027-03-01", "31.12.2027": "2027-12-31"} {
		if got, ok := importDay(in); !ok || got != want {
			t.Errorf("%q: %q %v", in, got, ok)
		}
	}
	for _, in := range []string{"01.03.27", "46082", "03/01/2027", "2027-3-1", "1. März 2027", "01.03.2027 00:00", "2027-03-01T00:00:00"} {
		if got, ok := importDay(in); ok {
			t.Errorf("%q angenommen als %q", in, got)
		}
	}
}

func TestImportVorschlag(t *testing.T) {
	kopf := []string{"Pers.-Nr.", "Name", "Vorname", "Eintrittsdatum", "Befristet bis", "Kostenstelle", "Stelle", "Bemerkung", "Sonstiges"}
	got := suggestMapping(kopf, nil)
	want := map[string]int{"personalnummer": 0, "nachname": 1, "vorname": 2, "beginn": 3, "befristet_bis": 4, "einheit": 5, "titel": 6, "hinweis": 7}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for f, i := range want {
		if got[f] != i {
			t.Errorf("%s: %d statt %d", f, got[f], i)
		}
	}
	// Englisch.
	if got := suggestMapping([]string{"First name", "Last name", "Start date", "Department"}, nil); got["vorname"] != 0 || got["nachname"] != 1 || got["beginn"] != 2 || got["einheit"] != 3 {
		t.Errorf("englisch: %v", got)
	}
	// Die gemerkte Zuordnung geht vor; jede Spalte nur einmal.
	got = suggestMapping([]string{"Name", "Rufname", "Amt", "Start"}, map[string]string{"vorname": "Name", "nachname": "Rufname", "einheit": "gibt es nicht"})
	if got["vorname"] != 0 || got["nachname"] != 1 || got["einheit"] != 2 || got["beginn"] != 3 {
		t.Errorf("gemerkt: %v", got)
	}
	if got := suggestMapping(nil, nil); len(got) != 0 {
		t.Errorf("ohne Kopf: %v", got)
	}
}

func TestImportDateiname(t *testing.T) {
	for in, want := range map[string]string{
		"eintritte.csv":                     "eintritte.csv",
		`C:\Users\hr\Desktop\März 2027.csv`: "März 2027.csv",
		"/tmp/x/../liste.csv":               "liste.csv",
		"böse\r\nBcc: x.csv":                "böseBcc: x.csv",
		"\u202Evsc.exe":                     "vsc.exe",
		strings.Repeat("a", 150) + ".csv":   strings.Repeat("a", 100),
		"":                                  "",
	} {
		if got := importFileName(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func FuzzImportDatei(f *testing.F) {
	f.Add([]byte("Vorname;Nachname;Beginn\nA;B;01.03.2027\n"), "", "", true)
	f.Add([]byte("a,b\n\"x\ny\",2\n"), ",", "utf-8", false)
	f.Add([]byte("J\xfcrgen\tM\xfcller\n"), "\t", "windows-1252", false)
	f.Fuzz(func(t *testing.T, data []byte, delim, charset string, header bool) {
		tab, err := readImportTable(data, delim, charset, header)
		if err != nil {
			return
		}
		if len(tab.Rows) == 0 || len(tab.Rows) > importMaxRows || len(tab.Rows) != len(tab.Lines) || tab.Columns > importMaxColumns {
			t.Fatalf("Grenzen verletzt: %d Zeilen, %d Spalten", len(tab.Rows), tab.Columns)
		}
		for _, r := range tab.Rows {
			for _, c := range r {
				if strings.ContainsRune(c, 0) || len([]rune(c)) > importMaxCell {
					t.Fatalf("Zelle außerhalb der Grenzen: %q", c)
				}
			}
		}
		m := suggestMapping(tab.Header, nil)
		for _, i := range m {
			if i < 0 || i >= len(tab.Header) {
				t.Fatalf("Vorschlag außerhalb: %v", m)
			}
		}
	})
}
