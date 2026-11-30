// SPDX-License-Identifier: AGPL-3.0-only

package verzeichnis

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"
)

// Personen aus dem Test-Verzeichnis: Schlüssel objectGUID, gesperrte
// Konten markiert, Dienstkonto ohne objectGUID übergangen.
func TestPersonen(t *testing.T) {
	c := testConfig(t)
	ps, err := c.Personen(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]Person{}
	for _, p := range ps {
		byName[p.Name] = p
		if len(p.ID) != 32 {
			t.Errorf("Kennung %q", p.ID)
		}
	}
	if a := byName["Anna Admin"]; a.ID != "000102030405060708090a0b0c0d0e0f" || a.Mail != "anna@firma.test" || a.Gesperrt {
		t.Errorf("Anna: %+v", a)
	}
	if g := byName["Gesperrt Gustav"]; !g.Gesperrt {
		t.Errorf("Gustav nicht gesperrt: %+v", g)
	}
	if _, ok := byName["svc-openexclusa"]; ok {
		t.Error("Dienstkonto ohne objectGUID gelesen")
	}
	// Falsche CA: keine Verbindung, Prüfung nicht abschaltbar.
	c.CAPEM = strings.Replace(c.CAPEM, "MII", "MIJ", 1)
	if _, err := c.Personen(context.Background()); err == nil {
		t.Error("Abgleich ohne gültige CA")
	}
}

func TestPersonAus(t *testing.T) {
	g := []byte("0123456789abcdef")
	if _, ok := PersonAus(g[:15], "A", "", "", "", "", ""); ok {
		t.Error("kurze Kennung angenommen")
	}
	if _, ok := PersonAus(g, " \x00‮ ", "", "", "", "", ""); ok {
		t.Error("Person ohne Namen angenommen")
	}
	p, ok := PersonAus(g, "", "  Tobias\tBrandt\x1b ", "keine-mail", "Vertrieb​", "Raum 2.14", "514")
	if !ok || p.Name != "Tobias Brandt" || p.Mail != "" || p.Abteilung != "Vertrieb" || !p.Gesperrt {
		t.Errorf("%+v", p)
	}
}

func FuzzPersonAus(f *testing.F) {
	f.Add([]byte("0123456789abcdef"), "Anna", "cn", "a@b", "Abt", "Raum", "512")
	f.Add([]byte("0123456789abcdef"), "\xff\xfe", "‮X", "@@", strings.Repeat("ü", 300), "\n", "-1")
	f.Fuzz(func(t *testing.T, guid []byte, dn, cn, mail, abt, buero, uac string) {
		p, ok := PersonAus(guid, dn, cn, mail, abt, buero, uac)
		if !ok {
			return
		}
		for _, s := range []string{p.Name, p.Mail, p.Abteilung, p.Buero} {
			if !utf8.ValidString(s) || utf8.RuneCountInString(s) > 254 || strings.ContainsAny(s, "\x00\n\r\t\x1b") || s != strings.TrimSpace(s) {
				t.Fatalf("%q", s)
			}
		}
		if p.Name == "" || len(p.ID) != 32 {
			t.Fatalf("%+v", p)
		}
	})
}
