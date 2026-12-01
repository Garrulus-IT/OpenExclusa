// SPDX-License-Identifier: AGPL-3.0-only

package marke

import (
	"fmt"
	"math"
	"testing"
)

// Über den ganzen Farbkreis, hell und dunkel, bunt und blass: jede
// Markenfarbe ergibt Werte, die alle Kontrastziele erfüllen.
func TestFarbkreis(t *testing.T) {
	n := 0
	for h := 0; h < 360; h += 1 {
		for _, lc := range [][2]float64{{0.35, 0.12}, {0.55, 0.15}, {0.7, 0.12}, {0.9, 0.05}} {
			c := lch{lc[0], lc[1], float64(h) * math.Pi / 180}.toRGB()
			for _, leiste := range []string{"nacht", "marke"} {
				tok, err := Ableiten(c.Hex(), leiste, "")
				if err != nil {
					t.Fatalf("%s: %v", c.Hex(), err)
				}
				if !tok.OK() {
					t.Errorf("%s %s: %s", c.Hex(), leiste, tok.Fehlend())
				}
				n++
			}
		}
	}
	for _, x := range []string{"#000000", "#ffffff", "#808080", "#ffff00", "#00ff00", "#0000ff", "#ff00ff", "#00ffff"} {
		tok, err := Ableiten(x, "marke", "")
		if err != nil || !tok.OK() {
			t.Errorf("%s: %v %s", x, err, tok.Fehlend())
		}
	}
	t.Logf("%d Farben geprüft", n)
}

func TestKonflikt(t *testing.T) {
	for _, c := range []struct {
		farbe    string
		konflikt bool
	}{
		{"#0b6a8a", false}, // Familie
		{"#1f4e9c", false}, // Blau
		{"#2e7d32", true},  // Grün nah an OK (rutschte im Entwurf über den Farbton durch)
		{"#c62828", true},  // Hausrot nah an Kritisch
		{"#b3362f", true},
		{"#e0a400", true},  // Gelb nah an Warnung
		{"#7a5a9e", true},  // gedämpftes Violett nah an Wartung
		{"#6a1b9a", false}, // kräftiges Lila: Abstand wie Petrol zu OK
		{"#ff6f00", true},  // Orange wird für den Kontrast ziegelrot, nah an Kritisch
		{"#d81b60", true},  // Magenta nah an Kritisch
		{"#37474f", false}, // Schiefer
	} {
		tok, err := Ableiten(c.farbe, "nacht", "")
		if err != nil {
			t.Fatal(err)
		}
		if got := len(tok.Konflikte) > 0; got != c.konflikt {
			t.Errorf("%s: Konflikt %v, erwartet %v (%+v)", c.farbe, got, c.konflikt, tok.Konflikte)
		}
		if c.konflikt && (tok.Hell["marke-linie"] == "" || tok.Hell["marke"] != hell.neutral.Hex()) {
			t.Errorf("%s: bei Konflikt nicht neutral: %v", c.farbe, tok.Hell)
		}
		if !tok.OK() {
			t.Errorf("%s: %s", c.farbe, tok.Fehlend())
		}
	}
}

func TestFamilieUnveraendert(t *testing.T) {
	tok, err := Ableiten("", "nacht", "")
	if err != nil || !tok.OK() || tok.Hell["marke"] != "#0b6a8a" || tok.Dunkel["marke"] != "#45c3e6" {
		t.Fatalf("%v %+v", err, tok)
	}
	if _, err := Ableiten("rot", "nacht", ""); err == nil {
		t.Fatal("ungültige Farbe angenommen")
	}
	if tok, _ := Ableiten("", "nacht", "#ffff00"); tok.OK() {
		t.Fatal("gelber Mail-Knopf mit weißer Schrift angenommen")
	}
}

func ExampleAbleiten() {
	tok, _ := Ableiten("#2e7d32", "nacht", "")
	fmt.Println(len(tok.Konflikte) > 0)
	// Output: true
}
