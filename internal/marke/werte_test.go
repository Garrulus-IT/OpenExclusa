// SPDX-License-Identifier: AGPL-3.0-only

package marke

import (
	"strings"
	"testing"
)

func TestWerteNurAusDerListe(t *testing.T) {
	for _, w := range []Werte{
		{Hell: map[string]string{"tinte": "red"}},
		{Hell: map[string]string{"tinte": "#000000; } body { display:none"}},
		{Hell: map[string]string{"gibts-nicht": "#000000"}},
		{Dunkel: map[string]string{"schrift": "#000000"}},
		{Alle: map[string]string{"r": "4rem"}},
		{Alle: map[string]string{"r": "99px"}},
		{Alle: map[string]string{"s0": "1rem;color:red"}},
		{Alle: map[string]string{"a1": "calc(1rem)"}},
	} {
		d := Daten{Werte: w}
		if err := d.Pruefen(false); err == nil {
			t.Errorf("angenommen: %+v", w)
		}
	}
	d := Daten{Werte: Werte{Hell: map[string]string{"grund": " #F0F0F0 "}, Alle: map[string]string{"r": "8px", "s0": "1.0625rem"}}}
	if err := d.Pruefen(false); err != nil || d.Werte.Hell["grund"] != "#f0f0f0" {
		t.Fatalf("%v %+v", err, d.Werte)
	}
}

func TestWerteKontrastUndCSS(t *testing.T) {
	// Hellgraue Schrift auf weißer Fläche: abgelehnt.
	w := Zusammenfuehren([]Ebene{{Herkunft: "installation", Daten: Daten{Werte: Werte{Hell: map[string]string{"tinte": "#cccccc"}}}}})
	tok, err := w.Tokens()
	if err != nil || tok.OK() || !strings.Contains(tok.Fehlend(), "tinte/flaeche") {
		t.Fatalf("Kontrast nicht geprüft: %v %s", err, tok.Fehlend())
	}
	// Zustandsfarben, die sich zu ähnlich werden: abgelehnt.
	w = Zusammenfuehren([]Ebene{{Herkunft: "installation", Daten: Daten{Werte: Werte{Hell: map[string]string{"krit": "#2c7a58", "text-krit": "#1f6446"}}}}})
	if tok, _ := w.Tokens(); tok.OK() || !strings.Contains(tok.Fehlend(), "abstand ok/krit") {
		t.Fatalf("Verwechslung nicht erkannt: %s", tok.Fehlend())
	}
	// Ein dunkles Rot für die Stadt, eigene Rundungen und Schrift: angenommen und im CSS.
	d := Daten{Markenfarbe: "#9b1b30", Schrift: "eigene", Schriftdatei: &Bild{Typ: "font/woff2", SHA256: strings.Repeat("a", 64)},
		Werte: Werte{Hell: map[string]string{"grund": "#f3f1ef", "nacht": "#2b1b1f"}, Dunkel: map[string]string{"grund": "#120c0d"},
			Alle: map[string]string{"r": "0px", "r-gross": "0px"}}}
	w = Zusammenfuehren([]Ebene{{Herkunft: "installation", Daten: d}})
	tok, err = w.Tokens()
	if err != nil || !tok.OK() {
		t.Fatalf("%v %s", err, tok.Fehlend())
	}
	css := CSS(w, tok, func(art, sha string) string { return "/api/v1/marke/datei/" + art + "?v=" + sha[:4] })
	for _, want := range []string{"--grund: #f3f1ef;", "--nacht: #2b1b1f;", "--grund: #120c0d;", "--r: 0px;", "--r-gross: 0px;",
		`font-family: "Hausschrift"`, `url("/api/v1/marke/datei/schriftdatei?v=aaaa")`, `--schrift: "Hausschrift"`} {
		if !strings.Contains(css, want) {
			t.Errorf("fehlt %q in\n%s", want, css)
		}
	}
	// Die Familie selbst besteht alle Paare.
	if tok, _ := Zusammenfuehren(nil).Tokens(); !tok.OK() {
		t.Fatalf("Familie: %s", tok.Fehlend())
	}
}

func TestSchriftNurWOFF2(t *testing.T) {
	if _, err := PruefeSchrift([]byte("<svg>…</svg>" + strings.Repeat(" ", 60))); err == nil {
		t.Fatal("keine WOFF2 angenommen")
	}
	if b, err := PruefeSchrift([]byte("wOF2" + strings.Repeat("x", 60))); err != nil || b.Typ != "font/woff2" {
		t.Fatal(err)
	}
}
