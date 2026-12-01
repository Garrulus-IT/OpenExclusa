// SPDX-License-Identifier: AGPL-3.0-only

package marke

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"strings"
	"testing"
)

func TestSVGNeu(t *testing.T) {
	böse := `<?xml version="1.0"?>
<!-- Kommentar -->
<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 10 10" onload="alert(1)" style="background:url(http://x.example/a)">
  <script>alert(1)</script>
  <foreignObject><div>x</div></foreignObject>
  <image href="http://x.example/a.png"/>
  <use xlink:href="#a"/>
  <a href="javascript:alert(1)"><rect width="1" height="1"/></a>
  <defs><linearGradient id="v"><stop offset="0" stop-color="#fff"/></linearGradient></defs>
  <rect id="a" width="10" height="10" fill="url(#v)" stroke="url(http://x.example/s)" onclick="x()"/>
  <path d="M0 0 L10 10" fill="javascript:x"/>
  <title>Logo &amp; Name</title>
</svg>`
	out, err := SVGNeu([]byte(böse))
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, bad := range []string{"script", "onload", "onclick", "style", "foreignObject", "image", "href", "x.example", "javascript", "<use", "<a", "<!--", "<?xml"} {
		if strings.Contains(s, bad) {
			t.Errorf("%q übrig: %s", bad, s)
		}
	}
	for _, good := range []string{`fill="url(#v)"`, `viewBox="0 0 10 10"`, "<linearGradient", "Logo &amp; Name", `xmlns="http://www.w3.org/2000/svg"`} {
		if !strings.Contains(s, good) {
			t.Errorf("%q fehlt: %s", good, s)
		}
	}
	for _, bad := range []string{
		`<!DOCTYPE svg [<!ENTITY x SYSTEM "file:///etc/passwd">]><svg>&x;</svg>`,
		`<html><svg/></html>`,
		`<svg><g>`,
		``,
		strings.Repeat("<g>", 40) + strings.Repeat("</g>", 40),
	} {
		if _, err := SVGNeu([]byte(bad)); err == nil {
			t.Errorf("angenommen: %.60s", bad)
		}
	}
}

func pngBild(w, h int) []byte {
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	img.Set(0, 0, color.NRGBA{255, 0, 0, 255})
	var b bytes.Buffer
	png.Encode(&b, img)
	return b.Bytes()
}

func TestPNG(t *testing.T) {
	b, err := PruefeLogo("image/png", pngBild(64, 32))
	if err != nil || b.SHA256 == "" || b.Typ != "image/png" {
		t.Fatalf("%v %+v", err, b)
	}
	if _, err := PruefeLogo("image/png", pngBild(3000, 2)); err == nil {
		t.Fatal("zu breites PNG angenommen")
	}
	if _, err := PruefeLogo("image/png", []byte("\x89PNG\r\n\x1a\nkaputt")); err == nil {
		t.Fatal("kaputtes PNG angenommen")
	}
	if _, err := PruefeLogo("image/gif", pngBild(1, 1)); err == nil {
		t.Fatal("GIF angenommen")
	}
	if _, err := PruefeLogo("image/png", make([]byte, MaxLogo+1)); err == nil {
		t.Fatal("zu große Datei angenommen")
	}
}

func FuzzSVGNeu(f *testing.F) {
	f.Add([]byte(`<svg viewBox="0 0 1 1"><path d="M0 0"/></svg>`))
	f.Add([]byte(`<svg><script>x</script><rect fill="url(#a)"/></svg>`))
	f.Fuzz(func(t *testing.T, b []byte) {
		out, err := SVGNeu(b)
		if err != nil {
			return
		}
		s := strings.ToLower(string(out))
		for _, bad := range []string{"<script", "javascript:", " on", "href", "<foreignobject", "<image", "style="} {
			if strings.Contains(s, bad) && !strings.Contains(s, "<title") && !strings.Contains(s, "<desc") {
				t.Fatalf("%q in %q", bad, s)
			}
		}
		// Zweimal neu schreiben ändert nichts mehr.
		again, err := SVGNeu(out)
		if err != nil || !bytes.Equal(again, out) {
			t.Fatalf("nicht stabil: %v\n%s\n%s", err, out, again)
		}
	})
}

func FuzzLeseDatei(f *testing.F) {
	f.Add([]byte(`{"schema":1,"name":"X","markenfarbe":"#123456"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := LeseDatei(b, true)
		if err != nil {
			return
		}
		if _, err := Ableiten(d.Markenfarbe, d.Leiste, d.Mail.Knopffarbe); err != nil {
			t.Fatalf("geprüfte Daten lassen sich nicht ableiten: %v", err)
		}
	})
}

func TestDateiUndSperre(t *testing.T) {
	logo, _ := PruefeLogo("image/png", pngBild(8, 8))
	ja := false
	d := Daten{Name: " Beispiel GmbH ", Logo: logo, Markenfarbe: "#2E7D32", Siegel: &ja, Gesperrt: []string{"markenfarbe", "markenfarbe"}}
	if err := d.Pruefen(true); err != nil {
		t.Fatal(err)
	}
	if d.Name != "Beispiel GmbH" || d.Markenfarbe != "#2e7d32" || len(d.Gesperrt) != 1 {
		t.Fatalf("%+v", d)
	}
	raw, _ := d.Datei()
	back, err := LeseDatei(raw, true)
	if err != nil || back.Logo.SHA256 != d.Logo.SHA256 {
		t.Fatalf("%v", err)
	}
	broken := strings.Replace(string(raw), d.Logo.SHA256, strings.Repeat("0", 64), 1)
	if _, err := LeseDatei([]byte(broken), true); err == nil {
		t.Fatal("falsche Prüfsumme angenommen")
	}
	if _, err := LeseDatei([]byte(`{"schema":1,"css":"body{}"}`), true); err == nil {
		t.Fatal("unbekanntes Feld (freies CSS) angenommen")
	}
	if _, err := LeseDatei([]byte(`{"schema":2}`), true); err == nil {
		t.Fatal("unbekannte Schema-Version angenommen")
	}
	if err := (&Daten{Gesperrt: []string{"name"}}).Pruefen(false); err == nil {
		t.Fatal("Mandant sperrt Felder")
	}
	if err := (&Daten{Name: "a‮b"}).Pruefen(false); err == nil {
		t.Fatal("Steuerzeichen angenommen")
	}

	// Zusammenführen: Installation sperrt die Markenfarbe; der Mandant setzt
	// Name und Farbe, nur der Name wirkt.
	inst := Ebene{"installation", d}
	m := Ebene{"m1", Daten{Name: "Labor", Markenfarbe: "#123456", Schrift: "system"}}
	w := Zusammenfuehren([]Ebene{inst, m})
	if w.Name != "Labor" || w.Markenfarbe != "#2e7d32" || w.Schrift != "system" || w.Siegel || w.Herkunft["markenfarbe"] != "installation" || w.Herkunft["name"] != "m1" {
		t.Fatalf("%+v", w)
	}
	if f := VerletztSperre(m.Daten, d.Gesperrt); f != "markenfarbe" {
		t.Fatalf("Sperre nicht erkannt: %q", f)
	}
	fam := Zusammenfuehren(nil)
	if fam.Leiste != "nacht" || !fam.Siegel || fam.Herkunft["name"] != "familie" {
		t.Fatalf("%+v", fam)
	}
	tok, _ := Ableiten(w.Markenfarbe, w.Leiste, "")
	css := CSS(w, tok, nil)
	if !strings.Contains(css, "--marke-linie") || !strings.Contains(css, "system-ui") || strings.Contains(css, "--ok") {
		t.Fatalf("%s", css)
	}
}
