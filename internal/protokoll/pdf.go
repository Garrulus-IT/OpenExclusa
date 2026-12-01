// SPDX-License-Identifier: AGPL-3.0-only

// Package protokoll erzeugt die Protokolle zu Eintritt, Wechsel und Austritt
// als PDF und schickt sie an ein Dokumentenmanagementsystem (DMS)
// und an ein Ticketsystem (OpenPforte).
//
// Das PDF entsteht ohne fremde Bibliothek: Standardschriften Helvetica und
// Helvetica-Bold mit WinAnsiEncoding (deckt Deutsch ab), Inhaltsströme mit
// zlib gepackt, keine Zeitstempel außer den übergebenen. Gleiche Eingabe
// ergibt dieselben Bytes, die Prüfsumme belegt also den Inhalt.
package protokoll

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// A4 in Punkt, Ränder.
const (
	seiteB  = 595.28
	seiteH  = 841.89
	rand    = 56.0
	innenB  = seiteB - 2*rand
	fussY   = 36.0
	kopfMin = 70.0 // darunter beginnt eine neue Seite
)

// Farbe als RGB 0..1.
type Farbe struct{ R, G, B float64 }

var (
	schwarz = Farbe{0.08, 0.1, 0.12}
	grau    = Farbe{0.36, 0.4, 0.45}
	linie   = Farbe{0.8, 0.83, 0.86}
)

// dokument sammelt Seiten (Inhaltsströme).
type dokument struct {
	seiten []*bytes.Buffer
	cur    *bytes.Buffer
	y      float64
	titel  string
	autor  string
	datum  time.Time
	fuss   func(seite, von int) string
}

func neuesDokument(titel, autor string, datum time.Time) *dokument {
	d := &dokument{titel: titel, autor: autor, datum: datum}
	d.neueSeite()
	return d
}

func (d *dokument) neueSeite() {
	d.cur = &bytes.Buffer{}
	d.seiten = append(d.seiten, d.cur)
	d.y = seiteH - rand
}

// platz sorgt für h Punkt Platz, sonst neue Seite.
func (d *dokument) platz(h float64) {
	if d.y-h < kopfMin {
		d.neueSeite()
	}
}

func (d *dokument) farbe(f Farbe) {
	fmt.Fprintf(d.cur, "%s %s %s rg\n", num(f.R), num(f.G), num(f.B))
}

// text schreibt eine Zeile an (x, y).
func (d *dokument) text(x, y, groesse float64, fett bool, f Farbe, s string) {
	font := "F1"
	if fett {
		font = "F2"
	}
	d.farbe(f)
	fmt.Fprintf(d.cur, "BT /%s %s Tf %s %s Td (%s) Tj ET\n", font, num(groesse), num(x), num(y), pdfString(s))
}

// strich zeichnet eine waagrechte Linie.
func (d *dokument) strich(x1, x2, y, staerke float64, f Farbe) {
	fmt.Fprintf(d.cur, "%s %s %s RG %s w %s %s m %s %s l S\n", num(f.R), num(f.G), num(f.B), num(staerke), num(x1), num(y), num(x2), num(y))
}

// absatz bricht Text auf die Breite um und schreibt ihn ab d.y.
func (d *dokument) absatz(x, breite, groesse float64, fett bool, f Farbe, s string) {
	zh := groesse * 1.38
	for _, z := range umbrechen(s, breite, groesse, fett) {
		d.platz(zh)
		d.y -= zh
		d.text(x, d.y, groesse, fett, f, z)
	}
}

// Breite eines Zeichens in Tausendstel der Schriftgröße (grob nach den
// Metriken von Helvetica, lieber etwas zu breit als zu schmal).
func zeichenBreite(r rune, fett bool) float64 {
	var w float64
	switch {
	case r == ' ':
		w = 278
	case strings.ContainsRune("il.,:;'|!jI", r):
		w = 260
	case strings.ContainsRune("ftr()[]-/", r):
		w = 340
	case strings.ContainsRune("mwMW", r):
		w = 860
	case r >= 'A' && r <= 'Z', strings.ContainsRune("ÄÖÜ", r):
		w = 700
	case r >= '0' && r <= '9':
		w = 556
	default:
		w = 560
	}
	if fett {
		w *= 1.07
	}
	return w
}

func textBreite(s string, groesse float64, fett bool) float64 {
	var w float64
	for _, r := range s {
		w += zeichenBreite(r, fett)
	}
	return w * groesse / 1000
}

// umbrechen teilt an Leerzeichen; überlange Wörter werden hart geteilt.
func umbrechen(s string, breite, groesse float64, fett bool) []string {
	var out []string
	for _, absatz := range strings.Split(strings.ReplaceAll(s, "\r", ""), "\n") {
		woerter := strings.Fields(absatz)
		if len(woerter) == 0 {
			out = append(out, "")
			continue
		}
		zeile := ""
		for _, w := range woerter {
			for textBreite(w, groesse, fett) > breite {
				// hart teilen
				n := 1
				for n < utf8.RuneCountInString(w) && textBreite(string([]rune(w)[:n+1]), groesse, fett) <= breite {
					n++
				}
				if zeile != "" {
					out = append(out, zeile)
					zeile = ""
				}
				out = append(out, string([]rune(w)[:n]))
				w = string([]rune(w)[n:])
			}
			probe := w
			if zeile != "" {
				probe = zeile + " " + w
			}
			if textBreite(probe, groesse, fett) <= breite {
				zeile = probe
				continue
			}
			out = append(out, zeile)
			zeile = w
		}
		out = append(out, zeile)
	}
	return out
}

// winAnsi: Zeichen außerhalb von Latin-1, die WinAnsiEncoding (cp1252) kennt.
var winAnsi = map[rune]byte{
	'€': 0x80, '‚': 0x82, 'ƒ': 0x83, '„': 0x84, '…': 0x85, '†': 0x86, '‡': 0x87, 'ˆ': 0x88, '‰': 0x89, 'Š': 0x8a,
	'‹': 0x8b, 'Œ': 0x8c, 'Ž': 0x8e, '‘': 0x91, '’': 0x92, '“': 0x93, '”': 0x94, '•': 0x95, '–': 0x96, '—': 0x97,
	'˜': 0x98, '™': 0x99, 'š': 0x9a, '›': 0x9b, 'œ': 0x9c, 'ž': 0x9e, 'Ÿ': 0x9f, '→': 0xbb,
}

// pdfString kodiert nach WinAnsi und maskiert ( ) \. Steuerzeichen und
// Unbekanntes werden zu „?“.
func pdfString(s string) string {
	var b strings.Builder
	for _, r := range s {
		var c byte
		switch {
		case r == '(' || r == ')' || r == '\\':
			b.WriteByte('\\')
			c = byte(r)
		case r >= 0x20 && r < 0x7f:
			c = byte(r)
		case r >= 0xa0 && r <= 0xff:
			c = byte(r)
		default:
			if x, ok := winAnsi[r]; ok {
				c = x
			} else {
				c = '?'
			}
		}
		if c >= 0x80 {
			fmt.Fprintf(&b, "\\%03o", c)
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// infoString: Text für das Info-Verzeichnis als UTF-16BE mit BOM (dort gilt
// nicht WinAnsi, sondern PDFDocEncoding oder eben UTF-16).
func infoString(s string) string {
	var b strings.Builder
	b.WriteString("<FEFF")
	for _, u := range utf16.Encode([]rune(s)) {
		fmt.Fprintf(&b, "%04X", u)
	}
	b.WriteString(">")
	return b.String()
}

func num(f float64) string {
	s := strconv.FormatFloat(f, 'f', 2, 64)
	s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	if s == "" || s == "-0" {
		return "0"
	}
	return s
}

// pdfDatum: D:JJJJMMTTHHMMSSZ (UTC).
func pdfDatum(t time.Time) string {
	return "D:" + t.UTC().Format("20060102150405") + "Z"
}

// bytes setzt die PDF-Datei zusammen.
func (d *dokument) bytes() []byte {
	var out bytes.Buffer
	var offs []int
	obj := func(body string) {
		offs = append(offs, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", len(offs), body)
	}
	out.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	n := len(d.seiten)
	// 1 Katalog, 2 Seitenbaum, 3 und 4 Schriften, 5 Info, dann je Seite
	// Seite und Inhalt.
	kids := make([]string, n)
	for i := range kids {
		kids[i] = fmt.Sprintf("%d 0 R", 6+2*i)
	}
	obj("<< /Type /Catalog /Pages 2 0 R >>")
	obj(fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), n))
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
	obj(fmt.Sprintf("<< /Title %s /Author %s /Producer (OpenExclusa) /CreationDate (%s) /ModDate (%s) >>",
		infoString(d.titel), infoString(d.autor), pdfDatum(d.datum), pdfDatum(d.datum)))
	for i, s := range d.seiten {
		if d.fuss != nil {
			f := d.fuss(i+1, n)
			fmt.Fprintf(s, "%s %s %s rg\n", num(grau.R), num(grau.G), num(grau.B))
			for j, z := range umbrechen(f, innenB, 7.5, false) {
				fmt.Fprintf(s, "BT /F1 7.5 Tf %s %s Td (%s) Tj ET\n", num(rand), num(fussY-float64(j)*10), pdfString(z))
			}
		}
		var z bytes.Buffer
		w, _ := zlib.NewWriterLevel(&z, zlib.BestCompression)
		w.Write(s.Bytes())
		w.Close()
		obj(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %s %s] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>",
			num(seiteB), num(seiteH), 7+2*i))
		offs = append(offs, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n<< /Length %d /Filter /FlateDecode >>\nstream\n", len(offs), z.Len())
		out.Write(z.Bytes())
		out.WriteString("\nendstream\nendobj\n")
	}
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(offs)+1)
	for _, o := range offs {
		fmt.Fprintf(&out, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R /Info 5 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offs)+1, xref)
	return out.Bytes()
}
