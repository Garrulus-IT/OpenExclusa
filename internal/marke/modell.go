// SPDX-License-Identifier: AGPL-3.0-only

package marke

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Schema ist die Fassung von erscheinungsbild.json.
const Schema = 1

// Felder, die eine Installation für Mandanten sperren kann.
var Felder = []string{"name", "logo", "markenfarbe", "leiste", "schrift", "siegel", "hinweis_anmeldung", "mail_name", "mail_knopffarbe",
	"werte", "fusszeile", "schriftdatei", "favicon", "anmeldebild"}

// Bild ist ein Logo mit Prüfsumme.
type Bild struct {
	Typ    string `json:"typ"`    // image/png oder image/svg+xml
	Daten  []byte `json:"daten"`  // in JSON Base64
	SHA256 string `json:"sha256"` // über Daten
}

// Mail: Name und Knopffarbe in Mails.
type Mail struct {
	Name       string `json:"name,omitempty"`
	Knopffarbe string `json:"knopffarbe,omitempty"`
}

// Daten ist ein Erscheinungsbild, wie es gespeichert und als
// erscheinungsbild.json ausgetauscht wird. Leere Felder heißen: erben (vom
// übergeordneten Mandanten, von der Installation, von der Familie).
type Daten struct {
	Schema           int    `json:"schema"`
	Name             string `json:"name,omitempty"`
	Logo             *Bild  `json:"logo,omitempty"`
	LogoDunkel       *Bild  `json:"logo_dunkel,omitempty"`
	Markenfarbe      string `json:"markenfarbe,omitempty"`
	Leiste           string `json:"leiste,omitempty"`  // nacht oder marke
	Schrift          string `json:"schrift,omitempty"` // d-din oder system
	Siegel           *bool  `json:"siegel,omitempty"`
	HinweisAnmeldung string `json:"hinweis_anmeldung,omitempty"`
	Mail             Mail   `json:"mail,omitempty"`
	// Feinschliff: jeder Wert einzeln (werte.go), eigene Fußzeile, eigene
	// Schrift (WOFF2, normal und fett), Favicon und Bild der Anmeldeseite.
	Werte            Werte    `json:"werte,omitempty"`
	Fusszeile        string   `json:"fusszeile,omitempty"`
	Schriftdatei     *Bild    `json:"schriftdatei,omitempty"`
	SchriftdateiFett *Bild    `json:"schriftdatei_fett,omitempty"`
	Favicon          *Bild    `json:"favicon,omitempty"`
	Anmeldebild      *Bild    `json:"anmeldebild,omitempty"`
	Gesperrt         []string `json:"gesperrt,omitempty"` // nur Installation
}

// Dateien: alle Bilder und Schriften mit ihrem Namen (für Speicherung und
// Prüfsummen).
func (d *Daten) Dateien() map[string]**Bild {
	return map[string]**Bild{"logo": &d.Logo, "logo_dunkel": &d.LogoDunkel, "schriftdatei": &d.Schriftdatei,
		"schriftdatei_fett": &d.SchriftdateiFett, "favicon": &d.Favicon, "anmeldebild": &d.Anmeldebild}
}

// Grenzen.
const (
	MaxName      = 60
	MaxFusszeile = 120
	MaxHinweis   = 500
	MaxLogo      = 256 << 10
	MaxDatei     = 4 << 20 // erscheinungsbild.json mit Logos, Schriften und Bildern in Base64
)

var ErrUngueltig = errors.New("ungültiges Erscheinungsbild")

func ungueltig(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrUngueltig, fmt.Sprintf(format, a...))
}

func sauberText(s string, max int, zeilen bool) (string, error) {
	s = strings.TrimSpace(s)
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > max {
		return "", ungueltig("Text zu lang (höchstens %d Zeichen)", max)
	}
	for _, r := range s {
		if r == '\n' && zeilen {
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return "", ungueltig("Steuerzeichen im Text")
		}
	}
	return s, nil
}

// Pruefen normalisiert und prüft die Eingaben. installation erlaubt
// gesperrte Felder. Logos werden neu geschrieben (PNG neu kodiert, SVG über
// eine Erlaubnisliste) und bekommen ihre Prüfsumme.
func (d *Daten) Pruefen(installation bool) error {
	if d.Schema == 0 {
		d.Schema = Schema
	}
	if d.Schema != Schema {
		return ungueltig("Schema-Version %d wird nicht unterstützt (erwartet %d)", d.Schema, Schema)
	}
	var err error
	if d.Name, err = sauberText(d.Name, MaxName, false); err != nil {
		return err
	}
	if d.HinweisAnmeldung, err = sauberText(strings.ReplaceAll(d.HinweisAnmeldung, "\r\n", "\n"), MaxHinweis, true); err != nil {
		return err
	}
	if d.Mail.Name, err = sauberText(d.Mail.Name, MaxName, false); err != nil {
		return err
	}
	if d.Fusszeile, err = sauberText(d.Fusszeile, MaxFusszeile, false); err != nil {
		return err
	}
	if err := pruefeWerte(&d.Werte); err != nil {
		return err
	}
	d.Markenfarbe = strings.ToLower(strings.TrimSpace(d.Markenfarbe))
	if d.Markenfarbe != "" {
		if _, err := ParseHex(d.Markenfarbe); err != nil {
			return ungueltig("Markenfarbe bitte als #rrggbb")
		}
	}
	d.Mail.Knopffarbe = strings.ToLower(strings.TrimSpace(d.Mail.Knopffarbe))
	if d.Mail.Knopffarbe != "" {
		if _, err := ParseHex(d.Mail.Knopffarbe); err != nil {
			return ungueltig("Knopffarbe bitte als #rrggbb")
		}
	}
	if d.Leiste != "" && d.Leiste != "nacht" && d.Leiste != "marke" {
		return ungueltig("Leiste ist nacht oder marke")
	}
	if d.Schrift != "" && d.Schrift != "d-din" && d.Schrift != "system" && d.Schrift != "eigene" {
		return ungueltig("Schrift ist d-din, system oder eigene")
	}
	for _, b := range []**Bild{&d.Logo, &d.LogoDunkel, &d.Favicon, &d.Anmeldebild} {
		if *b == nil {
			continue
		}
		nb, err := PruefeLogo((*b).Typ, (*b).Daten)
		if err != nil {
			return err
		}
		*b = nb
	}
	for _, b := range []**Bild{&d.Schriftdatei, &d.SchriftdateiFett} {
		if *b == nil {
			continue
		}
		nb, err := PruefeSchrift((*b).Daten)
		if err != nil {
			return err
		}
		*b = nb
	}
	if d.SchriftdateiFett != nil && d.Schriftdatei == nil {
		return ungueltig("fette Schrift nur zusammen mit der normalen")
	}
	if !installation && len(d.Gesperrt) > 0 {
		return ungueltig("Felder sperren kann nur die Installation")
	}
	seen := map[string]bool{}
	var g []string
	for _, f := range d.Gesperrt {
		ok := false
		for _, x := range Felder {
			ok = ok || x == f
		}
		if !ok {
			return ungueltig("unbekanntes Feld %q zum Sperren", f)
		}
		if !seen[f] {
			seen[f] = true
			g = append(g, f)
		}
	}
	d.Gesperrt = g
	return nil
}

// LeseDatei liest erscheinungsbild.json und prüft die Prüfsummen der Logos
// gegen ihre Daten (vor dem Neuschreiben).
func LeseDatei(b []byte, installation bool) (Daten, error) {
	var d Daten
	if len(b) > MaxDatei {
		return d, ungueltig("Datei zu groß")
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return d, ungueltig("keine gültige erscheinungsbild.json (%v)", err)
	}
	if d.Schema == 0 {
		return d, ungueltig("Schema-Version fehlt")
	}
	for _, xp := range d.Dateien() {
		x := *xp
		if x == nil {
			continue
		}
		sum := sha256.Sum256(x.Daten)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), x.SHA256) {
			return d, ungueltig("Prüfsumme des Logos stimmt nicht")
		}
	}
	return d, d.Pruefen(installation)
}

// Datei schreibt erscheinungsbild.json.
func (d Daten) Datei() ([]byte, error) {
	d.Schema = Schema
	return json.MarshalIndent(d, "", "  ")
}

// Wirksam ist das Ergebnis aus Familie, Installation und Mandanten.
type Wirksam struct {
	Name             string `json:"name"`
	Logo             *Bild  `json:"-"`
	LogoDunkel       *Bild  `json:"-"`
	Markenfarbe      string `json:"markenfarbe"`
	Leiste           string `json:"leiste"`
	Schrift          string `json:"schrift"`
	Siegel           bool   `json:"siegel"`
	HinweisAnmeldung string `json:"hinweis_anmeldung"`
	MailName         string `json:"mail_name"`
	MailKnopffarbe   string `json:"mail_knopffarbe"`
	Werte            Werte  `json:"werte"`
	Fusszeile        string `json:"fusszeile"`
	Schriftdatei     *Bild  `json:"-"`
	SchriftdateiFett *Bild  `json:"-"`
	Favicon          *Bild  `json:"-"`
	Anmeldebild      *Bild  `json:"-"`
	// Herkunft je Feld: familie, installation oder die Mandanten-ID.
	Herkunft map[string]string `json:"herkunft"`
}

// Ebene: ein gespeicherter Stand mit seiner Herkunft.
type Ebene struct {
	Herkunft string // installation oder Mandanten-ID
	Daten    Daten
}

// Zusammenfuehren: erst die Familie, dann die Ebenen von oben nach unten
// (Installation zuerst). Felder, die die Installation sperrt, behalten ihren
// Wert.
func Zusammenfuehren(ebenen []Ebene) Wirksam {
	w := Wirksam{Leiste: "nacht", Schrift: "d-din", Siegel: true, Herkunft: map[string]string{}}
	for _, f := range Felder {
		w.Herkunft[f] = "familie"
	}
	gesperrt := map[string]bool{}
	for i, e := range ebenen {
		d := e.Daten
		set := func(feld string, leer bool, f func()) {
			if leer || (i > 0 && gesperrt[feld]) {
				return
			}
			f()
			w.Herkunft[feld] = e.Herkunft
		}
		set("name", d.Name == "", func() { w.Name = d.Name })
		set("logo", d.Logo == nil, func() { w.Logo, w.LogoDunkel = d.Logo, d.LogoDunkel })
		set("markenfarbe", d.Markenfarbe == "", func() { w.Markenfarbe = d.Markenfarbe })
		set("leiste", d.Leiste == "", func() { w.Leiste = d.Leiste })
		set("schrift", d.Schrift == "", func() { w.Schrift = d.Schrift })
		set("siegel", d.Siegel == nil, func() { w.Siegel = *d.Siegel })
		set("hinweis_anmeldung", d.HinweisAnmeldung == "", func() { w.HinweisAnmeldung = d.HinweisAnmeldung })
		set("mail_name", d.Mail.Name == "", func() { w.MailName = d.Mail.Name })
		set("mail_knopffarbe", d.Mail.Knopffarbe == "", func() { w.MailKnopffarbe = d.Mail.Knopffarbe })
		set("werte", d.Werte.leer(), func() { w.Werte.zusammen(d.Werte) })
		set("fusszeile", d.Fusszeile == "", func() { w.Fusszeile = d.Fusszeile })
		set("schriftdatei", d.Schriftdatei == nil, func() { w.Schriftdatei, w.SchriftdateiFett = d.Schriftdatei, d.SchriftdateiFett })
		set("favicon", d.Favicon == nil, func() { w.Favicon = d.Favicon })
		set("anmeldebild", d.Anmeldebild == nil, func() { w.Anmeldebild = d.Anmeldebild })
		if i == 0 && e.Herkunft == "installation" {
			for _, f := range d.Gesperrt {
				gesperrt[f] = true
			}
		}
	}
	return w
}

// VerletztSperre nennt das erste Feld, das ein Mandant trotz Sperre setzt.
func VerletztSperre(d Daten, gesperrt []string) string {
	set := map[string]bool{"name": d.Name != "", "logo": d.Logo != nil || d.LogoDunkel != nil, "markenfarbe": d.Markenfarbe != "",
		"leiste": d.Leiste != "", "schrift": d.Schrift != "", "siegel": d.Siegel != nil, "hinweis_anmeldung": d.HinweisAnmeldung != "",
		"mail_name": d.Mail.Name != "", "mail_knopffarbe": d.Mail.Knopffarbe != "", "werte": !d.Werte.leer(), "fusszeile": d.Fusszeile != "",
		"schriftdatei": d.Schriftdatei != nil, "favicon": d.Favicon != nil, "anmeldebild": d.Anmeldebild != nil}
	for _, f := range gesperrt {
		if set[f] {
			return f
		}
	}
	return ""
}

// Tokens: Ableitung aus der Markenfarbe, dazu die einzeln gesetzten Werte
// mit ihren Kontrastprüfungen.
func (w Wirksam) Tokens() (Tokens, error) {
	t, err := Ableiten(w.Markenfarbe, w.Leiste, w.MailKnopffarbe)
	if err != nil {
		return t, err
	}
	pruefeFeinwerte(&t, w.Werte)
	return t, nil
}

// CSS schreibt die Werte als eigene Stildatei: nur Variablen aus der Liste
// (werte.go), Farben als #rrggbb, Längen als Zahl mit Einheit; dazu die
// eigene Schrift. dateiURL liefert die Adresse einer Datei (Schrift).
func CSS(w Wirksam, t Tokens, dateiURL func(art, sha string) string) string {
	var b strings.Builder
	b.WriteString("/* Erscheinungsbild, vom Server berechnet (Ableitung " + fmt.Sprint(Ableitung) + ") */\n")
	eigene := w.Schrift == "eigene" && w.Schriftdatei != nil && dateiURL != nil
	if eigene {
		for _, f := range []struct {
			b       *Bild
			art     string
			gewicht string
		}{{w.Schriftdatei, "schriftdatei", "400"}, {w.SchriftdateiFett, "schriftdatei_fett", "700"}} {
			if f.b == nil {
				continue
			}
			b.WriteString("@font-face {\n  font-family: \"Hausschrift\";\n  src: url(\"" + dateiURL(f.art, f.b.SHA256) + "\") format(\"woff2\");\n")
			b.WriteString("  font-weight: " + f.gewicht + ";\n  font-style: normal;\n  font-display: swap;\n}\n")
		}
	}
	write := func(sel string, m map[string]string, fam map[string]string, alle bool) {
		b.WriteString(sel + " {\n")
		for _, k := range sortiert(m) {
			v := m[k]
			if fam[k] == v && k != "marke-linie" {
				continue
			}
			b.WriteString("  --" + k + ": " + v + ";\n")
		}
		if alle {
			for _, k := range sortiert(w.Werte.Alle) {
				b.WriteString("  --" + k + ": " + w.Werte.Alle[k] + ";\n")
			}
			switch {
			case eigene:
				b.WriteString("  --schrift: \"Hausschrift\", system-ui, -apple-system, \"Segoe UI\", sans-serif;\n")
				b.WriteString("  --schrift-anzeige: \"Hausschrift\", system-ui, -apple-system, \"Segoe UI\", sans-serif;\n")
			case w.Schrift == "system":
				b.WriteString("  --schrift: system-ui, -apple-system, \"Segoe UI\", Roboto, \"Noto Sans\", sans-serif;\n")
				b.WriteString("  --schrift-anzeige: system-ui, -apple-system, \"Segoe UI\", Roboto, \"Noto Sans\", sans-serif;\n")
			}
		}
		b.WriteString("}\n")
	}
	write(":root", t.Hell, familieFarben["hell"], true)
	write(":root[data-thema=\"dunkel\"]", t.Dunkel, familieFarben["dunkel"], false)
	return b.String()
}
