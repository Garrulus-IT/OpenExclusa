// SPDX-License-Identifier: AGPL-3.0-only

package marke

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Feinschliff: Jeder Wert der Oberfläche lässt sich einzeln setzen – alle
// Farben je Darstellung (auch die Zustandsfarben), Schriftgrößen, Abstände
// und Rundungen. Kein freies CSS: Nur Namen aus dieser Liste, Farben nur als
// #rrggbb, Längen nur als Zahl mit rem oder px in Grenzen. Der Server misst
// danach alle Kontraste und lehnt ab, was sie verfehlt.

// Art eines Werts.
const (
	ArtFarbe  = "farbe"
	ArtLaenge = "laenge"
)

// WertDef beschreibt einen einstellbaren Wert.
type WertDef struct {
	Name    string  `json:"name"`
	Art     string  `json:"art"`
	Gruppe  string  `json:"gruppe"`
	Einheit string  `json:"einheit,omitempty"` // rem oder px
	Min     float64 `json:"min,omitempty"`
	Max     float64 `json:"max,omitempty"`
}

// Farben je Darstellung, in der Reihenfolge der Oberfläche.
var farbGruppen = []struct {
	gruppe string
	namen  []string
}{
	{"marke", []string{"marke", "marke-tief", "marke-hauch", "auf-marke"}},
	{"leiste", []string{"nacht", "nacht-tinte", "nacht-leise", "zeichen-koerper"}},
	{"flaechen", []string{"grund", "flaeche", "zart", "tinte", "leise", "linie", "linie-zart", "feldrand"}},
	{"zustaende", []string{"ok", "ok-hauch", "text-ok", "warn", "warn-hauch", "text-warn", "auf-warn", "krit", "krit-hauch", "text-krit",
		"auf-krit", "wartung", "wartung-hauch", "text-wartung", "auf-wartung", "unbek", "unbek-hauch"}},
	{"diagramme", []string{"reihe-1", "reihe-2", "reihe-3", "reihe-4"}},
}

// Längen für beide Darstellungen.
var laengen = []WertDef{
	{Name: "s-1", Art: ArtLaenge, Gruppe: "schriftgroessen", Einheit: "rem", Min: 0.625, Max: 1.25},
	{Name: "s0", Art: ArtLaenge, Gruppe: "schriftgroessen", Einheit: "rem", Min: 0.75, Max: 1.5},
	{Name: "s1", Art: ArtLaenge, Gruppe: "schriftgroessen", Einheit: "rem", Min: 0.875, Max: 2.5},
	{Name: "s2", Art: ArtLaenge, Gruppe: "schriftgroessen", Einheit: "rem", Min: 1, Max: 3},
	{Name: "s3", Art: ArtLaenge, Gruppe: "schriftgroessen", Einheit: "rem", Min: 1, Max: 4},
	{Name: "s4", Art: ArtLaenge, Gruppe: "schriftgroessen", Einheit: "rem", Min: 1, Max: 5},
	{Name: "a1", Art: ArtLaenge, Gruppe: "abstaende", Einheit: "rem", Min: 0, Max: 1},
	{Name: "a2", Art: ArtLaenge, Gruppe: "abstaende", Einheit: "rem", Min: 0, Max: 1.5},
	{Name: "a3", Art: ArtLaenge, Gruppe: "abstaende", Einheit: "rem", Min: 0, Max: 2},
	{Name: "a4", Art: ArtLaenge, Gruppe: "abstaende", Einheit: "rem", Min: 0, Max: 3},
	{Name: "a5", Art: ArtLaenge, Gruppe: "abstaende", Einheit: "rem", Min: 0, Max: 4},
	{Name: "a6", Art: ArtLaenge, Gruppe: "abstaende", Einheit: "rem", Min: 0, Max: 5},
	{Name: "a7", Art: ArtLaenge, Gruppe: "abstaende", Einheit: "rem", Min: 0, Max: 6},
	{Name: "r", Art: ArtLaenge, Gruppe: "rundungen", Einheit: "px", Min: 0, Max: 16},
	{Name: "r-gross", Art: ArtLaenge, Gruppe: "rundungen", Einheit: "px", Min: 0, Max: 32},
}

// Familie: alle Farbwerte der Familie je Darstellung (web/src/tokens.css).
var familieFarben = map[string]map[string]string{
	"hell": {
		"marke": "#0b6a8a", "marke-tief": "#0a4f68", "marke-hauch": "#dcedf3", "auf-marke": "#ffffff",
		"nacht": "#102238", "nacht-tinte": "#e4edf6", "nacht-leise": "#8ea3ba", "zeichen-koerper": "#102238",
		"grund": "#eef2f6", "flaeche": "#ffffff", "zart": "#f5f8fa", "tinte": "#14202e", "leise": "#526172", "linie": "#c9d3de",
		"linie-zart": "#e1e7ee", "feldrand": "#768494",
		"ok": "#2c7a57", "ok-hauch": "#e1f1e9", "text-ok": "#1f6446", "warn": "#b07c12", "warn-hauch": "#f8efd9", "text-warn": "#7d5600",
		"auf-warn": "#0a121c", "krit": "#b3362f", "krit-hauch": "#f7e2e0", "text-krit": "#9c2a24", "auf-krit": "#ffffff",
		"wartung": "#6b4f8f", "wartung-hauch": "#ece6f4", "text-wartung": "#5b3f7f", "auf-wartung": "#ffffff",
		"unbek": "#7b8590", "unbek-hauch": "#eceef1",
		"reihe-1": "#2a78d6", "reihe-2": "#d6457f", "reihe-3": "#0a97b0", "reihe-4": "#5a63d8",
	},
	"dunkel": {
		"marke": "#45c3e6", "marke-tief": "#86d9f0", "marke-hauch": "#123447", "auf-marke": "#04161e",
		"nacht": "#060c14", "nacht-tinte": "#dfe8f2", "nacht-leise": "#7d92a9", "zeichen-koerper": "#1d3a5c",
		"grund": "#0a121c", "flaeche": "#111c29", "zart": "#172435", "tinte": "#dfe8f2", "leise": "#94a6ba", "linie": "#2a3a4d",
		"linie-zart": "#1d2b3b", "feldrand": "#64788d",
		"ok": "#5cb88b", "ok-hauch": "#173126", "text-ok": "#7fd0a6", "warn": "#dba843", "warn-hauch": "#33291a", "text-warn": "#e6b85c",
		"auf-warn": "#1a1406", "krit": "#e8685d", "krit-hauch": "#3a201e", "text-krit": "#f08a80", "auf-krit": "#1a0b0a",
		"wartung": "#b49ad8", "wartung-hauch": "#2c2440", "text-wartung": "#cbb7ea", "auf-wartung": "#1a1226",
		"unbek": "#8a95a1", "unbek-hauch": "#252b32",
		"reihe-1": "#3987e5", "reihe-2": "#d9488a", "reihe-3": "#0e98ae", "reihe-4": "#8188f2",
	},
}

var familieLaengen = map[string]string{"s-1": "0.8125rem", "s0": "1rem", "s1": "1.25rem", "s2": "1.5625rem", "s3": "1.9375rem",
	"s4": "2.4375rem", "a1": "0.25rem", "a2": "0.5rem", "a3": "0.75rem", "a4": "1rem", "a5": "1.5rem", "a6": "2rem", "a7": "3rem",
	"r": "3px", "r-gross": "6px"}

// WertDefs: alle einstellbaren Werte (für die Oberfläche).
func WertDefs() []WertDef {
	var out []WertDef
	for _, g := range farbGruppen {
		for _, n := range g.namen {
			out = append(out, WertDef{Name: n, Art: ArtFarbe, Gruppe: g.gruppe})
		}
	}
	return append(out, laengen...)
}

// FamilieWerte: die Werte der Familie (für Vorbelegung und Vergleich).
func FamilieWerte() map[string]map[string]string {
	return map[string]map[string]string{"hell": familieFarben["hell"], "dunkel": familieFarben["dunkel"], "alle": familieLaengen}
}

// Werte: einzeln gesetzte Werte. Leer heißt erben.
type Werte struct {
	Hell   map[string]string `json:"hell,omitempty"`
	Dunkel map[string]string `json:"dunkel,omitempty"`
	Alle   map[string]string `json:"alle,omitempty"` // Längen, für beide Darstellungen
}

func (w Werte) leer() bool { return len(w.Hell) == 0 && len(w.Dunkel) == 0 && len(w.Alle) == 0 }

var laengeMuster = regexp.MustCompile(`^([0-9]{1,2}(\.[0-9]{1,4})?)(rem|px)$`)

func pruefeWerte(w *Werte) error {
	for _, th := range []struct {
		name string
		m    map[string]string
	}{{"hell", w.Hell}, {"dunkel", w.Dunkel}} {
		for k, v := range th.m {
			if _, ok := familieFarben["hell"][k]; !ok {
				return ungueltig("unbekannter Farbwert %q", k)
			}
			v = strings.ToLower(strings.TrimSpace(v))
			if _, err := ParseHex(v); err != nil {
				return ungueltig("%s (%s) bitte als #rrggbb", k, th.name)
			}
			th.m[k] = v
		}
	}
	for k, v := range w.Alle {
		var def *WertDef
		for i := range laengen {
			if laengen[i].Name == k {
				def = &laengen[i]
			}
		}
		if def == nil {
			return ungueltig("unbekannter Wert %q", k)
		}
		v = strings.TrimSpace(v)
		m := laengeMuster.FindStringSubmatch(v)
		if m == nil || m[3] != def.Einheit {
			return ungueltig("%s bitte als Zahl mit %s", k, def.Einheit)
		}
		x, _ := strconv.ParseFloat(m[1], 64)
		if x < def.Min || x > def.Max {
			return ungueltig("%s zwischen %g und %g %s", k, def.Min, def.Max, def.Einheit)
		}
		w.Alle[k] = v
	}
	if len(w.Hell) == 0 {
		w.Hell = nil
	}
	if len(w.Dunkel) == 0 {
		w.Dunkel = nil
	}
	if len(w.Alle) == 0 {
		w.Alle = nil
	}
	return nil
}

// zusammen: unten gesetzte Werte überschreiben die von oben, einzeln.
func (w *Werte) zusammen(x Werte) {
	merge := func(dst *map[string]string, src map[string]string) {
		if len(src) == 0 {
			return
		}
		if *dst == nil {
			*dst = map[string]string{}
		}
		for k, v := range src {
			(*dst)[k] = v
		}
	}
	merge(&w.Hell, x.Hell)
	merge(&w.Dunkel, x.Dunkel)
	merge(&w.Alle, x.Alle)
}

// Kontrastpaare über alle Farbwerte: Text 4,5:1, Leiste 7:1, Bedienelemente
// und Zustandszeichen 3:1 (WCAG 1.4.3 und 1.4.11).
var paare = []struct {
	vorn, hinten string
	ziel         float64
}{
	{"tinte", "flaeche", 4.5}, {"tinte", "grund", 4.5}, {"tinte", "zart", 4.5},
	{"leise", "flaeche", 4.5}, {"leise", "grund", 4.5},
	{"feldrand", "flaeche", 3}, {"feldrand", "grund", 3},
	{"marke", "flaeche", 4.5}, {"marke", "grund", 4.5}, {"marke", "zart", 4.5}, {"auf-marke", "marke", 4.5},
	{"tinte", "marke-hauch", 4.5}, {"marke-tief", "marke-hauch", 4.5},
	{"nacht-tinte", "nacht", 7}, {"nacht-leise", "nacht", 4.5},
	{"text-ok", "ok-hauch", 4.5}, {"text-ok", "flaeche", 4.5}, {"ok", "flaeche", 3},
	{"text-warn", "warn-hauch", 4.5}, {"text-warn", "flaeche", 4.5}, {"auf-warn", "warn", 4.5}, {"warn", "flaeche", 3},
	{"text-krit", "krit-hauch", 4.5}, {"text-krit", "flaeche", 4.5}, {"auf-krit", "krit", 4.5}, {"krit", "flaeche", 3},
	{"text-wartung", "wartung-hauch", 4.5}, {"text-wartung", "flaeche", 4.5}, {"auf-wartung", "wartung", 4.5},
	{"wartung", "flaeche", 3},
}

// Zustände, die voneinander unterscheidbar bleiben müssen.
var zustandsPaare = [][2]string{{"ok", "warn"}, {"ok", "krit"}, {"warn", "krit"}, {"ok", "wartung"}, {"krit", "wartung"}}

// pruefeFeinwerte misst alle Paare mit den wirksamen Farben (Familie,
// Ableitung aus der Markenfarbe, einzeln gesetzte Werte). Verfehlt wird nur,
// was gesetzt oder abgeleitet ist; die Familie selbst gilt als geprüft.
func pruefeFeinwerte(t *Tokens, w Werte) {
	for _, th := range []struct {
		name string
		abg  map[string]string
		ein  map[string]string
	}{{"hell", t.Hell, w.Hell}, {"dunkel", t.Dunkel, w.Dunkel}} {
		eff := map[string]string{}
		for k, v := range familieFarben[th.name] {
			eff[k] = v
		}
		for k, v := range th.abg {
			if _, ok := eff[k]; ok {
				eff[k] = v
			}
		}
		for k, v := range th.ein {
			eff[k] = v
		}
		geaendert := func(k string) bool { return eff[k] != familieFarben[th.name][k] }
		for _, p := range paare {
			if !geaendert(p.vorn) && !geaendert(p.hinten) {
				continue
			}
			// Die Ableitung aus der Markenfarbe misst ihre Paare schon.
			if len(th.ein) == 0 {
				continue
			}
			v := Contrast(mustHex(eff[p.vorn]), mustHex(eff[p.hinten]))
			t.Pruefungen = append(t.Pruefungen, Pruefung{th.name, p.vorn + "/" + p.hinten, round2(v), p.ziel, v >= p.ziel-1e-9})
		}
		for _, z := range zustandsPaare {
			if !geaendert(z[0]) && !geaendert(z[1]) {
				continue
			}
			d := Distance(mustHex(eff[z[0]]), mustHex(eff[z[1]]))
			t.Pruefungen = append(t.Pruefungen, Pruefung{th.name, "abstand " + z[0] + "/" + z[1], round2(d), KonfliktAbstand, d >= KonfliktAbstand})
		}
		// Gesetzte Werte gehen in die Ausgabe.
		for k, v := range th.ein {
			th.abg[k] = v
		}
	}
}

// Datei für Schriften, Favicon, Bild der Anmeldeseite.
const (
	MaxSchrift     = 512 << 10
	MaxAnmeldebild = 512 << 10
)

// PruefeSchrift: nur WOFF2 (der Browser prüft die Datei vor dem Laden
// nochmals mit seinem eigenen Prüfer).
func PruefeSchrift(data []byte) (*Bild, error) {
	if len(data) < 48 || len(data) > MaxSchrift || string(data[:4]) != "wOF2" {
		return nil, ungueltig("Schrift bitte als WOFF2, höchstens 512 kB")
	}
	sum := sha256.Sum256(data)
	return &Bild{Typ: "font/woff2", Daten: append([]byte(nil), data...), SHA256: hex.EncodeToString(sum[:])}, nil
}

// sortiert: Schlüssel einer Karte in fester Reihenfolge (für CSS).
func sortiert(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Zusammensetzen: Daten aus der Datenbank (ohne Datei-Bytes) plus Logos und die
// übrigen Dateien (Schriften, Favicon, Bild der Anmeldeseite).
func Zusammensetzen(raw []byte, logo, dark, dateien []byte) (Daten, error) {
	var d Daten
	if err := json.Unmarshal(raw, &d); err != nil {
		return d, err
	}
	extra := map[string][]byte{}
	if len(dateien) > 0 {
		if err := json.Unmarshal(dateien, &extra); err != nil {
			return d, err
		}
	}
	extra["logo"], extra["logo_dunkel"] = logo, dark
	for name, bp := range d.Dateien() {
		b := *bp
		if b == nil || extra[name] == nil {
			*bp = nil
			continue
		}
		*bp = &Bild{Typ: b.Typ, Daten: extra[name], SHA256: b.SHA256}
	}
	return d, nil
}

// Trennen trennt die Datei-Bytes ab.
func (d Daten) Trennen() (raw, logo, dark, dateien []byte, err error) {
	extra := map[string][]byte{}
	for name, bp := range d.Dateien() {
		b := *bp
		if b == nil {
			continue
		}
		switch name {
		case "logo":
			logo = b.Daten
		case "logo_dunkel":
			dark = b.Daten
		default:
			extra[name] = b.Daten
		}
		*bp = &Bild{Typ: b.Typ, SHA256: b.SHA256}
	}
	if raw, err = json.Marshal(d); err != nil {
		return
	}
	dateien, err = json.Marshal(extra)
	return
}
