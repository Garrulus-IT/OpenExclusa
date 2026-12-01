// SPDX-License-Identifier: AGPL-3.0-only

package marke

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// Ableitung ist die Fassung der Rechenregeln. Gespeichert wird sie mit jeder
// Version, damit eine spätere Änderung der Regeln erkennbar bleibt.
const Ableitung = 1

// Feste Werte der Familie (web/src/tokens.css). Zustandsfarben, Flächen und
// Text ändert das Erscheinungsbild nie.
type thema struct {
	grund, flaeche, zart, tinte  RGB
	nachtTinte, nachtLeise       RGB
	zustand                      map[string]RGB
	familie                      map[string]string
	neutral, neutralAuf, neutHau RGB
}

var hell = thema{
	grund: mustHex("#eef2f6"), flaeche: mustHex("#ffffff"), zart: mustHex("#f5f8fa"), tinte: mustHex("#14202e"),
	nachtTinte: mustHex("#e4edf6"), nachtLeise: mustHex("#8ea3ba"),
	zustand: map[string]RGB{"ok": mustHex("#2c7a57"), "warn": mustHex("#b07c12"), "krit": mustHex("#b3362f"), "wartung": mustHex("#6b4f8f")},
	familie: map[string]string{"marke": "#0b6a8a", "marke-tief": "#0a4f68", "marke-hauch": "#dcedf3", "auf-marke": "#ffffff",
		"nacht": "#102238", "nacht-tinte": "#e4edf6", "nacht-leise": "#8ea3ba"},
	neutral: mustHex("#3a4a5c"), neutralAuf: mustHex("#ffffff"), neutHau: mustHex("#e6ebf0"),
}

var dunkel = thema{
	grund: mustHex("#0a121c"), flaeche: mustHex("#111c29"), zart: mustHex("#172435"), tinte: mustHex("#dfe8f2"),
	nachtTinte: mustHex("#dfe8f2"), nachtLeise: mustHex("#7d92a9"),
	zustand: map[string]RGB{"ok": mustHex("#5cb88b"), "warn": mustHex("#dba843"), "krit": mustHex("#e8685d"), "wartung": mustHex("#b49ad8")},
	familie: map[string]string{"marke": "#45c3e6", "marke-tief": "#86d9f0", "marke-hauch": "#123447", "auf-marke": "#04161e",
		"nacht": "#060c14", "nacht-tinte": "#dfe8f2", "nacht-leise": "#7d92a9"},
	neutral: mustHex("#c3cfdc"), neutralAuf: mustHex("#0a121c"), neutHau: mustHex("#1f2b3a"),
}

// KonfliktAbstand: Unter diesem Abstand in OKLab (Helligkeit und Farbe
// zusammen, nicht nur der Farbton) gilt die Markenfarbe als zu nah an einer
// Zustandsfarbe. Maßstab ist die Familie selbst: ihr Petrol liegt 0,109 vom
// OK-Grün entfernt und gilt als unterscheidbar. Grün, Rot, Gelb, gedämpftes
// Violett und ein für den Kontrast abgedunkeltes Orange (wird ziegelrot)
// fallen darunter (tokens_test.go).
const KonfliktAbstand = 0.10

// Pruefung ist eine gemessene Kombination.
type Pruefung struct {
	Thema    string  `json:"thema"`
	Paar     string  `json:"paar"`
	Wert     float64 `json:"wert"`
	Ziel     float64 `json:"ziel"`
	Erfuellt bool    `json:"erfuellt"`
}

// Konflikt: die Markenfarbe liegt nah an einem Zustand.
type Konflikt struct {
	Thema   string  `json:"thema"`
	Zustand string  `json:"zustand"`
	Abstand float64 `json:"abstand"`
}

// Tokens: das Ergebnis der Ableitung für beide Darstellungen.
type Tokens struct {
	Hell       map[string]string `json:"hell"`
	Dunkel     map[string]string `json:"dunkel"`
	Pruefungen []Pruefung        `json:"pruefungen"`
	Konflikte  []Konflikt        `json:"konflikte"`
	// Angepasst: die Markenfarbe musste für den Kontrast heller oder
	// dunkler werden (je Darstellung).
	Angepasst map[string]bool `json:"angepasst"`
}

// OK: alle Kontraste erfüllt.
func (t Tokens) OK() bool {
	for _, p := range t.Pruefungen {
		if !p.Erfuellt {
			return false
		}
	}
	return true
}

// Fehlend nennt die verfehlten Paare.
func (t Tokens) Fehlend() string {
	var out []string
	for _, p := range t.Pruefungen {
		if !p.Erfuellt {
			out = append(out, fmt.Sprintf("%s %s %.2f:1 < %.1f:1", p.Thema, p.Paar, p.Wert, p.Ziel))
		}
	}
	return strings.Join(out, ", ")
}

func round2(x float64) float64 { return math.Round(x*100) / 100 }

// Ableiten rechnet aus Markenfarbe (leer = Familie) und Leiste („nacht“ oder
// „marke“) die Werte beider Darstellungen, misst die Kontraste und erkennt
// Konflikte. knopf ist die Knopffarbe der Mails (leer = Marke hell).
func Ableiten(markenfarbe, leiste, knopf string) (Tokens, error) {
	out := Tokens{Hell: map[string]string{}, Dunkel: map[string]string{}, Angepasst: map[string]bool{}}
	var basis *RGB
	if markenfarbe != "" {
		c, err := ParseHex(markenfarbe)
		if err != nil {
			return out, err
		}
		basis = &c
	}
	for _, th := range []struct {
		name string
		t    thema
		dir  float64
		m    map[string]string
	}{{"hell", hell, -1, out.Hell}, {"dunkel", dunkel, +1, out.Dunkel}} {
		for k, v := range th.t.familie {
			th.m[k] = v
		}
		marke := mustHex(th.t.familie["marke"])
		if basis != nil {
			// Marke: so lange heller bzw. dunkler, bis sie auf jeder Fläche 4,5:1 hat.
			surf := th.t.grund
			if th.name == "dunkel" {
				surf = th.t.zart
			}
			m, ok := towards(*basis, th.dir, func(x RGB) bool { return Contrast(x, surf) >= 4.5 })
			if !ok {
				return out, fmt.Errorf("aus dieser Farbe lässt sich keine lesbare Markenfarbe ableiten")
			}
			out.Angepasst[th.name] = m.Hex() != basis.Hex()
			marke = m
			p := marke.lch()
			var tief RGB
			if th.name == "hell" {
				tief = withLightness(marke, math.Max(p.L-0.1, 0.2), -1)
			} else {
				tief = withLightness(marke, math.Min(p.L+0.1, 0.95), -1)
			}
			hauchL, hauchC := 0.95, 0.035
			if th.name == "dunkel" {
				hauchL, hauchC = 0.3, 0.05
			}
			hauch := withLightness(marke, hauchL, hauchC)
			auf := mustHex("#ffffff")
			if th.name == "dunkel" || Contrast(auf, marke) < 4.5 {
				auf, _ = towards(withLightness(marke, 0.2, 0.04), -1, func(x RGB) bool { return Contrast(x, marke) >= 4.5 })
			}
			th.m["marke"], th.m["marke-tief"], th.m["marke-hauch"], th.m["auf-marke"] = marke.Hex(), tief.Hex(), hauch.Hex(), auf.Hex()
			if leiste == "marke" {
				l := 0.27
				if th.name == "dunkel" {
					l = 0.17
				}
				n, _ := towards(withLightness(*basis, l, 0.09), -1, func(x RGB) bool {
					return Contrast(th.t.nachtTinte, x) >= 7 && Contrast(th.t.nachtLeise, x) >= 4.5
				})
				th.m["nacht"] = n.Hex()
			}
		}
		// Konflikte mit Zustandsfarben, gemessen an der abgeleiteten Marke.
		if basis != nil {
			names := make([]string, 0, len(th.t.zustand))
			for z := range th.t.zustand {
				names = append(names, z)
			}
			sort.Strings(names)
			for _, z := range names {
				if d := Distance(marke, th.t.zustand[z]); d < KonfliktAbstand {
					out.Konflikte = append(out.Konflikte, Konflikt{th.name, z, round2(d)})
				}
			}
		}
	}
	// Bei Konflikt: Knöpfe und Akzente neutral, die Marke bleibt für Logo,
	// Kopflinie und Markierung (marke-linie).
	if len(out.Konflikte) > 0 {
		for _, th := range []struct {
			t thema
			m map[string]string
		}{{hell, out.Hell}, {dunkel, out.Dunkel}} {
			th.m["marke-linie"] = th.m["marke"]
			th.m["marke"], th.m["marke-tief"], th.m["marke-hauch"], th.m["auf-marke"] =
				th.t.neutral.Hex(), th.t.neutral.Hex(), th.t.neutHau.Hex(), th.t.neutralAuf.Hex()
		}
	}
	// Kontraste messen (auch für die Familie, als Nachweis).
	add := func(th, paar string, a, b RGB, ziel float64) {
		v := Contrast(a, b)
		out.Pruefungen = append(out.Pruefungen, Pruefung{th, paar, round2(v), ziel, v >= ziel-1e-9})
	}
	for _, th := range []struct {
		name string
		t    thema
		m    map[string]string
	}{{"hell", hell, out.Hell}, {"dunkel", dunkel, out.Dunkel}} {
		m := func(k string) RGB { return mustHex(th.m[k]) }
		add(th.name, "marke/flaeche", m("marke"), th.t.flaeche, 4.5)
		add(th.name, "marke/grund", m("marke"), th.t.grund, 4.5)
		add(th.name, "marke/zart", m("marke"), th.t.zart, 4.5)
		add(th.name, "auf-marke/marke", m("auf-marke"), m("marke"), 4.5)
		add(th.name, "tinte/marke-hauch", th.t.tinte, m("marke-hauch"), 4.5)
		add(th.name, "marke-tief/marke-hauch", m("marke-tief"), m("marke-hauch"), 4.5)
		add(th.name, "nacht-tinte/nacht", th.t.nachtTinte, m("nacht"), 7)
		add(th.name, "nacht-leise/nacht", th.t.nachtLeise, m("nacht"), 4.5)
		if l, ok := th.m["marke-linie"]; ok {
			add(th.name, "marke-linie/flaeche", mustHex(l), th.t.flaeche, 3)
		}
	}
	if knopf != "" {
		k, err := ParseHex(knopf)
		if err != nil {
			return out, err
		}
		add("mail", "weiss/knopf", mustHex("#ffffff"), k, 4.5)
	}
	return out, nil
}
