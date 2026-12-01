// SPDX-License-Identifier: AGPL-3.0-only

// Package marke ist das anpassbare Erscheinungsbild: Datenmodell, Prüfung,
// Ableitung der Farbwerte (Tokens) aus einer Markenfarbe mit gemessenem
// Kontrast, Erkennung von Konflikten mit den Zustandsfarben und die Prüfung
// hochgeladener Logos. Freies CSS gibt es nicht: der Server rechnet aus
// wenigen Eingaben die Werte und schreibt sie selbst.
package marke

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// RGB in 0..1, sRGB.
type RGB struct{ R, G, B float64 }

// ParseHex liest #rrggbb.
func ParseHex(s string) (RGB, error) {
	s = strings.TrimSpace(s)
	if len(s) != 7 || s[0] != '#' {
		return RGB{}, fmt.Errorf("Farbe bitte als #rrggbb")
	}
	v, err := strconv.ParseUint(s[1:], 16, 32)
	if err != nil {
		return RGB{}, fmt.Errorf("Farbe bitte als #rrggbb")
	}
	return RGB{float64(v>>16&0xff) / 255, float64(v>>8&0xff) / 255, float64(v&0xff) / 255}, nil
}

func mustHex(s string) RGB {
	c, err := ParseHex(s)
	if err != nil {
		panic(err)
	}
	return c
}

func clamp01(x float64) float64 { return math.Max(0, math.Min(1, x)) }

// Hex schreibt #rrggbb.
func (c RGB) Hex() string {
	b := func(x float64) int { return int(math.Round(clamp01(x) * 255)) }
	return fmt.Sprintf("#%02x%02x%02x", b(c.R), b(c.G), b(c.B))
}

func lin(x float64) float64 {
	if x <= 0.04045 {
		return x / 12.92
	}
	return math.Pow((x+0.055)/1.055, 2.4)
}

func unlin(x float64) float64 {
	if x <= 0.0031308 {
		return 12.92 * x
	}
	return 1.055*math.Pow(x, 1/2.4) - 0.055
}

// Luminance nach WCAG 2.
func (c RGB) Luminance() float64 {
	q := func(x float64) float64 { return lin(math.Round(clamp01(x)*255) / 255) }
	return 0.2126*q(c.R) + 0.7152*q(c.G) + 0.0722*q(c.B)
}

// Contrast nach WCAG 2 (1 bis 21), auf den gerundeten 8-Bit-Werten.
func Contrast(a, b RGB) float64 {
	la, lb := a.Luminance(), b.Luminance()
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

// OKLab (Björn Ottosson), wahrnehmungsnaher Farbraum für Abstände und
// Helligkeit.
type Lab struct{ L, A, B float64 }

func (c RGB) Lab() Lab {
	r, g, b := lin(c.R), lin(c.G), lin(c.B)
	l := math.Cbrt(0.4122214708*r + 0.5363325363*g + 0.0514459929*b)
	m := math.Cbrt(0.2119034982*r + 0.6806995451*g + 0.1073969566*b)
	s := math.Cbrt(0.0883024619*r + 0.2817188376*g + 0.6299787005*b)
	return Lab{
		0.2104542553*l + 0.7936177850*m - 0.0040720468*s,
		1.9779984951*l - 2.4285922050*m + 0.4505937099*s,
		0.0259040371*l + 0.7827717662*m - 0.8086757660*s,
	}
}

func (p Lab) rgb() (RGB, bool) {
	l := p.L + 0.3963377774*p.A + 0.2158037573*p.B
	m := p.L - 0.1055613458*p.A - 0.0638541728*p.B
	s := p.L - 0.0894841775*p.A - 1.2914855480*p.B
	l, m, s = l*l*l, m*m*m, s*s*s
	r := 4.0767416621*l - 3.3077115913*m + 0.2309699292*s
	g := -1.2684380046*l + 2.6097574011*m - 0.3413193965*s
	b := -0.0041960863*l - 0.7034186147*m + 1.7076147010*s
	in := r >= -1e-4 && r <= 1+1e-4 && g >= -1e-4 && g <= 1+1e-4 && b >= -1e-4 && b <= 1+1e-4
	return RGB{unlin(clamp01(r)), unlin(clamp01(g)), unlin(clamp01(b))}, in
}

// Distance: euklidischer Abstand in OKLab (0 gleich, ~1 Schwarz–Weiß).
func Distance(a, b RGB) float64 {
	x, y := a.Lab(), b.Lab()
	return math.Sqrt((x.L-y.L)*(x.L-y.L) + (x.A-y.A)*(x.A-y.A) + (x.B-y.B)*(x.B-y.B))
}

// lch: Helligkeit, Buntheit, Farbton in OKLCH.
type lch struct{ L, C, H float64 }

func (c RGB) lch() lch {
	p := c.Lab()
	return lch{p.L, math.Hypot(p.A, p.B), math.Atan2(p.B, p.A)}
}

// toRGB bringt eine OKLCH-Farbe in den sRGB-Raum, indem die Buntheit
// verringert wird, bis sie hineinpasst (Farbton und Helligkeit bleiben).
func (p lch) toRGB() RGB {
	c := p.C
	for i := 0; i < 60; i++ {
		x, ok := Lab{p.L, c * math.Cos(p.H), c * math.Sin(p.H)}.rgb()
		if ok || c < 1e-4 {
			return x
		}
		c *= 0.93
	}
	x, _ := Lab{p.L, 0, 0}.rgb()
	return x
}

// withLightness: gleicher Farbton, andere Helligkeit, Buntheit höchstens maxC.
func withLightness(c RGB, l, maxC float64) RGB {
	p := c.lch()
	p.L = l
	if maxC >= 0 && p.C > maxC {
		p.C = maxC
	}
	return p.toRGB()
}

// towards verändert die Helligkeit schrittweise (dir -1 dunkler, +1 heller),
// bis ok erfüllt ist. Gibt false zurück, wenn es nicht erreichbar ist.
func towards(c RGB, dir float64, ok func(RGB) bool) (RGB, bool) {
	p := c.lch()
	for i := 0; i <= 100; i++ {
		x := p.toRGB()
		if ok(x) {
			return x, true
		}
		p.L += dir * 0.01
		if p.L < 0 || p.L > 1 {
			break
		}
	}
	return c, false
}
