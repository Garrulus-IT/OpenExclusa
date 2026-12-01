// SPDX-License-Identifier: AGPL-3.0-only

// Package i18n hält die Texte der Oberfläche in Deutsch und Englisch.
// Kein Text steht fest im Code: Server-Seiten und die Oberfläche im Browser
// lesen dieselben Sprachdateien (de.json, en.json).
//
// Fachbegriffe stehen als Platzhalter im Text: {mandant} (Einzahl) und
// {mandanten} (Mehrzahl). Betreiber und Admins können sie umbenennen
// (Tabelle labels). Damit ein ersetzter Begriff im Deutschen nicht falsch
// gebeugt wird, stehen Platzhalter nur in Grundform: als Beschriftung, vor
// einem Doppelpunkt oder vor einem Verb (TestGrundform).
package i18n

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/garrulus-it/erscheinungsbild"
)

//go:embed de.json
var deJSON []byte

//go:embed en.json
var enJSON []byte

// Languages: unterstützte Sprachen, die erste ist die Vorgabe.
var Languages = []string{"de", "en"}

var catalogs = map[string]map[string]string{}

func init() {
	for lang, raw := range map[string][]byte{"de": deJSON, "en": enJSON} {
		m := map[string]string{}
		if err := json.Unmarshal(raw, &m); err != nil {
			panic(fmt.Sprintf("Sprachdatei %s: %v", lang, err))
		}
		// Texte der Seite Erscheinungsbild (marke.*) kommen aus dem Modul.
		for k, v := range erscheinungsbild.Oberflaechentexte("OpenExclusa")[lang] {
			if _, doppelt := m[k]; doppelt {
				panic(fmt.Sprintf("Sprachdatei %s: %s kommt aus dem Modul erscheinungsbild", lang, k))
			}
			m[k] = v
		}
		catalogs[lang] = m
	}
}

// Lang liefert eine unterstützte Sprache (Vorgabe: de).
func Lang(l string) string {
	if _, ok := catalogs[l]; ok {
		return l
	}
	return "de"
}

// FromAcceptLanguage wählt die Sprache aus dem Header des Browsers.
func FromAcceptLanguage(h string) string {
	for _, part := range strings.Split(h, ",") {
		tag := strings.ToLower(strings.TrimSpace(strings.SplitN(part, ";", 2)[0]))
		tag = strings.SplitN(tag, "-", 2)[0]
		if _, ok := catalogs[tag]; ok {
			return tag
		}
	}
	return "de"
}

// Catalog liefert alle Texte einer Sprache (Kopie).
func Catalog(lang string) map[string]string {
	src := catalogs[Lang(lang)]
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

// TermKeys: Fachbegriffe, die umbenannt werden können, mit ihren
// Platzhaltern (Einzahl, Mehrzahl).
var TermKeys = []struct{ Key, One, Many string }{
	{"begriff.mandant", "mandant", "mandanten"},
	{"begriff.admin", "admin", "admins"},
	{"begriff.verwalter", "verwalter", "verwaltende"},
	{"begriff.leser", "leser", "lesende"},
}

// TextKeys: einzelne änderbare Texte.
var TextKeys = []string{"text.produkt_name", "text.fusszeile"}

// Label ist eine Benennung (Begriff mit Mehrzahl oder Text).
type Label struct {
	One  string `json:"one"`
	Many string `json:"many,omitempty"`
}

// Labels: Schlüssel → Benennung, z. B. "begriff.mandant" → {Standort, Standorte}.
type Labels map[string]Label

// Defaults liefert die Standardbenennungen einer Sprache.
func Defaults(lang string) Labels {
	c := catalogs[Lang(lang)]
	out := Labels{}
	for _, t := range TermKeys {
		out[t.Key] = Label{One: c[t.Key+".one"], Many: c[t.Key+".many"]}
	}
	for _, k := range TextKeys {
		out[k] = Label{One: c[k]}
	}
	return out
}

// Merge legt eigene Benennungen über die Vorgabe (spätere gewinnen).
func Merge(layers ...Labels) Labels {
	out := Labels{}
	for _, l := range layers {
		for k, v := range l {
			out[k] = v
		}
	}
	return out
}

var placeholder = regexp.MustCompile(`\{([a-z]+|[0-9])\}`)

// Texts ist eine Sprache mit wirksamen Benennungen.
type Texts struct {
	Lang   string
	cat    map[string]string
	labels Labels
	terms  map[string]string
}

// New baut die Texte einer Sprache mit den wirksamen Benennungen.
func New(lang string, labels Labels) *Texts {
	lang = Lang(lang)
	t := &Texts{Lang: lang, cat: catalogs[lang], labels: Merge(Defaults(lang), labels), terms: map[string]string{}}
	for _, k := range TermKeys {
		l := t.labels[k.Key]
		t.terms[k.One] = l.One
		t.terms[k.Many] = l.Many
	}
	return t
}

// T liefert den Text zu key mit eingesetzten Begriffen und Werten {1}, {2} ….
func (t *Texts) T(key string, args ...string) string {
	s, ok := t.cat[key]
	if !ok {
		return key
	}
	return t.Fill(s, args...)
}

// Fill setzt Begriffe und Werte in einen Text ein.
func (t *Texts) Fill(s string, args ...string) string {
	return placeholder.ReplaceAllStringFunc(s, func(m string) string {
		name := m[1 : len(m)-1]
		if n, err := strconv.Atoi(name); err == nil {
			if n >= 1 && n <= len(args) {
				return args[n-1]
			}
			return m
		}
		if v, ok := t.terms[name]; ok {
			return v
		}
		return m
	})
}

// Label liefert eine wirksame Benennung (z. B. text.produkt_name).
func (t *Texts) Label(key string) string { return t.labels[key].One }

// Effective liefert alle wirksamen Benennungen.
func (t *Texts) Effective() Labels { return Merge(t.labels) }
