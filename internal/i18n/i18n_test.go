// SPDX-License-Identifier: AGPL-3.0-only

package i18n

import (
	"regexp"
	"testing"
)

func TestSprachenGleicheSchluessel(t *testing.T) {
	de, en := Catalog("de"), Catalog("en")
	for k := range de {
		if _, ok := en[k]; !ok {
			t.Errorf("%s fehlt in en.json", k)
		}
	}
	for k := range en {
		if _, ok := de[k]; !ok {
			t.Errorf("%s fehlt in de.json", k)
		}
	}
}

// Fachbegriffe nur in Grundform („Benennungen“): kein Artikel,
// keine Präposition mit Artikel und kein gebeugtes Adjektiv davor, keine
// angehängte Endung dahinter. Sonst stünde nach dem Umbenennen etwa
// „in den Standorten“ falsch als „in den Standorte“.
func TestGrundform(t *testing.T) {
	forbidden := regexp.MustCompile(`(?i)\b(der|des|dem|den|ein|eine|eines|einem|einen|einer|im|am|vom|zum|zur|beim|ins|neuer|neue|neues|neuen|jeder|jedes|jedem|jeden|diesem|dieses|diesen|welcher|the|a|an)\s+\{[a-z]+\}`)
	suffix := regexp.MustCompile(`\{[a-z]+\}[\p{L}]`)
	known := map[string]bool{}
	for _, k := range TermKeys {
		known[k.One], known[k.Many] = true, true
	}
	ph := regexp.MustCompile(`\{([a-z]+)\}`)
	for _, lang := range Languages {
		for k, v := range Catalog(lang) {
			if m := forbidden.FindString(v); m != "" {
				t.Errorf("%s/%s: Begriff nicht in Grundform: %q", lang, k, m)
			}
			if m := suffix.FindString(v); m != "" {
				t.Errorf("%s/%s: Endung am Begriff: %q", lang, k, m)
			}
			for _, m := range ph.FindAllStringSubmatch(v, -1) {
				if !known[m[1]] {
					t.Errorf("%s/%s: unbekannter Platzhalter {%s}", lang, k, m[1])
				}
			}
		}
	}
}

func TestBegriffeErsetzen(t *testing.T) {
	tx := New("de", Labels{"begriff.mandant": {One: "Standort", Many: "Standorte"}})
	if got := tx.T("mandanten.anlegen"); got != "Standort anlegen" {
		t.Fatalf("got %q", got)
	}
	if got := tx.T("uebersicht.hallo", "Jana"); got != "Hallo, Jana" {
		t.Fatalf("got %q", got)
	}
	if got := New("en", nil).T("mandanten.anlegen"); got != "Create Tenant" {
		t.Fatalf("got %q", got)
	}
	if got := New("de", nil).T("konten.rolle_verwalter"); got != "Verwalter" {
		t.Fatalf("got %q", got)
	}
	if New("de", nil).Label("text.produkt_name") != "OpenExclusa" {
		t.Fatal("Vorgabe Name fehlt")
	}
}

func TestAcceptLanguage(t *testing.T) {
	for in, want := range map[string]string{"en-US,en;q=0.9": "en", "fr, de;q=0.5": "de", "": "de", "de-AT": "de"} {
		if got := FromAcceptLanguage(in); got != want {
			t.Errorf("%q: %s, erwartet %s", in, got, want)
		}
	}
}
