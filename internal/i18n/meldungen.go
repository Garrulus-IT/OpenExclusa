// SPDX-License-Identifier: AGPL-3.0-only

package i18n

// Meldungen des Servers (Fehler, Hinweise in Berichten, Meldungen aus
// Funktionen und Triggern der Datenbank) entstehen im Code auf Deutsch.
// Meldung übersetzt sie beim Ausliefern in die Sprache der Oberfläche.
//
// meldungen_en.json ordnet jedem deutschen Text den englischen zu. Veränderliche
// Teile stehen als {1}, {2} … in beiden Fassungen; sie werden beim Übersetzen
// übernommen und, wenn sie selbst eine bekannte Meldung sind, ebenfalls
// übersetzt (z. B. „Zeile 3: Ungültiges Datum.“). Unbekannte Texte bleiben,
// wie sie sind. TestMeldungenVollstaendig sorgt dafür, dass jede Meldung aus
// dem Code und aus den Migrationen eine Übersetzung hat.

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

//go:embed meldungen_en.json
var meldungenEnJSON []byte

type vorlage struct {
	re   *regexp.Regexp
	en   string
	lang int // Länge des festen Teils, längere zuerst
}

var (
	meldungenGenau  = map[string]string{}
	meldungenMuster []vorlage
	platzhalter     = regexp.MustCompile(`\{([0-9])\}`)
)

func init() {
	m := map[string]string{}
	if err := json.Unmarshal(meldungenEnJSON, &m); err != nil {
		panic(fmt.Sprintf("meldungen_en.json: %v", err))
	}
	for de, en := range m {
		if !platzhalter.MatchString(de) {
			meldungenGenau[de] = en
			continue
		}
		var b strings.Builder
		b.WriteString(`^`)
		rest := de
		fest := 0
		for {
			loc := platzhalter.FindStringIndex(rest)
			if loc == nil {
				b.WriteString(regexp.QuoteMeta(rest))
				fest += len(rest)
				break
			}
			b.WriteString(regexp.QuoteMeta(rest[:loc[0]]))
			fest += loc[0]
			// Platzhalter in der Reihenfolge des deutschen Textes; die
			// englische Fassung kann sie umstellen.
			b.WriteString(`(?P<p` + rest[loc[0]+1:loc[0]+2] + `>(?s).+?)`)
			rest = rest[loc[1]:]
		}
		b.WriteString(`$`)
		meldungenMuster = append(meldungenMuster, vorlage{regexp.MustCompile(b.String()), en, fest})
	}
	sort.SliceStable(meldungenMuster, func(i, j int) bool { return meldungenMuster[i].lang > meldungenMuster[j].lang })
}

// Meldung liefert den Text in der Sprache lang. Deutsch und unbekannte
// Texte bleiben unverändert.
func Meldung(lang, text string) string {
	if Lang(lang) == "de" || text == "" {
		return text
	}
	return meldungEn(text, 0)
}

func meldungEn(text string, tiefe int) string {
	if en, ok := meldungenGenau[text]; ok {
		return en
	}
	if tiefe > 3 {
		return text
	}
	for _, v := range meldungenMuster {
		m := v.re.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		werte := map[string]string{}
		for i, name := range v.re.SubexpNames() {
			if strings.HasPrefix(name, "p") {
				werte[name[1:]] = meldungEn(m[i], tiefe+1)
			}
		}
		return platzhalter.ReplaceAllStringFunc(v.en, func(p string) string {
			return werte[p[1:2]]
		})
	}
	return text
}

// Meldungen übersetzt eine Liste.
func Meldungen(lang string, texte []string) []string {
	if Lang(lang) == "de" || len(texte) == 0 {
		return texte
	}
	out := make([]string, len(texte))
	for i, t := range texte {
		out[i] = Meldung(lang, t)
	}
	return out
}

// meldungVorlagen: alle deutschen Vorlagen (für Tests).
func meldungVorlagen() map[string]string {
	m := map[string]string{}
	if err := json.Unmarshal(meldungenEnJSON, &m); err != nil {
		panic(err)
	}
	return m
}
