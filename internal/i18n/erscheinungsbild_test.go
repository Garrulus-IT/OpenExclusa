// SPDX-License-Identifier: AGPL-3.0-only

package i18n

import (
	"testing"

	"github.com/garrulus-it/erscheinungsbild"
)

// TestMeldungenErscheinungsbild: Jede Meldung des Moduls erscheinungsbild
// steht im Katalog (meldungen_en.json), mit derselben englischen Fassung.
func TestMeldungenErscheinungsbild(t *testing.T) {
	for de, en := range erscheinungsbild.MeldungenEN() {
		if got, ok := meldungVorlagen()[de]; !ok {
			t.Errorf("meldungen_en.json: %q fehlt (englisch: %q)", de, en)
		} else if got != en {
			t.Errorf("meldungen_en.json: %q ist %q, das Modul sagt %q", de, got, en)
		}
	}
}
