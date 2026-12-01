// SPDX-License-Identifier: AGPL-3.0-only

package webui

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestErscheinungsbildGleichstand: Die Seite des Erscheinungsbilds in
// web/src ist eine unveränderte Kopie aus dem Modul (web/) in der Version aus
// go.mod. Ändern im Modul, dann kopieren.
func TestErscheinungsbildGleichstand(t *testing.T) {
	// Ohne Modul-Cache liefert go list kein Verzeichnis; erst laden.
	if b, err := exec.Command("go", "mod", "download", "github.com/garrulus-it/erscheinungsbild").CombinedOutput(); err != nil {
		t.Fatalf("go mod download: %v\n%s", err, b)
	}
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/garrulus-it/erscheinungsbild").Output()
	if err != nil {
		t.Fatalf("go list -m: %v", err)
	}
	modul := strings.TrimSpace(string(out))
	if modul == "" {
		t.Fatal("Modul erscheinungsbild nicht im Modul-Cache (go mod download)")
	}
	for _, f := range []string{"Erscheinungsbild.tsx", "markeLaufzeit.ts", "erscheinungsbild.css"} {
		soll, err := os.ReadFile(filepath.Join(modul, "web", f))
		if err != nil {
			t.Fatal(err)
		}
		ist, err := os.ReadFile(filepath.Join("..", "..", "web", "src", f))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(soll, ist) {
			t.Errorf("web/src/%s weicht vom Modul ab; kopieren mit: cp %s web/src/", f, filepath.Join(modul, "web", f))
		}
	}
}
