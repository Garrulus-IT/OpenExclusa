// SPDX-License-Identifier: AGPL-3.0-only

package main

// compose.yaml für den Betrieb mit Docker: eine einzige Datei, damit auf dem
// Docker-Host ein Ordner mit dieser Datei reicht. Die Skripte des
// Datenbank-Containers stehen zum Pflegen einzeln in deploy/docker/db/ und
// werden als „configs“ mit „content“ eingefügt. Compose ersetzt in „content“
// Variablen; jedes $ der Skripte wird deshalb zu $$.

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	composeVorlage = "deploy/docker/compose.vorlage.yaml"
	composeZiel    = "deploy/docker/compose.yaml"
)

var composeDateiMarke = regexp.MustCompile(`(?m)^__DATEI:([a-z/]+\.sh)__$`)

// composeDatei erzeugt compose.yaml für die Version ver aus dem Ordner root.
func composeDatei(root, ver string) ([]byte, error) {
	v, err := os.ReadFile(filepath.Join(root, composeVorlage))
	if err != nil {
		return nil, err
	}
	var fehler error
	out := composeDateiMarke.ReplaceAllFunc(v, func(m []byte) []byte {
		name := string(composeDateiMarke.FindSubmatch(m)[1])
		b, err := os.ReadFile(filepath.Join(root, "deploy/docker", name))
		if err != nil {
			fehler = err
			return nil
		}
		if bytes.Contains(b, []byte("\r")) {
			fehler = fmt.Errorf("%s: Zeilenenden CRLF", name)
		}
		var sb strings.Builder
		for _, z := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
			if z == "" {
				sb.WriteString("\n")
				continue
			}
			sb.WriteString("      " + strings.ReplaceAll(z, "$", "$$") + "\n")
		}
		return []byte(strings.TrimRight(sb.String(), "\n"))
	})
	if fehler != nil {
		return nil, fehler
	}
	if bytes.Contains(out, []byte("__")) && bytes.Contains(out, []byte("__DATEI")) {
		return nil, fmt.Errorf("%s: nicht ersetzte Marke", composeVorlage)
	}
	return bytes.ReplaceAll(out, []byte("__VERSION__"), []byte(ver)), nil
}

// writeCompose schreibt deploy/docker/compose.yaml neu (Flag -compose).
func writeCompose(ver string) error {
	b, err := composeDatei(".", ver)
	if err != nil {
		return err
	}
	return os.WriteFile(composeZiel, b, 0o644)
}
