// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"strings"
	"testing"
)

// Nur Adressen der eigenen Installation werden zum Knopf; fremde Adressen
// (etwa aus einer Antwort) bleiben maskierter Text ohne Link.
func TestMailHTMLKnopfNurFuerEigeneAdresse(t *testing.T) {
	base := "https://konten.example/oe"
	h := mailHTML("Beispiel", "#0b6a8a", base, "Hallo\n\nhttps://konten.example/oe/antraege\n\nhttps://evil.example/login\n\nhttps://konten.example/oe.evil.example/x")
	if strings.Count(h, "<a ") != 1 || !strings.Contains(h, `href="https://konten.example/oe/antraege"`) {
		t.Fatalf("Knöpfe: %s", h)
	}
	if strings.Contains(h, `href="https://evil.example`) || !strings.Contains(h, "https://evil.example/login") {
		t.Fatalf("fremde Adresse: %s", h)
	}
	if got := cutUTF8("Grüße", 3); got != "Gr" {
		t.Fatalf("cutUTF8: %q", got)
	}
}
