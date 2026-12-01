// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"strings"
	"testing"
)

func TestHandbuecherAktuell(t *testing.T) {
	for _, s := range seiten {
		md, err := os.ReadFile("../../" + s.quelle)
		if err != nil {
			t.Fatal(err)
		}
		alt, err := os.ReadFile("../../" + s.ziel)
		if err != nil || string(alt) != Seite(string(md), s.sprache, s.inhalt, s.fuss) {
			t.Errorf("%s passt nicht zu %s: go run ./tools/handbuch", s.ziel, s.quelle)
		}
	}
}

func TestMaskiert(t *testing.T) {
	h := Seite("# T <x>\n\n## A & B\n\nText <script> `<b>` **fett**\n\n- eins\n  weiter\n\n| a | b |\n| --- | --- |\n| <i> | `c` |\n", "de", "Inhalt", "F")
	for _, want := range []string{"<h1>T &lt;x&gt;</h1>", `<h2 id="a-b">A &amp; B</h2>`, "Text &lt;script&gt; <code>&lt;b&gt;</code> <strong>fett</strong>",
		"<li>eins weiter</li>", "<td>&lt;i&gt;</td><td><code>c</code></td>", `<a href="#a-b">`} {
		if !strings.Contains(h, want) {
			t.Errorf("fehlt %q in\n%s", want, h)
		}
	}
	if strings.Contains(h, "<script>") || strings.Contains(h, "<i>") {
		t.Error("nicht maskiert")
	}
}
