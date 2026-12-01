// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"
)

// Feinschliff über die API: jeder Wert einzeln, Kontrast geprüft, Dateien
// gespeichert und ausgeliefert, nach dem Speichern behalten.
func TestErscheinungsbildFeinschliff(t *testing.T) {
	f := shared(t)
	t.Cleanup(func() { f.exec(context.Background(), `DELETE FROM openexclusa.brand_versions`) })
	b, secret := operatorClient(t, f)
	pfad := "/api/v1/erscheinungsbild/installation"
	// Unlesbar: abgelehnt.
	if code, _ := b.do(http.MethodPut, pfad, map[string]any{"werte": map[string]any{"hell": map[string]string{"tinte": "#dddddd"}}}); code != http.StatusUnprocessableEntity {
		t.Fatalf("unlesbarer Text gespeichert: %d", code)
	}
	if code, _ := b.do(http.MethodPut, pfad, map[string]any{"werte": map[string]any{"hell": map[string]string{"tinte": "#000;}*{x:y"}}}); code != http.StatusBadRequest {
		t.Fatalf("CSS-Einschleusung nicht abgelehnt: %d", code)
	}
	png := "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="
	raw, _ := base64.StdEncoding.DecodeString(png)
	woff := base64.StdEncoding.EncodeToString([]byte("wOF2" + strings.Repeat("\x00", 60)))
	ok := map[string]any{
		"fusszeile": "Beispiel GmbH · IT",
		"schrift":   "eigene",
		"werte": map[string]any{"hell": map[string]string{"grund": "#f3f1ef"}, "dunkel": map[string]string{"grund": "#120c0d"},
			"alle": map[string]string{"r": "0px"}},
		"favicon":      map[string]any{"typ": "image/png", "daten": base64.StdEncoding.EncodeToString(raw)},
		"schriftdatei": map[string]any{"typ": "font/woff2", "daten": woff},
	}
	ok["code"] = frischerCode(t, f, secret)
	if code, body := b.do(http.MethodPut, pfad, ok); code != http.StatusOK {
		t.Fatalf("speichern: %d %s", code, body)
	}
	get := func(p string) (int, string, string) {
		res, err := http.Get(f.ts.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		x, _ := io.ReadAll(res.Body)
		return res.StatusCode, res.Header.Get("Content-Type"), string(x)
	}
	_, _, css := get("/api/v1/marke.css")
	for _, want := range []string{"--grund: #f3f1ef;", "--grund: #120c0d;", "--r: 0px;", `src: url("/api/v1/marke/datei/schriftdatei?v=`} {
		if !strings.Contains(css, want) {
			t.Errorf("marke.css ohne %q:\n%s", want, css)
		}
	}
	if code, typ, _ := get("/api/v1/marke/datei/favicon"); code != http.StatusOK || typ != "image/png" {
		t.Fatalf("Favicon: %d %s", code, typ)
	}
	if code, typ, _ := get("/api/v1/marke/datei/schriftdatei"); code != http.StatusOK || typ != "font/woff2" {
		t.Fatalf("Schrift: %d %s", code, typ)
	}
	if _, _, info := get("/api/v1/marke"); !strings.Contains(info, `"fusszeile":"Beispiel GmbH · IT"`) || !strings.Contains(info, `"favicon":"`) {
		t.Fatalf("marke: %s", info)
	}
	// Nochmals speichern mit „behalten“: Dateien bleiben.
	if code, body := b.do(http.MethodPut, pfad, map[string]any{"fusszeile": "Neu", "schrift": "eigene", "behalten": []string{"favicon", "schriftdatei"},
		"code": frischerCode(t, f, secret)}); code != http.StatusOK {
		t.Fatalf("speichern 2: %d %s", code, body)
	}
	if code, _, _ := get("/api/v1/marke/datei/favicon"); code != http.StatusOK {
		t.Fatalf("Favicon nach dem Behalten: %d", code)
	}
	if code, _, _ := get("/api/v1/marke/datei/gibts-nicht"); code != http.StatusNotFound {
		t.Fatal("unbekannte Datei")
	}
}
