// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/garrulus-it/openexclusa/internal/auth"
)

// frischerCode: gültiger, noch nicht benutzter Code für den Betreiber B.
func frischerCode(t *testing.T, f *fixture, secret []byte) string {
	t.Helper()
	if _, err := f.owner.Exec(context.Background(), `UPDATE openexclusa.users SET totp_last_step = 0 WHERE id = $1`, f.users["B"]); err != nil {
		t.Fatal(err)
	}
	return auth.TOTPCode(secret, auth.TOTPStep(time.Now())+1)
}

func TestErscheinungsbild(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	t.Cleanup(func() { f.exec(context.Background(), `DELETE FROM openexclusa.brand_versions`) })
	it, labor := f.tenants["IT"], f.tenants["Labor"]

	// Ohne Anmeldung: Vorgabe der Familie.
	res, err := http.Get(f.ts.URL + "/api/v1/marke")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), `"name":""`) || !strings.Contains(string(body), `"siegel":true`) {
		t.Fatalf("öffentlich: %d %s", res.StatusCode, body)
	}

	// Installation: nur der Betreiber; Schrift gesperrt.
	svg := `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" onload="alert(1)"><script>alert(1)</script><rect width="10" height="10" fill="#1f4e9c"/></svg>`
	inst := map[string]any{"name": "Beispiel GmbH", "markenfarbe": "#1f4e9c", "gesperrt": []string{"schrift"}, "hinweis_anmeldung": "Nur für Beschäftigte.",
		"logo": map[string]any{"typ": "image/svg+xml", "daten": base64.StdEncoding.EncodeToString([]byte(svg))}}
	for _, who := range []string{"H", "A"} {
		if code, _ := f.login(who).do(http.MethodPut, "/api/v1/erscheinungsbild/installation", inst); code != http.StatusNotFound {
			t.Fatalf("%s ändert die Installation: %d", who, code)
		}
	}
	b, secret := operatorClient(t, f)
	// Installation nur mit frischem Code aus der App.
	if code, _ := b.do(http.MethodPut, "/api/v1/erscheinungsbild/installation", inst); code != http.StatusForbidden {
		t.Fatalf("Installation ohne Code: %d", code)
	}
	inst["code"] = frischerCode(t, f, secret)
	code, body2 := b.do(http.MethodPut, "/api/v1/erscheinungsbild/installation", inst)
	if code != http.StatusOK || !strings.Contains(body2, `"version":1`) {
		t.Fatalf("Installation speichern: %d %s", code, body2)
	}
	f.expectAudit(t, "erscheinungsbild.gespeichert", "Beispiel GmbH", "#1f4e9c")

	res, _ = http.Get(f.ts.URL + "/api/v1/marke/logo")
	logo, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.Header.Get("Content-Type") != "image/svg+xml" || !strings.Contains(res.Header.Get("Content-Security-Policy"), "sandbox") ||
		strings.Contains(string(logo), "script") || strings.Contains(string(logo), "onload") {
		t.Fatalf("Logo: %v %s", res.Header, logo)
	}
	res, _ = http.Get(f.ts.URL + "/api/v1/marke.css")
	css, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(css), "--marke: #1f4e9c") || strings.Contains(string(css), "--ok") {
		t.Fatalf("CSS: %s", css)
	}

	// Mandant: Admin von IT; gesperrtes Feld abgelehnt; Rot nah an
	// Kritisch wird auf Kopflinie beschränkt.
	adm := f.login("A")
	if code, _ := adm.do(http.MethodPut, "/api/v1/erscheinungsbild/"+it, map[string]any{"schrift": "system"}); code != http.StatusConflict {
		t.Fatalf("gesperrte Schrift: %d", code)
	}
	if code, _ := adm.do(http.MethodPut, "/api/v1/erscheinungsbild/"+it, map[string]any{"gesperrt": []string{"name"}}); code != http.StatusBadRequest {
		t.Fatalf("Mandant sperrt: %d", code)
	}
	if code, body := adm.do(http.MethodPut, "/api/v1/erscheinungsbild/"+it, map[string]any{"mail": map[string]any{"knopffarbe": "#ffff00"}}); code != http.StatusUnprocessableEntity || !strings.Contains(body, "weiss/knopf") {
		t.Fatalf("Kontrast verfehlt angenommen: %d %s", code, body)
	}
	if code, body := adm.do(http.MethodPut, "/api/v1/erscheinungsbild/"+it, map[string]any{"name": "IT-Service", "markenfarbe": "#c62828", "leiste": "marke"}); code != http.StatusOK ||
		!strings.Contains(body, `"zustand":"krit"`) {
		t.Fatalf("Mandant speichern: %d %s", code, body)
	}
	if code, _ := f.login("G").get("/api/v1/erscheinungsbild/" + it); code != http.StatusNotFound {
		t.Fatalf("fremder Admin liest: %d", code)
	}
	if code, _ := f.login("V").get("/api/v1/erscheinungsbild/" + it); code != http.StatusNotFound {
		t.Fatalf("Verwalter liest: %d", code)
	}

	// Labor erbt von IT; ein fremder Mandant fällt auf die Installation zurück.
	if code, body := f.login("U").get("/api/v1/marke?mandant=" + labor); code != http.StatusOK || !strings.Contains(body, `"name":"IT-Service"`) {
		t.Fatalf("Labor: %d %s", code, body)
	}
	if code, body := f.login("U").get("/api/v1/marke.css?mandant=" + labor); code != http.StatusOK || !strings.Contains(body, "--marke-linie") {
		t.Fatalf("CSS Labor: %d %s", code, body)
	}
	if code, body := f.login("G").get("/api/v1/marke?mandant=" + it); code != http.StatusOK || !strings.Contains(body, `"name":"Beispiel GmbH"`) {
		t.Fatalf("fremder Mandant: %d %s", code, body)
	}

	// Mails tragen den Namen des Mandanten.
	f.srv.queueMail(ctx, labor, "konto.zugang", "x@example.com", "de", map[string]string{"name": "X", "anmeldename": "x"})
	var brand, subj string
	f.owner.QueryRow(ctx, `SELECT brand_name, subject FROM openexclusa.mail_outbox WHERE recipient = 'x@example.com'`).Scan(&brand, &subj)
	f.exec(ctx, `DELETE FROM openexclusa.mail_outbox WHERE recipient = 'x@example.com'`)
	if brand != "IT-Service" || !strings.HasPrefix(subj, "IT-Service:") {
		t.Fatalf("Mail: %q %q", brand, subj)
	}

	// Versionen: höchstens zehn, ältere zurückholbar.
	for i := 0; i < 11; i++ {
		if code, body := adm.do(http.MethodPut, "/api/v1/erscheinungsbild/"+it, map[string]any{"name": "Stand " + itoa(int64(i))}); code != http.StatusOK {
			t.Fatalf("Version %d: %d %s", i, code, body)
		}
	}
	code, body2 = adm.get("/api/v1/erscheinungsbild/" + it)
	var view struct {
		Version   int
		Versionen []struct{ Version int }
	}
	json.Unmarshal([]byte(body2), &view)
	if code != http.StatusOK || view.Version != 12 || len(view.Versionen) != 10 || view.Versionen[9].Version != 3 {
		t.Fatalf("Versionen: %d %+v", code, view)
	}
	if code, _ := adm.do(http.MethodPost, "/api/v1/erscheinungsbild/"+it+"/zurueckholen/1", nil); code != http.StatusNotFound {
		t.Fatalf("Version 1 sollte weg sein: %d", code)
	}
	if code, body := adm.do(http.MethodPost, "/api/v1/erscheinungsbild/"+it+"/zurueckholen/5", nil); code != http.StatusOK || !strings.Contains(body, `"name":"Stand 3"`) {
		t.Fatalf("zurückholen: %d %s", code, body)
	}
	f.expectAudit(t, "erscheinungsbild.zurueckgeholt", `"von_version": 5`, "")

	// Export und Import (Prüfsumme des Logos).
	code, exp := b.get("/api/v1/erscheinungsbild/installation/export")
	if code != http.StatusOK || !strings.Contains(exp, `"schema": 1`) || !strings.Contains(exp, `"sha256"`) {
		t.Fatalf("Export: %d %s", code, exp)
	}
	var d map[string]any
	json.Unmarshal([]byte(exp), &d)
	d["name"] = "Neu eingespielt"
	raw, _ := json.Marshal(d)
	if code, _ := b.doRaw(http.MethodPost, "/api/v1/erscheinungsbild/installation/import", raw); code != http.StatusForbidden {
		t.Fatalf("Einspielen ohne Code: %d", code)
	}
	huelle, _ := json.Marshal(map[string]any{"datei": json.RawMessage(raw), "code": frischerCode(t, f, secret)})
	if code, body := b.doRaw(http.MethodPost, "/api/v1/erscheinungsbild/installation/import", huelle); code != http.StatusOK || !strings.Contains(body, "Neu eingespielt") {
		t.Fatalf("Import: %d %s", code, body)
	}
	d["logo"].(map[string]any)["sha256"] = strings.Repeat("0", 64)
	raw, _ = json.Marshal(d)
	if code, _ := b.doRaw(http.MethodPost, "/api/v1/erscheinungsbild/installation/import", raw); code != http.StatusBadRequest {
		t.Fatalf("falsche Prüfsumme: %d", code)
	}
	if code, _ := b.doRaw(http.MethodPost, "/api/v1/erscheinungsbild/installation/import", []byte(`{"schema":1,"css":"*{}"}`)); code != http.StatusBadRequest {
		t.Fatalf("freies CSS: %d", code)
	}

	// Zurück zur Vorgabe: Name kommt wieder von der Installation.
	if code, _ := adm.do(http.MethodDelete, "/api/v1/erscheinungsbild/"+it, nil); code != http.StatusOK {
		t.Fatalf("zurücksetzen: %d", code)
	}
	if code, body := f.login("U").get("/api/v1/marke?mandant=" + labor); code != http.StatusOK || !strings.Contains(body, `"name":"Neu eingespielt"`) {
		t.Fatalf("nach Zurücksetzen: %d %s", code, body)
	}
	// Zurückholen und Zurücksetzen der Installation ebenfalls nur mit Code.
	if code, _ := b.do(http.MethodPost, "/api/v1/erscheinungsbild/installation/zurueckholen/1", nil); code != http.StatusForbidden {
		t.Fatalf("Zurückholen ohne Code: %d", code)
	}
	if code, body := b.do(http.MethodPost, "/api/v1/erscheinungsbild/installation/zurueckholen/1",
		map[string]any{"code": frischerCode(t, f, secret)}); code != http.StatusOK || !strings.Contains(body, "Beispiel GmbH") {
		t.Fatalf("Zurückholen mit Code: %d %s", code, body)
	}
	if code, _ := b.do(http.MethodDelete, "/api/v1/erscheinungsbild/installation", map[string]any{"code": "000000"}); code != http.StatusForbidden {
		t.Fatalf("Zurücksetzen mit falschem Code: %d", code)
	}
	if code, body := b.do(http.MethodDelete, "/api/v1/erscheinungsbild/installation", map[string]any{"code": frischerCode(t, f, secret)}); code != http.StatusOK {
		t.Fatalf("Zurücksetzen mit Code: %d %s", code, body)
	}
	f.expectAudit(t, "erscheinungsbild.zurueckgesetzt", "", "")
	f.expectAudit(t, "bestaetigung.fehlgeschlagen", "", "")
}
