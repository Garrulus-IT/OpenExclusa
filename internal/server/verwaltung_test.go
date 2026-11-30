// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"

	"github.com/garrulus-it/openexclusa/internal/auth"
)

// Jede Änderung an Mandanten, Konten, Rollen und Benennungen steht im
// Audit-Log, und die Kette bleibt unverändert.
func TestAuditJedeRechteaenderung(t *testing.T) {
	f := shared(t)
	a := f.login("A")
	it := f.tenants["IT"]
	must := func(code int, body string) func(want int) string {
		return func(want int) string {
			t.Helper()
			if code != want {
				t.Fatalf("Status %d, erwartet %d: %s", code, want, body)
			}
			var v struct{ ID string }
			json.Unmarshal([]byte(body), &v)
			return v.ID
		}
	}
	// Untermandant anlegen, umbenennen, löschen (nur der Hauptadmin legt an).
	h := f.login("H")
	sub := must(h.do(http.MethodPost, "/api/v1/mandanten", map[string]any{"uebergeordnet_id": it, "name": "Probe-Mandant"}))(http.StatusCreated)
	f.expectAudit(t, "mandant.angelegt", sub, "Probe-Mandant")
	must(a.do(http.MethodPatch, "/api/v1/mandanten/"+sub, map[string]any{"name": "Probe-Mandant 2"}))(http.StatusNoContent)
	f.expectAudit(t, "mandant.umbenannt", sub, "Probe-Mandant 2")
	must(a.do(http.MethodDelete, "/api/v1/mandanten/"+sub, nil))(http.StatusNoContent)
	f.expectAudit(t, "mandant.geloescht", sub, "Probe-Mandant 2")
	// Ein Mandant mit eigener Geschichte im Audit-Log bleibt bestehen.
	if code, _ := h.do(http.MethodDelete, "/api/v1/mandanten/"+f.tenants["Labor"], nil); code != http.StatusConflict {
		t.Errorf("Labor gelöscht trotz Einträgen im Audit-Log: %d", code)
	}
	// Konto anlegen, Rolle vergeben und entziehen, sperren.
	user := must(a.do(http.MethodPost, "/api/v1/benutzer", map[string]any{"mandant_id": it, "email": "probe@example.com",
		"anzeigename": "Probe", "passwort": testPassword}))(http.StatusCreated)
	f.expectAudit(t, "benutzer.angelegt", user, "probe@example.com")
	t.Cleanup(func() { f.exec(context.Background(), `DELETE FROM openexclusa.users WHERE id = $1`, user) })
	for _, role := range []string{"leser", "verwalter", "admin"} {
		must(a.do(http.MethodPut, "/api/v1/benutzer/"+user+"/rollen/"+f.tenants["Labor"], map[string]any{"rolle": role}))(http.StatusNoContent)
		f.expectAudit(t, "rolle.vergeben", user, role)
	}
	if code, _ := a.do(http.MethodPut, "/api/v1/benutzer/"+user+"/rollen/"+f.tenants["Labor"], map[string]any{"rolle": "editor"}); code != http.StatusBadRequest {
		t.Errorf("unbekannte Rolle angenommen: %d", code)
	}
	must(a.do(http.MethodDelete, "/api/v1/benutzer/"+user+"/rollen/"+f.tenants["Labor"], nil))(http.StatusNoContent)
	f.expectAudit(t, "rolle.entzogen", user, "admin")
	must(a.do(http.MethodPatch, "/api/v1/benutzer/"+user, map[string]any{"deaktiviert": true}))(http.StatusNoContent)
	f.expectAudit(t, "benutzer.geaendert", user, "")
	// Benennungen wirken in den Texten der Oberfläche, nur im eigenen Teilbaum.
	must(a.do(http.MethodPut, "/api/v1/benennungen", map[string]any{"mandant_id": it, "sprache": "de", "schluessel": "begriff.verwalter",
		"einzahl": "Gerätewart", "mehrzahl": "Gerätewarte"}))(http.StatusNoContent)
	f.expectAudit(t, "benennung.geaendert", "begriff.verwalter", "Gerätewart")
	if _, body := f.login("L").get("/api/v1/sprache?sprache=de&mandant=" + it); !strings.Contains(body, "Gerätewart") {
		t.Errorf("Benennung fehlt in den Texten")
	}
	if _, body := f.login("G").get("/api/v1/sprache?sprache=de&mandant=" + it); strings.Contains(body, "Gerätewart") {
		t.Errorf("Benennung von IT wirkt für G")
	}
	if _, body := f.login("G").get("/api/v1/sprache?sprache=de&mandant=" + f.tenants["Werkstatt"]); strings.Contains(body, "Gerätewart") {
		t.Errorf("Benennung von IT wirkt in Werkstatt")
	}
	must(a.do(http.MethodPut, "/api/v1/benennungen", map[string]any{"mandant_id": it, "sprache": "de", "schluessel": "begriff.verwalter",
		"zuruecksetzen": true}))(http.StatusNoContent)
	f.expectAudit(t, "benennung.zurueckgesetzt", "begriff.verwalter", "")
	if code, _ := a.do(http.MethodPut, "/api/v1/benennungen", map[string]any{"mandant_id": it, "sprache": "de", "schluessel": "begriff.bereich",
		"einzahl": "x", "mehrzahl": "y"}); code != http.StatusBadRequest {
		t.Errorf("unbekannte Benennung angenommen: %d", code)
	}
	// Kette unverändert
	var bad *int64
	if err := f.owner.QueryRow(context.Background(), `SELECT openexclusa.audit_verify()`).Scan(&bad); err != nil || bad != nil {
		t.Fatalf("Hash-Kette: %v, %v", bad, err)
	}
	// Das Audit-Log enthält nie Passwörter.
	var leak int
	f.owner.QueryRow(context.Background(), `SELECT count(*) FROM openexclusa.audit_log WHERE details::text LIKE '%' || $1 || '%'`, testPassword).Scan(&leak)
	if leak != 0 {
		t.Fatalf("Passwort im Audit-Log")
	}
}

// Anmeldung mit Passwort und zweitem Faktor über die echte API.
func TestAnmeldungMitZweitemFaktor(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	jar, _ := cookiejar.New(nil)
	c := &client{f: f, who: "H", http: &http.Client{Jar: jar}}
	code, body := c.do(http.MethodPost, "/api/v1/sitzung", map[string]any{"email": "h@example.com", "passwort": "falsch-falsch-falsch"})
	if code != http.StatusUnauthorized {
		t.Fatalf("falsches Passwort: %d", code)
	}
	code, body = c.do(http.MethodPost, "/api/v1/sitzung", map[string]any{"email": "h@example.com", "passwort": testPassword})
	if code != http.StatusOK {
		t.Fatalf("Anmeldung: %d %s", code, body)
	}
	var login struct{ CSRF string }
	json.Unmarshal([]byte(body), &login)
	c.csrf = login.CSRF
	// Zweiten Faktor einrichten
	code, body = c.do(http.MethodPost, "/api/v1/zwei-faktor/einrichten", map[string]any{})
	if code != http.StatusOK {
		t.Fatalf("einrichten: %d %s", code, body)
	}
	var setup struct{ Geheimnis string }
	json.Unmarshal([]byte(body), &setup)
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Geheimnis)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	code, body = c.do(http.MethodPost, "/api/v1/zwei-faktor/bestaetigen", map[string]any{"code": auth.TOTPCode(secret, auth.TOTPStep(now))})
	if code != http.StatusOK || !strings.Contains(body, "wiederherstellungscodes") {
		t.Fatalf("bestätigen: %d %s", code, body)
	}
	t.Cleanup(func() { f.owner.Exec(ctx, `SELECT openexclusa.auth_2fa_reset('h@example.com')`) })
	// Neue Anmeldung verlangt den Code; derselbe Code gilt nur einmal.
	jar2, _ := cookiejar.New(nil)
	c2 := &client{f: f, who: "H", http: &http.Client{Jar: jar2}}
	code, body = c2.do(http.MethodPost, "/api/v1/sitzung", map[string]any{"email": "h@example.com", "passwort": testPassword})
	if code != http.StatusOK || !strings.Contains(body, `"zweiter_faktor":true`) {
		t.Fatalf("zweiter Faktor nicht verlangt: %s", body)
	}
	if code, _ := c2.do(http.MethodPost, "/api/v1/sitzung/zweiter-faktor", map[string]any{"code": auth.TOTPCode(secret, auth.TOTPStep(now))}); code != http.StatusUnauthorized {
		t.Fatalf("verbrauchter Code angenommen: %d", code)
	}
	if code, body := c2.do(http.MethodPost, "/api/v1/sitzung/zweiter-faktor", map[string]any{"code": auth.TOTPCode(secret, auth.TOTPStep(now)+1)}); code != http.StatusOK {
		t.Fatalf("nächster Code: %d %s", code, body)
	}
	if code, body := c2.get("/api/v1/ich"); code != http.StatusOK || !strings.Contains(body, `"zwei_faktor_aktiv":true`) {
		t.Fatalf("ich: %d %s", code, body)
	}
	f.expectAudit(t, "zweifaktor.eingerichtet", "", "")
}

// Zwei-Faktor-Pflicht für Admins und Verwalter (Voreinstellung der
// Installation); Leser brauchen keinen zweiten Faktor.
func TestZweiFaktorPflicht(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	f.exec(ctx, `UPDATE openexclusa.settings SET mfa_policy = 'admins'`)
	t.Cleanup(func() { f.exec(ctx, `UPDATE openexclusa.settings SET mfa_policy = 'freiwillig'`) })
	for _, who := range []string{"A", "V"} {
		code, body := f.login(who).get("/api/v1/mandanten")
		if code != http.StatusForbidden || !strings.Contains(body, "zwei_faktor_einrichten") {
			t.Fatalf("%s ohne 2FA: %d %s", who, code, body)
		}
	}
	// /ich bleibt erreichbar, damit die Oberfläche zum Einrichten führt.
	if code, body := f.login("A").get("/api/v1/ich"); code != http.StatusOK || !strings.Contains(body, `"zwei_faktor_einrichten":true`) {
		t.Fatalf("ich für Admin ohne 2FA: %d %s", code, body)
	}
	if code, _ := f.login("L").get("/api/v1/mandanten"); code != http.StatusOK {
		t.Fatalf("Leser: %d", code)
	}
}

// Quer-Regel (Befund H2): A ändert kein Konto, das auch in Werkstatt eine Rolle hat.
func TestQuerRegel(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	f.exec(ctx, `INSERT INTO openexclusa.role_assignments (user_id, tenant_id, role) VALUES ($1, $2, 'leser')`,
		f.users["V"], f.tenants["Werkstatt"])
	t.Cleanup(func() {
		f.exec(ctx, `DELETE FROM openexclusa.role_assignments WHERE user_id = $1 AND tenant_id = $2`, f.users["V"], f.tenants["Werkstatt"])
	})
	a := f.login("A")
	if code, _ := a.do(http.MethodPatch, "/api/v1/benutzer/"+f.users["V"], map[string]any{"deaktiviert": true}); code != http.StatusForbidden {
		t.Fatalf("A sperrt V trotz Rolle in Werkstatt: %d", code)
	}
	if code, _ := a.do(http.MethodPut, "/api/v1/benutzer/"+f.users["V"]+"/passwort", map[string]any{"passwort": "ganz-neues-passwort-1"}); code != http.StatusForbidden {
		t.Fatalf("A setzt das Passwort von V trotz Rolle in Werkstatt: %d", code)
	}
	if code, _ := f.login("H").do(http.MethodPatch, "/api/v1/benutzer/"+f.users["V"], map[string]any{"anzeigename": "Person V"}); code != http.StatusNoContent {
		t.Fatalf("H darf V ändern: %d", code)
	}
}

// Ohne Anmeldung: API sagt 401, die Oberfläche kommt (sie zeigt die
// Anmeldung), Texte gibt es nur die der Installation.
func TestOhneAnmeldung(t *testing.T) {
	f := shared(t)
	anon := &client{f: f, who: "-", http: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	for _, p := range []string{"/api/v1/ich", "/api/v1/mandanten", "/api/v1/benutzer", "/api/v1/audit"} {
		if code, _ := anon.get(p); code != http.StatusUnauthorized {
			t.Errorf("%s ohne Anmeldung: %d", p, code)
		}
	}
	if code, body := anon.get("/api/v1/sprache?sprache=en"); code != http.StatusOK || !strings.Contains(body, "Sign in") || strings.Contains(body, "geheimwort-") {
		t.Fatalf("Texte: %d", code)
	}
	if code, body := anon.get("/api/v1/sprache?sprache=de&mandant=" + f.tenants["IT"]); code != http.StatusOK || strings.Contains(body, "geheimwort-") {
		t.Fatalf("Benennungen ohne Anmeldung: %d", code)
	}
}

// Sicherheitskopfzeilen an API und Oberfläche.
func TestKopfzeilen(t *testing.T) {
	f := shared(t)
	l := f.login("L")
	for _, p := range []string{"/", "/api/v1/ich", "/geraete"} {
		resp, err := l.http.Get(f.ts.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		h := resp.Header
		if csp := h.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Errorf("%s: CSP %q", p, csp)
		}
		if h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Cross-Origin-Opener-Policy") != "same-origin" {
			t.Errorf("%s: Kopfzeilen fehlen: %v", p, h)
		}
		if strings.HasPrefix(p, "/api/") && h.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: API darf nicht im Zwischenspeicher landen", p)
		}
	}
}
