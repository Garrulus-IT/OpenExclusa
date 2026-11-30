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

// operatorClient meldet den Betreiber B über die echte API an und richtet
// dafür einen zweiten Faktor ein; zurück kommen Client und Geheimnis.
func operatorClient(t *testing.T, f *fixture) (*client, []byte) {
	t.Helper()
	ctx := context.Background()
	if _, err := f.owner.Exec(ctx, `UPDATE openexclusa.users SET totp_enabled = false, totp_secret_enc = NULL WHERE id = $1`, f.users["B"]); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.owner.Exec(context.Background(), `UPDATE openexclusa.users SET totp_enabled = true, totp_secret_enc = '\x00', totp_last_step = 0 WHERE id = $1`, f.users["B"])
	})
	jar, _ := cookiejar.New(nil)
	c := &client{f: f, who: "B", http: &http.Client{Jar: jar}}
	code, body := c.do(http.MethodPost, "/api/v1/sitzung", map[string]any{"email": "b@example.com", "passwort": testPassword})
	if code != http.StatusOK {
		t.Fatalf("Anmeldung B: %d %s", code, body)
	}
	var login struct{ CSRF string }
	json.Unmarshal([]byte(body), &login)
	c.csrf = login.CSRF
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
	code, body = c.do(http.MethodPost, "/api/v1/zwei-faktor/bestaetigen", map[string]any{"code": auth.TOTPCode(secret, auth.TOTPStep(time.Now()))})
	if code != http.StatusOK {
		t.Fatalf("bestätigen: %d %s", code, body)
	}
	var conf struct{ CSRF string }
	json.Unmarshal([]byte(body), &conf)
	if conf.CSRF != "" {
		c.csrf = conf.CSRF
	}
	return c, secret
}

// Einstellungen der Installation (Zwei-Faktor-Regel, Netzfreigabe): nur der
// Betreiber, nur mit Code, mit Audit-Eintrag.
func TestBetreiberEinstellungen(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	t.Cleanup(func() {
		f.owner.Exec(context.Background(), `UPDATE openexclusa.settings SET mfa_policy = 'freiwillig', outbound_networks = '{}'`)
	})
	// Admins (auch der Hauptadmin) sehen und ändern nichts.
	for _, who := range []string{"A", "H"} {
		c := f.login(who)
		for _, p := range []string{"/api/v1/einstellungen", "/api/v1/einstellungen/netzfreigabe"} {
			if code, _ := c.get(p); code != http.StatusNotFound {
				t.Errorf("%s liest %s: %d", who, p, code)
			}
		}
		if code, _ := c.do(http.MethodPut, "/api/v1/einstellungen", map[string]any{"zwei_faktor": "alle", "code": "123456"}); code < 400 {
			t.Errorf("%s ändert die Zwei-Faktor-Regel: %d", who, code)
		}
		if code, _ := c.do(http.MethodPut, "/api/v1/einstellungen/netzfreigabe", map[string]any{"netze": []string{"0.0.0.0/0"}, "code": "123456"}); code < 400 {
			t.Errorf("%s setzt die Netzfreigabe: %d", who, code)
		}
	}
	b, secret := operatorClient(t, f)
	if code, body := b.get("/api/v1/einstellungen"); code != http.StatusOK || !strings.Contains(body, `"zwei_faktor":"freiwillig"`) {
		t.Fatalf("Betreiber liest Einstellungen: %d %s", code, body)
	}
	// Ohne Code und mit falschem Code: nichts geändert.
	if code, _ := b.do(http.MethodPut, "/api/v1/einstellungen", map[string]any{"zwei_faktor": "alle"}); code != http.StatusForbidden {
		t.Errorf("ohne Code: %d", code)
	}
	if code, _ := b.do(http.MethodPut, "/api/v1/einstellungen", map[string]any{"zwei_faktor": "alle", "code": "000000"}); code != http.StatusForbidden {
		t.Errorf("falscher Code: %d", code)
	}
	var policy string
	f.owner.QueryRow(ctx, `SELECT mfa_policy FROM openexclusa.settings`).Scan(&policy)
	if policy != "freiwillig" {
		t.Fatalf("ohne gültigen Code geändert: %s", policy)
	}
	step := auth.TOTPStep(time.Now())
	if code, body := b.do(http.MethodPut, "/api/v1/einstellungen", map[string]any{"zwei_faktor": "alle", "code": auth.TOTPCode(secret, step+1)}); code != http.StatusNoContent {
		t.Fatalf("Betreiber setzt die Zwei-Faktor-Regel: %d %s", code, body)
	}
	f.expectAudit(t, "einstellung.zweifaktor", `"neu": "alle"`, "")
	// Zweite Änderung mit demselben Code wie oben: Der Zeitschritt ist verbraucht.
	if code, _ := b.do(http.MethodPut, "/api/v1/einstellungen/netzfreigabe", map[string]any{"netze": []string{"10.20.0.0/24"},
		"code": auth.TOTPCode(secret, step+1)}); code != http.StatusForbidden {
		t.Errorf("verbrauchter Code angenommen: %d", code)
	}
	f.owner.Exec(ctx, `UPDATE openexclusa.users SET totp_last_step = $2 WHERE id = $1`, f.users["B"], step)
	if code, body := b.do(http.MethodPut, "/api/v1/einstellungen/netzfreigabe", map[string]any{"netze": []string{"10.20.0.0/24"},
		"code": auth.TOTPCode(secret, step+1)}); code >= 300 {
		t.Fatalf("Betreiber setzt die Netzfreigabe: %d %s", code, body)
	}
	f.expectAudit(t, "einstellung.netzfreigabe", "10.20.0.0/24", "")
}
