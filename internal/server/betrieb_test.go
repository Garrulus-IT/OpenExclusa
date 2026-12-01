// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/garrulus-it/openexclusa/internal/auth"
)

// Betriebsart im Browser: nur der Betreiber, nur mit Code, nur gültige Werte.
func TestBetriebsartImBrowser(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	b, secret := operatorClient(t, f)
	t.Cleanup(func() {
		f.exec(ctx, `UPDATE openexclusa.settings SET proxy_url = NULL, proxy_adresse = NULL, vertraute_proxies = NULL`)
	})
	if code, _ := f.login("A").get("/api/v1/einstellungen/betrieb"); code != http.StatusNotFound {
		t.Fatalf("Admin ohne Betreiber liest Betriebsart: %d", code)
	}
	if code, body := b.get("/api/v1/einstellungen/betrieb"); code != http.StatusOK || !strings.Contains(body, `"art":"proxy"`) {
		t.Fatalf("lesen: %d %s", code, body)
	}
	ok := map[string]any{"proxy_url": "https://konten.example.com/oe", "proxy_adresse": "127.0.0.1:8081", "vertraute_proxies": []string{"10.0.0.5", "10.1.0.0/16"}}
	if code, _ := b.do(http.MethodPut, "/api/v1/einstellungen/betrieb", ok); code != http.StatusForbidden {
		t.Fatalf("ohne Code: %d", code)
	}
	for _, bad := range []map[string]any{
		{"proxy_url": "javascript:alert(1)"},
		{"proxy_url": "https://a.example", "proxy_adresse": "a.example:x"},
		{"proxy_url": "https://a.example", "vertraute_proxies": []string{"irgendwas"}},
		{"proxy_url": "https://a.example", "vertraute_proxies": []string{"0.0.0.0/0"}},
		{"proxy_url": "https://a.example", "vertraute_proxies": []string{"::/0"}},
		{"proxy_url": "https://a.example", "proxy_adresse": ":8080"},
		{"proxy_url": "https://a.example", "proxy_adresse": "127.0.0.1:443"},
		{"proxy_url": "http://localhost", "proxy_adresse": "0.0.0.0:8080"},
	} {
		bad["code"] = "123456"
		if code, _ := b.do(http.MethodPut, "/api/v1/einstellungen/betrieb", bad); code != http.StatusBadRequest {
			t.Errorf("%v angenommen: %d", bad, code)
		}
	}
	f.owner.Exec(ctx, `UPDATE openexclusa.users SET totp_last_step = NULL WHERE id = $1`, f.users["B"])
	ok["code"] = auth.TOTPCode(secret, auth.TOTPStep(time.Now())+1)
	if code, body := b.do(http.MethodPut, "/api/v1/einstellungen/betrieb", ok); code != http.StatusOK {
		t.Fatalf("speichern: %d %s", code, body)
	}
	var u, a, n string
	f.owner.QueryRow(ctx, `SELECT proxy_url, proxy_adresse, vertraute_proxies::text FROM openexclusa.settings`).Scan(&u, &a, &n)
	if u != "https://konten.example.com/oe" || a != "127.0.0.1:8081" || n != "{10.0.0.5/32,10.1.0.0/16}" {
		t.Fatalf("gespeichert: %q %q %q", u, a, n)
	}
	got, err := ReadBetrieb(ctx, f.srv.svc)
	if err != nil || got.ProxyURL != u || len(got.VertrauteProxies) != 2 {
		t.Fatalf("ReadBetrieb: %v %+v", err, got)
	}
	f.expectAudit(t, "installation.betriebsart", "konten.example.com", "")
}
