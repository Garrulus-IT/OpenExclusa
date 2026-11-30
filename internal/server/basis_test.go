// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/garrulus-it/openexclusa/internal/auth"
)

func TestWithBase(t *testing.T) {
	cases := []struct{ in, want string }{
		{`<a href="/">`, `<a href="/inventar/">`},
		{`<link rel="manifest" href="/manifest.json">`, `<link rel="manifest" href="/inventar/manifest.json">`},
		{`<a href="//cdn.example/x">`, `<a href="//cdn.example/x">`},
		{`<a href="https://example.com/">`, `<a href="https://example.com/">`},
		{`<use href="#s-sonne"/>`, `<use href="#s-sonne"/>`},
		{`<p>` + html.EscapeString(` href="/boese"`) + `</p>`, `<p>` + html.EscapeString(` href="/boese"`) + `</p>`},
	}
	for _, c := range cases {
		if got := string(withBase("/inventar", []byte(c.in))); got != c.want {
			t.Errorf("withBase(%q) = %q, erwartet %q", c.in, got, c.want)
		}
		if got := string(withBase("", []byte(c.in))); got != c.in {
			t.Errorf("ohne Basis verändert: %q", got)
		}
	}
	idx := string(indexWithBase("/inventar", []byte(`<html><head><link rel="icon" href="./favicon.svg"><script type="module" src="./assets/a.js"></script><script src="/thema.js"></script></head></html>`)))
	for _, want := range []string{`<meta name="basis" content="/inventar">`, `href="/inventar/favicon.svg"`, `src="/inventar/assets/a.js"`, `src="/inventar/thema.js"`} {
		if !strings.Contains(idx, want) {
			t.Errorf("index.html ohne %s: %s", want, idx)
		}
	}
	if strings.Contains(idx, "/inventar/inventar") {
		t.Errorf("Basis doppelt: %s", idx)
	}
	for _, p := range []string{"", "/inventar", "/a/b-c_d"} {
		if !validBasePath(p) {
			t.Errorf("%q abgelehnt", p)
		}
	}
	for _, p := range []string{"/", "/inventar/", "/a//b", "/a/../b", "/a b", "/ä", "/a?x"} {
		if validBasePath(p) {
			t.Errorf("%q angenommen", p)
		}
	}
}

// TestBasisPfad: derselbe Server unter /inventar. Weiterleitungen und Cookies
// tragen den Pfad, Anfragen außerhalb gibt es nicht.
func TestBasisPfad(t *testing.T) {
	f := shared(t)
	ts := httptest.NewUnstartedServer(nil)
	ts.Start()
	defer ts.Close()
	root, _ := url.Parse(ts.URL)
	root.Host = strings.Replace(root.Host, "127.0.0.1", "localhost", 1)
	base := *root
	base.Path = "/inventar"
	p := testParams
	key := make([]byte, auth.KeySize)
	rand.Read(key)
	srv, err := New(Config{BaseURL: &base, PasswordParams: &p, LoginsPerMinutePerIP: 10000, UserRequestsPerMinute: 100000},
		f.pool, f.svc, key)
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = srv.Handler()
	if _, err := New(Config{BaseURL: &url.URL{Scheme: "https", Host: "x.example", Path: "/a b"}}, f.pool, f.svc, key); err == nil {
		t.Error("ungültiger Basis-Pfad angenommen")
	}

	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Jar: jar, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	do := func(method, path string, body any, csrf string) (*http.Response, string) {
		t.Helper()
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, ts.URL+path, rd)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}

	// Ohne Schrägstrich, außerhalb, ohne Anmeldung
	if r, _ := do("GET", "/inventar", nil, ""); r.StatusCode != http.StatusMovedPermanently || r.Header.Get("Location") != "/inventar/" {
		t.Errorf("/inventar: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	for _, p := range []string{"/", "/geraete", "/api/v1/gesund", "/inventarx/"} {
		if r, _ := do("GET", p, nil, ""); r.StatusCode != http.StatusNotFound {
			t.Errorf("%s außerhalb der Basis: %d", p, r.StatusCode)
		}
	}
	if r, body := do("GET", "/inventar/api/v1/gesund", nil, ""); r.StatusCode != http.StatusOK {
		t.Errorf("gesund: %d %s", r.StatusCode, body)
	}
	if r, _ := do("GET", "/inventar/api/v1/ich", nil, ""); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("ohne Anmeldung: %d", r.StatusCode)
	}

	// Anmelden über die API: Cookie gilt nur unter /inventar/
	r, body := do("POST", "/inventar/api/v1/sitzung", map[string]any{"email": "l@example.com", "passwort": testPassword}, "")
	if r.StatusCode != http.StatusOK {
		t.Fatalf("Anmeldung: %d %s", r.StatusCode, body)
	}
	for _, c := range r.Cookies() {
		if c.Path != "/inventar/" || strings.HasPrefix(c.Name, "__Host-") {
			// __Host- verlangt Path=/, der Browser verwürfe das Cookie.
			t.Errorf("Cookie %s mit Pfad %q", c.Name, c.Path)
		}
	}
	if len(r.Cookies()) == 0 {
		t.Error("kein Cookie nach der Anmeldung")
	}
	var login struct{ CSRF string }
	json.Unmarshal([]byte(body), &login)
	if login.CSRF == "" {
		// Zweiter Faktor: für diesen Test eine Sitzung direkt anlegen.
		raw := make([]byte, 32)
		rand.Read(raw)
		th, _ := hashToken(base64.RawURLEncoding.EncodeToString(raw))
		if err := f.exec(context.Background(), `INSERT INTO openexclusa.sessions (token_hash, user_id, kind, idle, expires_at)
			VALUES ($1, $2, 'voll', interval '1 hour', now() + interval '1 hour')`, th, f.users["L"]); err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(ts.URL + "/inventar/")
		jar.SetCookies(u, []*http.Cookie{{Name: srv.ck(sessionCookie), Value: base64.RawURLEncoding.EncodeToString(raw), Path: "/inventar/"}})
		login.CSRF = srv.csrfToken(th)
	}

	// Mit Sitzung unter der Basis erreichbar, außerhalb nicht.
	if r, body := do("GET", "/inventar/api/v1/ich", nil, ""); r.StatusCode != http.StatusOK || !strings.Contains(body, "l@example.com") {
		t.Errorf("ich unter der Basis: %d %s", r.StatusCode, body)
	}
	if r, _ := do("PUT", "/inventar/api/v1/ich/sprache", map[string]any{"sprache": "de"}, login.CSRF); r.StatusCode != http.StatusNoContent {
		t.Errorf("Ändern mit CSRF unter der Basis: %d", r.StatusCode)
	}

	// Absolute Adresse für den Firmen-Login
	// Absolute Adressen (Export, Firmen-Login)
	if got := srv.ssoRedirect(); !strings.HasPrefix(got, base.String()+"/") {
		t.Errorf("ssoRedirect = %s", got)
	}
}

// HSTS gilt für die ganze Domain (includeSubDomains); unter einem Basis-Pfad
// gehört sie nicht OpenExclusa allein.
func TestHSTSNurMitEigenerAdresse(t *testing.T) {
	f := shared(t)
	key := make([]byte, auth.KeySize)
	rand.Read(key)
	p := testParams
	for _, c := range []struct {
		base string
		want bool
	}{{"https://inventar.example", true}, {"https://example.org/inventar", false}, {"http://localhost", false}} {
		u, _ := url.Parse(c.base)
		srv, err := New(Config{BaseURL: u, PasswordParams: &p}, f.pool, f.svc, key)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest("GET", u.Path+"/api/v1/gesund", nil))
		if got := rec.Header().Get("Strict-Transport-Security") != ""; got != c.want {
			t.Errorf("%s: HSTS %v, erwartet %v", c.base, got, c.want)
		}
	}
}
