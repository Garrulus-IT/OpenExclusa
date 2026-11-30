// SPDX-License-Identifier: AGPL-3.0-only

package server

// Anmeldung über LDAPS und OIDC, Gruppen → Rolle am Mandanten.
// Die LDAP-Tests brauchen die Gegenstelle aus internal/verzeichnis/testdata
// (OPENEXCLUSA_TEST_LDAPS, OPENEXCLUSA_TEST_LDAP_CA); OIDC läuft immer gegen
// den Test-IdP.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/auth"
	"github.com/garrulus-it/openexclusa/internal/oidc/oidctest"
)

const (
	gAdmins = "cn=GG-OpenExclusa-Admins,ou=gruppen,dc=firma,dc=test"
	gOps    = "cn=GG-OpenExclusa-Operatoren,ou=gruppen,dc=firma,dc=test"
)

func ldapEnv(t *testing.T) (string, string) {
	t.Helper()
	u := os.Getenv("OPENEXCLUSA_TEST_LDAPS")
	if u == "" {
		if os.Getenv("OPENEXCLUSA_REQUIRE_LDAP") != "" {
			t.Fatal("OPENEXCLUSA_TEST_LDAPS fehlt")
		}
		t.Skip("OPENEXCLUSA_TEST_LDAPS nicht gesetzt")
	}
	ca, err := os.ReadFile(os.Getenv("OPENEXCLUSA_TEST_LDAP_CA"))
	if err != nil {
		t.Fatal(err)
	}
	return u, string(ca)
}

// anon: Client ohne Sitzung, der Cookies auch über http hält.
type anonClient struct {
	f    *fixture
	http *http.Client
	jar  map[string]string
}

func (f *fixture) anon() *anonClient {
	return &anonClient{f: f, jar: map[string]string{}, http: &http.Client{Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (a *anonClient) do(method, path string, body any) (*http.Response, string) {
	a.f.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, a.f.ts.URL+path, rd)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range a.jar {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	resp, err := a.http.Do(req)
	if err != nil {
		a.f.t.Fatal(err)
	}
	defer resp.Body.Close()
	for _, c := range resp.Cookies() {
		if c.MaxAge < 0 {
			delete(a.jar, c.Name)
		} else {
			a.jar[c.Name] = c.Value
		}
	}
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

// asSession macht aus der Sitzung eines anonClient einen normalen client.
func (a *anonClient) asSession(who string) *client {
	jar, _ := cookiejar.New(nil)
	u, _ := url.Parse(a.f.ts.URL)
	var cookies []*http.Cookie
	for k, v := range a.jar {
		cookies = append(cookies, &http.Cookie{Name: k, Value: v, Path: "/"})
	}
	jar.SetCookies(u, cookies)
	th, _ := hashToken(a.jar[sessionCookie])
	return &client{f: a.f, who: who, csrf: a.f.srv.csrfToken(th), http: &http.Client{Jar: jar, Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// addDirectory legt eine Anbindung als Eigentümer an (die API verlangt einen
// frischen 2FA-Code; das prüft TestVerzeichnisAPI).
func (f *fixture) addDirectory(t *testing.T, tenant, kind, name, url, ca, bind, secret, base, domain string) string {
	t.Helper()
	ctx := context.Background()
	id, _ := newUUID()
	enc, err := auth.Seal(f.srv.ldapKey(), []byte(secret), ldapAAD(id, tenant, url, bind))
	if err != nil {
		t.Fatal(err)
	}
	nested := false // OpenLDAP kennt die Kettenregel von AD nicht
	if err := f.exec(ctx, `INSERT INTO openexclusa.directories (id, tenant_id, kind, name, url, ca_pem, bind_dn, bind_pass_enc,
		base_dn, nested_groups) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`, id, tenant, kind, name, url, ca, bind, enc, base, nested); err != nil {
		t.Fatal(err)
	}
	if err := f.exec(ctx, `INSERT INTO openexclusa.directory_domains (domain, directory_id, tenant_id) VALUES ($1, $2, $3)`, domain, id, tenant); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.exec(context.Background(), `DELETE FROM openexclusa.directories WHERE id = $1`, id)
	})
	return id
}

// mapGroup ordnet einer Gruppe eine Rolle am Mandanten target zu.
func (f *fixture) mapGroup(t *testing.T, dir, tenant, group, target, role string) {
	t.Helper()
	if err := f.exec(context.Background(), `INSERT INTO openexclusa.directory_groups (directory_id, tenant_id, group_dn, target_kind,
		target_tenant, role) VALUES ($1, $2, $3, 'tenant_role', $4, $5)`, dir, tenant, group, target, role); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) setNetworks(t *testing.T, nets string) {
	t.Helper()
	if err := f.exec(context.Background(), `UPDATE openexclusa.settings SET outbound_networks = $1::cidr[]`, nets); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) auditCount(t *testing.T, action string) int {
	t.Helper()
	var n int
	f.owner.QueryRow(context.Background(), `SELECT count(*) FROM openexclusa.audit_log WHERE action = $1`, action).Scan(&n)
	return n
}

func TestVerzeichnisAnmeldungLDAP(t *testing.T) {
	f := shared(t)
	ldapURL, ca := ldapEnv(t)
	ctx := context.Background()
	it := f.tenants["IT"]
	f.setNetworks(t, "{127.0.0.1/32}")
	t.Cleanup(func() { f.setNetworks(t, "{}") })
	dir := f.addDirectory(t, it, "ldap", "Firmen-AD", ldapURL, ca, "cn=svc-openexclusa,ou=dienst,dc=firma,dc=test",
		"dienst-pass-123", "dc=firma,dc=test", "firma.test")
	f.mapGroup(t, dir, it, gAdmins, it, "verwalter")
	f.mapGroup(t, dir, it, gAdmins, f.tenants["Labor"], "admin")
	f.mapGroup(t, dir, it, gOps, it, "leser")
	t.Cleanup(func() {
		f.exec(context.Background(), `DELETE FROM openexclusa.users WHERE email LIKE '%@firma.test'`)
	})

	login := func(email, pass string) (*anonClient, int) {
		a := f.anon()
		resp, _ := a.do(http.MethodPost, "/api/v1/sitzung", map[string]any{"email": email, "passwort": pass})
		return a, resp.StatusCode
	}
	// M1: Die Domäne eines Untermandanten gilt erst nach Freigabe durch den Betreiber.
	if _, code := login("anna@firma.test", "anna-pass-123"); code != http.StatusUnauthorized {
		t.Fatalf("Anmeldung vor der Freigabe: %d", code)
	}
	if f.auditCount(t, "domaene.beantragt") == 0 {
		t.Error("Antrag nicht im Audit-Log")
	}
	a := f.login("A")
	if code, _ := a.do(http.MethodPost, "/api/v1/anmeldeantraege", map[string]any{"verzeichnis": dir, "art": "domaene", "wert": "firma.test", "freigeben": true}); code != http.StatusNotFound {
		t.Errorf("Admin entscheidet Antrag: %d", code)
	}
	b := f.login("B")
	code, body := b.get("/api/v1/anmeldeantraege")
	if code != http.StatusOK || !strings.Contains(body, "firma.test") || !strings.Contains(body, "beantragt") {
		t.Fatalf("Anträge: %d %s", code, body)
	}
	if code, body := b.do(http.MethodPost, "/api/v1/anmeldeantraege", map[string]any{"verzeichnis": dir, "art": "domaene", "wert": "firma.test", "freigeben": true}); code != http.StatusNoContent {
		t.Fatalf("Freigabe: %d %s", code, body)
	}

	// Anna: Verwalterin in IT und Admin von Labor aus den Gruppen.
	anna, code := login("anna@firma.test", "anna-pass-123")
	if code != http.StatusOK {
		t.Fatalf("Anmeldung Anna: %d", code)
	}
	if _, code := login("anna@firma.test", "falsch-falsch-123"); code != http.StatusUnauthorized {
		t.Errorf("falsches Passwort: %d", code)
	}
	ac := anna.asSession("anna")
	if code, body := ac.get("/api/v1/mandanten"); code != http.StatusOK || !strings.Contains(body, tenantNames["IT"]) || strings.Contains(body, tenantNames["Werkstatt"]) {
		t.Errorf("Mandanten für Anna: %d %s", code, body)
	}
	var annaID string
	f.owner.QueryRow(ctx, `SELECT id::text FROM openexclusa.users WHERE email = 'anna@firma.test'`).Scan(&annaID)
	var role, src string
	if err := f.owner.QueryRow(ctx, `SELECT role, source FROM openexclusa.role_assignments WHERE user_id = $1 AND tenant_id = $2`, annaID, f.tenants["Labor"]).Scan(&role, &src); err != nil || role != "admin" || src != "verzeichnis" {
		t.Errorf("Rolle in Labor: %q %q %v", role, src, err)
	}
	// Otto: nur Leser in IT
	otto, code := login("otto@firma.test", "otto-pass-123")
	if code != http.StatusOK {
		t.Fatalf("Anmeldung Otto: %d", code)
	}
	oc := otto.asSession("otto")
	if code, body := oc.get("/api/v1/ich"); code != http.StatusOK || !strings.Contains(body, `"rolle":"leser"`) || strings.Contains(body, `"rolle":"admin"`) {
		t.Errorf("Otto: %d %s", code, body)
	}
	// Gustav ist im Verzeichnis gesperrt: kein Konto.
	if _, code := login("gustav@firma.test", "gustav-pass-123"); code != http.StatusUnauthorized {
		t.Errorf("Gustav: %d", code)
	}
	var n int
	f.owner.QueryRow(ctx, `SELECT count(*) FROM openexclusa.users WHERE email = 'gustav@firma.test'`).Scan(&n)
	if n != 0 {
		t.Error("Konto für gesperrten Gustav angelegt")
	}

	// Zuweisungen aus dem Verzeichnis ändert niemand von Hand.
	err := f.asUser(ctx, "A", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM openexclusa.role_assignments WHERE user_id = $1`, annaID)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "Verzeichnis") {
		t.Errorf("Rolle aus dem Verzeichnis von Hand gelöscht: %v", err)
	}
	if code, _ := a.do(http.MethodDelete, "/api/v1/benutzer/"+annaID+"/rollen/"+it, nil); code < 400 {
		t.Errorf("API entzieht Rolle aus dem Verzeichnis: %d", code)
	}
	// Das Passwort verwaltet das Verzeichnis.
	if code, _ := a.do(http.MethodPut, "/api/v1/benutzer/"+annaID+"/passwort", map[string]any{"passwort": "ganz-neues-passwort-1"}); code < 400 {
		t.Errorf("Passwort eines Verzeichniskontos gesetzt: %d", code)
	}

	// Gruppe fällt weg: Abgleich nimmt die Rollen, Anna wird gesperrt.
	before := f.auditCount(t, "verzeichnis.konto_gesperrt")
	if err := f.exec(ctx, `DELETE FROM openexclusa.directory_groups WHERE directory_id = $1 AND group_dn = $2`, dir, gAdmins); err != nil {
		t.Fatal(err)
	}
	if f.auditCount(t, "verzeichnis.gruppe_entfernt") < 2 {
		t.Error("Entfernte Zuordnung nicht im Audit-Log")
	}
	f.srv.SyncDirectories(ctx)
	var disabled bool
	f.owner.QueryRow(ctx, `SELECT disabled FROM openexclusa.users WHERE id = $1`, annaID).Scan(&disabled)
	f.owner.QueryRow(ctx, `SELECT count(*) FROM openexclusa.role_assignments WHERE user_id = $1`, annaID).Scan(&n)
	if !disabled || n != 0 || f.auditCount(t, "verzeichnis.konto_gesperrt") != before+1 {
		t.Errorf("nach dem Abgleich: gesperrt %v, Rollen %d", disabled, n)
	}
	if code, _ := ac.get("/api/v1/ich"); code == http.StatusOK {
		t.Error("Sitzung des gesperrten Kontos gilt weiter")
	}
	// Gruppe wieder da: Konto wird freigegeben.
	f.mapGroup(t, dir, it, gAdmins, it, "leser")
	f.srv.SyncDirectories(ctx)
	f.owner.QueryRow(ctx, `SELECT disabled FROM openexclusa.users WHERE id = $1`, annaID).Scan(&disabled)
	if disabled {
		t.Error("Konto bleibt nach neuer Gruppe gesperrt")
	}

	// Ohne Netzfreigabe kein Verbindungsaufbau.
	f.setNetworks(t, "{10.20.0.0/24}")
	if _, code := login("otto@firma.test", "otto-pass-123"); code != http.StatusServiceUnavailable {
		t.Errorf("Anmeldung ohne Netzfreigabe: %d", code)
	}
}

// API: Rechte, Bestätigung, Prüfungen. Admins anderer Mandanten sehen nichts.
func TestVerzeichnisAPI(t *testing.T) {
	f := shared(t)
	it := f.tenants["IT"]
	body := map[string]any{"art": "ldap", "mandant": it, "name": "AD", "url": "ldaps://dc1.firma.example", "bind_dn": "CN=svc,DC=firma,DC=example",
		"passwort": "x", "base_dn": "DC=firma,DC=example", "domaenen": []string{"firma.example"},
		"gruppen": []map[string]any{{"gruppe": "CN=G,DC=firma,DC=example", "art": "rolle", "mandant": it, "rolle": "verwalter"}}}
	g := f.login("G")
	if code, _ := g.do(http.MethodPost, "/api/v1/verzeichnisse", body); code != http.StatusForbidden {
		t.Errorf("G legt Anbindung in IT an: %d", code)
	}
	a := f.login("A")
	if code, resp := a.do(http.MethodPost, "/api/v1/verzeichnisse", body); code != http.StatusForbidden || !strings.Contains(resp, "Code") {
		t.Errorf("ohne Code: %d %s", code, resp)
	}
	bad := map[string]any{}
	for k, v := range body {
		bad[k] = v
	}
	for _, g := range []map[string]any{{"gruppe": "CN=G,DC=firma,DC=example", "art": "bereich", "mandant": it, "rolle": "admin"},
		{"gruppe": "CN=G,DC=firma,DC=example", "art": "rolle", "mandant": it, "rolle": "editor"}} {
		bad["gruppen"] = []map[string]any{g}
		if code, _ := a.do(http.MethodPost, "/api/v1/verzeichnisse", bad); code != http.StatusBadRequest {
			t.Errorf("falsche Zuordnung %v: %d", g, code)
		}
	}
	// Liste: A sieht die Anbindung von IT, G nicht.
	dir := f.addDirectory(t, it, "ldap", "Liste", "ldaps://dc2.firma.example", "", "CN=svc,DC=firma,DC=example", "geheim", "DC=firma,DC=example", "liste.example")
	f.mapGroup(t, dir, it, "CN=Lesende,DC=firma,DC=example", it, "leser")
	_, resp := a.get("/api/v1/verzeichnisse")
	if !strings.Contains(resp, "liste.example") || !strings.Contains(resp, `"rolle":"leser"`) || strings.Contains(resp, "geheim") {
		t.Errorf("Liste für A: %s", resp)
	}
	_, resp = g.get("/api/v1/verzeichnisse")
	if strings.Contains(resp, "liste.example") {
		t.Error("G sieht die Anbindung von IT")
	}
	// Ziel außerhalb des Teilbaums, unbekannte Rolle oder Art.
	for _, q := range []string{
		`INSERT INTO openexclusa.directory_groups (directory_id, tenant_id, group_dn, target_kind, target_tenant, role)
		 VALUES ($1, $2, 'CN=X,DC=firma,DC=example', 'tenant_role', $3, 'leser')`,
		`INSERT INTO openexclusa.directory_groups (directory_id, tenant_id, group_dn, target_kind, target_tenant, role)
		 VALUES ($1, $2, 'CN=X,DC=firma,DC=example', 'tenant_role', $2, 'editor')`,
		`INSERT INTO openexclusa.directory_groups (directory_id, tenant_id, group_dn, target_kind, target_tenant, role)
		 VALUES ($1, $2, 'CN=X,DC=firma,DC=example', 'level', $2, 'leser')`,
	} {
		if err := f.exec(context.Background(), q, dir, it, f.tenants["Werkstatt"]); err == nil {
			t.Errorf("Zuordnung angenommen: %s", q)
		}
	}
	// Netzfreigabe: nur der Betreiber.
	if code, _ := a.get("/api/v1/einstellungen/netzfreigabe"); code != http.StatusNotFound {
		t.Errorf("Admin liest Netzfreigabe: %d", code)
	}
	if code, _ := a.do(http.MethodPut, "/api/v1/einstellungen/netzfreigabe", map[string]any{"netze": []string{"0.0.0.0/0"}, "code": "123456"}); code == http.StatusOK {
		t.Error("Admin setzt Netzfreigabe")
	}
}

func TestVerzeichnisAnmeldungOIDC(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	p := oidctest.Start(t)
	haupt := f.tenants["Haupt"]
	ws := f.tenants["Werkstatt"]
	f.srv.dialOverride = (&net.Dialer{}).DialContext
	t.Cleanup(func() {
		f.srv.dialOverride = nil
		f.exec(context.Background(), `DELETE FROM openexclusa.users WHERE email LIKE '%@sso.test'`)
	})
	// Anbindung im Hauptmandanten: Domäne sofort frei; Gruppe → Admin in Werkstatt.
	dir := f.addDirectory(t, haupt, "oidc", "Keycloak", p.Issuer, p.CAPEM, p.ClientID, p.Secret, "groups", "sso.test")
	f.mapGroup(t, dir, haupt, "inventar-werkstatt", ws, "admin")

	sso := func(claims map[string]any, tamper func(url.Values)) (*anonClient, string) {
		p.SetUser(claims)
		c := f.anon()
		start := claims["email"].(string)
		if strings.HasSuffix(start, "@fremd.example") {
			start = "eve@sso.test" // Anmeldung beginnt mit einer Adresse der Anbindung
		}
		resp, body := c.do(http.MethodPost, "/api/v1/sitzung/sso", map[string]string{"email": start})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("SSO-Start: %d %s", resp.StatusCode, body)
		}
		var weiter struct {
			Weiterleitung string `json:"weiterleitung"`
		}
		json.Unmarshal([]byte(body), &weiter)
		pool := x509.NewCertPool()
		pool.AddCert(p.Server.Certificate())
		hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, Proxy: nil},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		r, err := hc.Get(weiter.Weiterleitung)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		loc, _ := url.Parse(r.Header.Get("Location"))
		q := loc.Query()
		if tamper != nil {
			tamper(q)
		}
		back, _ := c.do(http.MethodGet, ssoPath+"?"+q.Encode(), nil)
		return c, back.Header.Get("Location")
	}
	c, loc := sso(map[string]any{"sub": "u-1", "email": "mia@sso.test", "name": "Mia Meister", "groups": []string{"inventar-werkstatt"}}, nil)
	if loc != "/" {
		t.Fatalf("Rückkehr: %q", loc)
	}
	mc := c.asSession("mia")
	if code, body := mc.get("/api/v1/mandanten"); code != http.StatusOK || !strings.Contains(body, tenantNames["Werkstatt"]) || strings.Contains(body, tenantNames["IT"]) {
		t.Errorf("Mandanten für Mia: %d %s", code, body)
	}
	if code, body := mc.get("/api/v1/benutzer"); code != http.StatusOK || !strings.Contains(body, "g@example.com") || strings.Contains(body, "a@example.com") {
		t.Errorf("Konten für Mia: %d %s", code, body)
	}
	// Ohne passende Gruppe kein Konto.
	if _, loc := sso(map[string]any{"sub": "u-2", "email": "ole@sso.test", "name": "Ole", "groups": []string{"andere"}}, nil); loc != "/anmelden?sso=keine-rechte" {
		t.Errorf("ohne Gruppe: %q", loc)
	}
	// Manipulierter state
	if _, loc := sso(map[string]any{"sub": "u-1", "email": "mia@sso.test", "groups": []string{"inventar-werkstatt"}}, func(q url.Values) { q.Set("state", "x") }); loc != "/anmelden?sso=abgelaufen" {
		t.Errorf("falscher state: %q", loc)
	}
	// Adresse einer fremden Domäne wird nicht übernommen (M2: fester Claim, nur Domänen der Anbindung).
	if _, loc := sso(map[string]any{"sub": "u-3", "email": "eve@fremd.example", "groups": []string{"inventar-werkstatt"}}, nil); loc == "/" {
		t.Error("fremde Domäne angemeldet")
	}
	var n int
	f.owner.QueryRow(ctx, `SELECT count(*) FROM openexclusa.users WHERE email = 'eve@fremd.example'`).Scan(&n)
	if n != 0 {
		t.Error("Konto mit fremder Domäne angelegt")
	}
}
