// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/garrulus-it/openexclusa/internal/auth"
	"github.com/garrulus-it/openexclusa/internal/db"
	"github.com/garrulus-it/openexclusa/internal/dbtest"
	"github.com/garrulus-it/openexclusa/internal/pki"
)

// leereInstallation: frische, migrierte Datenbank ohne Hauptmandanten.
type leereInstallation struct {
	d     *dbtest.DB
	owner *pgx.Conn
	svc   *pgxpool.Pool
	key   []byte
}

func neueLeereInstallation(t *testing.T) *leereInstallation {
	t.Helper()
	ctx := context.Background()
	d, err := dbtest.New(ctx)
	if errors.Is(err, dbtest.ErrSkip) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	owner, err := pgx.ConnectConfig(ctx, d.OwnerCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { owner.Close(context.Background()) })
	if _, err := db.Migrate(ctx, owner); err != nil {
		t.Fatal(err)
	}
	cfg, _ := pgxpool.ParseConfig("")
	cfg.ConnConfig = d.SvcCfg.Copy()
	svc, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	key := make([]byte, auth.KeySize)
	rand.Read(key)
	return &leereInstallation{d: d, owner: owner, svc: svc, key: key}
}

// neuesToken setzt ein Einrichtungs-Token wie `openexclusa einrichtungslink`.
func (li *leereInstallation) neuesToken(t *testing.T) string {
	t.Helper()
	raw, hash, err := NewSetupToken()
	if err != nil {
		t.Fatal(err)
	}
	tag, err := li.owner.Exec(context.Background(), `UPDATE openexclusa.setup_state SET token_hash = $1, expires_at = now() + interval '2 hours'
		WHERE done_at IS NULL`, hash)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("Token: %v %d", err, tag.RowsAffected())
	}
	return raw
}

type setupClient struct {
	t    *testing.T
	base string
	http *http.Client
}

func (c *setupClient) do(method, path string, body any, hdr ...string) (int, map[string]any) {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.base+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	b, _ := io.ReadAll(resp.Body)
	json.Unmarshal(b, &out)
	if out == nil {
		out = map[string]any{"roh": string(b)}
	}
	return resp.StatusCode, out
}

// Einrichtung im Browser von Anfang bis Ende: vorläufiges Zertifikat,
// Token, Zertifikat, Fertig. Danach ist alles angelegt und der Link
// verbraucht.
func TestEinrichtungImBrowser(t *testing.T) {
	li := neueLeereInstallation(t)
	ctx := context.Background()
	if open, err := SetupOpen(ctx, li.svc); err != nil || !open {
		t.Fatalf("Einrichtung nicht offen: %v %v", open, err)
	}
	if err := EnsureSetupCert(ctx, li.svc, li.key, []string{"localhost", "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	// Ein zweiter Aufruf überschreibt nichts.
	var first string
	li.owner.QueryRow(ctx, `SELECT cert_pem FROM openexclusa.https_material`).Scan(&first)
	if err := EnsureSetupCert(ctx, li.svc, li.key, []string{"localhost"}); err != nil {
		t.Fatal(err)
	}
	var second string
	li.owner.QueryRow(ctx, `SELECT cert_pem FROM openexclusa.https_material`).Scan(&second)
	if first != second {
		t.Fatal("vorläufiges Zertifikat überschrieben")
	}
	h, err := LoadHTTPS(ctx, li.svc, li.key)
	if err != nil {
		t.Fatal(err)
	}
	p := testParams
	setup, err := NewSetup(li.svc, li.key, &p)
	if err != nil {
		t.Fatal(err)
	}
	// Wie im Betrieb: nur GetCertificate, keine festen Zertifikate (httptest
	// setzte eigene, die ohne SNI Vorrang hätten).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: setup.Handler()}
	go hs.Serve(tls.NewListener(ln, h.TLSConfig()))
	defer hs.Close()
	// Der Browser vertraut genau dem vorläufigen Zertifikat (Fingerabdruck).
	leaf, _ := pki.ParseCertPEM([]byte(first))
	want := pki.SHA256Hex(leaf)
	pin := &tls.Config{InsecureSkipVerify: true, VerifyConnection: func(cs tls.ConnectionState) error {
		if got := pki.SHA256Hex(cs.PeerCertificates[0]); got != want {
			return errors.New("anderes Zertifikat: " + got)
		}
		return nil
	}}
	jar, _ := cookiejar.New(nil)
	c := &setupClient{t: t, base: "https://" + ln.Addr().String(), http: &http.Client{Jar: jar, Timeout: 20 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: pin},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}

	if code, _ := c.do(http.MethodGet, "/api/v1/einrichtung", nil); code != http.StatusForbidden {
		t.Fatalf("ohne Token: %d", code)
	}
	if code, body := c.do(http.MethodPost, "/api/v1/einrichtung/start", map[string]any{"token": "falsch"}, "X-Sprache", "en"); code != http.StatusForbidden ||
		!strings.Contains(body["fehler"].(string), "setup link is invalid") {
		t.Fatalf("falsches Token: %d %v", code, body)
	}
	raw := li.neuesToken(t)
	if code, _ := c.do(http.MethodPost, "/api/v1/einrichtung/start", map[string]any{"token": raw}, "Origin", "https://fremd.example"); code != http.StatusForbidden {
		t.Fatalf("fremder Ursprung: %d", code)
	}
	code, body := c.do(http.MethodPost, "/api/v1/einrichtung/start", map[string]any{"token": raw})
	if code != http.StatusOK {
		t.Fatalf("Start: %d %v", code, body)
	}
	if a, _ := body["adressen"].([]any); len(a) == 0 || a[0] != "127.0.0.1" {
		t.Fatalf("Vorschlag: %v", body["adressen"])
	}
	// Alles andere als die Seite der Einrichtung führt dorthin; die API sonst nicht.
	if code, _ := c.do(http.MethodGet, "/geraete", nil); code != http.StatusFound {
		t.Fatalf("Umleitung: %d", code)
	}
	if code, _ := c.do(http.MethodGet, "/api/v1/geraete", nil); code != http.StatusServiceUnavailable {
		t.Fatalf("API während der Einrichtung: %d", code)
	}

	admin := map[string]any{"name": "Alex Admin", "email": "Admin@Example.com", "passwort": "einrichtung-passwort-1"}
	names := []string{"konten.example.com", "127.0.0.1"}
	if code, body := c.do(http.MethodPost, "/api/v1/einrichtung/fertig", map[string]any{"mandant": "Beispiel GmbH", "admin": admin, "adressen": names}); code != http.StatusBadRequest {
		t.Fatalf("ohne Zertifikat: %d %v", code, body)
	}
	if code, body := c.do(http.MethodPost, "/api/v1/einrichtung/https", map[string]any{"art": "eigene-ca", "adressen": []string{"*.example.com"}}); code != http.StatusBadRequest {
		t.Fatalf("Platzhalter angenommen: %d %v", code, body)
	}
	code, body = c.do(http.MethodPost, "/api/v1/einrichtung/https", map[string]any{"art": "eigene-ca", "adressen": names})
	if code != http.StatusOK || body["ca_fingerabdruck"] == nil || !strings.Contains(body["wurzel_pem"].(string), "BEGIN CERTIFICATE") {
		t.Fatalf("eigene Wurzel: %d %v", code, body)
	}
	if code, _ := c.do(http.MethodPost, "/api/v1/einrichtung/fertig", map[string]any{"mandant": "Beispiel GmbH",
		"admin": map[string]any{"name": "Alex Admin", "email": "admin@example.com", "passwort": "kurz"}, "adressen": names}); code != http.StatusBadRequest {
		t.Fatalf("kurzes Passwort: %d", code)
	}
	if code, _ := c.do(http.MethodPost, "/api/v1/einrichtung/fertig", map[string]any{"mandant": "Beispiel GmbH", "admin": admin,
		"adressen": []string{"anders.example.com"}}); code != http.StatusBadRequest {
		t.Fatalf("Adressen passen nicht zum Zertifikat: %d", code)
	}
	code, body = c.do(http.MethodPost, "/api/v1/einrichtung/fertig", map[string]any{"mandant": " Beispiel GmbH ", "admin": admin, "adressen": names})
	if code != http.StatusOK || body["adresse"] != "https://konten.example.com" {
		t.Fatalf("Fertig: %d %v", code, body)
	}
	select {
	case <-setup.Done():
	default:
		t.Fatal("Einrichtung nicht beendet")
	}
	if code, _ := c.do(http.MethodPost, "/api/v1/einrichtung/start", map[string]any{"token": raw}); code != http.StatusGone {
		t.Fatalf("zweimal: %d", code)
	}

	// In der Datenbank: Mandant, Admin (Betreiber, zweiter Faktor fehlt
	// noch), Adresse, Zertifikat, Einrichtung zu, Audit.
	var tenant, email string
	var op, totp bool
	if err := li.owner.QueryRow(ctx, `SELECT t.name, u.email, u.platform_operator, u.totp_enabled FROM openexclusa.users u
		JOIN openexclusa.tenants t ON t.id = u.tenant_id JOIN openexclusa.role_assignments r ON r.user_id = u.id AND r.role = 'admin'
		WHERE t.parent_id IS NULL`).Scan(&tenant, &email, &op, &totp); err != nil {
		t.Fatal(err)
	}
	if tenant != "Beispiel GmbH" || email != "admin@example.com" || !op || totp {
		t.Fatalf("angelegt: %q %q %v %v", tenant, email, op, totp)
	}
	if open, _ := SetupOpen(ctx, li.svc); open {
		t.Fatal("Einrichtung noch offen")
	}
	in, err := ReadInstall(ctx, li.svc)
	if err != nil || in.BaseURL == nil || *in.BaseURL != "https://konten.example.com" || strings.Join(in.Names, ",") != "konten.example.com,127.0.0.1" {
		t.Fatalf("Adresse: %v %v", in, err)
	}
	var n int
	li.owner.QueryRow(ctx, `SELECT count(*) FROM openexclusa.audit_log WHERE action IN ('installation.eingerichtet', 'betreiber.ernannt')`).Scan(&n)
	if n != 2 {
		t.Fatalf("Audit: %d", n)
	}
	var token []byte
	li.owner.QueryRow(ctx, `SELECT token_hash FROM openexclusa.setup_state`).Scan(&token)
	if token != nil {
		t.Fatal("Token nicht gelöscht")
	}
	// Das wirksame Zertifikat gilt über die eigene Wurzel für die Adresse.
	if err := h.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	info := h.info()
	if info["art"] != "eigene-ca" || info["ca_fingerabdruck"] == nil {
		t.Fatalf("HTTPS: %v", info)
	}
	pool := x509.NewCertPool()
	pool.AddCert(h.ca.Cert)
	if _, err := h.cert.Leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "konten.example.com"}); err != nil {
		t.Fatal(err)
	}
	// Die Einrichtung lässt sich nicht noch einmal öffnen.
	if _, err := li.svc.Exec(ctx, `SELECT openexclusa.https_setup_init('x', '\x00', '{a}')`); err == nil {
		t.Fatal("vorläufiges Zertifikat nach der Einrichtung angenommen")
	}

	// Erneuerung: erst 30 Tage vor Ablauf, und nie über ein neueres Zertifikat.
	if ok, err := h.RenewIfDue(ctx); err != nil || ok {
		t.Fatalf("zu früh erneuert: %v %v", ok, err)
	}
	old := h.row.certPEM
	h.now = func() time.Time { return h.cert.Leaf.NotAfter.Add(-10 * 24 * time.Hour) }
	if ok, err := h.RenewIfDue(ctx); err != nil || !ok {
		t.Fatalf("nicht erneuert: %v %v", ok, err)
	}
	if h.row.certPEM == old {
		t.Fatal("altes Zertifikat")
	}
	var stale bool
	li.svc.QueryRow(ctx, `SELECT openexclusa.https_renew($1, $2, '\x00')`, old, old).Scan(&stale)
	if stale {
		t.Fatal("verspätete Erneuerung überschreibt das neue Zertifikat")
	}
	// Die Dienst-Rolle ändert ein Zertifikat nur über die Funktionen.
	if _, err := li.svc.Exec(ctx, `UPDATE openexclusa.https_material SET names = '{boese.example}'`); err == nil {
		t.Fatal("Dienst-Rolle schreibt https_material direkt")
	}
}

// Wer auf der Shell einrichtet, schließt die Einrichtung im Browser.
func TestEinrichtenAufDerShellSchliesst(t *testing.T) {
	li := neueLeereInstallation(t)
	ctx := context.Background()
	raw := li.neuesToken(t)
	if err := Bootstrap(ctx, li.owner, "Beispiel GmbH", "admin@example.com", "Alex Admin", "shell-passwort-lang-1", testParams); err != nil {
		t.Fatal(err)
	}
	if open, _ := SetupOpen(ctx, li.svc); open {
		t.Fatal("Einrichtung nach `einrichten` noch offen")
	}
	var ok bool
	li.svc.QueryRow(ctx, `SELECT openexclusa.setup_check($1)`, setupHash(raw)).Scan(&ok)
	if ok {
		t.Fatal("Link gilt noch")
	}
}

// Verwaltung → Installation: nur der Betreiber, neue Wurzel und Hochladen nur
// mit Code; hinter einem Proxy nur lesen. Die Wurzel ist öffentlich.
func TestHTTPSVerwaltung(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	// Hinter einem Proxy (die Testbesetzung): lesen ja, ändern nein.
	b, secret := operatorClient(t, f)
	if code, body := b.get("/api/v1/einstellungen/https"); code != http.StatusOK || !strings.Contains(body, `"aktiv":false`) {
		t.Fatalf("lesen ohne HTTPS: %d %s", code, body)
	}
	if code, _ := b.do(http.MethodPut, "/api/v1/einstellungen/https", map[string]any{"art": "erneuern"}); code != http.StatusConflict {
		t.Fatalf("ändern ohne HTTPS: %d", code)
	}
	if code, _ := b.get(WurzelPfad); code != http.StatusNotFound {
		t.Fatalf("Wurzel ohne HTTPS: %d", code)
	}

	// Mit HTTPS durch OpenExclusa: Material wie nach der Einrichtung.
	names := []string{"konten.example.com"}
	sm, err := newOwnCA(f.srv.key, names, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.exec(ctx, `INSERT INTO openexclusa.https_material (kind, cert_pem, key_enc, ca_cert_pem, ca_key_enc, names)
		VALUES ('eigene-ca', $1, $2, $3, $4, $5)`, sm.cert, sm.key, sm.caCert, sm.caKey, names); err != nil {
		t.Fatal(err)
	}
	h, err := LoadHTTPS(ctx, f.svc, f.srv.key)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.cfg.HTTPS = h
	t.Cleanup(func() {
		f.srv.cfg.HTTPS = nil
		f.exec(context.Background(), `DELETE FROM openexclusa.https_material`)
	})
	for _, who := range []string{"A", "H"} {
		c := f.login(who)
		if code, _ := c.get("/api/v1/einstellungen/https"); code != http.StatusNotFound {
			t.Errorf("%s liest HTTPS: %d", who, code)
		}
		if code, _ := c.do(http.MethodPut, "/api/v1/einstellungen/https", map[string]any{"art": "erneuern"}); code != http.StatusNotFound {
			t.Errorf("%s erneuert: %d", who, code)
		}
	}
	if code, body := b.get("/api/v1/einstellungen/https"); code != http.StatusOK || !strings.Contains(body, `"art":"eigene-ca"`) {
		t.Fatalf("lesen: %d %s", code, body)
	}
	fp := h.Fingerprint()
	if code, body := b.do(http.MethodPut, "/api/v1/einstellungen/https", map[string]any{"art": "erneuern"}); code != http.StatusOK {
		t.Fatalf("erneuern: %d %s", code, body)
	}
	if h.Fingerprint() == fp {
		t.Fatal("nach dem Erneuern dasselbe Zertifikat")
	}
	caFP := pki.SHA256Hex(h.ca.Cert)
	if code, _ := b.do(http.MethodPut, "/api/v1/einstellungen/https", map[string]any{"art": "eigene-ca"}); code != http.StatusForbidden {
		t.Fatalf("neue Wurzel ohne Code: %d", code)
	}
	if code, body := b.do(http.MethodPut, "/api/v1/einstellungen/https", map[string]any{"art": "eigene-ca",
		"code": auth.TOTPCode(secret, auth.TOTPStep(time.Now())+1)}); code != http.StatusOK {
		t.Fatalf("neue Wurzel: %d %s", code, body)
	}
	if pki.SHA256Hex(h.ca.Cert) == caFP {
		t.Fatal("Wurzel nicht neu")
	}
	// Hochladen: falscher Name wird abgelehnt.
	other, _ := pki.NewHTTPSCA([]string{"anders.example.com"}, time.Now())
	m, _ := other.HTTPSLeaf([]string{"anders.example.com"}, time.Now())
	keyPEM := pemKey(t, m.KeyDER)
	if code, body := b.do(http.MethodPut, "/api/v1/einstellungen/https", map[string]any{"art": "hochgeladen",
		"zertifikat": string(m.CertPEM), "schluessel": keyPEM, "code": "000000"}); code != http.StatusBadRequest {
		t.Fatalf("fremder Name: %d %s", code, body)
	}
	// Die Wurzel gibt es ohne Anmeldung.
	resp, err := http.Get(f.ts.URL + WurzelPfad)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Contains(pemBytes, []byte("BEGIN CERTIFICATE")) {
		t.Fatalf("Wurzel: %d", resp.StatusCode)
	}
	if f.auditCount(t, "https.geaendert") < 2 {
		t.Fatal("kein Audit-Eintrag")
	}
	// Adresse ändern: nur mit Code; ohne Neustart-Funktion meldet die Antwort keinen Neustart.
	if code, _ := b.do(http.MethodPut, "/api/v1/einstellungen/adresse", map[string]any{"adressen": []string{"neu.example.com"}}); code != http.StatusForbidden {
		t.Fatalf("Adresse ohne Code: %d", code)
	}
	// Jeder Code gilt nur einmal: den letzten Schritt zurücksetzen, statt 30 Sekunden zu warten.
	step := auth.TOTPStep(time.Now())
	f.exec(ctx, `UPDATE openexclusa.users SET totp_last_step = $1 WHERE id = $2`, step-1, f.users["B"])
	if code, body := b.do(http.MethodPut, "/api/v1/einstellungen/adresse", map[string]any{"adressen": []string{"neu.example.com"},
		"code": auth.TOTPCode(secret, step)}); code != http.StatusOK || !strings.Contains(body, `"adresse":"https://neu.example.com"`) {
		t.Fatalf("Adresse: %d %s", code, body)
	}
	t.Cleanup(func() { f.exec(context.Background(), `UPDATE openexclusa.settings SET base_url = NULL, names = NULL`) })
	if strings.Join(h.Names(), ",") != "neu.example.com" {
		t.Fatalf("Namen: %v", h.Names())
	}
}

func pemKey(t *testing.T, der []byte) string {
	t.Helper()
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}
