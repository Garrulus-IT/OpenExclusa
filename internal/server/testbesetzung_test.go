// SPDX-License-Identifier: AGPL-3.0-only

package server

// Feste Testbesetzung („Pflicht-Tests für Rechte“ der Produktfamilie):
//
//	Beispiel GmbH (Haupt)
//	├── IT-Service (IT)
//	│   └── Labor
//	└── Werkstatt
//
//	H  Admin des Hauptmandanten
//	A  Admin von IT (verwaltet damit auch Labor)
//	V  Verwalter in IT
//	L  Leser in IT
//	U  Admin von Labor (Kind von IT)
//	G  Admin von Werkstatt (Geschwister von IT)
//	B  Betreiber, Konto im Hauptmandanten, ohne Rolle
//	X  gesperrtes Konto, Verwalter in IT
//
// Jeder Mandant trägt ein eigenes Geheimwort (als Benennung „Fußzeile“ und
// damit auch im Audit-Log) und, außer Labor, eine Anbindung an ein
// Verzeichnis mit eigenem Namen. Die Tests rufen jede Stelle für jede Person
// ab und prüfen, dass genau die erwarteten Geheimwörter erscheinen.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/garrulus-it/openexclusa/internal/auth"
	"github.com/garrulus-it/openexclusa/internal/db"
	"github.com/garrulus-it/openexclusa/internal/dbtest"
)

var testParams = auth.Params{Memory: 8 * 1024, Time: 1, Threads: 1, KeyLen: 32, SaltLen: 16}

const testPassword = "richtig-langes-passwort-1"

type fixture struct {
	t       *testing.T
	srv     *Server
	ts      *httptest.Server
	owner   *pgx.Conn
	pool    *pgxpool.Pool
	svc     *pgxpool.Pool     // Dienst-Rolle
	users   map[string]string // Kürzel → Konto-ID
	tenants map[string]string // Haupt, IT, Labor, Werkstatt
	dirs    map[string]string // IT, Werkstatt → Anbindung
	secret  map[string]string // Mandant → Geheimwort
	db      *dbtest.DB
}

// Namen der Mandanten und Anbindungen (auch Kanarien: wer sie nicht sehen
// darf, darf sie in keiner Antwort finden).
var (
	tenantNames = map[string]string{"Haupt": "Beispiel GmbH", "IT": "IT-Service", "Labor": "Labor", "Werkstatt": "Werkstatt"}
	allTenants  = []string{"Haupt", "IT", "Labor", "Werkstatt"}
	people      = []string{"H", "A", "V", "L", "U", "G", "B", "X"}
	// sees: Mandanten, die eine Person sieht (Rolle im Mandanten oder darüber).
	sees = map[string][]string{"H": {"Haupt", "IT", "Labor", "Werkstatt"}, "A": {"IT", "Labor"}, "V": {"IT", "Labor"},
		"L": {"IT", "Labor"}, "U": {"Labor"}, "G": {"Werkstatt"}, "B": {}, "X": {}}
	// administers: Mandanten, die eine Person verwaltet.
	administers = map[string][]string{"H": {"Haupt", "IT", "Labor", "Werkstatt"}, "A": {"IT", "Labor"}, "V": {}, "L": {},
		"U": {"Labor"}, "G": {"Werkstatt"}, "B": {}, "X": {}}
	// roleOf: Mandant, in dem die Person ihre Rolle hat (B hat keine).
	roleOf = map[string]string{"H": "Haupt", "A": "IT", "V": "IT", "L": "IT", "U": "Labor", "G": "Werkstatt", "X": "IT"}
	home   = map[string]string{"H": "Haupt", "A": "IT", "V": "IT", "L": "IT", "U": "Labor", "G": "Werkstatt", "B": "Haupt", "X": "IT"}
)

var (
	fixOnce sync.Once
	fixVal  *fixture
	fixErr  error
)

// shared: eine Testbesetzung für das ganze Paket (Datenbank anlegen und
// migrieren dauert). Tests, die Rechte ändern, räumen selbst auf.
func shared(t *testing.T) *fixture {
	t.Helper()
	fixOnce.Do(func() { fixVal, fixErr = newFixture() })
	if errors.Is(fixErr, dbtest.ErrSkip) {
		t.Skip(fixErr)
	}
	if fixErr != nil {
		t.Fatal(fixErr)
	}
	fixVal.t = t
	return fixVal
}

func TestMain(m *testing.M) {
	code := m.Run()
	if fixVal != nil {
		fixVal.ts.Close()
		fixVal.pool.Close()
		fixVal.svc.Close()
		fixVal.owner.Close(context.Background())
		fixVal.dbClose()
	}
	os.Exit(code)
}

func (f *fixture) dbClose() { f.db.Close() }

func newFixture() (*fixture, error) {
	ctx := context.Background()
	d, err := dbtest.New(ctx)
	if err != nil {
		return nil, err
	}
	owner, err := pgx.ConnectConfig(ctx, d.OwnerCfg)
	if err != nil {
		return nil, err
	}
	if _, err := db.Migrate(ctx, owner); err != nil {
		return nil, err
	}
	pcfg, err := pgxpool.ParseConfig("")
	if err != nil {
		return nil, err
	}
	pcfg.ConnConfig = d.AppCfg.Copy()
	pool, err := pgxpool.NewWithConfig(ctx, pcfg)
	if err != nil {
		return nil, err
	}
	if err := CheckAppRole(ctx, pool); err != nil {
		return nil, err
	}
	scfg, err := pgxpool.ParseConfig("")
	if err != nil {
		return nil, err
	}
	scfg.ConnConfig = d.SvcCfg.Copy()
	svc, err := pgxpool.NewWithConfig(ctx, scfg)
	if err != nil {
		return nil, err
	}
	if err := CheckServiceRole(ctx, pool, svc); err != nil {
		return nil, err
	}
	key := make([]byte, auth.KeySize)
	rand.Read(key)
	f := &fixture{db: d, owner: owner, pool: pool, svc: svc, users: map[string]string{}, tenants: map[string]string{},
		dirs: map[string]string{}, secret: map[string]string{}}
	f.ts = httptest.NewUnstartedServer(nil)
	f.ts.Start()
	base, _ := url.Parse(f.ts.URL)
	base.Host = strings.Replace(base.Host, "127.0.0.1", "localhost", 1)
	p := testParams
	srv, err := New(Config{BaseURL: base, PasswordParams: &p, LoginsPerMinutePerIP: 10000, UserRequestsPerMinute: 100000},
		pool, svc, key)
	if err != nil {
		return nil, err
	}
	f.srv = srv
	f.ts.Config.Handler = srv.Handler()
	if err := f.build(ctx); err != nil {
		return nil, err
	}
	return f, nil
}

func (f *fixture) exec(ctx context.Context, sql string, args ...any) error {
	_, err := f.owner.Exec(ctx, sql, args...)
	return err
}

func (f *fixture) id(ctx context.Context, sql string, args ...any) (string, error) {
	var id string
	err := f.owner.QueryRow(ctx, sql, args...).Scan(&id)
	return id, err
}

// asUser führt SQL als Anwendung im Kontext einer Person aus (wie die API).
func (f *fixture) asUser(ctx context.Context, who string, fn func(pgx.Tx) error) error {
	return f.srv.withUser(ctx, f.users[who], fn)
}

func (f *fixture) build(ctx context.Context) error {
	hash, err := auth.HashPassword(testPassword, testParams)
	if err != nil {
		return err
	}
	// Zwei-Faktor freiwillig, damit die Matrix ohne Codes läuft; die Pflicht
	// prüft TestZweiFaktorPflicht eigens.
	if err := f.exec(ctx, `UPDATE openexclusa.settings SET mfa_policy = 'freiwillig'`); err != nil {
		return err
	}
	if f.tenants["Haupt"], err = f.id(ctx, `INSERT INTO openexclusa.tenants (name) VALUES ($1) RETURNING id::text`, tenantNames["Haupt"]); err != nil {
		return err
	}
	for _, t := range []struct{ key, parent string }{{"IT", "Haupt"}, {"Labor", "IT"}, {"Werkstatt", "Haupt"}} {
		if f.tenants[t.key], err = f.id(ctx, `INSERT INTO openexclusa.tenants (parent_id, name) VALUES ($1, $2) RETURNING id::text`,
			f.tenants[t.parent], tenantNames[t.key]); err != nil {
			return err
		}
	}
	for _, p := range people {
		id, err := f.id(ctx, `INSERT INTO openexclusa.users (tenant_id, email, display_name, password_hash) VALUES ($1, $2, $3, $4) RETURNING id::text`,
			f.tenants[home[p]], strings.ToLower(p)+"@example.com", "Person "+p, hash)
		if err != nil {
			return err
		}
		f.users[p] = id
	}
	roles := []struct{ who, tenant, role string }{{"H", "Haupt", "admin"}, {"A", "IT", "admin"}, {"V", "IT", "verwalter"},
		{"L", "IT", "leser"}, {"U", "Labor", "admin"}, {"G", "Werkstatt", "admin"}, {"X", "IT", "verwalter"}}
	for _, r := range roles {
		if err := f.exec(ctx, `INSERT INTO openexclusa.role_assignments (user_id, tenant_id, role) VALUES ($1, $2, $3)`,
			f.users[r.who], f.tenants[r.tenant], r.role); err != nil {
			return err
		}
	}
	if err := f.exec(ctx, `UPDATE openexclusa.users SET platform_operator = true, totp_enabled = true, totp_secret_enc = '\x00' WHERE id = $1`, f.users["B"]); err != nil {
		return err
	}
	if err := f.exec(ctx, `UPDATE openexclusa.users SET disabled = true WHERE id = $1`, f.users["X"]); err != nil {
		return err
	}
	// Geheimwort je Mandant als Benennung, angelegt vom jeweiligen Admin über
	// RLS (wie die API); der Trigger schreibt es ins Audit-Log des Mandanten.
	admins := map[string]string{"Haupt": "H", "IT": "A", "Labor": "U", "Werkstatt": "G"}
	for _, t := range allTenants {
		f.secret[t] = "geheimwort-" + strings.ToLower(t)
		err := f.asUser(ctx, admins[t], func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO openexclusa.labels (tenant_id, key, lang, one) VALUES ($1, 'text.fusszeile', 'de', $2)`,
				f.tenants[t], f.secret[t])
			return err
		})
		if err != nil {
			return fmt.Errorf("Benennung %s: %w", t, err)
		}
	}
	// Anbindungen an ein Verzeichnis in IT und Werkstatt (Name = Kanarie).
	for _, t := range []string{"IT", "Werkstatt"} {
		id, err := f.id(ctx, `INSERT INTO openexclusa.directories (tenant_id, kind, name, url, bind_dn, bind_pass_enc, base_dn)
			VALUES ($1, 'ldap', $2, 'ldaps://dc.firma.example', 'CN=svc,DC=firma,DC=example', $3, 'DC=firma,DC=example') RETURNING id::text`,
			f.tenants[t], "anbindung-"+strings.ToLower(t), make([]byte, 40))
		if err != nil {
			return fmt.Errorf("Anbindung %s: %w", t, err)
		}
		f.dirs[t] = id
	}
	return nil
}

func newID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// --- HTTP-Client je Person --------------------------------------------------

type client struct {
	f    *fixture
	who  string
	http *http.Client
	csrf string
}

// login legt eine Sitzung direkt in der Datenbank an (die Anmeldung selbst
// prüft TestAnmeldung). So bekommt auch der gesperrte X eine „Sitzung“, die
// der Server ablehnen muss.
func (f *fixture) login(who string) *client {
	f.t.Helper()
	ctx := context.Background()
	raw := make([]byte, 32)
	rand.Read(raw)
	th, _ := hashToken(base64.RawURLEncoding.EncodeToString(raw))
	if err := f.exec(ctx, `INSERT INTO openexclusa.sessions (token_hash, user_id, kind, idle, expires_at)
		VALUES ($1, $2, 'voll', interval '1 hour', now() + interval '1 hour')`, th, f.users[who]); err != nil {
		f.t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	u, _ := url.Parse(f.ts.URL)
	jar.SetCookies(u, []*http.Cookie{{Name: sessionCookie, Value: base64.RawURLEncoding.EncodeToString(raw), Path: "/"}})
	c := &client{f: f, who: who, csrf: f.srv.csrfToken(th), http: &http.Client{Jar: jar, Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	return c
}

func (c *client) do(method, path string, body any) (int, string) {
	c.f.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.f.ts.URL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.f.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (c *client) get(path string) (int, string) { return c.do(http.MethodGet, path, nil) }
