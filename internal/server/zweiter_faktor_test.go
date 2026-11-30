// SPDX-License-Identifier: AGPL-3.0-only

package server

// Bremse für den zweiten Faktor (Migrationen 0032 und 0033): Eine
// Zwischensitzung nimmt höchstens fünf falsche Codes an, egal aus wie vielen
// Quellen sie kommen und ob nacheinander oder gleichzeitig, und viele fremde
// Quellen verdrängen weder Sperren noch bekannte Quellen.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/garrulus-it/openexclusa/internal/auth"
)

// zweiterFaktorFuerH richtet für das Konto H den zweiten Faktor ein und gibt
// das Geheimnis und den Schritt des verbrauchten Codes zurück.
func zweiterFaktorFuerH(t *testing.T, f *fixture) ([]byte, int64) {
	t.Helper()
	ctx := context.Background()
	f.owner.Exec(ctx, `SELECT openexclusa.auth_unlock('h@example.com')`)
	jar, _ := cookiejar.New(nil)
	c := &client{f: f, who: "H", http: &http.Client{Jar: jar}}
	code, body := c.do(http.MethodPost, "/api/v1/sitzung", map[string]any{"email": "h@example.com", "passwort": testPassword})
	if code != http.StatusOK {
		t.Fatalf("Anmeldung: %d %s", code, body)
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
	step := auth.TOTPStep(time.Now())
	if code, body := c.do(http.MethodPost, "/api/v1/zwei-faktor/bestaetigen", map[string]any{"code": auth.TOTPCode(secret, step)}); code != http.StatusOK {
		t.Fatalf("bestätigen: %d %s", code, body)
	}
	t.Cleanup(func() {
		f.owner.Exec(ctx, `SELECT openexclusa.auth_2fa_reset('h@example.com')`)
		f.owner.Exec(ctx, `SELECT openexclusa.auth_unlock('h@example.com')`)
	})
	return secret, step
}

// falscherCode liefert sechs Ziffern, die im erlaubten Fenster sicher nicht gelten.
func falscherCode(secret []byte, n *int) string {
	for {
		c := fmt.Sprintf("%06d", *n)
		*n++
		gilt := false
		for d := int64(-3); d <= 3; d++ {
			if auth.TOTPCode(secret, auth.TOTPStep(time.Now())+d) == c {
				gilt = true
			}
		}
		if !gilt {
			return c
		}
	}
}

// Fünf falsche Codes beenden die Zwischensitzung; das Passwort ist neu nötig.
// Ein falscher Wiederherstellungscode zählt genauso.
func TestZweiterFaktorBremse(t *testing.T) {
	f := shared(t)
	for _, art := range []string{"code", "wiederherstellungscode"} {
		t.Run(art, func(t *testing.T) {
			secret, step := zweiterFaktorFuerH(t, f)
			jar, _ := cookiejar.New(nil)
			c := &client{f: f, who: "H", http: &http.Client{Jar: jar}}
			if code, body := c.do(http.MethodPost, "/api/v1/sitzung", map[string]any{"email": "h@example.com", "passwort": testPassword}); code != http.StatusOK ||
				!strings.Contains(body, `"zweiter_faktor":true`) {
				t.Fatalf("zweiter Faktor nicht verlangt: %d %s", code, body)
			}
			n := 0
			for i := 1; i <= 5; i++ {
				falsch := falscherCode(secret, &n)
				if art == "wiederherstellungscode" {
					falsch = fmt.Sprintf("kein-code-%d", i)
				}
				code, body := c.do(http.MethodPost, "/api/v1/sitzung/zweiter-faktor", map[string]any{"code": falsch})
				if code != http.StatusUnauthorized {
					t.Fatalf("Versuch %d: %d %s", i, code, body)
				}
				if ended := strings.Contains(body, "Zu viele falsche Codes"); ended != (i == 5) {
					t.Fatalf("Versuch %d: Sitzung beendet = %v: %s", i, ended, body)
				}
			}
			// Auch ein richtiger Code hilft jetzt nicht mehr.
			if code, body := c.do(http.MethodPost, "/api/v1/sitzung/zweiter-faktor", map[string]any{"code": auth.TOTPCode(secret, step+1)}); code != http.StatusUnauthorized ||
				!strings.Contains(body, "abgelaufen") {
				t.Fatalf("Zwischensitzung nach fünf Fehlern noch gültig: %d %s", code, body)
			}
		})
	}
}

// Dieselbe Zwischensitzung aus vielen Quellen: Auch dann werden höchstens
// fünf falsche Codes geprüft, und der richtige gilt danach nicht mehr. Vor
// 0032 nahm sie beliebig viele an, weil nur je Quelle gezählt wurde.
func TestZweiterFaktorVieleQuellen(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	secret, step := zweiterFaktorFuerH(t, f)
	h := f.srv.Handler()
	call := func(remote, path string, in any, cookies []*http.Cookie) *httptest.ResponseRecorder {
		b, _ := json.Marshal(in)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = remote
		for _, ck := range cookies {
			req.AddCookie(ck)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	rec := call("10.200.0.1:40000", "/api/v1/sitzung", map[string]any{"email": "h@example.com", "passwort": testPassword}, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"zweiter_faktor":true`) {
		t.Fatalf("Schritt 1: %d %s", rec.Code, rec.Body.String())
	}
	pending := rec.Result().Cookies()
	if len(pending) == 0 {
		t.Fatal("kein Cookie der Zwischensitzung")
	}
	// 110 Quellen im Kreis, je Besuch vier falsche Codes: unter der Sperre je
	// Quelle (fünf), über der Zahl gemerkter Quellen (100).
	n, geprueft, beendet := 0, 0, 0
	for q := 0; q < 150; q++ {
		remote := fmt.Sprintf("10.201.0.%d:41000", q%110+1)
		for i := 0; i < 4; i++ {
			rec := call(remote, "/api/v1/sitzung/zweiter-faktor", map[string]any{"code": falscherCode(secret, &n)}, pending)
			body := rec.Body.String()
			switch {
			case rec.Code != http.StatusUnauthorized:
				t.Fatalf("falscher Code: %d %s", rec.Code, body)
			case strings.Contains(body, "ungültig oder wurde schon verwendet"):
				geprueft++
			case strings.Contains(body, "Zu viele falsche Codes"):
				geprueft++
				beendet++
			}
		}
	}
	if geprueft != 5 || beendet != 1 {
		t.Errorf("geprüfte falsche Codes: %d (erlaubt fünf), Sitzung beendet: %d mal", geprueft, beendet)
	}
	rec = call("10.202.0.1:42000", "/api/v1/sitzung/zweiter-faktor", map[string]any{"code": auth.TOTPCode(secret, step+1)}, pending)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "abgelaufen") {
		t.Errorf("richtiger Code nach dem Raten angenommen: %d %s", rec.Code, rec.Body.String())
	}
	var n2 int
	if err := f.owner.QueryRow(ctx, `SELECT count(*) FROM openexclusa.sessions s JOIN openexclusa.users u ON u.id = s.user_id
		WHERE u.email = 'h@example.com' AND s.kind = 'zweiter_faktor'`).Scan(&n2); err != nil || n2 != 0 {
		t.Errorf("Zwischensitzungen übrig: %d (%v)", n2, err)
	}
	// Der richtige Weg bleibt offen: neues Passwort, dann der Code.
	rec = call("10.202.0.2:42000", "/api/v1/sitzung", map[string]any{"email": "h@example.com", "passwort": testPassword}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("neue Anmeldung: %d %s", rec.Code, rec.Body.String())
	}
	rec = call("10.202.0.2:42000", "/api/v1/sitzung/zweiter-faktor", map[string]any{"code": auth.TOTPCode(secret, step+1)}, rec.Result().Cookies())
	if rec.Code != http.StatusOK {
		t.Errorf("richtiger Code in neuer Zwischensitzung: %d %s", rec.Code, rec.Body.String())
	}
}

// Der Konto-Takt gilt auch im zweiten Schritt: Hat das Konto schon viele
// Fehlversuche, wartet ein Code aus einer unbekannten Quelle wie ein Passwort.
func TestZweiterFaktorKontoTakt(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	secret, _ := zweiterFaktorFuerH(t, f)
	user, err := f.id(ctx, `SELECT id::text FROM openexclusa.users WHERE email = 'h@example.com'`)
	if err != nil {
		t.Fatal(err)
	}
	for range 8 {
		b := make([]byte, 32)
		rand.Read(b)
		if _, err := f.owner.Exec(ctx, `SELECT openexclusa.auth_login_failed($1, $2)`, user, b); err != nil {
			t.Fatal(err)
		}
	}
	var waits []time.Duration
	old := f.srv.loginWait
	f.srv.loginWait = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	t.Cleanup(func() { f.srv.loginWait = old })
	h := f.srv.Handler()
	call := func(remote, path string, in any, cookies []*http.Cookie) *httptest.ResponseRecorder {
		b, _ := json.Marshal(in)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = remote
		for _, ck := range cookies {
			req.AddCookie(ck)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	rec := call("10.203.0.1:40000", "/api/v1/sitzung", map[string]any{"email": "h@example.com", "passwort": testPassword}, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"zweiter_faktor":true`) {
		t.Fatalf("Schritt 1: %d %s", rec.Code, rec.Body.String())
	}
	before := len(waits)
	n := 0
	rec = call("10.203.0.2:40000", "/api/v1/sitzung/zweiter-faktor", map[string]any{"code": falscherCode(secret, &n)}, rec.Result().Cookies())
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("falscher Code: %d %s", rec.Code, rec.Body.String())
	}
	if len(waits) != before+1 || waits[before] <= 0 {
		t.Errorf("zweiter Schritt ohne Wartezeit des Kontos: %v", waits[before:])
	}
}

// Die Zählung trifft nur Zwischensitzungen: Eine volle Sitzung bleibt, auch
// wenn die Funktion mit ihrer Kennung aufgerufen wird. Die Sitzungsrolle darf
// beide Funktionen nicht aufrufen.
func TestZweiterFaktorNurZwischensitzung(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	f.login("H")
	var before, after int
	count := `SELECT count(*) FROM openexclusa.sessions s JOIN openexclusa.users u ON u.id = s.user_id
		WHERE u.email = 'h@example.com' AND s.kind = 'voll'`
	if err := f.owner.QueryRow(ctx, count).Scan(&before); err != nil || before == 0 {
		t.Fatalf("keine volle Sitzung: %d (%v)", before, err)
	}
	for range 6 {
		var left int
		if err := f.owner.QueryRow(ctx, `SELECT openexclusa.session_factor_attempt(s.token_hash)
			FROM openexclusa.sessions s JOIN openexclusa.users u ON u.id = s.user_id
			WHERE u.email = 'h@example.com' AND s.kind = 'voll' LIMIT 1`).Scan(&left); err != nil || left != -1 {
			t.Fatalf("volle Sitzung bekommt einen Versuch: %d (%v)", left, err)
		}
	}
	if err := f.owner.QueryRow(ctx, count).Scan(&after); err != nil || after != before {
		t.Errorf("volle Sitzungen vorher %d, nachher %d (%v)", before, after, err)
	}
	for _, q := range []string{
		`SELECT openexclusa.session_factor_attempt(sha256('x'))`,
		`SELECT openexclusa.auth_factor_gate(gen_random_uuid(), sha256('x'))`,
	} {
		if _, err := f.pool.Exec(ctx, q); err == nil || !strings.Contains(err.Error(), "42501") {
			t.Errorf("Sitzungsrolle darf %s: %v", q, err)
		}
	}
}

// Viele fremde Quellen verdrängen weder Sperren noch bekannte Quellen.
func TestQuellenVerdraengung(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	user, err := f.id(ctx, `SELECT id::text FROM openexclusa.users WHERE email = 'h@example.com'`)
	if err != nil {
		t.Fatal(err)
	}
	f.owner.Exec(ctx, `SELECT openexclusa.auth_unlock('h@example.com')`)
	t.Cleanup(func() { f.owner.Exec(ctx, `SELECT openexclusa.auth_unlock('h@example.com')`) })
	src := func() []byte {
		b := make([]byte, 32)
		rand.Read(b)
		return b
	}
	known, locked := src(), src()
	if _, err := f.owner.Exec(ctx, `SELECT openexclusa.auth_login_succeeded($1, $2)`, user, known); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		f.owner.Exec(ctx, `SELECT openexclusa.auth_login_failed($1, $2)`, user, locked)
	}
	for range 150 {
		if _, err := f.owner.Exec(ctx, `SELECT openexclusa.auth_login_failed($1, $2)`, user, src()); err != nil {
			t.Fatal(err)
		}
	}
	var isKnown, isLocked bool
	var n int
	if err := f.owner.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM openexclusa.login_sources WHERE user_id = $1 AND source_hash = $2 AND last_success IS NOT NULL),
		openexclusa.auth_source_locked($1, $3), (SELECT count(*) FROM openexclusa.login_sources WHERE user_id = $1 AND last_success IS NULL AND NOT coalesce(locked_until > now(), false))`, user, known, locked).
		Scan(&isKnown, &isLocked, &n); err != nil {
		t.Fatal(err)
	}
	if !isKnown || !isLocked {
		t.Errorf("verdrängt: bekannt %v, gesperrt %v", isKnown, isLocked)
	}
	if n > 100 {
		t.Errorf("%d Quellen gespeichert", n)
	}
	// Die bekannte Quelle wartet nicht, obwohl das Konto viele Fehler hat.
	var wait int
	f.owner.QueryRow(ctx, `SELECT openexclusa.auth_login_gate($1, $2)`, user, known).Scan(&wait)
	if wait != 0 {
		t.Errorf("bekannte Quelle wartet: %d", wait)
	}
}

// anfragen liefert einen Aufrufer, der jede Anfrage aus einer frei gewählten
// Adresse stellt.
func anfragen(f *fixture) func(remote, path string, in any, cookies []*http.Cookie) *httptest.ResponseRecorder {
	h := f.srv.Handler()
	return func(remote, path string, in any, cookies []*http.Cookie) *httptest.ResponseRecorder {
		b, _ := json.Marshal(in)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = remote
		for _, ck := range cookies {
			req.AddCookie(ck)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
}

// stoss schickt alle Versuche gleichzeitig und zählt, wie viele Codes der
// Server geprüft hat (Antwort „ungültig“ oder „Zu viele falsche Codes“) und
// wie oft er eine Zwischensitzung beendet hat.
func stoss(call func(remote, path string, in any, cookies []*http.Cookie) *httptest.ResponseRecorder,
	versuche []versuch) (geprueft, beendet int) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	start := make(chan struct{})
	for _, v := range versuche {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			body := call(v.remote, "/api/v1/sitzung/zweiter-faktor", map[string]any{"code": v.code}, v.cookies).Body.String()
			mu.Lock()
			defer mu.Unlock()
			switch {
			case strings.Contains(body, "ungültig oder wurde schon verwendet"):
				geprueft++
			case strings.Contains(body, "Zu viele falsche Codes"):
				geprueft++
				beendet++
			}
		}()
	}
	close(start)
	wg.Wait()
	return geprueft, beendet
}

type versuch struct {
	remote  string
	code    string
	cookies []*http.Cookie
}

// Viele Codes gleichzeitig: Der Server bucht jeden Versuch, bevor er den Code
// prüft. Vor 0033 zählte er erst danach; gleichzeitige Codes waren dann alle
// schon an Sperre, Takt und Zähler vorbei (200 von 200 geprüft).
func TestZweiterFaktorGleichzeitig(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	// Wartezeiten des Konto-Takts nicht absitzen.
	old := f.srv.loginWait
	f.srv.loginWait = func(context.Context, time.Duration) error { return nil }
	t.Cleanup(func() { f.srv.loginWait = old })
	call := anfragen(f)
	anmelden := func(t *testing.T, remote string) []*http.Cookie {
		t.Helper()
		rec := call(remote, "/api/v1/sitzung", map[string]any{"email": "h@example.com", "passwort": testPassword}, nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"zweiter_faktor":true`) {
			t.Fatalf("Schritt 1 aus %s: %d %s", remote, rec.Code, rec.Body.String())
		}
		return rec.Result().Cookies()
	}
	fehlversuche := func(t *testing.T) int {
		t.Helper()
		var n int
		if err := f.owner.QueryRow(ctx, `SELECT failed_logins FROM openexclusa.users WHERE email = 'h@example.com'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Eine Zwischensitzung, 200 Codes aus 200 Quellen: genau fünf geprüft.
	t.Run("eine Zwischensitzung", func(t *testing.T) {
		secret, step := zweiterFaktorFuerH(t, f)
		pending := anmelden(t, "10.204.0.1:40000")
		n := 0
		var vs []versuch
		for i := range 200 {
			vs = append(vs, versuch{fmt.Sprintf("10.205.%d.%d:41000", i/250, i%250+1), falscherCode(secret, &n), pending})
		}
		geprueft, beendet := stoss(call, vs)
		if geprueft != 5 || beendet != 1 {
			t.Errorf("geprüfte Codes: %d (erlaubt fünf), Sitzung beendet: %d mal", geprueft, beendet)
		}
		rec := call("10.204.0.2:40000", "/api/v1/sitzung/zweiter-faktor", map[string]any{"code": auth.TOTPCode(secret, step+1)}, pending)
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "abgelaufen") {
			t.Errorf("richtiger Code nach dem Stoß angenommen: %d %s", rec.Code, rec.Body.String())
		}
	})

	// Viele Zwischensitzungen, jede mit fünf Codes, alles aus fremden Quellen:
	// Der Konto-Takt lässt fünf Versuche ohne Wartezeit durch, dann wächst der
	// Abstand (0, 1, 3, 7, 15 und 30 Sekunden); was länger als 30 Sekunden
	// warten müsste, wird abgewiesen. Mehr als ein Dutzend kann ein Stoß
	// deshalb nicht prüfen lassen, egal wie viele Zwischensitzungen offen sind.
	t.Run("viele Zwischensitzungen", func(t *testing.T) {
		secret, _ := zweiterFaktorFuerH(t, f)
		n := 0
		var vs []versuch
		for i := range 30 {
			pending := anmelden(t, fmt.Sprintf("10.206.0.%d:40000", i+1))
			for j := range 5 {
				vs = append(vs, versuch{fmt.Sprintf("10.207.%d.%d:41000", i, j+1), falscherCode(secret, &n), pending})
			}
		}
		geprueft, _ := stoss(call, vs)
		if geprueft < 5 || geprueft > 12 {
			t.Errorf("geprüfte Codes in einem Stoß über 30 Zwischensitzungen: %d (erwartet 5 bis 12)", geprueft)
		}
		if n := fehlversuche(t); n != geprueft {
			t.Errorf("gebuchte Fehlversuche %d, geprüfte Codes %d", n, geprueft)
		}
	})

	// Aus einer bekannten Quelle gilt kein Takt. Dort begrenzt die Sperre der
	// Quelle: höchstens fünf Versuche, auch gleichzeitig und über mehrere
	// Zwischensitzungen. (Es können weniger sein, weil ein abgewiesener
	// Versuch seine Zwischensitzung beendet.)
	t.Run("bekannte Quelle", func(t *testing.T) {
		secret, step := zweiterFaktorFuerH(t, f)
		const bekannt = "10.208.0.1:40000"
		rec := call(bekannt, "/api/v1/sitzung/zweiter-faktor", map[string]any{"code": auth.TOTPCode(secret, step+1)}, anmelden(t, bekannt))
		if rec.Code != http.StatusOK {
			t.Fatalf("Anmeldung aus der bekannten Quelle: %d %s", rec.Code, rec.Body.String())
		}
		n := 0
		var vs []versuch
		for i := range 4 {
			pending := anmelden(t, fmt.Sprintf("10.209.0.%d:40000", i+1))
			for range 4 {
				vs = append(vs, versuch{bekannt, falscherCode(secret, &n), pending})
			}
		}
		geprueft, _ := stoss(call, vs)
		if geprueft > 5 {
			t.Errorf("geprüfte Codes aus der bekannten Quelle: %d (erlaubt fünf)", geprueft)
		}
		if n := fehlversuche(t); n != 5 {
			t.Errorf("gebuchte Versuche aus der bekannten Quelle: %d (erwartet fünf)", n)
		}
		var locked bool
		if err := f.owner.QueryRow(ctx, `SELECT count(*) = 1 FROM openexclusa.login_sources s JOIN openexclusa.users u ON u.id = s.user_id
			WHERE u.email = 'h@example.com' AND s.last_success IS NOT NULL AND s.locked_until > now()`).Scan(&locked); err != nil || !locked {
			t.Errorf("bekannte Quelle nach fünf Versuchen nicht gesperrt (%v)", err)
		}
	})
}

// Eine gesperrte Quelle kommt im zweiten Schritt nicht zum Zug: Auch der
// richtige Code wird nicht geprüft, die Zwischensitzung endet, und gebucht
// wird nichts.
func TestZweiterFaktorGesperrteQuelle(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	secret, step := zweiterFaktorFuerH(t, f)
	call := anfragen(f)
	user, err := f.id(ctx, `SELECT id::text FROM openexclusa.users WHERE email = 'h@example.com'`)
	if err != nil {
		t.Fatal(err)
	}
	const gesperrt = "10.212.0.2:40000"
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.RemoteAddr = gesperrt
	for range 5 {
		if _, err := f.owner.Exec(ctx, `SELECT openexclusa.auth_login_failed($1, $2)`, user, f.srv.loginSource(req)); err != nil {
			t.Fatal(err)
		}
	}
	rec := call("10.212.0.1:40000", "/api/v1/sitzung", map[string]any{"email": "h@example.com", "passwort": testPassword}, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"zweiter_faktor":true`) {
		t.Fatalf("Schritt 1: %d %s", rec.Code, rec.Body.String())
	}
	pending := rec.Result().Cookies()
	rec = call(gesperrt, "/api/v1/sitzung/zweiter-faktor", map[string]any{"code": auth.TOTPCode(secret, step+1)}, pending)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "Anmeldung fehlgeschlagen") {
		t.Errorf("richtiger Code aus gesperrter Quelle: %d %s", rec.Code, rec.Body.String())
	}
	var sitzungen, fehl int
	if err := f.owner.QueryRow(ctx, `SELECT (SELECT count(*) FROM openexclusa.sessions WHERE user_id = $1 AND kind = 'zweiter_faktor'),
		(SELECT failed_logins FROM openexclusa.users WHERE id = $1)`, user).Scan(&sitzungen, &fehl); err != nil {
		t.Fatal(err)
	}
	if sitzungen != 0 {
		t.Errorf("Zwischensitzung nach dem Versuch aus gesperrter Quelle noch da")
	}
	if fehl != 5 {
		t.Errorf("abgewiesener Versuch gebucht: %d Fehlversuche, erwartet 5", fehl)
	}
}

// Die Schranke entscheidet unter der Sperre der Kontozeile: Ein Versuch, der
// auf einen anderen wartet, sieht dessen Buchungen. Ohne die Sperre läse er
// den Stand der Quelle vorher und käme an einer frischen Sperre vorbei.
func TestZweiterFaktorSchrankeWartet(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	user, err := f.id(ctx, `SELECT id::text FROM openexclusa.users WHERE email = 'h@example.com'`)
	if err != nil {
		t.Fatal(err)
	}
	f.owner.Exec(ctx, `SELECT openexclusa.auth_unlock('h@example.com')`)
	t.Cleanup(func() { f.owner.Exec(ctx, `SELECT openexclusa.auth_unlock('h@example.com')`) })
	src := make([]byte, 32)
	rand.Read(src)

	tx, err := f.owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT 1 FROM openexclusa.users WHERE id = $1 FOR UPDATE`, user); err != nil {
		t.Fatal(err)
	}
	type ergebnis struct {
		wait int
		err  error
	}
	done := make(chan ergebnis, 1)
	go func() {
		var e ergebnis
		e.err = f.srv.svc.QueryRow(ctx, `SELECT openexclusa.auth_factor_gate($1, $2)`, user, src).Scan(&e.wait)
		done <- e
	}()
	// Warten, bis der Aufruf an der Kontozeile hängt.
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		select {
		case e := <-done:
			t.Fatalf("der Aufruf wartet nicht auf die Kontozeile: %d (%v)", e.wait, e.err)
		default:
		}
		var waiting int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE NOT granted AND pid <> pg_backend_pid()`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("der Aufruf wartet nicht auf die Kontozeile")
		}
	}
	// Inzwischen wird die Quelle gesperrt, wie durch einen fünften Versuch.
	if _, err := tx.Exec(ctx, `INSERT INTO openexclusa.login_sources (user_id, source_hash, failures, last_failed, locked_until)
		VALUES ($1, $2, 5, now(), now() + interval '10 minutes')`, user, src); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case e := <-done:
		if e.err != nil || e.wait != -1 {
			t.Errorf("Versuch trotz frischer Sperre der Quelle: %d (%v), erwartet -1", e.wait, e.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("der Aufruf kommt nach dem Commit nicht zurück")
	}
}
