// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/garrulus-it/openexclusa/internal/auth"
	"github.com/garrulus-it/openexclusa/internal/i18n"
	"github.com/garrulus-it/openexclusa/internal/pki"
	"github.com/garrulus-it/openexclusa/internal/webui"
)

// Einrichtung im Browser. Solange sie offen ist, läuft statt des Servers nur
// dieser kleine Server: Er liefert die Seite /einrichtung und die API
// /api/v1/einrichtung/…, sonst nichts.
//
// Zugang nur mit dem Token aus dem Link, den `openexclusa installieren`
// ausgibt (…/einrichtung#<Token>). Das Token steht im Fragment, kommt also
// nicht in Logs; die Seite tauscht es gegen ein HttpOnly-Cookie und entfernt
// es aus der Adresszeile. In der Datenbank liegt nur sein SHA-256; jede
// Anfrage prüft es dort (setup_check), „Fertig“ (setup_finish) löscht es in
// derselben Transaktion, in der alles angelegt wird. Die Einrichtung
// arbeitet mit der Dienst-Rolle.

// SetupTokenTTL: so lange gilt ein Einrichtungslink.
const SetupTokenTTL = 2 * time.Hour

const setupCookie = "oi_einrichtung"

// NewSetupToken erzeugt ein Token und seinen Hash (für die Datenbank).
func NewSetupToken() (raw string, hash []byte, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	raw = base64.RawURLEncoding.EncodeToString(b)
	h := sha256.Sum256([]byte(raw))
	return raw, h[:], nil
}

func setupHash(raw string) []byte {
	h := sha256.Sum256([]byte(raw))
	return h[:]
}

// setupSession: Zwischenstand (nur im Speicher; nach einem Neustart fängt man
// beim Zertifikat neu an).
type setupSession struct {
	https   *sealedMaterial
	touched time.Time
}

// Setup ist der Server der Einrichtung.
type Setup struct {
	svc     *pgxpool.Pool
	key     []byte
	params  auth.Params
	now     func() time.Time
	ui      fs.FS
	limiter *ipLimiter

	mu       sync.Mutex
	sessions map[string]*setupSession // Hash (hex) → Zwischenstand
	done     chan struct{}
	once     sync.Once
}

// NewSetup erstellt den Server der Einrichtung. svc: Verbindung der
// Dienst-Rolle. params: Kosten für den Passwort-Hash (nil = Standard).
func NewSetup(svc *pgxpool.Pool, key []byte, params *auth.Params) (*Setup, error) {
	if len(key) != auth.KeySize {
		return nil, errors.New("Hauptschlüssel muss 32 Bytes lang sein")
	}
	p := auth.DefaultParams
	if params != nil {
		p = *params
	}
	return &Setup{svc: svc, key: key, params: p, now: time.Now, ui: webui.FS(),
		limiter: newIPLimiter(30, time.Minute), sessions: map[string]*setupSession{}, done: make(chan struct{})}, nil
}

// Done ist geschlossen, sobald die Einrichtung abgeschlossen ist.
func (s *Setup) Done() <-chan struct{} { return s.done }

// Handler: Seite und API der Einrichtung.
func (s *Setup) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/einrichtung/start", s.handleStart)
	mux.Handle("GET /api/v1/einrichtung", s.auth(s.handleState))
	mux.Handle("POST /api/v1/einrichtung/https", s.auth(s.handleHTTPS))
	mux.Handle("POST /api/v1/einrichtung/fertig", s.auth(s.handleFinish))
	mux.HandleFunc("GET /api/v1/gesund", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "einrichtung": true})
	})
	mux.HandleFunc("GET /api/v1/sprache", s.handleLanguage)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusServiceUnavailable, "Die Einrichtung ist noch nicht abgeschlossen.")
	})
	ui := uiHandler(s.ui, "") // die Einrichtung läuft immer ohne Basis-Pfad
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Nur die Seite der Einrichtung und Dateien der Oberfläche; alles
		// andere führt dorthin.
		if r.URL.Path != "/einrichtung" && path.Ext(r.URL.Path) == "" {
			http.Redirect(w, r, "/einrichtung", http.StatusFound)
			return
		}
		ui.ServeHTTP(w, r)
	})
	return withLanguage(s.headers(s.origin(mux)))
}

func (s *Setup) headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// origin: Die Adresse der Installation steht noch nicht fest; verändernde
// Anfragen müssen vom selben Ursprung kommen, unter dem die Seite geladen ist.
func (s *Setup) origin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			scheme := "http"
			if r.TLS != nil {
				scheme = "https"
			}
			if o := r.Header.Get("Origin"); o != "" && o != scheme+"://"+r.Host {
				writeError(w, http.StatusForbidden, "Anfrage von fremdem Ursprung abgelehnt.")
				return
			}
			if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
				writeError(w, http.StatusForbidden, "Anfrage von fremdem Ursprung abgelehnt.")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// handleLanguage: Texte der Oberfläche mit den Standard-Benennungen (es gibt
// noch keinen Mandanten).
func (s *Setup) handleLanguage(w http.ResponseWriter, r *http.Request) {
	lang := r.URL.Query().Get("sprache")
	if lang != "de" && lang != "en" {
		lang = i18n.FromAcceptLanguage(r.Header.Get("Accept-Language"))
	}
	tx := i18n.New(lang, nil)
	cat := i18n.Catalog(lang)
	for k, v := range cat {
		cat[k] = tx.Fill(v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"sprache": lang, "texte": cat, "benennungen": tx.Effective()})
}

func (s *Setup) ip(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	a, _ := netip.ParseAddr(host)
	return a.Unmap()
}

// check prüft ein Token gegen die Datenbank (mit Begrenzung je Adresse).
func (s *Setup) check(w http.ResponseWriter, r *http.Request, raw string) (string, bool) {
	select {
	case <-s.done:
		writeError(w, http.StatusGone, "Die Einrichtung ist abgeschlossen. Bitte anmelden.")
		return "", false
	default:
	}
	if !s.limiter.allow(s.ip(r), s.now()) {
		writeError(w, http.StatusTooManyRequests, "Zu viele Versuche. Bitte eine Minute warten.")
		return "", false
	}
	if raw == "" || len(raw) > 64 {
		writeError(w, http.StatusForbidden, "Einrichtungslink fehlt oder ist ungültig.")
		return "", false
	}
	h := setupHash(raw)
	var ok bool
	if err := s.svc.QueryRow(r.Context(), `SELECT openexclusa.setup_check($1)`, h).Scan(&ok); err != nil {
		internalError(w, "einrichtung", err)
		return "", false
	}
	if !ok {
		writeError(w, http.StatusForbidden, "Der Einrichtungslink ist ungültig oder abgelaufen. Einen neuen gibt „sudo openexclusa einrichtungslink“ aus.")
		return "", false
	}
	return hex.EncodeToString(h), true
}

type setupCtxKey struct{}

func (s *Setup) auth(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(setupCookie)
		raw := ""
		if err == nil {
			raw = c.Value
		}
		id, ok := s.check(w, r, raw)
		if !ok {
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), setupCtxKey{}, [2]string{id, raw})))
	})
}

func (s *Setup) session(r *http.Request) (*setupSession, string, string) {
	v := r.Context().Value(setupCtxKey{}).([2]string)
	s.mu.Lock()
	defer s.mu.Unlock()
	// Zwischenstände anderer (alter) Tokens verwerfen: es gibt nur einen Link.
	for k := range s.sessions {
		if k != v[0] {
			delete(s.sessions, k)
		}
	}
	ss := s.sessions[v[0]]
	if ss == nil {
		ss = &setupSession{}
		s.sessions[v[0]] = ss
	}
	ss.touched = s.now()
	return ss, v[0], v[1]
}

func (s *Setup) handleStart(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token string `json:"token"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if _, ok := s.check(w, r, in.Token); !ok {
		return
	}
	http.SetCookie(w, &http.Cookie{Name: setupCookie, Value: in.Token, Path: "/api/v1/einrichtung",
		MaxAge: int(SetupTokenTTL / time.Second), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	writeJSON(w, http.StatusOK, s.proposals(r))
}

func (s *Setup) handleState(w http.ResponseWriter, r *http.Request) {
	ss, _, _ := s.session(r)
	out := s.proposals(r)
	s.mu.Lock()
	if ss.https != nil {
		out["https"] = httpsInfoOf(ss.https)
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

// proposals: Vorschläge für die Felder der Einrichtung. Die Adresse, unter
// der die Seite geöffnet ist, steht vorn.
func (s *Setup) proposals(r *http.Request) map[string]any {
	names := HostNames()
	h, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		h = r.Host
	}
	h = strings.Trim(h, "[]")
	if n, err := pki.NormalizeNames([]string{h}); err == nil && n[0] != "localhost" {
		names = append([]string{n[0]}, slices.DeleteFunc(names, func(x string) bool { return x == n[0] })...)
	}
	return map[string]any{"adressen": names, "token_gueltig_min": int(SetupTokenTTL / time.Minute)}
}

type setupHTTPSIn struct {
	Art        string   `json:"art"` // "eigene-ca" oder "hochgeladen"
	Adressen   []string `json:"adressen"`
	Zertifikat string   `json:"zertifikat"`
	Schluessel string   `json:"schluessel"`
}

// handleHTTPS: Schritt „HTTPS“. Erzeugt die eigene Wurzel für die Adressen
// oder prüft ein hochgeladenes Zertifikat; gespeichert wird erst mit „Fertig“.
func (s *Setup) handleHTTPS(w http.ResponseWriter, r *http.Request) {
	var in setupHTTPSIn
	if !readJSONMax(w, r, &in, 128<<10) {
		return
	}
	names, err := pki.NormalizeNames(in.Adressen)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Adresse: "+err.Error()+".")
		return
	}
	now := s.now()
	var sm *sealedMaterial
	switch in.Art {
	case "eigene-ca":
		if sm, err = newOwnCA(s.key, names, now); err != nil {
			internalError(w, "einrichtung", err)
			return
		}
	case "hochgeladen":
		m, err := pki.ParseUploaded([]byte(in.Zertifikat), []byte(in.Schluessel), names, now)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error()+".")
			return
		}
		if sm, err = sealMaterial(s.key, "hochgeladen", m, nil, names); err != nil {
			internalError(w, "einrichtung", err)
			return
		}
	default:
		writeError(w, http.StatusBadRequest, "Art: eigene-ca oder hochgeladen.")
		return
	}
	ss, _, _ := s.session(r)
	s.mu.Lock()
	ss.https = sm
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, httpsInfoOf(sm))
}

type setupFinishIn struct {
	Mandant string `json:"mandant"`
	Admin   struct {
		Name     string `json:"name"`
		Email    string `json:"email"`
		Passwort string `json:"passwort"`
	} `json:"admin"`
	Adressen []string `json:"adressen"`
}

func validEmail(e string) error {
	at := strings.IndexByte(e, '@')
	if len(e) < 3 || len(e) > 254 || at <= 0 || at == len(e)-1 || strings.Count(e, "@") != 1 ||
		strings.ContainsFunc(e, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return errors.New("Bitte eine gültige E-Mail-Adresse angeben.")
	}
	return nil
}

// handleFinish: „Fertig“. Prüft alles, legt alles in einer Transaktion an und
// schließt die Einrichtung.
func (s *Setup) handleFinish(w http.ResponseWriter, r *http.Request) {
	var in setupFinishIn
	if !readJSON(w, r, &in) {
		return
	}
	fail := func(msg string) { writeError(w, http.StatusBadRequest, msg) }
	tenant := strings.TrimSpace(in.Mandant)
	if l := len([]rune(tenant)); l < 1 || l > 100 || strings.ContainsFunc(tenant, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		fail("Name des Hauptmandanten: 1 bis 100 Zeichen.")
		return
	}
	name := strings.TrimSpace(in.Admin.Name)
	if l := len([]rune(name)); l < 1 || l > 100 || strings.ContainsFunc(name, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		fail("Name des Admins: 1 bis 100 Zeichen.")
		return
	}
	email := strings.ToLower(strings.TrimSpace(in.Admin.Email))
	if err := validEmail(email); err != nil {
		fail(err.Error())
		return
	}
	if err := auth.ValidateNewPassword(in.Admin.Passwort, email); err != nil {
		fail(err.Error())
		return
	}
	names, err := pki.NormalizeNames(in.Adressen)
	if err != nil {
		fail("Adresse: " + err.Error() + ".")
		return
	}
	ss, id, raw := s.session(r)
	s.mu.Lock()
	https := ss.https
	s.mu.Unlock()
	if https == nil || !slices.Equal(https.names, names) {
		fail("Das HTTPS-Zertifikat passt nicht zu den Adressen. Bitte im Schritt „Adresse und HTTPS“ neu erzeugen oder hochladen.")
		return
	}
	pwHash, err := auth.HashPassword(in.Admin.Passwort, s.params)
	if err != nil {
		internalError(w, "einrichtung", err)
		return
	}
	baseURL := "https://" + HostForURL(names[0])
	_, err = s.svc.Exec(r.Context(), `SELECT openexclusa.setup_finish($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
		setupHash(raw), tenant, email, name, pwHash, baseURL, names, https.kind, https.cert, https.key, https.caCert, https.caKey)
	if err != nil {
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "42501" {
			writeError(w, http.StatusForbidden, "Der Einrichtungslink ist ungültig oder abgelaufen.")
			return
		}
		writeDBError(w, "einrichtung", err)
		return
	}
	s.mu.Lock()
	delete(s.sessions, id)
	s.mu.Unlock()
	slog.Info("Einrichtung abgeschlossen", "mandant", tenant, "adresse", baseURL)
	http.SetCookie(w, &http.Cookie{Name: setupCookie, Value: "", Path: "/api/v1/einrichtung", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	writeJSON(w, http.StatusOK, map[string]any{"fertig": true, "adresse": baseURL, "https": httpsInfoOf(https)})
	s.once.Do(func() { close(s.done) })
}
