// SPDX-License-Identifier: AGPL-3.0-only

// Package server ist das Programm hinter OpenExclusa: API, Anmeldung,
// Verwaltung und die eingebettete Oberfläche. Was jemand sehen darf,
// entscheidet die Datenbank per Row-Level Security; der Server prüft dieselben
// Regeln noch einmal und antwortet bei „nicht sichtbar“ wie bei „gibt es
// nicht“.
package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/garrulus-it/openexclusa/internal/auth"
	"github.com/garrulus-it/openexclusa/internal/webui"
)

// Config sind die Startoptionen.
type Config struct {
	// BaseURL ist die öffentliche Adresse, z. B. https://konten.example.com.
	BaseURL *url.URL
	// Issuer erscheint in der Authenticator-App.
	Issuer string

	SessionIdle     time.Duration // Leerlauf bis zur Abmeldung
	SessionLifetime time.Duration // absolute Höchstdauer (Admins kürzer, siehe session_max_for)
	PendingLifetime time.Duration // Zeit für die Eingabe des Codes

	// TrustedProxies: Nur von diesen Adressen wird X-Forwarded-For übernommen.
	TrustedProxies []netip.Prefix
	// Origins: weitere erlaubte Ursprünge neben BaseURL.
	Origins []string

	// HTTPS: Zertifikat der Oberfläche, wenn OpenExclusa TLS selbst macht
	// (nil: Reverse Proxy oder Zertifikat aus Dateien).
	HTTPS *HTTPS
	// ModeFromEnv: Betriebsart aus den Startoptionen (OPENEXCLUSA_BASIS_URL);
	// die Einstellung im Browser wirkt dann erst, wenn sie dort fehlt.
	ModeFromEnv bool
	// Restart: Server neu starten (nach einer neuen Adresse); nil = keiner.
	Restart func()
	// Container: Betrieb mit Docker (openexclusa container). Dann gibt es die
	// Sicherung im Browser; gesichert wird im Container der Datenbank.
	Container bool

	PasswordParams        *auth.Params
	MaxConcurrentHashes   int
	LoginsPerMinutePerIP  int
	UserRequestsPerMinute int

	// DirectoryDial ersetzt das Wählen zum Verzeichnis (nur die Klick-Demo:
	// AD im Speicher, cmd/openexclusa-demo). Das Programm setzt es nie.
	DirectoryDial func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (c *Config) setDefaults() {
	if c.Issuer == "" {
		c.Issuer = "OpenExclusa"
	}
	if c.SessionIdle == 0 {
		c.SessionIdle = 8 * time.Hour
	}
	if c.SessionLifetime == 0 {
		c.SessionLifetime = 7 * 24 * time.Hour
	}
	if c.PendingLifetime == 0 {
		c.PendingLifetime = 5 * time.Minute
	}
	if c.PasswordParams == nil {
		p := auth.DefaultParams
		c.PasswordParams = &p
	}
	if c.MaxConcurrentHashes == 0 {
		c.MaxConcurrentHashes = 4
	}
	if c.UserRequestsPerMinute <= 0 {
		c.UserRequestsPerMinute = userRate
	}
	if c.LoginsPerMinutePerIP == 0 {
		c.LoginsPerMinutePerIP = 20
	}
}

// Server hält Datenbank, Schlüssel und Begrenzungen.
type Server struct {
	cfg Config
	// Zusammengeführtes Erscheinungsbild je Mandant ("" = Installation).
	brandMu    sync.Mutex
	brandCache map[string]brandEntry
	base       string // Basis-Pfad aus BaseURL, "" für die Wurzel (basis.go)
	pool       *pgxpool.Pool
	// svc: zweite Verbindung mit der Dienst-Rolle (openexclusa_dienst). Nur
	// sie darf Anmeldung, Sitzungen, Schlüssel-Prüfung und Hintergrundläufe
	// aufrufen. pool (openexclusa_app) trägt alles, was im Namen einer Person
	// oder ohne Anmeldung (public_*) läuft. So erreicht eingeschleustes SQL in
	// einer Abfrage für Inhalte weder Passwort-Hashes noch fremde Sitzungen.
	svc         *pgxpool.Pool
	key         []byte // Hauptschlüssel (HTTPS-Material verschlüsseln)
	csrfKey     []byte
	boxKey      []byte
	sourceKey   []byte
	recoveryKey []byte
	ssoKeyVal   []byte
	// dialOverride: nur für Tests (Verzeichnis und Identity Provider auf 127.0.0.1)
	dialOverride func(ctx context.Context, network, addr string) (net.Conn, error)
	loginWait    func(ctx context.Context, d time.Duration) error
	// mailDialOverride: nur für Tests (SMTP-Gegenstelle auf 127.0.0.1)
	mailDialOverride func(ctx context.Context, network, addr string) (net.Conn, error)
	mailWake         chan struct{}
	writes           *writeGate
	// webhookTransport: nur für Tests (Empfänger auf 127.0.0.1 mit eigenem Zertifikat)
	webhookTransport http.RoundTripper
	hashSem          chan struct{}
	limiter          *ipLimiter
	users            *userGate
	dummyHash        string
	now              func() time.Time
	ui               fs.FS
}

// New erstellt den Server. pool ist die Verbindung der Sitzungsrolle
// (openexclusa_app), svc die der Dienst-Rolle (openexclusa_dienst); key ist
// der 32-Byte-Hauptschlüssel. Nur wo es genau eine Verbindung gibt
// (Tests), dürfen pool und svc dieselbe sein.
func New(cfg Config, pool, svc *pgxpool.Pool, key []byte) (*Server, error) {
	if svc == nil {
		return nil, errors.New("Verbindung der Dienst-Rolle fehlt")
	}
	if len(key) != auth.KeySize {
		return nil, errors.New("Hauptschlüssel muss 32 Bytes lang sein")
	}
	if err := CheckBaseURL(cfg.BaseURL); err != nil {
		return nil, err
	}
	if err := CheckTrustedProxies(cfg.TrustedProxies); err != nil {
		return nil, err
	}
	cfg.setDefaults()
	dummy, err := auth.HashPassword("dummy-passwort-fuer-gleiche-laufzeit", *cfg.PasswordParams)
	if err != nil {
		return nil, err
	}
	return &Server{
		cfg:          cfg,
		base:         basePath(cfg.BaseURL),
		pool:         pool,
		svc:          svc,
		csrfKey:      deriveKey(key, "openexclusa csrf v1"),
		boxKey:       deriveKey(key, "openexclusa secretbox v1"),
		sourceKey:    deriveKey(key, "openexclusa login-quelle v1"),
		recoveryKey:  deriveKey(key, "openexclusa wiederherstellung v1"),
		ssoKeyVal:    deriveKey(key, "openexclusa sso v1"),
		loginWait:    sleepCtx,
		hashSem:      make(chan struct{}, cfg.MaxConcurrentHashes),
		limiter:      newIPLimiter(cfg.LoginsPerMinutePerIP, time.Minute),
		users:        newUserGate(cfg.UserRequestsPerMinute),
		dummyHash:    dummy,
		now:          time.Now,
		ui:           webui.FS(),
		mailWake:     make(chan struct{}, 1),
		writes:       newWriteGate(),
		dialOverride: cfg.DirectoryDial,
	}, nil
}

// deriveKey leitet zweckgebundene Schlüssel ab.
func deriveKey(master []byte, purpose string) []byte {
	m := hmac.New(sha256.New, master)
	m.Write([]byte(purpose))
	return m.Sum(nil)
}

func (s *Server) csrfToken(tokenHash []byte) string {
	m := hmac.New(sha256.New, s.csrfKey)
	m.Write(tokenHash)
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// Handler liefert alle Routen mit der Sicherheits-Middleware.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	protected := func(h http.HandlerFunc) http.Handler { return s.requireSession(false, h) }

	// Anmeldung
	mux.HandleFunc("POST /api/v1/sitzung", s.handleLogin)
	mux.HandleFunc("POST /api/v1/sitzung/zweiter-faktor", s.handleSecondFactor)
	mux.HandleFunc("POST /api/v1/sitzung/sso", s.handleSSOStart)
	mux.HandleFunc("GET /api/v1/sitzung/sso/rueckkehr", s.handleSSOReturn)
	mux.Handle("DELETE /api/v1/sitzung", s.requireSession(true, http.HandlerFunc(s.handleLogout)))
	mux.Handle("GET /api/v1/ich", s.requireSession(true, http.HandlerFunc(s.handleMe)))
	mux.Handle("PUT /api/v1/ich/sprache", s.requireSession(true, http.HandlerFunc(s.handleMyLanguage)))
	mux.Handle("POST /api/v1/zwei-faktor/einrichten", s.requireSession(true, http.HandlerFunc(s.handleTOTPBegin)))
	mux.Handle("POST /api/v1/zwei-faktor/bestaetigen", s.requireSession(true, http.HandlerFunc(s.handleTOTPConfirm)))
	mux.Handle("POST /api/v1/zwei-faktor/codes", s.requireSession(true, http.HandlerFunc(s.handleRecoveryCodes)))
	mux.HandleFunc("GET /api/v1/sprache", s.handleLanguage)
	mux.HandleFunc("GET /api/v1/gesund", s.handleHealth)

	// Mandanten, Konten, Rollen
	mux.Handle("GET /api/v1/mandanten", protected(s.handleTenantList))
	mux.Handle("POST /api/v1/mandanten", protected(s.handleTenantCreate))
	mux.Handle("PATCH /api/v1/mandanten/{id}", protected(s.handleTenantRename))
	mux.Handle("DELETE /api/v1/mandanten/{id}", protected(s.handleTenantDelete))
	mux.Handle("GET /api/v1/benutzer", protected(s.handleUserList))
	mux.Handle("POST /api/v1/benutzer", protected(s.handleUserCreate))
	mux.Handle("PATCH /api/v1/benutzer/{id}", protected(s.handleUserUpdate))
	mux.Handle("PUT /api/v1/benutzer/{id}/passwort", protected(s.handlePasswordSet))
	mux.Handle("PUT /api/v1/benutzer/{id}/rollen/{mandant}", protected(s.handleRoleSet))
	mux.Handle("DELETE /api/v1/benutzer/{id}/rollen/{mandant}", protected(s.handleRoleDelete))

	// Benennungen, Audit-Log, Installation
	mux.Handle("GET /api/v1/benennungen", protected(s.handleLabelsGet))
	mux.Handle("PUT /api/v1/benennungen", protected(s.handleLabelsPut))
	mux.Handle("GET /api/v1/audit", protected(s.handleAuditList))
	mux.Handle("POST /api/v1/audit/anker", protected(s.handleAnchorCreate))
	mux.Handle("POST /api/v1/audit/anker/pruefen", protected(s.handleAnchorVerify))
	mux.Handle("GET /api/v1/einstellungen", protected(s.handleSettingsGet))
	mux.Handle("PUT /api/v1/einstellungen", protected(s.handleSettingsPut))
	// Verbund: Anträge und Antworten (docs/verbund.md)
	mux.Handle("GET /api/v1/verbund/verweise", protected(s.handleVerbundVerweise))
	mux.Handle("GET /api/v1/verbund", protected(s.handleVerbundList))
	mux.Handle("POST /api/v1/verbund/antrag", protected(s.handleVerbundAntrag))
	mux.Handle("POST /api/v1/verbund/datei", protected(s.handleVerbundDatei))
	mux.Handle("POST /api/v1/verbund/bestaetigen", protected(s.handleVerbundBestaetigen))
	mux.Handle("GET /api/v1/verbund/{id}/datei", protected(s.handleVerbundDateiHolen))
	mux.Handle("POST /api/v1/verbund/{id}/ablehnen", protected(s.handleVerbundAblehnen))
	mux.Handle("POST /api/v1/verbund/{id}/freigeben", protected(s.handleVerbundFreigeben))
	mux.Handle("POST /api/v1/verbund/{id}/trennen", protected(s.handleVerbundTrennen))
	mux.Handle("POST /api/v1/verbund/{id}/pruefen", protected(s.handleVerbundPruefen))
	mux.Handle("GET /api/v1/einstellungen/netzfreigabe", protected(s.handleNetworksGet))
	mux.Handle("PUT /api/v1/einstellungen/netzfreigabe", protected(s.handleNetworksPut))
	mux.Handle("GET /api/v1/einstellungen/https", protected(s.handleHTTPSGet))
	mux.Handle("PUT /api/v1/einstellungen/https", protected(s.handleHTTPSPut))
	mux.Handle("PUT /api/v1/einstellungen/adresse", protected(s.handleAddressPut))
	mux.Handle("GET /api/v1/einstellungen/betrieb", protected(s.handleBetriebGet))
	mux.Handle("PUT /api/v1/einstellungen/betrieb", protected(s.handleBetriebPut))
	mux.Handle("GET /api/v1/einstellungen/sicherung", protected(s.handleSicherungGet))
	mux.Handle("PUT /api/v1/einstellungen/sicherung", protected(s.handleSicherungPut))
	mux.Handle("POST /api/v1/einstellungen/sicherung/jetzt", protected(s.handleSicherungJetzt))
	mux.Handle("GET /api/v1/anmeldeantraege", protected(s.handleClaimList))
	mux.Handle("POST /api/v1/anmeldeantraege", protected(s.handleClaimDecide))

	// Verzeichnisse (LDAPS, OIDC)
	mux.Handle("GET /api/v1/verzeichnisse", protected(s.handleDirList))
	mux.Handle("POST /api/v1/verzeichnisse", protected(s.handleDirCreate))
	mux.Handle("PUT /api/v1/verzeichnisse/{id}", protected(s.handleDirUpdate))
	mux.Handle("DELETE /api/v1/verzeichnisse/{id}", protected(s.handleDirDelete))
	mux.Handle("POST /api/v1/verzeichnisse/{id}/test", protected(s.handleDirTest))

	// Active Directory: Konten, Organisation, Freigaben, Rechteprüfung
	s.adRoutes(mux, protected)
	s.antragRoutes(mux, protected)
	s.katalogRoutes(mux, protected)
	s.schutzRoutes(mux, protected)
	s.mitteilungRoutes(mux, protected)
	s.importRoutes(mux, protected)
	s.personRoutes(mux, protected)
	s.rollenRoutes(mux, protected)
	s.gruppenAnsichtRoutes(mux, protected)
	s.besitzerRoutes(mux, protected)
	s.rezertRoutes(mux, protected)
	s.rechteantragRoutes(mux, protected)
	s.antragAblaufRoutes(mux, protected)
	s.antragAuswahlRoutes(mux, protected)
	s.mailRoutes(mux, protected)
	s.brandRoutes(mux, protected)
	s.orderRoutes(mux, protected)
	s.protocolRoutes(mux, protected)

	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "Unbekannter Endpunkt.")
	})

	// Eigene HTTPS-Wurzel zum Installieren auf PC und Handy (öffentlich)
	mux.HandleFunc("GET "+WurzelPfad, s.handleWurzel)

	// Oberfläche im Browser (Rahmen, Anmeldung, Konto, Verwaltung) und Dateien
	mux.Handle("/", uiHandler(s.ui, s.base))
	return withLanguage(s.stripBase(s.securityHeaders(s.checkOrigin(mux))))
}

// withUser führt fn in einer Transaktion mit gesetztem Benutzerkontext aus.
func (s *Server) withUser(ctx context.Context, userID string, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.user_id', $1, true), set_config('statement_timeout', $2, true)`,
			userID, userStatementTimeout); err != nil {
			return err
		}
		return fn(tx)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := s.pool.Ping(ctx); err != nil {
		writeError(w, http.StatusServiceUnavailable, "Datenbank nicht erreichbar.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"zustand": "ok"})
}
