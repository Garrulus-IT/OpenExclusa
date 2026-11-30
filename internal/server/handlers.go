// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/auth"
)

// Einheitliche Meldung: verrät nicht, ob es die E-Mail gibt, ob das Konto
// gesperrt ist oder nur das Passwort falsch war.
const msgLoginFailed = "Anmeldung fehlgeschlagen. Prüfe E-Mail und Passwort. Nach mehreren Fehlversuchen wird das Konto kurz gesperrt."

func internalError(w http.ResponseWriter, where string, err error) {
	slog.Error("interner Fehler", "ort", where, "fehler", err)
	writeError(w, http.StatusInternalServerError, "Interner Fehler.")
}

func newToken() (raw string, hash []byte, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	h := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(b), h[:], nil
}

func (s *Server) acquireHash(ctx context.Context) bool {
	select {
	case s.hashSem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *Server) releaseHash() { <-s.hashSem }

// auditAuthAs schreibt einen Anmelde-Eintrag mit handelnder Person (über die
// Dienst-Rolle: Die Sitzungsrolle darf audit_auth nicht aufrufen).
func (s *Server) auditAuthAs(ctx context.Context, actor, userID, action string, details map[string]any) error {
	return pgx.BeginFunc(ctx, s.svc, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.user_id', $1, true)`, actor); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `SELECT openexclusa.audit_auth($1, $2, $3)`, userID, action, details)
		return err
	})
}

func (s *Server) auditAuth(ctx context.Context, userID, action string, details map[string]any, withActor bool) {
	if details == nil {
		details = map[string]any{}
	}
	var err error
	if withActor {
		err = s.auditAuthAs(ctx, userID, userID, action, details)
	} else {
		_, err = s.svc.Exec(ctx, `SELECT openexclusa.audit_auth($1, $2, $3)`, userID, action, details)
	}
	if err != nil {
		slog.Error("Audit-Eintrag fehlgeschlagen", "aktion", action, "fehler", err)
	}
}

// --- Anmeldung --------------------------------------------------------------

type loginRequest struct {
	Email    string `json:"email"`
	Passwort string `json:"passwort"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !s.limiter.allow(s.clientIP(r), s.now()) {
		writeError(w, http.StatusTooManyRequests, "Zu viele Anmeldeversuche. Bitte kurz warten.")
		return
	}
	var req loginRequest
	if !readJSON(w, r, &req) {
		return
	}
	if len(req.Email) > 254 || auth.CheckPasswordInput(req.Passwort) != nil {
		writeError(w, http.StatusUnauthorized, msgLoginFailed)
		return
	}

	var (
		userID, hash          *string
		disabled, totpEnabled bool
	)
	err := s.svc.QueryRow(ctx, `SELECT user_id::text, password_hash, disabled, totp_enabled
		FROM openexclusa.auth_lookup($1)`, req.Email).Scan(&userID, &hash, &disabled, &totpEnabled)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		internalError(w, "auth_lookup", err)
		return
	}
	src := s.loginSource(r)
	// Konten ohne lokales Passwort und Adressen einer Anbindung: Verzeichnis.
	if hash == nil && s.loginDirectory(w, r, req, userID, src) {
		return
	}
	// Sperre der Quelle und Wartezeit vor dem teuren Hash (Etappe 30).
	if userID != nil && hash != nil && !disabled && !s.loginGate(w, r, *userID, src) {
		return
	}
	if !s.acquireHash(ctx) {
		return
	}
	defer s.releaseHash()
	if userID == nil || hash == nil {
		// Gleiche Arbeit wie bei einem echten Konto.
		auth.VerifyPassword(req.Passwort, s.dummyHash, *s.cfg.PasswordParams)
		writeError(w, http.StatusUnauthorized, msgLoginFailed)
		return
	}
	ok, rehash, verr := auth.VerifyPassword(req.Passwort, *hash, *s.cfg.PasswordParams)
	if verr != nil {
		slog.Error("Passwort-Hash nicht lesbar", "benutzer", *userID, "fehler", verr)
	}
	switch {
	case disabled:
		writeError(w, http.StatusUnauthorized, msgLoginFailed)
		return
	case !ok:
		s.loginFailed(ctx, *userID, src)
		s.auditAuth(ctx, *userID, "anmeldung.fehlgeschlagen", map[string]any{"grund": "passwort"}, false)
		writeError(w, http.StatusUnauthorized, msgLoginFailed)
		return
	}

	if rehash {
		if nh, err := auth.HashPassword(req.Passwort, *s.cfg.PasswordParams); err == nil {
			err = s.withUser(ctx, *userID, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `SELECT openexclusa.auth_set_password($1, $2)`, *userID, nh)
				return err
			})
			if err != nil {
				slog.Error("Neu-Hashen fehlgeschlagen", "fehler", err)
			}
		}
	}

	s.continueLogin(w, r, *userID, totpEnabled)
}

// continueLogin: Passwort stimmt; mit 2FA folgt der Code, sonst die Sitzung.
func (s *Server) continueLogin(w http.ResponseWriter, r *http.Request, userID string, totpEnabled bool) {
	ctx := r.Context()
	if totpEnabled {
		raw, th, err := newToken()
		if err != nil {
			internalError(w, "token", err)
			return
		}
		lt := s.cfg.PendingLifetime
		if _, err := s.svc.Exec(ctx, `SELECT openexclusa.session_create($1, $2, 'zweiter_faktor', $3, $4)`,
			userID, th, lt, lt); err != nil {
			internalError(w, "session_create", err)
			return
		}
		s.setCookie(w, pendingCookie, raw, lt)
		writeJSON(w, http.StatusOK, map[string]any{"zweiter_faktor": true})
		return
	}
	s.finishLogin(w, r, userID, nil)
}

// finishLogin legt nach vollständiger Prüfung eine neue Sitzung an (immer ein
// neues Token, damit keine vorher bekannte Sitzung übernommen werden kann).
func (s *Server) finishLogin(w http.ResponseWriter, r *http.Request, userID string, extra map[string]any) {
	ctx := r.Context()
	th, err := s.newSession(ctx, w, userID, s.loginSource(r))
	if err != nil {
		internalError(w, "sitzung", err)
		return
	}
	mfaRequired, err := s.mfaRequired(ctx, userID)
	if err != nil {
		internalError(w, "mfa", err)
		return
	}
	body := map[string]any{
		"csrf":                   s.csrfToken(th),
		"zwei_faktor_einrichten": mfaRequired,
	}
	for k, v := range extra {
		body[k] = v
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) mfaRequired(ctx context.Context, userID string) (bool, error) {
	var enabled bool
	err := s.withUser(ctx, userID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT totp_enabled FROM openexclusa.users WHERE id = $1`, userID).Scan(&enabled)
	})
	if err != nil || enabled {
		return false, err
	}
	return s.mfaPolicyFor(ctx, userID)
}

// mfaPolicyFor: Verlangt die Einstellung (Pflicht für Admins, alle oder
// freiwillig; bei AD-Konten die Anbindung) 2FA für dieses Konto?
func (s *Server) mfaPolicyFor(ctx context.Context, userID string) (bool, error) {
	var req *bool
	err := s.svc.QueryRow(ctx, `SELECT openexclusa.mfa_required_for($1)`, userID).Scan(&req)
	return req != nil && *req, err
}

type codeRequest struct {
	Code string `json:"code"`
}

// verifyTOTP prüft den Code des Benutzers und verbraucht den Zeitschritt.
func (s *Server) verifyTOTP(ctx context.Context, userID, code string, mustBeEnabled bool) (bool, error) {
	ok := false
	err := s.withUser(ctx, userID, func(tx pgx.Tx) error {
		var enc []byte
		var enabled bool
		var last int64
		if err := tx.QueryRow(ctx, `SELECT secret_enc, enabled, last_step FROM openexclusa.auth_totp_get($1)`, userID).
			Scan(&enc, &enabled, &last); err != nil {
			return err
		}
		if enc == nil || enabled != mustBeEnabled {
			return nil
		}
		secret, err := auth.Open(s.boxKey, enc, []byte(userID))
		if err != nil {
			return err
		}
		step, valid := auth.VerifyTOTP(secret, code, s.now(), last)
		if !valid {
			return nil
		}
		return tx.QueryRow(ctx, `SELECT openexclusa.auth_totp_use_step($1, $2)`, userID, step).Scan(&ok)
	})
	return ok, err
}

func (s *Server) handleSecondFactor(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !s.limiter.allow(s.clientIP(r), s.now()) {
		writeError(w, http.StatusTooManyRequests, "Zu viele Anmeldeversuche. Bitte kurz warten.")
		return
	}
	var req codeRequest
	if !readJSON(w, r, &req) {
		return
	}
	expired := func() {
		s.clearCookie(w, pendingCookie)
		writeError(w, http.StatusUnauthorized, "Die Anmeldung ist abgelaufen. Bitte erneut anmelden.")
	}
	c, err := r.Cookie(s.ck(pendingCookie))
	if err != nil {
		expired()
		return
	}
	th, ok := hashToken(c.Value)
	if !ok {
		expired()
		return
	}
	var userID, kind string
	var totpEnabled bool
	if err := s.svc.QueryRow(ctx, `SELECT user_id::text, kind, totp_enabled FROM openexclusa.session_get($1)`, th).
		Scan(&userID, &kind, &totpEnabled); err != nil || kind != "zweiter_faktor" {
		expired()
		return
	}
	src := s.loginSource(r)
	// Jeder Versuch wird gebucht, bevor der Code geprüft wird; sonst kämen
	// viele gleichzeitige Codes an der Zählung vorbei. Zuerst für Konto und
	// Quelle: Sperre der Quelle, derselbe Konto-Takt wie beim Passwort (viele
	// Quellen beschleunigen das Raten nicht, bekannte Quellen warten nicht)
	// und der Fehlversuch in einem Zug. Ein richtiger Code setzt die Zähler
	// zurück (newSession).
	var wait int
	if err := s.svc.QueryRow(ctx, `SELECT openexclusa.auth_factor_gate($1, $2)`, userID, src).Scan(&wait); err != nil {
		internalError(w, "auth_factor_gate", err)
		return
	}
	if wait == -1 {
		s.svc.Exec(ctx, `SELECT openexclusa.session_delete($1)`, th)
		s.clearCookie(w, pendingCookie)
	}
	if !s.gateWait(w, r, userID, wait) {
		return
	}
	// Dann in der Zwischensitzung: höchstens fünf Versuche, danach ist das
	// Passwort neu nötig.
	var attempts int // noch offene Versuche nach diesem
	if err := s.svc.QueryRow(ctx, `SELECT openexclusa.session_factor_attempt($1)`, th).Scan(&attempts); err != nil {
		internalError(w, "session_factor_attempt", err)
		return
	}
	if attempts < 0 {
		expired()
		return
	}
	// Die Meldung nach dem letzten Versuch nennt „abgelaufen“, damit die
	// Oberfläche zum ersten Schritt zurückkehrt.
	wrong := func(grund string) {
		s.auditAuth(ctx, userID, "anmeldung.fehlgeschlagen", map[string]any{"grund": grund}, false)
		if attempts == 0 {
			s.svc.Exec(ctx, `SELECT openexclusa.session_delete($1)`, th)
			s.clearCookie(w, pendingCookie)
			writeError(w, http.StatusUnauthorized, "Zu viele falsche Codes. Die Anmeldung ist abgelaufen, bitte erneut mit dem Passwort anmelden.")
			return
		}
		writeError(w, http.StatusUnauthorized, "Der Code ist ungültig oder wurde schon verwendet.")
	}
	code := strings.TrimSpace(req.Code)
	var extra map[string]any
	if len(code) == 6 && strings.Trim(code, "0123456789") == "" {
		valid, err := s.verifyTOTP(ctx, userID, code, true)
		if err != nil {
			internalError(w, "totp", err)
			return
		}
		if !valid {
			wrong("zweiter_faktor")
			return
		}
	} else {
		// Wiederherstellungscode (Etappe 30, N5)
		left, err := s.useRecoveryCode(ctx, userID, code)
		if err != nil {
			internalError(w, "wiederherstellungscode", err)
			return
		}
		if left < 0 {
			wrong("wiederherstellungscode")
			return
		}
		s.auditAuth(ctx, userID, "zweifaktor.code_verwendet", map[string]any{"offen": left}, false)
		extra = map[string]any{"wiederherstellungscodes_offen": left}
	}
	s.svc.Exec(ctx, `SELECT openexclusa.session_delete($1)`, th)
	s.clearCookie(w, pendingCookie)
	s.finishLogin(w, r, userID, extra)
}

// --- Angemeldet -------------------------------------------------------------

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	if _, err := s.svc.Exec(r.Context(), `SELECT openexclusa.session_delete($1)`, sess.TokenHash); err != nil {
		internalError(w, "session_delete", err)
		return
	}
	s.auditAuth(r.Context(), sess.UserID, "abmeldung", nil, true)
	s.clearCookie(w, sessionCookie)
	w.WriteHeader(http.StatusNoContent)
}

// newSession legt nach vollständiger Prüfung eine neue Sitzung an.
func (s *Server) newSession(ctx context.Context, w http.ResponseWriter, userID string, src []byte) (tokenHash []byte, err error) {
	if _, err := s.svc.Exec(ctx, `SELECT openexclusa.auth_login_succeeded($1, $2)`, userID, src); err != nil {
		return nil, err
	}
	raw, th, err := newToken()
	if err != nil {
		return nil, err
	}
	lifetime := s.cfg.SessionLifetime
	var max *time.Duration
	if err := s.svc.QueryRow(ctx, `SELECT openexclusa.session_max_for($1)`, userID).Scan(&max); err != nil {
		return nil, err
	}
	if max != nil && *max > 0 && *max < lifetime {
		lifetime = *max
	}
	idle := s.cfg.SessionIdle
	if idle > lifetime {
		idle = lifetime
	}
	if _, err := s.svc.Exec(ctx, `SELECT openexclusa.session_create($1, $2, 'voll', $3, $4)`,
		userID, th, idle, lifetime); err != nil {
		return nil, err
	}
	s.auditAuth(ctx, userID, "anmeldung.erfolg", nil, true)
	s.setCookie(w, sessionCookie, raw, lifetime)
	return th, nil
}

func (s *Server) handleTOTPBegin(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sess := sessionFrom(ctx)
	if sess.TOTPEnabled {
		writeError(w, http.StatusConflict, "Die Zwei-Faktor-Anmeldung ist bereits eingerichtet.")
		return
	}
	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		internalError(w, "totp secret", err)
		return
	}
	box, err := auth.Seal(s.boxKey, secret, []byte(sess.UserID))
	if err != nil {
		internalError(w, "seal", err)
		return
	}
	var email string
	err = s.withUser(ctx, sess.UserID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT openexclusa.auth_totp_begin($1, $2)`, sess.UserID, box); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT email FROM openexclusa.users WHERE id = $1`, sess.UserID).Scan(&email)
	})
	if err != nil {
		internalError(w, "totp begin", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"geheimnis": auth.TOTPSecretText(secret),
		"uri":       auth.TOTPURI(s.cfg.Issuer, email, secret),
	})
}

func (s *Server) handleTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sess := sessionFrom(ctx)
	if sess.TOTPEnabled {
		writeError(w, http.StatusConflict, "Die Zwei-Faktor-Anmeldung ist bereits eingerichtet.")
		return
	}
	var req codeRequest
	if !readJSON(w, r, &req) {
		return
	}
	valid, err := s.verifyTOTP(ctx, sess.UserID, req.Code, false)
	if err != nil {
		internalError(w, "totp confirm", err)
		return
	}
	if !valid {
		writeError(w, http.StatusBadRequest, "Der Code ist ungültig. Bitte den aktuellen Code aus der App eingeben.")
		return
	}
	var codes []string
	err = s.withUser(ctx, sess.UserID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT openexclusa.auth_totp_enable($1)`, sess.UserID); err != nil {
			return err
		}
		// Zehn Wiederherstellungscodes, nur dieses eine Mal sichtbar (N5).
		var err error
		if codes, err = s.setRecoveryCodes(ctx, tx, sess.UserID); err != nil {
			return err
		}
		// Alle bisherigen Sitzungen beenden: Sie wurden ohne zweiten Faktor eröffnet.
		_, err = tx.Exec(ctx, `SELECT openexclusa.session_delete_user($1)`, sess.UserID)
		return err
	})
	if err != nil {
		internalError(w, "totp enable", err)
		return
	}
	s.auditAuth(ctx, sess.UserID, "zweifaktor.eingerichtet", nil, true)
	s.finishLogin(w, r, sess.UserID, map[string]any{"wiederherstellungscodes": codes})
}
