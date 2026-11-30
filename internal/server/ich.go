// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/i18n"
	"github.com/garrulus-it/openexclusa/internal/version"
)

// tenantChoice ist ein Eintrag im Dropdown: Mandanten, in denen die Person
// eine Rolle hat (geerbt im Teilbaum).
type tenantChoice struct {
	ID     string  `json:"id"`
	Name   string  `json:"name"`
	Rolle  string  `json:"rolle,omitempty"`
	Eltern *string `json:"uebergeordnet_id,omitempty"`
}

// myTenants: Mandanten für das Dropdown, in der Reihenfolge des Baums.
func myTenants(ctx context.Context, tx pgx.Tx) ([]tenantChoice, error) {
	rows, err := tx.Query(ctx, `
		SELECT t.id::text, t.name, coalesce(m.role, ''), t.parent_id::text
		  FROM openexclusa.tenants t
		  LEFT JOIN openexclusa.my_tenant_roles() m ON m.tenant_id = t.id
		 ORDER BY t.parent_id NULLS FIRST, lower(t.name)`)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (tenantChoice, error) {
		var c tenantChoice
		err := row.Scan(&c.ID, &c.Name, &c.Rolle, &c.Eltern)
		return c, err
	})
	if out == nil {
		out = []tenantChoice{}
	}
	return out, err
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sess := sessionFrom(ctx)
	var email, name, lang string
	var operator, rootAdmin bool
	codesLeft := 0
	var tenants []tenantChoice
	err := s.withUser(ctx, sess.UserID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT email, display_name, language, openexclusa.is_platform_operator(), openexclusa.is_root_admin()
			FROM openexclusa.users WHERE id = $1`, sess.UserID).Scan(&email, &name, &lang, &operator, &rootAdmin); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT openexclusa.auth_recovery_left($1)`, sess.UserID).Scan(&codesLeft); err != nil {
			return err
		}
		var err error
		tenants, err = myTenants(ctx, tx)
		return err
	})
	if err != nil {
		internalError(w, "ich", err)
		return
	}
	admin := false
	for _, t := range tenants {
		if t.Rolle == "admin" {
			admin = true
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":                            sess.UserID,
		"email":                         email,
		"anzeigename":                   name,
		"sprache":                       lang,
		"mandanten":                     tenants,
		"admin":                         admin,
		"hauptadmin":                    rootAdmin,
		"betreiber":                     operator,
		"zwei_faktor_aktiv":             sess.TOTPEnabled,
		"zwei_faktor_einrichten":        sess.MFARequired,
		"wiederherstellungscodes_offen": codesLeft,
		"csrf":                          s.csrfToken(sess.TokenHash),
		"version":                       version.Version,
	})
}

func (s *Server) handleMyLanguage(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Sprache string `json:"sprache"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Sprache != "de" && in.Sprache != "en" {
		writeError(w, http.StatusBadRequest, "Sprache de oder en.")
		return
	}
	sess := sessionFrom(r.Context())
	err := s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), `UPDATE openexclusa.users SET language = $2 WHERE id = $1`, sess.UserID, in.Sprache)
		return err
	})
	if err != nil {
		writeDBError(w, "sprache", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// loadLabels liefert die wirksamen Benennungen für Mandant und Sprache.
// tenant "" heißt: nur die Installation.
func loadLabels(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, tenant, lang string) (i18n.Labels, error) {
	var t *string
	if tenant != "" {
		t = &tenant
	}
	rows, err := q.Query(ctx, `SELECT key, one, coalesce(many, '') FROM openexclusa.effective_labels($1, $2)`, t, lang)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := i18n.Labels{}
	for rows.Next() {
		var k string
		var l i18n.Label
		if err := rows.Scan(&k, &l.One, &l.Many); err != nil {
			return nil, err
		}
		out[k] = l
	}
	return out, rows.Err()
}

// handleLanguage liefert die Texte einer Sprache mit den wirksamen
// Benennungen. Ohne Anmeldung nur die der Installation.
func (s *Server) handleLanguage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	lang := r.URL.Query().Get("sprache")
	if lang != "de" && lang != "en" {
		lang = i18n.FromAcceptLanguage(r.Header.Get("Accept-Language"))
	}
	tenant := r.URL.Query().Get("mandant")
	if tenant != "" && !uuidPattern.MatchString(tenant) {
		tenant = ""
	}
	userID := s.optionalUser(r)
	var labels i18n.Labels
	err := s.withUser(ctx, userID, func(tx pgx.Tx) error {
		var err error
		labels, err = loadLabels(ctx, tx, tenant, lang)
		return err
	})
	if err != nil {
		internalError(w, "sprache", err)
		return
	}
	tx := i18n.New(lang, labels)
	cat := i18n.Catalog(lang)
	for k, v := range cat {
		cat[k] = tx.Fill(v)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"sprache": lang, "texte": cat, "benennungen": tx.Effective()})
}

// optionalUser liefert die Person einer gültigen, vollständigen Sitzung oder "".
// Verlängert die Sitzung wie jede andere Anfrage.
func (s *Server) optionalUser(r *http.Request) string {
	c, err := r.Cookie(s.ck(sessionCookie))
	if err != nil {
		return ""
	}
	th, ok := hashToken(c.Value)
	if !ok {
		return ""
	}
	var uid, kind string
	var totp bool
	if err := s.svc.QueryRow(r.Context(), `SELECT user_id::text, kind, totp_enabled FROM openexclusa.session_get($1)`, th).
		Scan(&uid, &kind, &totp); err != nil || kind != "voll" {
		return ""
	}
	return uid
}
