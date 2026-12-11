// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/mail"
)

func (s *Server) mailRoutes(mux *http.ServeMux, protected func(http.HandlerFunc) http.Handler) {
	mux.Handle("GET /api/v1/mail", protected(s.handleMailGet))
	mux.Handle("PUT /api/v1/mail", protected(s.handleMailPut))
	mux.Handle("POST /api/v1/mail/test", protected(s.handleMailTest))
	mux.Handle("GET /api/v1/mail/mandant/{mandant}", protected(s.handleTenantMailGet))
	mux.Handle("PUT /api/v1/mail/mandant/{mandant}", protected(s.handleTenantMailPut))
	mux.Handle("PUT /api/v1/mail/mandant/{mandant}/vorlagen/{art}/{sprache}", protected(s.handleMailTemplatePut))
	mux.Handle("DELETE /api/v1/mail/mandant/{mandant}/vorlagen/{art}/{sprache}", protected(s.handleMailTemplateDelete))
	mux.Handle("GET /api/v1/mail/mandant/{mandant}/ausgang", protected(s.handleMailOutbox))
}

type tenantMailTemplate struct {
	Art     string   `json:"art"`
	Sprache string   `json:"sprache"`
	Betreff string   `json:"betreff"`
	Text    string   `json:"text"`
	Eigene  bool     `json:"eigene"`
	Felder  []string `json:"platzhalter"`
}

// handleTenantMailGet: Einstellungen und Vorlagen (eigene, geerbte oder
// eingebaute) für Admins und Verwalter des Mandanten.
func (s *Server) handleTenantMailGet(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "mail mandant", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		var role string
		if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT role FROM openexclusa.my_tenant_roles() WHERE tenant_id = $1), '')`, tenant).Scan(&role); err != nil {
			return 0, nil, err
		}
		if role != "admin" && role != "verwalter" {
			return 0, nil, errNotFound
		}
		out := map[string]any{"postfach": "", "bei_antrag": true, "bei_entscheidung": true, "bei_zugang": true, "bei_mitteilung": true,
			"darf_aendern": role == "admin"}
		var inbox string
		var a, d, z, m bool
		err := tx.QueryRow(ctx, `SELECT request_inbox, on_request, on_decision, on_access, on_mitteilung FROM openexclusa.tenant_mail WHERE tenant_id = $1`, tenant).
			Scan(&inbox, &a, &d, &z, &m)
		if err == nil {
			out["postfach"], out["bei_antrag"], out["bei_entscheidung"], out["bei_zugang"], out["bei_mitteilung"] = inbox, a, d, z, m
		} else if err != pgx.ErrNoRows {
			return 0, nil, err
		}
		var configured bool
		if err := tx.QueryRow(ctx, `SELECT openexclusa.mail_configured()`).Scan(&configured); err != nil {
			return 0, nil, err
		}
		out["eingerichtet"] = configured
		custom := map[string][3]string{}
		rows, err := tx.Query(ctx, `SELECT kind, lang, subject, body, owner::text FROM openexclusa.mail_templates_effective($1)`, tenant)
		if err != nil {
			return 0, nil, err
		}
		for rows.Next() {
			var k, l, sub, body, owner string
			if err := rows.Scan(&k, &l, &sub, &body, &owner); err != nil {
				rows.Close()
				return 0, nil, err
			}
			custom[k+"/"+l] = [3]string{sub, body, owner}
		}
		rows.Close()
		templates := []tenantMailTemplate{}
		for _, kind := range []string{"antrag.neu", "antrag.erledigt", "antrag.abgelehnt", "konto.zugang", "mitteilung.leitung",
			"mitteilung.erinnerung", "mitteilung.eskalation", "mitteilung.klaeren", "antrag.rueckfrage", "antrag.angenommen", "rezert.start"} {
			for _, lang := range []string{"de", "en"} {
				t := tenantMailTemplate{Art: kind, Sprache: lang, Betreff: mailDefaults[kind][lang].Subject, Text: mailDefaults[kind][lang].Body,
					Felder: append([]string{"produkt", "link"}, mailKinds[kind]...)}
				if c, ok := custom[kind+"/"+lang]; ok {
					t.Betreff, t.Text, t.Eigene = c[0], c[1], c[2] == tenant
				}
				templates = append(templates, t)
			}
		}
		out["vorlagen"] = templates
		return http.StatusOK, out, nil
	})
}

func (s *Server) handleTenantMailPut(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	var in struct {
		Postfach        string `json:"postfach"`
		BeiAntrag       bool   `json:"bei_antrag"`
		BeiEntscheidung bool   `json:"bei_entscheidung"`
		BeiZugang       bool   `json:"bei_zugang"`
		// Fehlt das Feld (ältere Oberfläche), bleibt die Einstellung, wie sie ist.
		BeiMitteilung *bool `json:"bei_mitteilung"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	in.Postfach = strings.TrimSpace(in.Postfach)
	if !uuidPattern.MatchString(tenant) || (in.Postfach != "" && !mail.GueltigeAdresse(in.Postfach)) {
		writeError(w, http.StatusBadRequest, "Die Adresse des Postfachs ist ungültig.")
		return
	}
	s.handle(w, r, "mail mandant", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireAdmin(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		_, err := tx.Exec(ctx, `INSERT INTO openexclusa.tenant_mail (tenant_id, request_inbox, on_request, on_decision, on_access, on_mitteilung)
			VALUES ($1, $2, $3, $4, $5, coalesce($6, true)) ON CONFLICT (tenant_id) DO UPDATE SET request_inbox = EXCLUDED.request_inbox,
			on_request = EXCLUDED.on_request, on_decision = EXCLUDED.on_decision, on_access = EXCLUDED.on_access,
			on_mitteilung = coalesce($6, openexclusa.tenant_mail.on_mitteilung)`,
			tenant, in.Postfach, in.BeiAntrag, in.BeiEntscheidung, in.BeiZugang, in.BeiMitteilung)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusNoContent, nil, nil
	})
}

func templatePath(r *http.Request) (tenant, kind, lang string, ok bool) {
	tenant, kind, lang = r.PathValue("mandant"), r.PathValue("art"), r.PathValue("sprache")
	_, known := mailKinds[kind]
	return tenant, kind, lang, uuidPattern.MatchString(tenant) && known && (lang == "de" || lang == "en")
}

func (s *Server) handleMailTemplatePut(w http.ResponseWriter, r *http.Request) {
	tenant, kind, lang, ok := templatePath(r)
	var in struct {
		Betreff string `json:"betreff"`
		Text    string `json:"text"`
	}
	if !readJSONMax(w, r, &in, 32<<10) {
		return
	}
	in.Betreff = strings.TrimSpace(in.Betreff)
	in.Text = strings.ReplaceAll(strings.TrimSpace(in.Text), "\r\n", "\n")
	if !ok {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	if in.Betreff == "" || len(in.Betreff) > 200 || strings.ContainsAny(in.Betreff, "\r\n\x00") || in.Text == "" || len(in.Text) > 8000 ||
		strings.ContainsRune(in.Text, 0) {
		writeError(w, http.StatusBadRequest, "Betreff (bis 200 Zeichen) und Text (bis 8000 Zeichen) ausfüllen.")
		return
	}
	for _, x := range []string{in.Betreff, in.Text} {
		if err := checkTemplate(kind, x); err != nil {
			writeDBError(w, "mail vorlage", err)
			return
		}
	}
	s.handle(w, r, "mail vorlage", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireAdmin(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		_, err := tx.Exec(ctx, `INSERT INTO openexclusa.mail_templates (tenant_id, kind, lang, subject, body) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (tenant_id, kind, lang) DO UPDATE SET subject = EXCLUDED.subject, body = EXCLUDED.body`, tenant, kind, lang, in.Betreff, in.Text)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusNoContent, nil, nil
	})
}

func (s *Server) handleMailTemplateDelete(w http.ResponseWriter, r *http.Request) {
	tenant, kind, lang, ok := templatePath(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	s.handle(w, r, "mail vorlage", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireAdmin(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM openexclusa.mail_templates WHERE tenant_id = $1 AND kind = $2 AND lang = $3`, tenant, kind, lang); err != nil {
			return 0, nil, err
		}
		return http.StatusNoContent, nil, nil
	})
}

// handleMailOutbox: die letzten Mails des Mandanten mit Zustand, ohne Text.
func (s *Server) handleMailOutbox(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	type row struct {
		Art      string     `json:"art"`
		An       string     `json:"an"`
		Betreff  string     `json:"betreff"`
		Erstellt time.Time  `json:"erstellt_am"`
		Gesendet *time.Time `json:"gesendet_am,omitempty"`
		Zustand  string     `json:"zustand"`
		Versuche int        `json:"versuche"`
		Fehler   string     `json:"fehler,omitempty"`
	}
	s.handle(w, r, "mail ausgang", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireAdmin(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		rows, err := tx.Query(ctx, `SELECT kind, recipient, subject, created_at, sent_at, status, attempts, last_error
			FROM openexclusa.mail_outbox WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 100`, tenant)
		if err != nil {
			return 0, nil, err
		}
		defer rows.Close()
		out := []row{}
		for rows.Next() {
			var x row
			if err := rows.Scan(&x.Art, &x.An, &x.Betreff, &x.Erstellt, &x.Gesendet, &x.Zustand, &x.Versuche, &x.Fehler); err != nil {
				return 0, nil, err
			}
			out = append(out, x)
		}
		return http.StatusOK, map[string]any{"mails": out}, rows.Err()
	})
}
