// SPDX-License-Identifier: AGPL-3.0-only

package server

// Verwaltung der Benennungen, des Audit-Logs und der Einstellungen. Rechte
// prüft die Datenbank (Policies und SECURITY-DEFINER-Funktionen); jede
// Änderung an Rechten, Benennungen und Einstellungen schreibt ein Trigger ins
// Audit-Log, damit kein Weg daran vorbeiführt.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/i18n"
)

func requireAdmin(ctx context.Context, tx pgx.Tx, tenant string) error {
	var ok bool
	if err := tx.QueryRow(ctx, `SELECT $1::uuid IN (SELECT openexclusa.admin_tenants())`, tenant).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return errNotFound
	}
	return nil
}

// --- Benennungen -------------------------------------------------------------

func (s *Server) handleLabelsGet(w http.ResponseWriter, r *http.Request) {
	tenant := r.URL.Query().Get("mandant")
	if tenant != "" && !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "benennungen", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		var parent *string
		if tenant != "" {
			if err := requireAdmin(ctx, tx, tenant); err != nil {
				return 0, nil, err
			}
			if err := tx.QueryRow(ctx, `SELECT parent_id::text FROM openexclusa.tenants WHERE id = $1`, tenant).Scan(&parent); err != nil {
				return 0, nil, err
			}
		} else {
			var op bool
			if err := tx.QueryRow(ctx, `SELECT openexclusa.is_platform_operator()`).Scan(&op); err != nil {
				return 0, nil, err
			}
			if !op {
				return 0, nil, errNotFound
			}
		}
		own := map[string]i18n.Labels{"de": {}, "en": {}}
		rows, err := tx.Query(ctx, `SELECT lang, key, one, coalesce(many, '') FROM openexclusa.labels
			WHERE tenant_id IS NOT DISTINCT FROM $1::uuid`, nullIfEmpty(tenant))
		if err != nil {
			return 0, nil, err
		}
		for rows.Next() {
			var lang, key string
			var l i18n.Label
			if err := rows.Scan(&lang, &key, &l.One, &l.Many); err != nil {
				rows.Close()
				return 0, nil, err
			}
			own[lang][key] = l
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return 0, nil, err
		}
		inherited := map[string]i18n.Labels{}
		for _, lang := range i18n.Languages {
			base := i18n.Labels{}
			if tenant != "" {
				p := ""
				if parent != nil {
					p = *parent
				}
				if base, err = loadLabels(ctx, tx, p, lang); err != nil {
					return 0, nil, err
				}
			}
			inherited[lang] = i18n.Merge(i18n.Defaults(lang), base)
		}
		return http.StatusOK, map[string]any{"eigene": own, "vorgabe": inherited,
			"begriffe": i18n.TermKeys, "texte": i18n.TextKeys}, nil
	})
}

func nullIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func (s *Server) handleLabelsPut(w http.ResponseWriter, r *http.Request) {
	var in struct {
		MandantID     string `json:"mandant_id"`
		Sprache       string `json:"sprache"`
		Schluessel    string `json:"schluessel"`
		Einzahl       string `json:"einzahl"`
		Mehrzahl      string `json:"mehrzahl"`
		Zuruecksetzen bool   `json:"zuruecksetzen"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.MandantID != "" && !uuidPattern.MatchString(in.MandantID) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	if in.Sprache != "de" && in.Sprache != "en" {
		writeError(w, http.StatusBadRequest, "Sprache de oder en.")
		return
	}
	term := false
	for _, t := range i18n.TermKeys {
		if t.Key == in.Schluessel {
			term = true
		}
	}
	if !term && !slices.Contains(i18n.TextKeys, in.Schluessel) {
		writeError(w, http.StatusBadRequest, "Unbekannte Benennung.")
		return
	}
	one, many := strings.TrimSpace(in.Einzahl), strings.TrimSpace(in.Mehrzahl)
	if !in.Zuruecksetzen {
		limit := 300
		if term {
			limit = 60
		}
		bad := func(v string, empty bool) bool {
			return (v == "" && !empty) || utf8.RuneCountInString(v) > limit ||
				strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f })
		}
		if bad(one, false) || (term && bad(many, false)) || (!term && many != "") {
			writeError(w, http.StatusBadRequest, "Ungültige Benennung (Länge, Steuerzeichen oder fehlende Mehrzahl).")
			return
		}
	}
	s.handle(w, r, "benennung", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		t := nullIfEmpty(in.MandantID)
		if in.Zuruecksetzen {
			_, err := tx.Exec(ctx, `DELETE FROM openexclusa.labels WHERE tenant_id IS NOT DISTINCT FROM $1::uuid AND key = $2 AND lang = $3`,
				t, in.Schluessel, in.Sprache)
			return http.StatusNoContent, nil, err
		}
		var m *string
		if term {
			m = &many
		}
		ct, err := tx.Exec(ctx, `UPDATE openexclusa.labels SET one = $4, many = $5, updated_at = now()
			WHERE tenant_id IS NOT DISTINCT FROM $1::uuid AND key = $2 AND lang = $3`, t, in.Schluessel, in.Sprache, one, m)
		if err != nil {
			return 0, nil, err
		}
		if ct.RowsAffected() == 0 {
			if _, err := tx.Exec(ctx, `INSERT INTO openexclusa.labels (tenant_id, key, lang, one, many) VALUES ($1, $2, $3, $4, $5)`,
				t, in.Schluessel, in.Sprache, one, m); err != nil {
				return 0, nil, err
			}
		}
		return http.StatusNoContent, nil, nil
	})
}

// --- Audit-Log --------------------------------------------------------------

type auditOut struct {
	Seq     int64           `json:"seq"`
	Zeit    time.Time       `json:"zeit"`
	Mandant *string         `json:"mandant"`
	Wer     *string         `json:"wer"`
	WerID   *string         `json:"wer_id"`
	Aktion  string          `json:"aktion"`
	Details json.RawMessage `json:"details"`
}

func (s *Server) handleAuditList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	tenant := q.Get("mandant")
	if tenant != "" && !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	var before int64
	if v := q.Get("vor"); v != "" {
		if _, err := fmtSscan(v, &before); err != nil || before < 1 {
			writeError(w, http.StatusBadRequest, "Ungültiger Wert für vor.")
			return
		}
	}
	s.handle(w, r, "audit", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		rows, err := tx.Query(ctx, `
			SELECT a.chain_seq, a.at, t.name, coalesce(u.display_name, u.email), a.actor_user_id::text, a.action, a.details
			  FROM openexclusa.audit_log a
			  LEFT JOIN openexclusa.tenants t ON t.id = a.tenant_id
			  LEFT JOIN openexclusa.users u ON u.id = a.actor_user_id
			 WHERE ($1 = '' OR a.tenant_id = $1::uuid)
			   AND ($2 = 0 OR a.chain_seq < $2)
			 ORDER BY a.chain_seq DESC LIMIT 200`, tenant, before)
		if err != nil {
			return 0, nil, err
		}
		out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (auditOut, error) {
			var a auditOut
			err := row.Scan(&a.Seq, &a.Zeit, &a.Mandant, &a.Wer, &a.WerID, &a.Aktion, &a.Details)
			return a, err
		})
		if err != nil {
			return 0, nil, err
		}
		if out == nil {
			out = []auditOut{}
		}
		return http.StatusOK, map[string]any{"eintraege": out}, nil
	})
}

// --- Einstellungen der Installation (Betreiber) -----------------------------

func (s *Server) handleSettingsGet(w http.ResponseWriter, r *http.Request) {
	s.handle(w, r, "einstellungen", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		var policy string
		var op bool
		if err := tx.QueryRow(ctx, `SELECT mfa_policy, openexclusa.is_platform_operator() FROM openexclusa.settings`).Scan(&policy, &op); err != nil {
			return 0, nil, err
		}
		if !op {
			return 0, nil, errNotFound
		}
		return http.StatusOK, map[string]any{"zwei_faktor": policy}, nil
	})
}

func (s *Server) handleSettingsPut(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ZweiFaktor string `json:"zwei_faktor"`
		Code       string `json:"code"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.ZweiFaktor != "admins" && in.ZweiFaktor != "alle" && in.ZweiFaktor != "freiwillig" {
		writeError(w, http.StatusBadRequest, "Unbekannte Einstellung.")
		return
	}
	if err := s.confirmCode(r, in.Code); err != nil {
		writeDBError(w, "einstellungen", err)
		return
	}
	s.handle(w, r, "einstellungen", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		ct, err := tx.Exec(ctx, `UPDATE openexclusa.settings SET mfa_policy = $1`, in.ZweiFaktor)
		if err != nil {
			return 0, nil, err
		}
		if ct.RowsAffected() != 1 {
			return 0, nil, errNotFound
		}
		return http.StatusNoContent, nil, nil
	})
}

func fmtSscan(s string, v *int64) (int, error) { return fmt.Sscan(s, v) }
