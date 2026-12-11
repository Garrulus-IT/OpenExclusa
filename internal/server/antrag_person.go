// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"net/http"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// Weiterleiten an eine Person (Migration 0020): Suche unter den Konten mit
// Rolle im Mandanten und der Weg aus „Zu klären“. Das Weiterleiten eines
// Antrags bei der Leitung nimmt die Person schon über
// POST /api/v1/antraege/{mandant}/{id}/weiterleiten.

func (s *Server) personRoutes(mux *http.ServeMux, protected func(http.HandlerFunc) http.Handler) {
	mux.Handle("GET /api/v1/antraege/{mandant}/personen", protected(s.handleForwardPersons))
	mux.Handle("POST /api/v1/mitteilungen/{mandant}/{id}/an-person", protected(s.handleNoticeToPerson))
}

type forwardPerson struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
	Rolle string `json:"rolle"`
}

// handleForwardPersons: nur für Verwalter und Admins; Name, Mail und Rolle,
// höchstens 20 Treffer (ad_personen_suche prüft die Rolle selbst).
func (s *Server) handleForwardPersons(w http.ResponseWriter, r *http.Request) {
	tenant, q := r.PathValue("mandant"), r.URL.Query().Get("q")
	if !uuidPattern.MatchString(tenant) || utf8.RuneCountInString(q) > 100 {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	s.handle(w, r, "personen", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if it, err := isIT(ctx, tx, tenant); err != nil || !it {
			return 0, nil, errNotFound
		}
		rows, err := tx.Query(ctx, `SELECT id::text, name, email, coalesce(rolle, '') FROM openexclusa.ad_personen_suche($1, $2)`, tenant, q)
		if err != nil {
			return 0, nil, err
		}
		defer rows.Close()
		out := []forwardPerson{}
		for rows.Next() {
			var p forwardPerson
			if err := rows.Scan(&p.ID, &p.Name, &p.Email, &p.Rolle); err != nil {
				return 0, nil, err
			}
			out = append(out, p)
		}
		return http.StatusOK, map[string]any{"personen": out}, rows.Err()
	})
}

// handleNoticeToPerson gibt eine Mitteilung aus „Zu klären“ an eine Person
// (etwa wenn für die Einheit keine Leitung eingetragen ist).
func (s *Server) handleNoticeToPerson(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	var in struct {
		Person string `json:"person_id"`
		Grund  string `json:"grund"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	grund, ok := cleanText(in.Grund, 1000, true)
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) || !uuidPattern.MatchString(in.Person) || !ok {
		writeError(w, http.StatusBadRequest, "Bitte eine Person wählen und einen Grund nennen.")
		return
	}
	var antrag *string
	err := s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		var t string
		if err := tx.QueryRow(r.Context(), `SELECT tenant_id::text FROM openexclusa.ad_mitteilungen WHERE id = $1`, id).Scan(&t); err != nil || t != tenant {
			return errNotFound
		}
		if role, err := noticeRole(r.Context(), tx, tenant); err != nil || role != "it" {
			return errNotFound
		}
		return tx.QueryRow(r.Context(), `SELECT openexclusa.ad_mitteilung_an_person($1, $2, $3)::text`, id, in.Person, grund).Scan(&antrag)
	})
	if err != nil {
		writeDBError(w, "mitteilung an person", err)
		return
	}
	s.afterNotice(context.WithoutCancel(r.Context()), tenant, id, antrag)
	writeJSON(w, http.StatusOK, map[string]any{"status": "zugeordnet", "antrag_id": antrag})
}
