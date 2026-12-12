// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/garrulus-it/openexclusa/internal/ad"
	"github.com/garrulus-it/openexclusa/internal/i18n"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Berechtigungsantrag für Bestandskonten über den Katalog (Etappe Helpdesk,
// A9). Leitungen beantragen für Konten ihrer Einheiten Einträge des
// Katalogs, die IT für alle Konten ihrer Freigaben. Hat die Gruppe Besitzer,
// stimmt zuerst einer zu. Ausgeführt wird erst, wenn Verwalter oder Admins
// zustimmen, mit ihren Rechten und den Prüfungen des Schutzes.

func (s *Server) rechteantragRoutes(mux *http.ServeMux, protected func(http.HandlerFunc) http.Handler) {
	mux.Handle("GET /api/v1/rechte/{mandant}", protected(s.handleRightsList))
	mux.Handle("POST /api/v1/rechte/{mandant}", protected(s.handleRightsCreate))
	mux.Handle("POST /api/v1/rechte/{mandant}/{id}/besitzer", protected(s.handleRightsOwner))
	mux.Handle("POST /api/v1/rechte/{mandant}/{id}/entscheiden", protected(s.handleRightsDecide))
	mux.Handle("POST /api/v1/rechte/{mandant}/{id}/zurueckziehen", protected(s.handleRightsWithdraw))
}

// Eigene Meldungen der Datenbankfunktionen, die so an die Person gehen.
var rightsMessages = map[string]int{
	"Das Konto liegt nicht in einer Einheit, die Sie leiten.":         http.StatusForbidden,
	"Für dieses Konto läuft schon ein Antrag auf diese Berechtigung.": http.StatusConflict,
	"Über den eigenen Antrag entscheidet eine andere Person.":         http.StatusForbidden,
	"Der Antrag wartet nicht mehr auf einen Besitzer.":                http.StatusConflict,
	"Der Antrag liegt nicht bei der IT.":                              http.StatusConflict,
}

func rightsErr(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		if st, ok := rightsMessages[pe.Message]; ok {
			return &apiError{st, pe.Message}
		}
	}
	return err
}

type rightsRequest struct {
	ID          string    `json:"id"`
	Number      int64     `json:"nummer"`
	View        string    `json:"sicht"`
	Entry       string    `json:"katalog_name"`
	Group       string    `json:"gruppe_dn"`
	AccountDN   string    `json:"konto_dn"`
	AccountName string    `json:"konto_name"`
	Login       string    `json:"anmeldename"`
	Reason      string    `json:"grund"`
	Status      string    `json:"status"`
	By          string    `json:"beantragt_von"`
	At          time.Time `json:"beantragt_am"`
	Owner       string    `json:"besitzer_von"`
	OwnerText   string    `json:"besitzer_text"`
	DecidedBy   string    `json:"entschieden_von"`
	Answer      string    `json:"antwort"`
	Error       string    `json:"fehler"`
}

func (s *Server) handleRightsList(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	lang := langOf(w)
	s.handle(w, r, "rechteantraege", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		rows, err := tx.Query(ctx, `SELECT id::text, nummer, sicht, katalog_name, gruppe_dn, konto_dn, konto_name, anmeldename, grund, status,
			beantragt_von, beantragt_am, besitzer_von, besitzer_text, entschieden_von, antwort, fehler FROM openexclusa.ad_rechteantraege_liste($1)`, tenant)
		if err != nil {
			return 0, nil, err
		}
		defer rows.Close()
		out := []rightsRequest{}
		for rows.Next() {
			var x rightsRequest
			if err := rows.Scan(&x.ID, &x.Number, &x.View, &x.Entry, &x.Group, &x.AccountDN, &x.AccountName, &x.Login, &x.Reason, &x.Status,
				&x.By, &x.At, &x.Owner, &x.OwnerText, &x.DecidedBy, &x.Answer, &x.Error); err != nil {
				return 0, nil, err
			}
			if x.Error != "" {
				x.Error = i18n.Meldung(lang, x.Error)
			}
			out = append(out, x)
		}
		return http.StatusOK, map[string]any{"antraege": out}, rows.Err()
	})
}

// handleRightsCreate: ein Konto (aus dem Bereich der Person) und bis zu zehn
// Einträge des Katalogs; je Eintrag ein Antrag. Wo das Konto schon Mitglied
// ist, entsteht keiner.
func (s *Server) handleRightsCreate(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	tenant := r.PathValue("mandant")
	var in struct {
		Konto   string   `json:"konto_id"`
		Katalog []string `json:"katalog"`
		Grund   string   `json:"grund"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	grund, ok := cleanText(in.Grund, 500, false)
	if !uuidPattern.MatchString(tenant) || !ok || len(in.Katalog) == 0 || len(in.Katalog) > 10 {
		writeError(w, http.StatusBadRequest, "Bitte ein Konto und mindestens eine Berechtigung wählen (höchstens zehn).")
		return
	}
	for _, id := range in.Katalog {
		if !uuidPattern.MatchString(id) {
			writeError(w, http.StatusBadRequest, "Ungültige ID.")
			return
		}
	}
	guid, err := ad.ParseGUID(in.Konto)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	if !s.writes.allow(sess.UserID+"|rechteantrag", 30, 300, s.now()) {
		writeError(w, http.StatusTooManyRequests, "Zu viele Anfragen in kurzer Zeit. Bitte kurz warten.")
		return
	}
	dir, bases, done, err := s.requestDirectory(r.Context(), sess.UserID, tenant)
	if err != nil {
		adFail(w, "rechteantrag", err)
		return
	}
	defer done()
	if dir == nil {
		writeError(w, http.StatusNotFound, "Nicht gefunden.")
		return
	}
	a, err := dir.Account(guid)
	if err == nil {
		inside := false
		for _, b := range bases {
			inside = inside || ad.IsUnder(a.DN, b)
		}
		if !inside {
			err = ad.ErrNotFound
		}
	}
	if err != nil {
		adFail(w, "rechteantrag", err)
		return
	}
	if a.Protected {
		writeError(w, http.StatusForbidden, "Das Konto ist geschützt; Berechtigungen vergibt dafür nur das AD selbst.")
		return
	}
	member := map[string]bool{}
	for _, g := range a.Groups {
		member[strings.ToLower(g)] = true
	}
	created, skipped := []string{}, []string{}
	err = s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		for _, k := range in.Katalog {
			var dn, name string
			if err := tx.QueryRow(r.Context(), `SELECT gruppe_dn, name FROM openexclusa.ad_angebot_eigen($1) WHERE id = $2 AND herkunft = 'katalog'`,
				tenant, k).Scan(&dn, &name); err != nil {
				return errNotFound
			}
			if member[strings.ToLower(dn)] {
				skipped = append(skipped, name)
				continue
			}
			var id string
			if err := tx.QueryRow(r.Context(), `SELECT openexclusa.ad_rechteantrag_stellen($1, $2, $3, $4, $5, $6, $7)::text`,
				tenant, k, guid, a.DN, firstNonEmpty(a.Name, a.Login), a.Login, grund).Scan(&id); err != nil {
				return rightsErr(err)
			}
			created = append(created, id)
		}
		return nil
	})
	if err != nil {
		writeDBError(w, "rechteantrag", err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"antraege": created, "schon_mitglied": skipped})
}

func (s *Server) rightsTenantOf(ctx context.Context, tx pgx.Tx, id, tenant string) error {
	var t string
	if err := tx.QueryRow(ctx, `SELECT tenant_id::text FROM openexclusa.ad_rechteantraege WHERE id = $1`, id).Scan(&t); err != nil || t != tenant {
		return errNotFound
	}
	return nil
}

func (s *Server) handleRightsOwner(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var in struct {
		Ja   bool   `json:"ja"`
		Text string `json:"text"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	tenant := r.PathValue("mandant")
	s.handle(w, r, "rechteantrag besitzer", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := s.rightsTenantOf(ctx, tx, id, tenant); err != nil {
			return 0, nil, err
		}
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_rechteantrag_besitzer($1, $2, $3)`, id, in.Ja, strings.TrimSpace(in.Text))
		return http.StatusOK, map[string]any{"ok": true}, rightsErr(err)
	})
}

func (s *Server) handleRightsWithdraw(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	tenant := r.PathValue("mandant")
	s.handle(w, r, "rechteantrag zurueckziehen", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := s.rightsTenantOf(ctx, tx, id, tenant); err != nil {
			return 0, nil, err
		}
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_rechteantrag_zurueckziehen($1)`, id)
		return http.StatusOK, map[string]any{"ok": true}, err
	})
}

// handleRightsDecide: Verwalter und Admins. „Ja“ führt sofort aus, mit den
// Rechten der entscheidenden Person; der Antrag selbst ist die zweite Person,
// daher ohne Vier-Augen.
func (s *Server) handleRightsDecide(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var in struct {
		Ja   bool   `json:"ja"`
		Text string `json:"text"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	ctx := r.Context()
	userID := sessionFrom(ctx).UserID
	tenant := r.PathValue("mandant")
	text := strings.TrimSpace(in.Text)
	if !in.Ja {
		s.handle(w, r, "rechteantrag", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
			if err := s.rightsTenantOf(ctx, tx, id, tenant); err != nil {
				return 0, nil, err
			}
			_, err := tx.Exec(ctx, `SELECT openexclusa.ad_rechteantrag_it($1, false, $2)`, id, text)
			return http.StatusOK, map[string]any{"status": "abgelehnt"}, rightsErr(err)
		})
		return
	}
	c, err := s.adOpen(ctx, userID, tenant, true)
	if err != nil {
		adFail(w, "rechteantrag", err)
		return
	}
	defer c.close()
	if !c.canWrite() || c.dir == nil {
		writeError(w, http.StatusNotFound, "Nicht gefunden.")
		return
	}
	if err := s.adServiceGuard(c); err != nil {
		adFail(w, "rechteantrag", err)
		return
	}
	var account, group []byte
	var number int64
	var entry, reason string
	err = s.withUser(ctx, userID, func(tx pgx.Tx) error {
		if err := s.rightsTenantOf(ctx, tx, id, tenant); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT openexclusa.ad_rechteantrag_it($1, true, $2)`, id, text); err != nil {
			return rightsErr(err)
		}
		return tx.QueryRow(ctx, `SELECT konto_guid, gruppe_guid, nummer, katalog_name, grund FROM openexclusa.ad_rechteantraege WHERE id = $1`, id).
			Scan(&account, &group, &number, &entry, &reason)
	})
	if err != nil {
		writeDBError(w, "rechteantrag", err)
		return
	}
	details, err := s.runRightsRequest(c, account, group)
	msg := ""
	if err != nil {
		msg = adMessage(err)
	} else {
		details["rechteantrag"], details["nummer"], details["katalog"] = id, number, entry
		if reason != "" {
			details["grund"] = reason
		}
		s.adProtocol(ctx, userID, c.Tenant, "ad.konto.gruppe_hinzu", details)
	}
	if err := s.withUser(context.WithoutCancel(ctx), userID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_rechteantrag_ergebnis($1, $2, $3)`, id, msg == "", msg)
		return err
	}); err != nil {
		writeDBError(w, "rechteantrag", err)
		return
	}
	if msg != "" {
		writeJSON(w, http.StatusOK, map[string]any{"status": "fehler", "fehler": i18n.Meldung(langOf(w), msg)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "erledigt"})
}

func (s *Server) runRightsRequest(c *adContext, account, group []byte) (map[string]any, error) {
	details := map[string]any{}
	if !c.may("gruppe") {
		return details, &apiError{http.StatusForbidden, "Keine Berechtigung."}
	}
	a, err := c.account(ad.GUIDString(account), true)
	if err != nil {
		return details, err
	}
	details["konto"], details["anmeldename"], details["id"] = a.DN, a.Login, a.GUID
	if a.Protected {
		return details, ad.ErrProtected
	}
	g, err := c.dir.GroupByGUID(group)
	if err != nil {
		return details, err
	}
	details["gruppe"] = g.DN
	if !c.inScope(g.DN, true) {
		return details, &apiError{http.StatusForbidden, "Die Gruppe liegt nicht mehr in einer OU mit Freigabe „Ändern“."}
	}
	if _, _, err := c.dir.Membership(account, group, true); err != nil {
		return details, err
	}
	return details, nil
}
