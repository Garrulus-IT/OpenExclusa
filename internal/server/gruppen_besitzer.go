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

// Gruppen mit Besitzer (Etappe Helpdesk, A7). Ein Admin trägt Besitzer ein;
// wer nicht selbst Besitzer ist und ein Konto in eine solche Gruppe aufnimmt,
// stellt eine Anfrage. Stimmt ein Besitzer zu, führt der Server die Aufnahme
// im Namen der anfragenden Person aus: mit ihrem Bereich, ihrer Rolle und den
// Prüfungen des Schutzes. Die Zustimmung des Besitzers ersetzt dabei eine
// Vier-Augen-Bestätigung.

func (s *Server) besitzerRoutes(mux *http.ServeMux, protected func(http.HandlerFunc) http.Handler) {
	mux.Handle("GET /api/v1/ad/{mandant}/gruppen/{id}/besitzer", protected(s.handleGroupOwners))
	mux.Handle("POST /api/v1/ad/{mandant}/gruppen/{id}/besitzer", protected(s.handleGroupOwnerAdd))
	mux.Handle("DELETE /api/v1/ad/{mandant}/gruppen/{id}/besitzer/{person}", protected(s.handleGroupOwnerRemove))
	mux.Handle("GET /api/v1/besitz/{mandant}/anfragen", protected(s.handleGroupRequests))
	mux.Handle("POST /api/v1/besitz/{mandant}/anfragen/{id}/zustimmen", protected(s.handleGroupRequestDecide))
	mux.Handle("POST /api/v1/besitz/{mandant}/anfragen/{id}/ablehnen", protected(s.handleGroupRequestDecide))
	mux.Handle("POST /api/v1/besitz/{mandant}/anfragen/{id}/zurueckziehen", protected(s.handleGroupRequestWithdraw))
}

type groupOwner struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
}

func groupOwners(ctx context.Context, tx pgx.Tx, tenant string, group []byte) ([]groupOwner, error) {
	rows, err := tx.Query(ctx, `SELECT user_id::text, coalesce(name, ''), coalesce(email, '') FROM openexclusa.ad_gruppen_besitzer_liste($1, $2)`, tenant, group)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []groupOwner{}
	for rows.Next() {
		var o groupOwner
		if err := rows.Scan(&o.ID, &o.Name, &o.Email); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func ownerNames(list []groupOwner) []string {
	out := make([]string, 0, len(list))
	for _, o := range list {
		out = append(out, firstNonEmpty(o.Name, o.Email))
	}
	return out
}

// ownedGroup öffnet die Anbindung und prüft, dass die Gruppe in einer
// freigegebenen OU liegt (write: mit Freigabe „Ändern“).
func (s *Server) ownedGroup(w http.ResponseWriter, r *http.Request, write bool) (*adContext, []byte, ad.Group, bool) {
	sess := sessionFrom(r.Context())
	guid, err := ad.ParseGUID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return nil, nil, ad.Group{}, false
	}
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "ad besitzer", err)
		return nil, nil, ad.Group{}, false
	}
	if c.dir == nil {
		c.close()
		adFail(w, "ad besitzer", errNoDirectory)
		return nil, nil, ad.Group{}, false
	}
	g, err := c.dir.GroupByGUID(guid)
	if err == nil && !c.inScope(g.DN, false) {
		err = ad.ErrNotFound
	}
	if err == nil && write && !c.inScope(g.DN, true) {
		err = &apiError{http.StatusForbidden, "Besitzer gibt es nur für Gruppen in Organisationseinheiten mit Freigabe „Ändern“."}
	}
	if err != nil {
		c.close()
		adFail(w, "ad besitzer", err)
		return nil, nil, ad.Group{}, false
	}
	return c, guid, g, true
}

func (s *Server) handleGroupOwners(w http.ResponseWriter, r *http.Request) {
	c, guid, _, ok := s.ownedGroup(w, r, false)
	if !ok {
		return
	}
	defer c.close()
	var out []groupOwner
	if err := s.withUser(r.Context(), sessionFrom(r.Context()).UserID, func(tx pgx.Tx) error {
		var err error
		out, err = groupOwners(r.Context(), tx, c.Tenant, guid)
		return err
	}); err != nil {
		writeDBError(w, "ad besitzer", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"besitzer": out, "darf_aendern": c.Role == "admin"})
}

func (s *Server) handleGroupOwnerAdd(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Person string `json:"person_id"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !uuidPattern.MatchString(in.Person) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	c, guid, g, ok := s.ownedGroup(w, r, true)
	if !ok {
		return
	}
	defer c.close()
	if c.Role != "admin" {
		writeError(w, http.StatusNotFound, "Nicht gefunden.")
		return
	}
	// Gruppen, die OpenExclusa nicht vergibt (privilegiert, mit Rolle, auf
	// der Schutzliste), bekommen keine Besitzer: Es gäbe nichts zu genehmigen.
	if _, _, err := c.dir.Permit(ad.Grant, nil, guid); err != nil {
		adFail(w, "ad besitzer", err)
		return
	}
	err := s.withUser(r.Context(), sessionFrom(r.Context()).UserID, func(tx pgx.Tx) error {
		var inTenant bool
		if err := tx.QueryRow(r.Context(), `SELECT openexclusa.person_in_tenant($1, $2)`, in.Person, c.Tenant).Scan(&inTenant); err != nil {
			return err
		}
		if !inTenant {
			return &apiError{http.StatusBadRequest, "Besitzer kann nur sein, wer in diesem Mandanten eine Rolle hat."}
		}
		_, err := tx.Exec(r.Context(), `INSERT INTO openexclusa.ad_gruppen_besitzer (tenant_id, directory_id, gruppe_guid, gruppe_dn, user_id, erstellt_von)
			VALUES ($1, $2, $3, $4, $5, openexclusa.current_user_id())`, c.Tenant, c.DirID, guid, g.DN, in.Person)
		return err
	})
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		writeError(w, http.StatusConflict, "Diese Person ist schon Besitzer der Gruppe.")
		return
	}
	if err != nil {
		writeDBError(w, "ad besitzer", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleGroupOwnerRemove(w http.ResponseWriter, r *http.Request) {
	person, ok := pathID(w, r, "person")
	if !ok {
		return
	}
	c, guid, _, ok := s.ownedGroup(w, r, false)
	if !ok {
		return
	}
	defer c.close()
	if c.Role != "admin" {
		writeError(w, http.StatusNotFound, "Nicht gefunden.")
		return
	}
	err := s.withUser(r.Context(), sessionFrom(r.Context()).UserID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), `DELETE FROM openexclusa.ad_gruppen_besitzer WHERE tenant_id = $1 AND directory_id = $2 AND gruppe_guid = $3 AND user_id = $4`,
			c.Tenant, c.DirID, guid, person)
		if err == nil && tag.RowsAffected() != 1 {
			return errNotFound
		}
		return err
	})
	if err != nil {
		writeDBError(w, "ad besitzer", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// requestOwnerApproval: Gehört die Gruppe Besitzern und ist die Person
// keiner davon, wird aus der Aufnahme eine Anfrage (202). handled: Die
// Antwort ist geschrieben.
func (s *Server) requestOwnerApproval(w http.ResponseWriter, r *http.Request, c *adContext, a ad.Account, group []byte, groupDN, bis, grund string) bool {
	ctx := r.Context()
	userID := sessionFrom(ctx).UserID
	var owners []groupOwner
	var id string
	err := s.withUser(ctx, userID, func(tx pgx.Tx) error {
		var err error
		if owners, err = groupOwners(ctx, tx, c.Tenant, group); err != nil || len(owners) == 0 {
			return err
		}
		for _, o := range owners {
			if o.ID == userID {
				owners = nil
				return nil
			}
		}
		data := map[string]any{}
		if bis != "" {
			data["bis"] = bis
		}
		if grund != "" {
			data["grund"] = grund
		}
		guid, _ := ad.ParseGUID(a.GUID)
		return tx.QueryRow(ctx, `INSERT INTO openexclusa.ad_gruppen_anfragen (tenant_id, directory_id, gruppe_guid, gruppe_dn, konto_guid, konto_dn, konto_name, daten, beantragt_von)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, openexclusa.current_user_id()) RETURNING id::text`,
			c.Tenant, c.DirID, group, groupDN, guid, a.DN, a.Login, data).Scan(&id)
	})
	var pe *pgconn.PgError
	switch {
	case errors.As(err, &pe) && pe.Code == "23505":
		writeError(w, http.StatusConflict, "Für diese Aufnahme wartet schon eine Anfrage an die Besitzer der Gruppe.")
		return true
	case err != nil:
		writeDBError(w, "ad gruppe", err)
		return true
	case id == "":
		return false
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"anfrage": id, "zustand": "wartet_besitzer", "besitzer": ownerNames(owners)})
	return true
}

type groupRequestRow struct {
	ID          string         `json:"id"`
	View        string         `json:"sicht"`
	Group       string         `json:"gruppe_dn"`
	GroupID     string         `json:"gruppe_id"`
	Account     string         `json:"konto_dn"`
	AccountID   string         `json:"konto_id"`
	Login       string         `json:"anmeldename"`
	Data        map[string]any `json:"daten"`
	Status      string         `json:"status"`
	RequestedBy string         `json:"beantragt_von"`
	RequestedAt time.Time      `json:"beantragt_am"`
	DecidedBy   *string        `json:"entschieden_von,omitempty"`
	DecidedAt   *time.Time     `json:"entschieden_am,omitempty"`
	Result      map[string]any `json:"ergebnis"`
	Owners      []string       `json:"besitzer"`
}

func (s *Server) handleGroupRequests(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	lang := langOf(w)
	s.handle(w, r, "ad anfragen", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		rows, err := tx.Query(ctx, `SELECT id::text, sicht, gruppe_dn, gruppe_guid, konto_dn, konto_guid, konto_name, daten, status,
			beantragt_von, beantragt_am, entschieden_von, entschieden_am, ergebnis, besitzer FROM openexclusa.ad_gruppen_anfragen_liste($1)`, tenant)
		if err != nil {
			return 0, nil, err
		}
		defer rows.Close()
		out := []groupRequestRow{}
		for rows.Next() {
			var x groupRequestRow
			var g, k []byte
			if err := rows.Scan(&x.ID, &x.View, &x.Group, &g, &x.Account, &k, &x.Login, &x.Data, &x.Status, &x.RequestedBy, &x.RequestedAt,
				&x.DecidedBy, &x.DecidedAt, &x.Result, &x.Owners); err != nil {
				return 0, nil, err
			}
			x.GroupID, x.AccountID = ad.GUIDString(g), ad.GUIDString(k)
			// Fehlertexte in der Sprache der Oberfläche.
			if f, ok := x.Result["fehler"].(string); ok {
				x.Result["fehler"] = i18n.Meldung(lang, f)
			}
			out = append(out, x)
		}
		return http.StatusOK, map[string]any{"anfragen": out}, rows.Err()
	})
}

func (s *Server) handleGroupRequestWithdraw(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if err := s.withUser(r.Context(), sessionFrom(r.Context()).UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), `SELECT openexclusa.ad_gruppen_anfrage_zurueckziehen($1)`, id)
		return err
	}); err != nil {
		writeDBError(w, "ad anfrage", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleGroupRequestDecide(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var in struct {
		Text string `json:"text"`
	}
	if r.ContentLength != 0 && !readJSON(w, r, &in) {
		return
	}
	yes := strings.HasSuffix(r.URL.Path, "/zustimmen")
	ctx := r.Context()
	owner := sessionFrom(ctx).UserID
	var tenant, requester string
	var account, group []byte
	var data map[string]any
	found := false
	err := s.withUser(ctx, owner, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT tenant_id::text, beantragt_von::text, konto_guid, gruppe_guid, daten
			FROM openexclusa.ad_gruppen_anfrage_entscheiden($1, $2, $3)`, id, yes, strings.TrimSpace(in.Text))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			found = true
			if err := rows.Scan(&tenant, &requester, &account, &group, &data); err != nil {
				return err
			}
		}
		return rows.Err()
	})
	var pe *pgconn.PgError
	switch {
	case errors.As(err, &pe) && pe.Code == "55000":
		writeError(w, http.StatusConflict, "Über diese Anfrage ist schon entschieden.")
		return
	case errors.As(err, &pe) && pe.Code == "42501":
		writeError(w, http.StatusForbidden, "Über die eigene Anfrage entscheidet eine andere Person.")
		return
	case err != nil:
		writeDBError(w, "ad anfrage", err)
		return
	}
	if !yes {
		writeJSON(w, http.StatusOK, map[string]any{"status": "abgelehnt"})
		return
	}
	if !found {
		writeError(w, http.StatusGone, "Die Anfrage ist älter als 14 Tage und abgelaufen.")
		return
	}
	details, runErr := s.runGroupRequest(ctx, id, owner, requester, tenant, account, group, data)
	if runErr != nil {
		details["fehler"] = runErr.Error()
	}
	if err := s.withUser(ctx, owner, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_gruppen_anfrage_ergebnis($1, $2, $3)`, id, runErr == nil, details)
		return err
	}); err != nil {
		writeDBError(w, "ad anfrage", err)
		return
	}
	if runErr != nil {
		adFail(w, "ad anfrage", runErr)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "erledigt"})
}

// runGroupRequest führt eine genehmigte Aufnahme im Namen der anfragenden
// Person aus.
func (s *Server) runGroupRequest(ctx context.Context, id, owner, requester, tenant string, account, group []byte, data map[string]any) (map[string]any, error) {
	details := map[string]any{}
	c, err := s.adOpen(ctx, requester, tenant, true)
	if err != nil {
		return details, &apiError{http.StatusConflict, "Die anfragende Person hat in diesem Mandanten keinen Zugriff mehr aufs Verzeichnis."}
	}
	defer c.close()
	if c.dir == nil {
		return details, errNoDirectory
	}
	if !c.may("gruppe") {
		return details, &apiError{http.StatusConflict, "Die anfragende Person darf keine Gruppen mehr ändern; die Aufnahme ist nicht ausgeführt."}
	}
	if err := s.adServiceGuard(c); err != nil {
		return details, err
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
		return details, &apiError{http.StatusForbidden, "Eine Gruppe liegt außerhalb der zum Ändern freigegebenen OUs."}
	}
	if _, _, err := c.dir.Permit(ad.Grant, account, group); err != nil {
		return details, err
	}
	bis := str(data["bis"])
	if bis != "" {
		day, err := time.ParseInLocation(dayFormat, bis, berlin())
		if err != nil || !c.canWrite() {
			return details, &apiError{http.StatusConflict, "Befristen dürfen nur Verwalter und Admins."}
		}
		if day.Before(todayBerlin()) {
			return details, &apiError{http.StatusConflict, "Der letzte Tag der Befristung ist schon vorbei; die Aufnahme ist nicht ausgeführt."}
		}
		plan := map[string]any{"gruppe": strings.ToLower(ad.GUIDString(group)), "gruppe_dn": g.DN, "bis": bis}
		vid, err := s.planOperation(ctx, requester, c, a, "gruppe_weg", day.AddDate(0, 0, 1), plan)
		if err != nil {
			return details, err
		}
		details["bis"], details["vorgang"] = bis, vid
	}
	if _, _, err := c.dir.Membership(account, group, true); err != nil {
		if v := str(details["vorgang"]); v != "" {
			s.cancelOperation(ctx, requester, v)
		}
		return details, err
	}
	details["zugestimmt_von"], details["anfrage"] = owner, id
	if g := str(data["grund"]); g != "" {
		details["grund"] = g
	}
	s.adProtocol(ctx, requester, tenant, "ad.konto.gruppe_hinzu", details)
	return details, nil
}
