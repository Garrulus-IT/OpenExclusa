// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/ad"
)

// Katalog wählbarer Berechtigungen je Einheit (Migration 0017): Admins pflegen
// ihn, Vorgesetzte sehen daraus über ad_angebot nur die eigenen Einheiten.
// Jeder Eintrag ist eine AD-Gruppe in einer OU mit Freigabe „Ändern“, nie eine
// privilegierte.

func (s *Server) katalogRoutes(mux *http.ServeMux, protected func(http.HandlerFunc) http.Handler) {
	mux.Handle("GET /api/v1/ad/{mandant}/katalog", protected(s.handleCatalogList))
	mux.Handle("POST /api/v1/ad/{mandant}/katalog", protected(s.handleCatalogCreate))
	mux.Handle("PUT /api/v1/ad/{mandant}/katalog/{id}", protected(s.handleCatalogUpdate))
	mux.Handle("DELETE /api/v1/ad/{mandant}/katalog/{id}", protected(s.handleCatalogDelete))
	mux.Handle("PATCH /api/v1/ad/{mandant}/postfaecher/{id}", protected(s.handleMailboxUnit))
}

var katalogArten = map[string]bool{"laufwerk": true, "programm": true, "verteiler": true, "sonstiges": true}

type katalogEintrag struct {
	ID           string `json:"id"`
	Art          string `json:"art"`
	Name         string `json:"name"`
	Beschreibung string `json:"beschreibung"`
	Gruppe       string `json:"gruppe_id"`
	GruppeDN     string `json:"gruppe_dn"`
	Einheit      string `json:"einheit_id"`
	EinheitDN    string `json:"einheit_dn"`
	Aktiv        bool   `json:"aktiv"`
}

func (s *Server) handleCatalogList(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "katalog", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		var role *string
		if err := tx.QueryRow(ctx, `SELECT openexclusa.ad_rolle($1)`, tenant).Scan(&role); err != nil {
			return 0, nil, err
		}
		if role == nil {
			return 0, nil, errNotFound
		}
		rows, err := tx.Query(ctx, `SELECT id::text, art, name, beschreibung, gruppe_guid, gruppe_dn, einheit_guid, einheit_dn, aktiv
			FROM openexclusa.ad_katalog WHERE tenant_id = $1 ORDER BY einheit_dn, art, name`, tenant)
		if err != nil {
			return 0, nil, err
		}
		defer rows.Close()
		out := []katalogEintrag{}
		for rows.Next() {
			var k katalogEintrag
			var g, e []byte
			if err := rows.Scan(&k.ID, &k.Art, &k.Name, &k.Beschreibung, &g, &k.GruppeDN, &e, &k.EinheitDN, &k.Aktiv); err != nil {
				return 0, nil, err
			}
			k.Gruppe, k.Einheit = ad.GUIDString(g), ad.GUIDString(e)
			out = append(out, k)
		}
		return http.StatusOK, map[string]any{"katalog": out}, rows.Err()
	})
}

// grantableGroup prüft eine Gruppe für die Vergabe: vorhanden, in einer OU mit
// Freigabe „Ändern“ und vom Schutz zur Vergabe zugelassen (ad.Permit). Liefert
// den aktuellen DN.
func grantableGroup(c *adContext, g []byte) (string, error) {
	if c.dir == nil {
		return "", errNoDirectory
	}
	e, err := c.dir.ByGUID(g, []string{"objectClass"})
	if err != nil {
		if errors.Is(err, ad.ErrNotFound) {
			return "", badRequest("Die Gruppe gibt es im Verzeichnis nicht (mehr).")
		}
		return "", err
	}
	isGroup := false
	for _, oc := range e.GetAttributeValues("objectClass") {
		isGroup = isGroup || strings.EqualFold(oc, "group")
	}
	if !isGroup {
		return "", badRequest("Das ist keine Gruppe.")
	}
	if !c.inScope(e.DN, true) {
		return "", badRequest("Eine Gruppe liegt außerhalb der freigegebenen OUs.")
	}
	if _, _, err := c.dir.Permit(ad.Grant, nil, g); errors.Is(err, ad.ErrPrivGroup) {
		return "", badRequest("Privilegierte Gruppen vergibt OpenExclusa nie.")
	} else if err != nil {
		return "", err
	}
	return e.DN, nil
}

// unitInScope: Die OU gibt es und sie liegt im freigegebenen Bereich.
func unitInScope(c *adContext, g []byte) (string, error) {
	if c.dir == nil {
		return "", errNoDirectory
	}
	ou, err := c.dir.OUByGUID(g)
	if err != nil {
		if errors.Is(err, ad.ErrNotFound) {
			return "", badRequest("Die Einheit gibt es im Verzeichnis nicht.")
		}
		return "", err
	}
	if !c.inScope(ou.DN, false) {
		return "", badRequest("Die Einheit liegt außerhalb der freigegebenen OUs.")
	}
	return ou.DN, nil
}

func validCatalogText(art, name, beschreibung string) bool {
	return katalogArten[art] && name != "" && len([]rune(name)) <= 100 && !strings.ContainsAny(name, "\r\n\x00") &&
		len([]rune(beschreibung)) <= 300 && !strings.ContainsAny(beschreibung, "\r\n\x00")
}

func (s *Server) handleCatalogCreate(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var in struct {
		Art          string `json:"art"`
		Name         string `json:"name"`
		Beschreibung string `json:"beschreibung"`
		Gruppe       string `json:"gruppe_id"`
		Einheit      string `json:"einheit_id"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	in.Name, in.Beschreibung = strings.TrimSpace(in.Name), strings.TrimSpace(in.Beschreibung)
	g, err1 := ad.ParseGUID(in.Gruppe)
	u, err2 := ad.ParseGUID(in.Einheit)
	if err1 != nil || err2 != nil || !validCatalogText(in.Art, in.Name, in.Beschreibung) {
		writeError(w, http.StatusBadRequest, "Art, Name, Gruppe und Einheit angeben.")
		return
	}
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "katalog", err)
		return
	}
	defer c.close()
	if c.Role != "admin" {
		writeError(w, http.StatusForbidden, "Keine Berechtigung.")
		return
	}
	groupDN, err := grantableGroup(c, g)
	if err != nil {
		adFail(w, "katalog", err)
		return
	}
	unitDN, err := unitInScope(c, u)
	if err != nil {
		adFail(w, "katalog", err)
		return
	}
	var id string
	err = s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `INSERT INTO openexclusa.ad_katalog (tenant_id, directory_id, art, name, beschreibung, gruppe_guid, gruppe_dn,
			einheit_guid, einheit_dn) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id::text`,
			c.Tenant, c.DirID, in.Art, in.Name, in.Beschreibung, g, groupDN, u, unitDN).Scan(&id)
	})
	if err != nil {
		writeDBError(w, "katalog", err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": id})
}

func (s *Server) handleCatalogUpdate(w http.ResponseWriter, r *http.Request) {
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	var in struct {
		Art          string `json:"art"`
		Name         string `json:"name"`
		Beschreibung string `json:"beschreibung"`
		Aktiv        bool   `json:"aktiv"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	in.Name, in.Beschreibung = strings.TrimSpace(in.Name), strings.TrimSpace(in.Beschreibung)
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) || !validCatalogText(in.Art, in.Name, in.Beschreibung) {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	s.handle(w, r, "katalog", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireAdmin(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		tag, err := tx.Exec(ctx, `UPDATE openexclusa.ad_katalog SET art = $3, name = $4, beschreibung = $5, aktiv = $6, updated_at = now()
			WHERE id = $1 AND tenant_id = $2`, id, tenant, in.Art, in.Name, in.Beschreibung, in.Aktiv)
		if err == nil && tag.RowsAffected() != 1 {
			err = errNotFound
		}
		return http.StatusOK, map[string]string{"zustand": "ok"}, err
	})
}

func (s *Server) handleCatalogDelete(w http.ResponseWriter, r *http.Request) {
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "katalog", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireAdmin(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM openexclusa.ad_katalog WHERE id = $1 AND tenant_id = $2`, id, tenant)
		if err == nil && tag.RowsAffected() != 1 {
			err = errNotFound
		}
		return http.StatusNoContent, nil, err
	})
}

// handleMailboxUnit ordnet ein Funktionspostfach einer Einheit zu (leer:
// keiner Einheit; dann wählt es nur die IT).
func (s *Server) handleMailboxUnit(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	var in struct {
		Einheit string `json:"einheit_id"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	var guid []byte
	unitDN := ""
	if in.Einheit != "" {
		u, err := ad.ParseGUID(in.Einheit)
		if err != nil {
			writeError(w, http.StatusBadRequest, "Ungültige ID.")
			return
		}
		c, err := s.adOpen(r.Context(), sess.UserID, tenant, true)
		if err != nil {
			adFail(w, "postfach", err)
			return
		}
		defer c.close()
		if c.Role != "admin" {
			writeError(w, http.StatusForbidden, "Keine Berechtigung.")
			return
		}
		if unitDN, err = unitInScope(c, u); err != nil {
			adFail(w, "postfach", err)
			return
		}
		guid = u
	}
	s.handle(w, r, "postfach", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireAdmin(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		tag, err := tx.Exec(ctx, `UPDATE openexclusa.ad_postfaecher SET einheit_guid = $3, einheit_dn = $4 WHERE id = $1 AND tenant_id = $2`,
			id, tenant, guid, unitDN)
		if err == nil && tag.RowsAffected() != 1 {
			err = errNotFound
		}
		return http.StatusOK, map[string]string{"zustand": "ok"}, err
	})
}
