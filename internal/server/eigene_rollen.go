// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/ad"
)

// Eigene Rollen, Gruppen im Verzeichnis anlegen und Gruppen berechtigen
// (Migration 0021). Alles hier ist Admins vorbehalten. Eine Gruppe, die in
// OpenExclusa Rechte vergibt, ist von diesem Moment an eine Rollengruppe:
// OpenExclusa ändert ihre Mitglieder nicht (Schutz aus 0.11.0); wer hinein
// soll, wird im Verzeichnis selbst aufgenommen.

func (s *Server) rollenRoutes(mux *http.ServeMux, protected func(http.HandlerFunc) http.Handler) {
	mux.Handle("GET /api/v1/ad/{mandant}/rollen", protected(s.handleCustomRoleList))
	mux.Handle("POST /api/v1/ad/{mandant}/rollen", protected(s.handleCustomRoleSave))
	mux.Handle("PUT /api/v1/ad/{mandant}/rollen/{id}", protected(s.handleCustomRoleSave))
	mux.Handle("DELETE /api/v1/ad/{mandant}/rollen/{id}", protected(s.handleCustomRoleDelete))
	mux.Handle("POST /api/v1/ad/{mandant}/rollen/{id}/personen", protected(s.handleCustomRoleAssign))
	mux.Handle("DELETE /api/v1/ad/{mandant}/rollen/{id}/personen/{person}", protected(s.handleCustomRoleRevoke))
	mux.Handle("GET /api/v1/ad/{mandant}/gruppen-anlegen", protected(s.handleGroupSettingsGet))
	mux.Handle("PUT /api/v1/ad/{mandant}/gruppen-anlegen", protected(s.handleGroupSettingsPut))
	mux.Handle("POST /api/v1/ad/{mandant}/gruppen", protected(s.handleGroupCreate))
	mux.Handle("GET /api/v1/ad/{mandant}/berechtigte-gruppen", protected(s.handleGroupGrantList))
	mux.Handle("POST /api/v1/ad/{mandant}/berechtigte-gruppen", protected(s.handleGroupGrant))
	mux.Handle("DELETE /api/v1/ad/{mandant}/berechtigte-gruppen/{id}", protected(s.handleGroupGrantDelete))
}

type customRole struct {
	ID       string             `json:"id"`
	Name     string             `json:"name"`
	Text     string             `json:"beschreibung"`
	Aktionen []string           `json:"aktionen"`
	OUs      []string           `json:"ou_ids"`
	Personen []customRolePerson `json:"personen"`
}

type customRolePerson struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Email  string `json:"email"`
	Quelle string `json:"quelle"`
}

func (s *Server) handleCustomRoleList(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "rollen", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireAdmin(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		rows, err := tx.Query(ctx, `SELECT id::text, name, beschreibung, aktionen, ous FROM openexclusa.ad_eigene_rollen WHERE tenant_id = $1 ORDER BY lower(name)`, tenant)
		if err != nil {
			return 0, nil, err
		}
		out := []customRole{}
		byID := map[string]int{}
		for rows.Next() {
			var c customRole
			var ous [][]byte
			if err := rows.Scan(&c.ID, &c.Name, &c.Text, &c.Aktionen, &ous); err != nil {
				rows.Close()
				return 0, nil, err
			}
			c.OUs, c.Personen = []string{}, []customRolePerson{}
			for _, o := range ous {
				c.OUs = append(c.OUs, ad.GUIDString(o))
			}
			byID[c.ID] = len(out)
			out = append(out, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return 0, nil, err
		}
		pr, err := tx.Query(ctx, `SELECT p.rolle_id::text, u.id::text, u.display_name, u.email::text, p.quelle
			FROM openexclusa.ad_eigene_rollen_personen p JOIN openexclusa.users u ON u.id = p.user_id
			WHERE p.tenant_id = $1 ORDER BY lower(u.display_name)`, tenant)
		if err != nil {
			return 0, nil, err
		}
		defer pr.Close()
		for pr.Next() {
			var rid string
			var p customRolePerson
			if err := pr.Scan(&rid, &p.ID, &p.Name, &p.Email, &p.Quelle); err != nil {
				return 0, nil, err
			}
			if i, ok := byID[rid]; ok {
				out[i].Personen = append(out[i].Personen, p)
			}
		}
		return http.StatusOK, map[string]any{"rollen": out, "aktionen": customActions}, pr.Err()
	})
}

func (s *Server) handleCustomRoleSave(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	var in struct {
		Name     string   `json:"name"`
		Text     string   `json:"beschreibung"`
		Aktionen []string `json:"aktionen"`
		OUs      []string `json:"ou_ids"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	in.Name, in.Text = strings.TrimSpace(in.Name), strings.TrimSpace(in.Text)
	ctrl := func(s string) bool {
		return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
	}
	if !uuidPattern.MatchString(tenant) || (id != "" && !uuidPattern.MatchString(id)) || in.Name == "" || utf8.RuneCountInString(in.Name) > 64 ||
		ctrl(in.Name) || utf8.RuneCountInString(in.Text) > 300 || ctrl(in.Text) {
		writeError(w, http.StatusBadRequest, "Bitte einen Namen (höchstens 64 Zeichen) angeben.")
		return
	}
	known := map[string]bool{}
	for _, a := range customActions {
		known[a] = true
	}
	seen := map[string]bool{}
	acts := []string{}
	for _, a := range in.Aktionen {
		if !known[a] {
			writeError(w, http.StatusBadRequest, "Diese Aktion kann eine eigene Rolle nicht vergeben.")
			return
		}
		if !seen[a] {
			seen[a] = true
			acts = append(acts, a)
		}
	}
	if len(acts) == 0 {
		writeError(w, http.StatusBadRequest, "Bitte mindestens eine Aktion wählen.")
		return
	}
	if len(in.OUs) > 50 {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	s.handle(w, r, "rolle", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireAdmin(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		// Bereiche: nur OUs, die der Mandant zum Ändern freigegeben hat.
		ous := [][]byte{}
		for _, o := range in.OUs {
			g, err := ad.ParseGUID(o)
			if err != nil {
				return 0, nil, badRequest("Ungültige ID.")
			}
			var ok bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM openexclusa.ad_freigaben WHERE tenant_id = $1 AND object_guid = $2 AND modus = 'schreiben')`,
				tenant, g).Scan(&ok); err != nil {
				return 0, nil, err
			}
			if !ok {
				return 0, nil, badRequest("Der Bereich einer Rolle besteht aus OUs mit Freigabe „Ändern“.")
			}
			ous = append(ous, g)
		}
		var clash bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM openexclusa.ad_eigene_rollen WHERE tenant_id = $1 AND lower(name) = lower($2) AND id::text <> $3)`,
			tenant, in.Name, id).Scan(&clash); err != nil {
			return 0, nil, err
		}
		if clash || strings.EqualFold(in.Name, "admin") || strings.EqualFold(in.Name, "verwalter") || strings.EqualFold(in.Name, "leser") {
			return 0, nil, &apiError{http.StatusConflict, "Eine Rolle mit diesem Namen gibt es schon."}
		}
		if id == "" {
			var neu string
			err := tx.QueryRow(ctx, `INSERT INTO openexclusa.ad_eigene_rollen (tenant_id, name, beschreibung, aktionen, ous, erstellt_von)
				VALUES ($1, $2, $3, $4, $5, $6) RETURNING id::text`, tenant, in.Name, in.Text, acts, ous, sess.UserID).Scan(&neu)
			return http.StatusCreated, map[string]string{"id": neu}, err
		}
		tag, err := tx.Exec(ctx, `UPDATE openexclusa.ad_eigene_rollen SET name = $3, beschreibung = $4, aktionen = $5, ous = $6 WHERE id = $1 AND tenant_id = $2`,
			id, tenant, in.Name, in.Text, acts, ous)
		if err == nil && tag.RowsAffected() != 1 {
			err = errNotFound
		}
		return http.StatusOK, map[string]string{"id": id}, err
	})
}

func (s *Server) handleCustomRoleDelete(w http.ResponseWriter, r *http.Request) {
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "rolle", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireAdmin(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM openexclusa.ad_eigene_rollen WHERE id = $1 AND tenant_id = $2`, id, tenant)
		if err == nil && tag.RowsAffected() != 1 {
			err = errNotFound
		}
		return http.StatusNoContent, nil, err
	})
}

// roleOfTenant: Die Rolle gehört zu diesem Mandanten (sonst 404).
func roleOfTenant(ctx context.Context, tx pgx.Tx, tenant, id string) error {
	var t string
	if err := tx.QueryRow(ctx, `SELECT tenant_id::text FROM openexclusa.ad_eigene_rollen WHERE id = $1`, id).Scan(&t); err != nil || t != tenant {
		return errNotFound
	}
	return nil
}

func (s *Server) handleCustomRoleAssign(w http.ResponseWriter, r *http.Request) {
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	var in struct {
		Person string `json:"person_id"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) || !uuidPattern.MatchString(in.Person) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "rolle zuweisen", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireAdmin(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		if err := roleOfTenant(ctx, tx, tenant, id); err != nil {
			return 0, nil, err
		}
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_eigene_rolle_zuweisen($1, $2)`, id, in.Person)
		return http.StatusNoContent, nil, err
	})
}

func (s *Server) handleCustomRoleRevoke(w http.ResponseWriter, r *http.Request) {
	tenant, id, person := r.PathValue("mandant"), r.PathValue("id"), r.PathValue("person")
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) || !uuidPattern.MatchString(person) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "rolle entziehen", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireAdmin(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		if err := roleOfTenant(ctx, tx, tenant, id); err != nil {
			return 0, nil, err
		}
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_eigene_rolle_entziehen($1, $2)`, id, person)
		return http.StatusNoContent, nil, err
	})
}

// --- Gruppen anlegen ----------------------------------------------------------

var groupPrefixPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,15}$`)

func groupPrefix(ctx context.Context, tx pgx.Tx, tenant string) (string, error) {
	p := "OE-"
	err := tx.QueryRow(ctx, `SELECT praefix FROM openexclusa.ad_gruppen_einstellungen WHERE tenant_id = $1`, tenant).Scan(&p)
	if errors.Is(err, pgx.ErrNoRows) {
		return "OE-", nil
	}
	return p, err
}

func (s *Server) handleGroupSettingsGet(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "gruppen anlegen", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireAdmin(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		p, err := groupPrefix(ctx, tx, tenant)
		return http.StatusOK, map[string]any{"praefix": p}, err
	})
}

func (s *Server) handleGroupSettingsPut(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	var in struct {
		Praefix string `json:"praefix"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !uuidPattern.MatchString(tenant) || !groupPrefixPattern.MatchString(in.Praefix) {
		writeError(w, http.StatusBadRequest, "Das Präfix beginnt mit einem Buchstaben oder einer Ziffer und hat höchstens 16 Zeichen (Buchstaben, Ziffern, Punkt, Bindestrich, Unterstrich).")
		return
	}
	s.handle(w, r, "gruppen anlegen", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireAdmin(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO openexclusa.ad_gruppen_einstellungen (tenant_id, praefix) VALUES ($1, $2)
			ON CONFLICT (tenant_id) DO UPDATE SET praefix = EXCLUDED.praefix`, tenant, in.Praefix); err != nil {
			return 0, nil, err
		}
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_protokoll($1, 'ad.gruppe.praefix', jsonb_build_object('praefix', $2::text))`, tenant, in.Praefix)
		return http.StatusNoContent, nil, err
	})
}

// handleGroupCreate legt eine leere Gruppe in einer OU mit Freigabe „Ändern“
// an. Nur Admins; der Name beginnt mit dem Präfix des Mandanten.
func (s *Server) handleGroupCreate(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var in struct {
		OU   string `json:"ou_id"`
		Name string `json:"name"`
		Text string `json:"beschreibung"`
		Art  string `json:"art"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	ouGUID, err := ad.ParseGUID(in.OU)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	if in.Art == "" {
		in.Art = ad.GroupSecurity
	}
	if in.Art != ad.GroupSecurity && in.Art != ad.GroupDistribution {
		writeError(w, http.StatusBadRequest, "Unbekannte Art der Gruppe.")
		return
	}
	if !s.writes.allow(sess.UserID+"|gruppe-anlegen", 10, 60, s.now()) {
		writeError(w, http.StatusTooManyRequests, "Zu viele Anfragen in kurzer Zeit. Bitte kurz warten.")
		return
	}
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "gruppe anlegen", err)
		return
	}
	defer c.close()
	if c.Role != "admin" {
		writeError(w, http.StatusNotFound, "Nicht gefunden.")
		return
	}
	if c.dir == nil {
		adFail(w, "gruppe anlegen", errNoDirectory)
		return
	}
	var prefix string
	if err := s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		var err error
		prefix, err = groupPrefix(r.Context(), tx, c.Tenant)
		return err
	}); err != nil {
		writeDBError(w, "gruppe anlegen", err)
		return
	}
	name := strings.TrimSpace(in.Name)
	if !strings.HasPrefix(strings.ToLower(name), strings.ToLower(prefix)) || len(name) == len(prefix) {
		writeError(w, http.StatusBadRequest, "Der Name einer neuen Gruppe beginnt mit dem Präfix "+prefix+" (Verwaltung › Active Directory › Gruppen anlegen).")
		return
	}
	ou, err := c.dir.OUByGUID(ouGUID)
	if err != nil {
		adFail(w, "gruppe anlegen", err)
		return
	}
	if !c.inScope(ou.DN, true) {
		writeError(w, http.StatusForbidden, "Gruppen legt OpenExclusa nur in Organisationseinheiten mit Freigabe „Ändern“ an.")
		return
	}
	g, err := c.dir.CreateGroup(ouGUID, name, in.Text, in.Art)
	details := map[string]any{"gruppe": name, "ou": ou.DN, "art": in.Art}
	if err != nil {
		details["fehler"] = err.Error()
		s.adProtocol(r.Context(), sess.UserID, c.Tenant, "ad.gruppe.fehlgeschlagen", details)
		switch {
		case errors.Is(err, ad.ErrGroupName):
			writeError(w, http.StatusBadRequest, ad.ErrGroupName.Error()+".")
		case errors.Is(err, ad.ErrGroupExists):
			writeError(w, http.StatusConflict, ad.ErrGroupExists.Error()+".")
		default:
			adFail(w, "gruppe anlegen", err)
		}
		return
	}
	details["id"], details["dn"] = g.GUID, g.DN
	s.adProtocol(r.Context(), sess.UserID, c.Tenant, "ad.gruppe.angelegt", details)
	writeJSON(w, http.StatusCreated, g)
}

// --- Gruppen berechtigen --------------------------------------------------------

type groupGrant struct {
	ID        string `json:"id"`
	Gruppe    string `json:"gruppe_dn"`
	Rolle     string `json:"rolle"`
	Eigene    string `json:"eigene_rolle_id,omitempty"`
	EigenName string `json:"eigene_rolle,omitempty"`
}

// handleGroupGrantList: Gruppen der Anbindung für die Kontenverwaltung, die
// in diesem Mandanten eine Rolle vergeben.
func (s *Server) handleGroupGrantList(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), false)
	if err != nil {
		adFail(w, "berechtigte gruppen", err)
		return
	}
	defer c.close()
	if c.Role != "admin" {
		writeError(w, http.StatusNotFound, "Nicht gefunden.")
		return
	}
	s.handle(w, r, "berechtigte gruppen", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		rows, err := tx.Query(ctx, `SELECT g.id::text, g.group_dn, g.role, coalesce(g.eigene_rolle::text, ''), coalesce(e.name, '')
			FROM openexclusa.directory_groups g LEFT JOIN openexclusa.ad_eigene_rollen e ON e.id = g.eigene_rolle
			WHERE g.directory_id::text = $1 AND g.target_tenant = $2 ORDER BY lower(g.group_dn)`, c.DirID, c.Tenant)
		if err != nil {
			return 0, nil, err
		}
		defer rows.Close()
		out := []groupGrant{}
		for rows.Next() {
			var g groupGrant
			if err := rows.Scan(&g.ID, &g.Gruppe, &g.Rolle, &g.Eigene, &g.EigenName); err != nil {
				return 0, nil, err
			}
			out = append(out, g)
		}
		return http.StatusOK, map[string]any{"gruppen": out, "anbindung": c.DirID != ""}, rows.Err()
	})
}

// handleGroupGrant ordnet einer Gruppe des Verzeichnisses eine feste oder
// eigene Rolle zu. Die Gruppe muss es geben; ihr DN kommt frisch aus dem
// Verzeichnis. Privilegierte Gruppen des Verzeichnisses bekommen hier keine
// Rolle (wer dort Mitglied ist, braucht OpenExclusa nicht).
func (s *Server) handleGroupGrant(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var in struct {
		Gruppe string `json:"gruppe_id"`
		Rolle  string `json:"rolle"`
		Eigene string `json:"eigene_rolle_id"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	guid, err := ad.ParseGUID(in.Gruppe)
	if err != nil || (in.Eigene != "" && !uuidPattern.MatchString(in.Eigene)) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	if in.Eigene != "" {
		in.Rolle = "leser"
	}
	switch in.Rolle {
	case "admin", "verwalter", "leser", "personal", "antrag":
	default:
		writeError(w, http.StatusBadRequest, "Unbekannte Rolle.")
		return
	}
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "gruppe berechtigen", err)
		return
	}
	defer c.close()
	if c.Role != "admin" {
		writeError(w, http.StatusNotFound, "Nicht gefunden.")
		return
	}
	if c.dir == nil {
		adFail(w, "gruppe berechtigen", errNoDirectory)
		return
	}
	g, err := c.dir.GroupByGUID(guid)
	if err != nil {
		adFail(w, "gruppe berechtigen", err)
		return
	}
	if !c.inScope(g.DN, false) {
		writeError(w, http.StatusForbidden, "Die Gruppe liegt in keiner freigegebenen Organisationseinheit.")
		return
	}
	// Eine Gruppe, die das Verzeichnis selbst als privilegiert führt, oder
	// eine der Schutzliste bekommt hier keine Rolle.
	if _, _, err := c.dir.Permit(ad.Grant, nil, guid); err != nil && !errors.Is(err, ad.ErrRoleGroup) {
		adFail(w, "gruppe berechtigen", err)
		return
	}
	var id string
	err = s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		ctx := r.Context()
		var dirTenant string
		if err := tx.QueryRow(ctx, `SELECT tenant_id::text FROM openexclusa.directories WHERE id::text = $1`, c.DirID).Scan(&dirTenant); err != nil {
			return errNotFound
		}
		var eigene any
		if in.Eigene != "" {
			if err := roleOfTenant(ctx, tx, c.Tenant, in.Eigene); err != nil {
				return err
			}
			eigene = in.Eigene
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM openexclusa.directory_groups WHERE directory_id::text = $1 AND target_tenant = $2
			AND lower(group_dn) = lower($3))`, c.DirID, c.Tenant, g.DN).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return &apiError{http.StatusConflict, "Diese Gruppe vergibt in diesem Mandanten schon eine Rolle. Bitte die Zuordnung erst entfernen."}
		}
		if err := tx.QueryRow(ctx, `INSERT INTO openexclusa.directory_groups (directory_id, tenant_id, group_dn, target_kind, target_tenant, role, eigene_rolle)
			VALUES ($1, $2, $3, 'tenant_role', $4, $5, $6) RETURNING id::text`, c.DirID, dirTenant, g.DN, c.Tenant, in.Rolle, eigene).Scan(&id); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_protokoll($1, 'ad.gruppe.berechtigt',
			jsonb_build_object('gruppe', $2::text, 'rolle', $3::text, 'eigene_rolle', $4::text))`, c.Tenant, g.DN, in.Rolle, in.Eigene)
		return err
	})
	if err != nil {
		writeDBError(w, "gruppe berechtigen", err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": id, "gruppe_dn": g.DN})
}

func (s *Server) handleGroupGrantDelete(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), false)
	if err != nil {
		adFail(w, "berechtigte gruppen", err)
		return
	}
	defer c.close()
	if c.Role != "admin" {
		writeError(w, http.StatusNotFound, "Nicht gefunden.")
		return
	}
	s.handle(w, r, "berechtigte gruppen", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		var dn, role string
		err := tx.QueryRow(ctx, `DELETE FROM openexclusa.directory_groups WHERE id = $1 AND directory_id::text = $2 AND target_tenant = $3
			RETURNING group_dn, role`, id, c.DirID, c.Tenant).Scan(&dn, &role)
		if err != nil {
			return 0, nil, errNotFound
		}
		_, err = tx.Exec(ctx, `SELECT openexclusa.ad_protokoll($1, 'ad.gruppe.entzogen', jsonb_build_object('gruppe', $2::text, 'rolle', $3::text))`, c.Tenant, dn, role)
		return http.StatusNoContent, nil, err
	})
}
