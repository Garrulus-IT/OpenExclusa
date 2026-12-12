// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"net/http"
	"strings"

	"github.com/garrulus-it/openexclusa/internal/ad"
	"github.com/jackc/pgx/v5"
)

// Gruppen ansehen (nur lesen, für alle Rollen mit Zugriff aufs Verzeichnis):
// Übersicht der Gruppen in den freigegebenen OUs mit leeren und ungenutzten
// Gruppen, Mitglieder einer Gruppe samt verschachtelter Gruppen („Wer hat
// Zugriff?“) und die Gruppen eines Kontos mit dem Weg („Warum hat die Person
// das?“). Was außerhalb der Freigaben liegt, nennt die Mitgliederliste nicht,
// sie zählt es nur.

const groupMemberLimit = 500

func (s *Server) gruppenAnsichtRoutes(mux *http.ServeMux, protected func(http.HandlerFunc) http.Handler) {
	mux.Handle("GET /api/v1/ad/{mandant}/gruppen/uebersicht", protected(s.handleGroupOverview))
	mux.Handle("GET /api/v1/ad/{mandant}/gruppen/{id}/mitglieder", protected(s.handleGroupMembers))
	mux.Handle("GET /api/v1/ad/{mandant}/konten/{id}/gruppen-wege", protected(s.handleAccountGroupPaths))
}

type groupOverviewRow struct {
	ad.GroupInfo
	Used     []string `json:"verwendet"`
	Empty    bool     `json:"leer"`
	Unused   bool     `json:"ungenutzt"`
	Writable bool     `json:"aenderbar"`
}

// groupUsage: In welchen Vorlagen, Katalogeinträgen und Funktionspostfächern
// des Mandanten kommt die Gruppe vor (objectGUID in Kleinschrift → Arten)?
func groupUsage(ctx context.Context, tx pgx.Tx, tenant string) (map[string][]string, error) {
	rows, err := tx.Query(ctx, `
		SELECT 'vorlage', g FROM openexclusa.ad_vorlagen v, unnest(v.gruppen) g WHERE v.tenant_id = $1
		UNION ALL SELECT 'vorlage', g FROM openexclusa.ad_vorlagen v, unnest(v.gruppen_ohne) g WHERE v.tenant_id = $1
		UNION ALL SELECT 'katalog', k.gruppe_guid FROM openexclusa.ad_katalog k WHERE k.tenant_id = $1
		UNION ALL SELECT 'postfach', p.gruppe_guid FROM openexclusa.ad_postfaecher p WHERE p.tenant_id = $1
		UNION ALL SELECT 'besitzer', b.gruppe_guid FROM openexclusa.ad_gruppen_besitzer b WHERE b.tenant_id = $1`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var kind string
		var guid []byte
		if err := rows.Scan(&kind, &guid); err != nil {
			return nil, err
		}
		key := strings.ToLower(ad.GUIDString(guid))
		seen := false
		for _, k := range out[key] {
			seen = seen || k == kind
		}
		if !seen {
			out[key] = append(out[key], kind)
		}
	}
	return out, rows.Err()
}

func (s *Server) handleGroupOverview(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "ad gruppen uebersicht", err)
		return
	}
	defer c.close()
	if c.dir == nil {
		adFail(w, "ad gruppen uebersicht", errNoDirectory)
		return
	}
	list, err := c.dir.GroupOverview(c.scope(false), 1000)
	if err != nil {
		adFail(w, "ad gruppen uebersicht", err)
		return
	}
	var used map[string][]string
	if err := s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		var err error
		used, err = groupUsage(r.Context(), tx, c.Tenant)
		return err
	}); err != nil {
		writeDBError(w, "ad gruppen uebersicht", err)
		return
	}
	out := make([]groupOverviewRow, 0, len(list))
	for _, g := range list {
		row := groupOverviewRow{GroupInfo: g, Used: used[strings.ToLower(g.GUID)], Empty: g.Members == 0 && !g.MembersMore,
			Writable: c.inScope(g.DN, true)}
		if row.Used == nil {
			row.Used = []string{}
		}
		row.Unused = row.Empty && len(row.Used) == 0 && !g.RoleGroup && !g.Privileged
		out = append(out, row)
	}
	writeJSON(w, http.StatusOK, map[string]any{"gruppen": out, "gekuerzt": len(list) >= 1000})
}

type groupMemberRow struct {
	ad.Member
	// Via mit leeren Einträgen für Gruppen außerhalb der Freigaben.
	Via []string `json:"ueber"`
	// Removable: unmittelbares Konto in einer OU mit Freigabe „Ändern“ (A10).
	Removable bool `json:"entfernbar,omitempty"`
}

func (s *Server) handleGroupMembers(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	guid, err := ad.ParseGUID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "ad gruppe mitglieder", err)
		return
	}
	defer c.close()
	if c.dir == nil {
		adFail(w, "ad gruppe mitglieder", errNoDirectory)
		return
	}
	g, err := c.dir.GroupByGUID(guid)
	if err != nil {
		adFail(w, "ad gruppe mitglieder", err)
		return
	}
	// Nur Gruppen aus freigegebenen OUs; sonst wie nicht vorhanden.
	if !c.inScope(g.DN, false) {
		adFail(w, "ad gruppe mitglieder", ad.ErrNotFound)
		return
	}
	g, members, more, err := c.dir.GroupMembers(guid, groupMemberLimit)
	if err != nil {
		adFail(w, "ad gruppe mitglieder", err)
		return
	}
	// Pflegen (A10): wer Gruppen ändern darf, an Gruppen in OUs mit Freigabe
	// „Ändern“, nicht privilegiert, ohne Rolle. Der Schutz prüft beim
	// Schreiben ohnehin jede Mitgliedschaft.
	roleGroup := c.dir.IsRoleGroupDN(g.DN)
	maintain := c.may("gruppe") && c.inScope(g.DN, true) && !g.Privileged && !roleGroup
	out := []groupMemberRow{}
	outside, nested := 0, 0
	for _, m := range members {
		if !c.inScope(m.DN, false) {
			outside++
			continue
		}
		row := groupMemberRow{Member: m, Via: make([]string, len(m.ViaDN))}
		for i, dn := range m.ViaDN {
			if c.inScope(dn, false) && i < len(m.Via) {
				row.Via[i] = m.Via[i]
			}
		}
		if len(m.Via) > 0 {
			nested++
		}
		row.Removable = maintain && m.Kind == "konto" && len(m.ViaDN) == 0 && c.inScope(m.DN, true)
		out = append(out, row)
	}
	writeJSON(w, http.StatusOK, map[string]any{"gruppe": g, "mitglieder": out, "ausserhalb": outside, "verschachtelt": nested,
		"gekuerzt": more, "mit_rolle": roleGroup, "darf_pflegen": maintain})
}

type groupPathRow struct {
	ad.GroupPath
	InScope bool `json:"in_freigabe"`
}

func (s *Server) handleAccountGroupPaths(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "ad konto gruppen", err)
		return
	}
	defer c.close()
	if c.dir == nil {
		adFail(w, "ad konto gruppen", errNoDirectory)
		return
	}
	a, err := c.account(r.PathValue("id"), false)
	if err != nil {
		adFail(w, "ad konto gruppen", err)
		return
	}
	guid, _ := ad.ParseGUID(a.GUID)
	paths, more, err := c.dir.MembershipPaths(guid)
	if err != nil {
		adFail(w, "ad konto gruppen", err)
		return
	}
	out := make([]groupPathRow, 0, len(paths))
	for _, p := range paths {
		out = append(out, groupPathRow{GroupPath: p, InScope: c.inScope(p.DN, false)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"gruppen": out, "gekuerzt": more})
}
