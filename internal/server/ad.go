// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/ad"
	"github.com/garrulus-it/openexclusa/internal/i18n"
	"github.com/garrulus-it/openexclusa/internal/protokoll"
)

// Kontenverwaltung im Active Directory. Jede Anfrage gilt einem Mandanten;
// die Datenbank sagt, welche Rolle die Person dort hat, welche Anbindung
// gilt und welche OUs freigegeben sind. Die Verbindung zum Verzeichnis lebt
// nur für die Anfrage. Gelesen wird nur in freigegebenen OUs, geändert nur in
// OUs mit Freigabe „schreiben“, nur von Verwaltern und Admins, nie an
// geschützten Konten und nie, solange das Dienstkonto selbst privilegiert ist.

// adRoutes hängt die Routen ein.
func (s *Server) adRoutes(mux *http.ServeMux, protected func(http.HandlerFunc) http.Handler) {
	mux.Handle("GET /api/v1/ad/{mandant}", protected(s.handleADStatus))
	mux.Handle("PUT /api/v1/ad/{mandant}/anbindung", protected(s.handleADDirectorySet))
	mux.Handle("GET /api/v1/ad/{mandant}/ous", protected(s.handleADOUs))
	mux.Handle("POST /api/v1/ad/{mandant}/freigaben", protected(s.handleADReleaseCreate))
	mux.Handle("GET /api/v1/ad/{mandant}/freigaben/vorschau", protected(s.handleADReleasePreview))
	mux.Handle("PATCH /api/v1/ad/{mandant}/freigaben/{id}", protected(s.handleADReleaseUpdate))
	mux.Handle("DELETE /api/v1/ad/{mandant}/freigaben/{id}", protected(s.handleADReleaseDelete))
	mux.Handle("GET /api/v1/ad/{mandant}/rechte", protected(s.handleADRights))
	mux.Handle("GET /api/v1/ad/{mandant}/konten", protected(s.handleADAccounts))
	mux.Handle("POST /api/v1/ad/{mandant}/konten", protected(s.handleADCreate))
	mux.Handle("GET /api/v1/ad/{mandant}/konten/{id}", protected(s.handleADAccount))
	mux.Handle("PATCH /api/v1/ad/{mandant}/konten/{id}", protected(s.handleADUpdate))
	mux.Handle("GET /api/v1/ad/{mandant}/konten/{id}/verlauf", protected(s.handleADHistory))
	mux.Handle("POST /api/v1/ad/{mandant}/konten/{id}/ablauf", protected(s.handleADExpiry))
	mux.Handle("POST /api/v1/ad/{mandant}/konten/{id}/gruppen", protected(s.handleADMembership))
	mux.Handle("POST /api/v1/ad/{mandant}/konten/{id}/austritt", protected(s.handleADExit))
	mux.Handle("GET /api/v1/ad/{mandant}/konten.csv", protected(s.handleADCSV))
	mux.Handle("POST /api/v1/ad/{mandant}/konten/{id}/{aktion}", protected(s.handleADChange))
	mux.Handle("GET /api/v1/ad/{mandant}/gruppen", protected(s.handleADGroups))
	mux.Handle("GET /api/v1/ad/{mandant}/kennwort-vorschlag", protected(s.handleADPasswordSuggest))
	mux.Handle("GET /api/v1/ad/{mandant}/vorlagen", protected(s.handleADTemplates))
	mux.Handle("PUT /api/v1/ad/{mandant}/vorlagen", protected(s.handleADTemplatePut))
	mux.Handle("DELETE /api/v1/ad/{mandant}/vorlagen/{id}", protected(s.handleADTemplateDelete))
	mux.Handle("GET /api/v1/ad/{mandant}/vorlagen/wirksam", protected(s.handleADTemplateEffective))
	mux.Handle("POST /api/v1/ad/{mandant}/konten/{id}/wechsel", protected(s.handleADMove))
	mux.Handle("GET /api/v1/ad/{mandant}/bestaetigungen", protected(s.handleConfirmList))
	mux.Handle("POST /api/v1/ad/{mandant}/bestaetigungen/{id}/ausfuehren", protected(s.handleConfirmRun))
	mux.Handle("POST /api/v1/ad/{mandant}/bestaetigungen/{id}/ablehnen", protected(s.handleConfirmReject))
	mux.Handle("GET /api/v1/ad/{mandant}/sicherheit", protected(s.handleSecurityGet))
	mux.Handle("PUT /api/v1/ad/{mandant}/sicherheit", protected(s.handleSecurityPut))
	mux.Handle("GET /api/v1/ad/{mandant}/ohne-antrag", protected(s.handleMissingRequests))
	mux.Handle("GET /api/v1/ad/{mandant}/vorgaenge", protected(s.handleOperations))
	mux.Handle("DELETE /api/v1/ad/{mandant}/vorgaenge/{id}", protected(s.handleOperationCancel))
	mux.Handle("GET /api/v1/ad/{mandant}/namensregel", protected(s.handleNameRuleGet))
	mux.Handle("PUT /api/v1/ad/{mandant}/namensregel", protected(s.handleNameRulePut))
	mux.Handle("POST /api/v1/ad/{mandant}/anmeldename", protected(s.handleLoginSuggest))
	mux.Handle("GET /api/v1/ad/{mandant}/leitungen", protected(s.handleLeadershipList))
	mux.Handle("POST /api/v1/ad/{mandant}/leitungen", protected(s.handleLeadershipCreate))
	mux.Handle("DELETE /api/v1/ad/{mandant}/leitungen/{id}", protected(s.handleLeadershipDelete))
}

type adRelease struct {
	ID    string `json:"id"`
	GUID  string `json:"ou_id"`
	DN    string `json:"dn"`
	Mode  string `json:"modus"`
	Found bool   `json:"gefunden"`
	// Warn: CN=Users oder CN=Builtin (dort liegen in den meisten Domänen
	// Konten und Gruppen mit weitreichenden Rechten).
	Warn    string `json:"warnung,omitempty"`
	guidRaw []byte
}

// adContext ist alles, was eine Anfrage an das Verzeichnis braucht.
type adContext struct {
	Tenant   string
	Role     string // admin, verwalter, leser
	DirID    string
	DirName  string
	URL      string
	BaseDN   string
	BindDN   string
	Releases []adRelease
	// Eigene Rollen (nur für Leser): einzelne Aktionen, wahlweise nur in
	// einem Teil der freigegebenen OUs (customOUs leer = alle).
	Custom      map[string]bool
	CustomRoles []string
	customOUs   map[string]bool
	dir         *ad.Directory
	connected   bool
}

func (c *adContext) close() {
	if c.dir != nil && c.dir.Conn != nil {
		c.dir.Conn.Close()
	}
}

// canWrite: Verwalter oder Admin. Für alles, was eigenen Rollen nicht offensteht.
func (c *adContext) canWrite() bool { return c.Role == "admin" || c.Role == "verwalter" }

// customActions sind die Aktionen, die eine eigene Rolle vergeben kann.
var customActions = []string{"entsperren", "kennwort", "deaktivieren", "aktivieren", "angaben", "ablauf", "gruppe"}

// may: Darf die Person diese Aktion? Verwalter und Admins wie bisher; Leser
// nur, was ihre eigenen Rollen nennen (dieselbe Frage beantwortet die
// Datenbank mit ad_darf).
func (c *adContext) may(art string) bool { return c.canWrite() || c.Custom[art] }

// actionList: die Aktionen einer eigenen Rolle (nil für feste Rollen).
func (c *adContext) actionList() []string {
	if len(c.Custom) == 0 {
		return nil
	}
	out := []string{}
	for _, a := range customActions {
		if c.Custom[a] {
			out = append(out, a)
		}
	}
	return out
}

// mayAct: irgendeine ändernde Aktion.
func (c *adContext) mayAct() bool { return c.canWrite() || len(c.Custom) > 0 }

var errNoDirectory = &apiError{http.StatusConflict, "Für diesen Mandanten ist kein Verzeichnis für die Kontenverwaltung eingerichtet."}

// adOpen liest Rolle, Anbindung und Freigaben und verbindet (wenn connect).
func (s *Server) adOpen(ctx context.Context, userID, tenant string, connect bool) (*adContext, error) {
	if !uuidPattern.MatchString(tenant) {
		return nil, badRequest("Ungültige ID.")
	}
	c := &adContext{Tenant: tenant}
	var d dirRow
	var haveDir bool
	err := s.withUser(ctx, userID, func(tx pgx.Tx) error {
		var role *string
		if err := tx.QueryRow(ctx, `SELECT openexclusa.ad_rolle($1)`, tenant).Scan(&role); err != nil {
			return err
		}
		if role == nil {
			return errNotFound
		}
		c.Role = *role
		if c.Role == "leser" {
			var acts []string
			var ous [][]byte
			err := tx.QueryRow(ctx, `SELECT aktionen, ous, rollen FROM openexclusa.ad_eigene_rechte($1)`, tenant).Scan(&acts, &ous, &c.CustomRoles)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if len(acts) > 0 {
				c.Custom, c.customOUs = map[string]bool{}, map[string]bool{}
				for _, a := range acts {
					c.Custom[a] = true
				}
				for _, o := range ous {
					c.customOUs[strings.ToLower(ad.GUIDString(o))] = true
				}
			}
		}
		err := tx.QueryRow(ctx, `SELECT id::text, tenant_id::text, url, ca_pem, bind_dn, bind_pass_enc, base_dn FROM openexclusa.ad_anbindung($1)`,
			tenant).Scan(&d.ID, &d.Tenant, &d.URL, &d.CAPEM, &d.BindDN, &d.PassEnc, &d.BaseDN)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		haveDir = true
		if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT name FROM openexclusa.directories WHERE id = $1), '')`, d.ID).Scan(&c.DirName); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id::text, object_guid, dn, modus FROM openexclusa.ad_freigaben
			WHERE tenant_id = $1 AND directory_id = $2 ORDER BY dn`, tenant, d.ID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r adRelease
			if err := rows.Scan(&r.ID, &r.guidRaw, &r.DN, &r.Mode); err != nil {
				return err
			}
			r.GUID = ad.GUIDString(r.guidRaw)
			c.Releases = append(c.Releases, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	if !haveDir {
		return c, nil
	}
	c.DirID, c.URL, c.BaseDN, c.BindDN = d.ID, d.URL, d.BaseDN, d.BindDN
	if !connect {
		return c, nil
	}
	cfg, err := s.dirConfig(d)
	if err != nil {
		return nil, &apiError{http.StatusBadGateway, err.Error()}
	}
	cfg.Timeout = 15 * time.Second
	conn, err := cfg.Session(ctx)
	if err != nil {
		slog.Warn("verzeichnis", "anbindung", d.ID, "fehler", err)
		return nil, &apiError{http.StatusBadGateway, "Das Verzeichnis ist nicht erreichbar oder lehnt das Dienstkonto ab: " + err.Error()}
	}
	if c.dir, err = s.newDirectory(ctx, conn, d, tenant); err != nil {
		return nil, err
	}
	c.connected = true
	// Freigaben frisch über die objectGUID auflösen: Der DN in der Datenbank
	// ist nur ein Merkzettel.
	for i := range c.Releases {
		if ou, err := c.dir.OUByGUID(c.Releases[i].guidRaw); err == nil {
			c.Releases[i].DN, c.Releases[i].Found, c.Releases[i].Warn = ou.DN, true, ou.Special
		}
	}
	return c, nil
}

// scope: freigegebene DNs (alle oder nur „schreiben“).
func (c *adContext) scope(write bool) []string {
	var out []string
	for _, r := range c.Releases {
		if !r.Found || (write && r.Mode != "schreiben") {
			continue
		}
		// Eine eigene Rolle mit Bereich ändert nur in ihren OUs.
		if write && len(c.customOUs) > 0 && !c.customOUs[strings.ToLower(r.GUID)] {
			continue
		}
		out = append(out, r.DN)
	}
	return out
}

func (c *adContext) inScope(dn string, write bool) bool {
	for _, b := range c.scope(write) {
		if ad.IsUnder(dn, b) {
			return true
		}
	}
	return false
}

func (s *Server) adProtocol(ctx context.Context, userID, tenant, action string, details map[string]any) {
	if a := approvalFrom(ctx); a != nil && details != nil {
		details["vier_augen"] = map[string]any{"bestaetigung": a.ID, "beantragt_von": a.RequestedBy}
	}
	if err := s.withUser(ctx, userID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_protokoll($1, $2, $3)`, tenant, action, details)
		return err
	}); err != nil {
		slog.Error("audit", "aktion", action, "fehler", err)
	}
}

func adFail(w http.ResponseWriter, where string, err error) {
	switch {
	case errors.Is(err, ad.ErrNotFound):
		writeError(w, http.StatusNotFound, "Nicht gefunden.")
	case errors.Is(err, ad.ErrProtected):
		writeError(w, http.StatusForbidden, ad.ErrProtected.Error()+".")
	case errors.Is(err, ad.ErrRoleGroup):
		writeError(w, http.StatusForbidden, ad.ErrRoleGroup.Error()+".")
	case errors.Is(err, ad.ErrShieldGroup):
		writeError(w, http.StatusForbidden, ad.ErrShieldGroup.Error()+".")
	case errors.Is(err, ad.ErrShieldOU):
		writeError(w, http.StatusForbidden, ad.ErrShieldOU.Error()+".")
	case errors.Is(err, ad.ErrUPNSuffix):
		writeError(w, http.StatusBadRequest, ad.ErrUPNSuffix.Error()+".")
	case errors.Is(err, ad.ErrMailDomain):
		writeError(w, http.StatusBadRequest, ad.ErrMailDomain.Error()+".")
	case errors.Is(err, ad.ErrKeepMember):
		writeError(w, http.StatusForbidden, ad.ErrKeepMember.Error()+".")
	case errors.Is(err, ad.ErrPrivGroup):
		writeError(w, http.StatusConflict, ad.ErrPrivGroup.Error()+".")
	case errors.Is(err, ad.ErrOutside):
		writeError(w, http.StatusForbidden, ad.ErrOutside.Error()+".")
	case errors.Is(err, ad.ErrReadOnly):
		writeError(w, http.StatusForbidden, ad.ErrReadOnly.Error()+".")
	default:
		var ae *apiError
		if errors.As(err, &ae) {
			writeError(w, ae.status, ae.msg)
			return
		}
		if strings.HasPrefix(err.Error(), "Konto angelegt") || strings.HasPrefix(err.Error(), "Dem Dienstkonto") ||
			strings.HasPrefix(err.Error(), "Das Verzeichnis") || strings.HasPrefix(err.Error(), "Ein Objekt") ||
			strings.HasPrefix(err.Error(), "Vorname") || strings.HasPrefix(err.Error(), "Privilegierte") ||
			strings.HasPrefix(err.Error(), "Unbekanntes Feld") || strings.HasPrefix(err.Error(), "Ungültiger Wert") {
			writeError(w, http.StatusConflict, err.Error()+".")
			return
		}
		writeDBError(w, where, err)
	}
}

// ---- Status, Anbindung, Freigaben ----------------------------------------

func (s *Server) handleADStatus(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), r.URL.Query().Get("pruefen") == "1")
	if err != nil {
		if r.URL.Query().Get("pruefen") == "1" {
			var ae *apiError
			if errors.As(err, &ae) && ae.status == http.StatusBadGateway {
				writeJSON(w, http.StatusOK, map[string]any{"verbunden": false, "fehler": ae.msg})
				return
			}
		}
		adFail(w, "ad status", err)
		return
	}
	defer c.close()
	out := map[string]any{"rolle": c.Role, "freigaben": c.Releases, "verbunden": c.connected}
	if len(c.Custom) > 0 {
		acts := []string{}
		for _, a := range customActions {
			if c.Custom[a] {
				acts = append(acts, a)
			}
		}
		out["aktionen"], out["eigene_rollen"] = acts, c.CustomRoles
	}
	if c.Releases == nil {
		out["freigaben"] = []adRelease{}
	}
	if c.DirID != "" {
		out["anbindung"] = map[string]any{"id": c.DirID, "name": c.DirName, "adresse": c.URL, "basis": c.BaseDN, "dienstkonto": c.BindDN}
	}
	writeJSON(w, http.StatusOK, out)
}

// handleADDirectorySet bestimmt, welche LDAPS-Anbindung des Mandanten die
// Kontenverwaltung nutzt (nur Admins; RLS lässt nur die eigenen zu).
func (s *Server) handleADDirectorySet(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	tenant := r.PathValue("mandant")
	var in struct {
		Verzeichnis string `json:"verzeichnis_id"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !uuidPattern.MatchString(tenant) || (in.Verzeichnis != "" && !uuidPattern.MatchString(in.Verzeichnis)) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	err := s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		if err := requireAdmin(r.Context(), tx, tenant); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE openexclusa.directories SET ad_verwaltung = false WHERE tenant_id = $1 AND ad_verwaltung`, tenant); err != nil {
			return err
		}
		if in.Verzeichnis != "" {
			tag, err := tx.Exec(r.Context(), `UPDATE openexclusa.directories SET ad_verwaltung = true WHERE id = $1 AND tenant_id = $2 AND kind = 'ldap'`,
				in.Verzeichnis, tenant)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return errNotFound
			}
			// Hat die Anbindung noch keine Mail-Domänen: ihre Anmeldedomänen
			// als Vorgabe.
			if _, err := tx.Exec(r.Context(), `SELECT openexclusa.ad_mail_domaenen_vorgabe($1)`, in.Verzeichnis); err != nil {
				return err
			}
		}
		_, err := tx.Exec(r.Context(), `INSERT INTO openexclusa.audit_log (tenant_id, action, details) VALUES ($1, 'ad.anbindung.gesetzt', jsonb_build_object('anbindung', $2::text))`,
			tenant, in.Verzeichnis)
		return err
	})
	if err != nil {
		writeDBError(w, "ad anbindung", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"zustand": "ok"})
}

func (s *Server) handleADOUs(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "ad ous", err)
		return
	}
	defer c.close()
	if c.dir == nil {
		adFail(w, "ad ous", errNoDirectory)
		return
	}
	var bases []string
	if c.Role != "admin" {
		bases = c.scope(false)
	} else {
		bases = []string{c.BaseDN}
	}
	out := []ad.OU{}
	seen := map[string]bool{}
	for _, b := range bases {
		list, err := c.dir.OUs(b, 2000)
		if err != nil {
			adFail(w, "ad ous", err)
			return
		}
		for _, o := range list {
			if !seen[o.GUID] {
				seen[o.GUID] = true
				out = append(out, o)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ous": out, "basis": c.BaseDN})
}

func (s *Server) handleADReleaseCreate(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var in struct {
		OU    string `json:"ou_id"`
		Modus string `json:"modus"`
		// Bestaetigt: Die Warnung zu CN=Users oder CN=Builtin wurde gelesen.
		Bestaetigt bool `json:"bestaetigt"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Modus != "lesen" && in.Modus != "schreiben" {
		writeError(w, http.StatusBadRequest, "Modus ist „lesen“ oder „schreiben“.")
		return
	}
	guid, err := ad.ParseGUID(in.OU)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "ad freigabe", err)
		return
	}
	defer c.close()
	if c.dir == nil {
		adFail(w, "ad freigabe", errNoDirectory)
		return
	}
	if c.Role != "admin" {
		writeError(w, http.StatusForbidden, "Keine Berechtigung.")
		return
	}
	ou, err := c.dir.OUByGUID(guid)
	if err != nil {
		adFail(w, "ad freigabe", err)
		return
	}
	if !ad.IsUnder(ou.DN, c.BaseDN) {
		writeError(w, http.StatusBadRequest, "Die OU liegt nicht unter dem Basis-DN der Anbindung.")
		return
	}
	if err := releaseAllowed(ou, in.Modus, in.Bestaetigt); err != nil {
		adFail(w, "ad freigabe", err)
		return
	}
	var id string
	err = s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(r.Context(), `INSERT INTO openexclusa.ad_freigaben (tenant_id, directory_id, object_guid, dn, modus)
			VALUES ($1, $2, $3, $4, $5) RETURNING id::text`, c.Tenant, c.DirID, guid, ou.DN, in.Modus).Scan(&id); err != nil {
			return err
		}
		return releaseConfirmed(r.Context(), tx, c.Tenant, id, ou, in.Modus)
	})
	if err != nil {
		writeDBError(w, "ad freigabe", err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": id, "dn": ou.DN})
}

// releaseAllowed: Regeln für besondere Orte. „Domain Controllers“ gibt
// OpenExclusa nie frei (die Domänenwurzel ist keine OU und scheitert schon
// vorher). CN=Users und CN=Builtin zum Ändern nur, wenn die Warnung
// ausdrücklich bestätigt ist.
func releaseAllowed(ou ad.OU, mode string, confirmed bool) error {
	switch ou.Special {
	case ad.SpecialDC:
		return badRequest("Die OU der Domänencontroller gibt OpenExclusa nicht frei.")
	case ad.SpecialUsers, ad.SpecialBuiltin:
		if mode == "schreiben" && !confirmed {
			return &apiError{http.StatusConflict, "Diesen Ort gibt OpenExclusa zum Ändern nur nach ausdrücklicher Bestätigung frei: Dort liegen in den meisten Domänen Konten und Gruppen mit weitreichenden Rechten."}
		}
	}
	return nil
}

// releaseConfirmed schreibt den Audit-Eintrag zur bestätigten Freigabe von
// CN=Users oder CN=Builtin zum Ändern (in derselben Transaktion).
func releaseConfirmed(ctx context.Context, tx pgx.Tx, tenant, id string, ou ad.OU, mode string) error {
	if mode != "schreiben" || (ou.Special != ad.SpecialUsers && ou.Special != ad.SpecialBuiltin) {
		return nil
	}
	_, err := tx.Exec(ctx, `SELECT openexclusa.ad_protokoll($1, 'ad.freigabe.warnung_bestaetigt', jsonb_build_object('freigabe', $2::text, 'ou', $3::text, 'ort', $4::text))`,
		tenant, id, ou.DN, ou.Special)
	return err
}

// handleADReleasePreview sagt vor dem Freigeben, was in der OU liegt: wie
// viele geschützte Konten und wie viele Gruppen, die OpenExclusa nicht
// vergibt (nur Admins).
func (s *Server) handleADReleasePreview(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	guid, err := ad.ParseGUID(r.URL.Query().Get("ou_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), false)
	if err == nil && c.Role != "admin" {
		err = &apiError{http.StatusForbidden, "Keine Berechtigung."}
	}
	if err == nil && c.DirID == "" {
		err = errNoDirectory
	}
	if err == nil {
		c, err = s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	}
	if err != nil {
		adFail(w, "ad freigabe", err)
		return
	}
	defer c.close()
	ou, err := c.dir.OUByGUID(guid)
	if err != nil {
		adFail(w, "ad freigabe", err)
		return
	}
	if !ad.IsUnder(ou.DN, c.BaseDN) {
		writeError(w, http.StatusBadRequest, "Die OU liegt nicht unter dem Basis-DN der Anbindung.")
		return
	}
	in, err := c.dir.ProtectedIn(ou.DN)
	if err != nil {
		adFail(w, "ad freigabe", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"dn": ou.DN, "besonders": ou.Special, "konten": in.Accounts, "gruppen": in.Groups, "mehr": in.More})
}

func (s *Server) handleADReleaseUpdate(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var in struct {
		Modus      string `json:"modus"`
		Bestaetigt bool   `json:"bestaetigt"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	id, tenant := r.PathValue("id"), r.PathValue("mandant")
	if !uuidPattern.MatchString(id) || !uuidPattern.MatchString(tenant) || (in.Modus != "lesen" && in.Modus != "schreiben") {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	// Von „lesen“ auf „ändern“ gelten dieselben Regeln wie beim Freigeben:
	// Dafür muss OpenExclusa im Verzeichnis nachsehen, was für ein Ort das ist.
	var ou ad.OU
	if in.Modus == "schreiben" {
		c, err := s.adOpen(r.Context(), sess.UserID, tenant, false)
		if err == nil && c.Role != "admin" {
			err = errNotFound
		}
		if err == nil {
			c, err = s.adOpen(r.Context(), sess.UserID, tenant, true)
		}
		if err != nil {
			adFail(w, "ad freigabe", err)
			return
		}
		defer c.close()
		found := false
		for _, rel := range c.Releases {
			if rel.ID == id && rel.Found && c.dir != nil {
				ou, err = c.dir.OUByGUID(rel.guidRaw)
				found = err == nil
			}
		}
		if !found {
			adFail(w, "ad freigabe", errNotFound)
			return
		}
		if err := releaseAllowed(ou, in.Modus, in.Bestaetigt); err != nil {
			adFail(w, "ad freigabe", err)
			return
		}
	}
	err := s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		if err := requireAdmin(r.Context(), tx, tenant); err != nil {
			return err
		}
		tag, err := tx.Exec(r.Context(), `UPDATE openexclusa.ad_freigaben SET modus = $1 WHERE id = $2 AND tenant_id = $3 AND modus <> $1`, in.Modus, id, tenant)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			// Unverändert oder unbekannt.
			var n int
			if err := tx.QueryRow(r.Context(), `SELECT count(*) FROM openexclusa.ad_freigaben WHERE id = $1 AND tenant_id = $2`, id, tenant).Scan(&n); err != nil {
				return err
			}
			if n != 1 {
				return errNotFound
			}
			return nil
		}
		return releaseConfirmed(r.Context(), tx, tenant, id, ou, in.Modus)
	})
	if err != nil {
		writeDBError(w, "ad freigabe", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"zustand": "ok"})
}

func (s *Server) handleADReleaseDelete(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	id, tenant := r.PathValue("id"), r.PathValue("mandant")
	if !uuidPattern.MatchString(id) || !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	err := s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		if err := requireAdmin(r.Context(), tx, tenant); err != nil {
			return err
		}
		tag, err := tx.Exec(r.Context(), `DELETE FROM openexclusa.ad_freigaben WHERE id = $1 AND tenant_id = $2`, id, tenant)
		if err == nil && tag.RowsAffected() != 1 {
			return errNotFound
		}
		return err
	})
	if err != nil {
		writeDBError(w, "ad freigabe", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"zustand": "ok"})
}

func (s *Server) handleADRights(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "ad rechte", err)
		return
	}
	defer c.close()
	if c.dir == nil {
		adFail(w, "ad rechte", errNoDirectory)
		return
	}
	if !c.canWrite() {
		writeError(w, http.StatusForbidden, "Keine Berechtigung.")
		return
	}
	var rel []ad.ReleaseInfo
	for _, x := range c.Releases {
		if x.Found {
			rel = append(rel, ad.ReleaseInfo{DN: x.DN, Write: x.Mode == "schreiben"})
		}
	}
	rep, err := c.dir.CheckRights(rel)
	if err != nil {
		adFail(w, "ad rechte", err)
		return
	}
	for i := range rep.Checks {
		rep.Checks[i].Title = i18n.Meldung(langOf(w), rep.Checks[i].Title)
		rep.Checks[i].Detail = i18n.Meldung(langOf(w), rep.Checks[i].Detail)
	}
	writeJSON(w, http.StatusOK, rep)
}

// ---- Konten ---------------------------------------------------------------

func (s *Server) handleADAccounts(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "ad konten", err)
		return
	}
	defer c.close()
	if c.dir == nil {
		adFail(w, "ad konten", errNoDirectory)
		return
	}
	q := r.URL.Query()
	if len(q.Get("q")) > 100 {
		writeError(w, http.StatusBadRequest, "Suchtext zu lang.")
		return
	}
	bases := c.scope(false)
	if len(bases) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"konten": []ad.Account{}, "hinweis": "Noch keine OU freigegeben."})
		return
	}
	list, err := c.dir.Search(bases, ad.Filter{Text: q.Get("q"), OnlyLocked: q.Get("gesperrt") == "1", OnlyDisabl: q.Get("deaktiviert") == "1", Limit: 300})
	if err != nil {
		adFail(w, "ad konten", err)
		return
	}
	if list == nil {
		list = []ad.Account{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"konten": list})
}

// adAccountChecked liest ein Konto und prüft Freigabe (lesen oder schreiben).
func (c *adContext) account(id string, write bool) (ad.Account, error) {
	guid, err := ad.ParseGUID(id)
	if err != nil {
		return ad.Account{}, badRequest("Ungültige ID.")
	}
	a, err := c.dir.Account(guid)
	if err != nil {
		return a, err
	}
	if !c.inScope(a.DN, false) {
		return ad.Account{}, ad.ErrNotFound
	}
	if write && !c.inScope(a.DN, true) {
		return a, ad.ErrReadOnly
	}
	return a, nil
}

func (s *Server) handleADAccount(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "ad konto", err)
		return
	}
	defer c.close()
	if c.dir == nil {
		adFail(w, "ad konto", errNoDirectory)
		return
	}
	a, err := c.account(r.PathValue("id"), false)
	if err != nil {
		adFail(w, "ad konto", err)
		return
	}
	reason := ""
	switch {
	case !c.mayAct():
		reason = "Deine Rolle darf nur lesen."
	case a.Protected:
		reason = "Geschütztes Konto (" + a.ProtectReason + "): Änderungen nur im AD selbst."
	case !c.inScope(a.DN, true):
		reason = "Die OU ist nur zum Lesen freigegeben."
	}
	// Grund und Schutzgrund in der Sprache der Oberfläche.
	a.ProtectReason = i18n.Meldung(langOf(w), a.ProtectReason)
	writeJSON(w, http.StatusOK, map[string]any{"konto": a, "darf_aendern": reason == "", "grund": i18n.Meldung(langOf(w), reason), "rolle": c.Role,
		"aktionen": c.actionList()})
}

func (s *Server) handleADChange(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	action := ad.Change(r.PathValue("aktion"))
	switch action {
	case ad.Unlock, ad.Disable, ad.Enable, ad.Password:
	default:
		writeError(w, http.StatusNotFound, "Unbekannter Endpunkt.")
		return
	}
	var in struct {
		Kennwort string `json:"kennwort"`
		Wechseln bool   `json:"wechseln"`
		Grund    string `json:"grund"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if len(in.Grund) > 300 || len(in.Kennwort) > 128 {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "ad aendern", err)
		return
	}
	defer c.close()
	if c.dir == nil {
		adFail(w, "ad aendern", errNoDirectory)
		return
	}
	if !c.may(string(action)) {
		writeError(w, http.StatusForbidden, "Keine Berechtigung.")
		return
	}
	if err := s.adServiceGuard(c); err != nil {
		adFail(w, "ad aendern", err)
		return
	}
	a, err := c.account(r.PathValue("id"), true)
	if err != nil {
		adFail(w, "ad aendern", err)
		return
	}
	if a.Protected {
		adFail(w, "ad aendern", ad.ErrProtected)
		return
	}
	if s.gateWrite(w, r, c, string(action), a, in) {
		return
	}
	// Verwalter setzen Kennwörter immer mit Wechsel bei der nächsten
	// Anmeldung: Wer ein fremdes Konto still weiterbenutzen wollte, fiele auf.
	if action == ad.Password && c.Role != "admin" {
		in.Wechseln = true
	}
	generated := ""
	if action == ad.Password && in.Kennwort == "" {
		generated = suggestPassword()
		in.Kennwort = generated
	}
	guid, _ := ad.ParseGUID(a.GUID)
	after, err := c.dir.Apply(guid, action, in.Kennwort, in.Wechseln)
	details := map[string]any{"konto": a.DN, "anmeldename": a.Login, "id": a.GUID}
	if in.Grund != "" {
		details["grund"] = in.Grund
	}
	if action == ad.Password {
		details["wechsel_erzwungen"] = in.Wechseln
	}
	if err != nil {
		details["fehler"] = err.Error()
		s.adProtocol(r.Context(), sess.UserID, c.Tenant, "ad.konto.fehlgeschlagen."+string(action), details)
		adFail(w, "ad aendern", err)
		return
	}
	names := map[ad.Change]string{ad.Unlock: "ad.konto.entsperrt", ad.Disable: "ad.konto.deaktiviert", ad.Enable: "ad.konto.aktiviert",
		ad.Password: "ad.konto.kennwort_gesetzt"}
	s.adProtocol(r.Context(), sess.UserID, c.Tenant, names[action], details)
	out := map[string]any{"konto": after}
	if generated != "" {
		out["kennwort"] = generated
	}
	writeJSON(w, http.StatusOK, out)
}

// adServiceGuard sperrt Änderungen, solange das Dienstkonto privilegiert ist.
func (s *Server) adServiceGuard(c *adContext) error {
	rep, err := c.dir.CheckRights(nil)
	if err != nil {
		return err
	}
	if rep.WriteLocked {
		return &apiError{http.StatusConflict, "Ändern ist gesperrt: Das Dienstkonto hat zu viele Rechte (siehe Rechteprüfung)."}
	}
	return nil
}

func (s *Server) handleADCreate(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var in struct {
		OU         string   `json:"ou_id"`
		Vorname    string   `json:"vorname"`
		Nachname   string   `json:"nachname"`
		Login      string   `json:"anmeldename"`
		UPNSuffix  string   `json:"upn_suffix"`
		Mail       string   `json:"mail"`
		Titel      string   `json:"titel"`
		Abteilung  string   `json:"abteilung"`
		Telefon    string   `json:"telefon"`
		Beschreib  string   `json:"beschreibung"`
		Kennwort   string   `json:"kennwort"`
		Wechseln   bool     `json:"wechseln"`
		Aktiv      bool     `json:"aktiv"`
		Gruppen    []string `json:"gruppen"`
		Grund      string   `json:"grund"`
		Vorgesetzt string   `json:"vorgesetzt"`
		// ZugangAnPerson: Anmeldename per Mail an die Adresse des neuen Kontos.
		ZugangAnPerson bool `json:"zugang_an_person"`
		// Nummer aus dem Nummernkreis, die der Vorschlag benutzt hat.
		Nummer *int64 `json:"nummer"`
		// Antrag, aus dem das Konto entsteht (muss angenommen sein).
		Antrag string `json:"antrag_id"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	for _, v := range []string{in.Vorname, in.Nachname, in.Mail, in.Titel, in.Abteilung, in.Telefon, in.UPNSuffix, in.Grund, in.Beschreib} {
		if len(v) > 256 || strings.ContainsAny(v, "\x00\r\n") {
			writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
			return
		}
	}
	if len(in.Gruppen) > 50 {
		writeError(w, http.StatusBadRequest, "Höchstens 50 Gruppen.")
		return
	}
	ouGUID, err := ad.ParseGUID(in.OU)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "ad anlegen", err)
		return
	}
	defer c.close()
	if c.dir == nil {
		adFail(w, "ad anlegen", errNoDirectory)
		return
	}
	if !c.canWrite() {
		writeError(w, http.StatusForbidden, "Keine Berechtigung.")
		return
	}
	if err := s.adServiceGuard(c); err != nil {
		adFail(w, "ad anlegen", err)
		return
	}
	ou, err := c.dir.OUByGUID(ouGUID)
	if err != nil {
		adFail(w, "ad anlegen", err)
		return
	}
	if !c.inScope(ou.DN, true) {
		adFail(w, "ad anlegen", ad.ErrOutside)
		return
	}
	if in.Antrag != "" {
		if !uuidPattern.MatchString(in.Antrag) {
			writeError(w, http.StatusBadRequest, "Ungültige ID.")
			return
		}
		if err := s.requireAcceptedRequest(r.Context(), sess.UserID, c.Tenant, in.Antrag); err != nil {
			writeDBError(w, "ad anlegen", err)
			return
		}
	}
	if s.gateWrite(w, r, c, "anlegen", ad.Account{}, in) {
		return
	}
	n := ad.NewAccount{OUGUID: ouGUID, GivenName: in.Vorname, Surname: in.Nachname, Login: in.Login, UPNSuffix: in.UPNSuffix,
		Mail: in.Mail, Title: in.Titel, Department: in.Abteilung, Phone: in.Telefon, Description: in.Beschreib, Password: in.Kennwort, MustChange: in.Wechseln || c.Role != "admin",
		Enabled: in.Aktiv}
	generated := ""
	if n.Password == "" {
		generated = suggestPassword()
		n.Password = generated
	}
	// Gruppen nur aus freigegebenen OUs.
	for _, g := range in.Gruppen {
		gg, err := ad.ParseGUID(g)
		if err != nil {
			writeError(w, http.StatusBadRequest, "Ungültige ID.")
			return
		}
		e, err := c.dir.ByGUID(gg, []string{"objectClass"})
		if err != nil || !c.inScope(e.DN, true) {
			writeError(w, http.StatusBadRequest, "Eine Gruppe liegt außerhalb der zum Ändern freigegebenen OUs.")
			return
		}
		n.Groups = append(n.Groups, gg)
	}
	a, err := c.dir.Create(n)
	details := map[string]any{"konto": a.DN, "anmeldename": in.Login, "ou": ou.DN, "gruppen": len(n.Groups), "aktiv": in.Aktiv}
	if in.Grund != "" {
		details["grund"] = in.Grund
	}
	if err != nil {
		details["fehler"] = err.Error()
		s.adProtocol(r.Context(), sess.UserID, c.Tenant, "ad.konto.fehlgeschlagen.anlegen", details)
		adFail(w, "ad anlegen", err)
		return
	}
	details["id"] = a.GUID
	s.adProtocol(r.Context(), sess.UserID, c.Tenant, "ad.konto.angelegt", details)
	s.createOrders(context.WithoutCancel(r.Context()), sess.UserID, c, "eintritt", a, todayBerlin())
	{
		steps := []string{"Konto angelegt in " + firstNonEmpty(dnPath(ou.DN), ou.DN)}
		if !in.Aktiv {
			steps = append(steps, "Konto zunächst deaktiviert angelegt")
		}
		if n.MustChange {
			steps = append(steps, "Kennwort gesetzt, Wechsel bei der nächsten Anmeldung")
		} else {
			steps = append(steps, "Kennwort gesetzt")
		}
		s.recordProtocol(r.Context(), sess.UserID, c, "eintritt", a, todayBerlin(),
			protokoll.Inhalt{Schritte: steps, GruppenDazu: dnNames(a.Groups), Grund: in.Grund})
	}
	if in.Nummer != nil && *in.Nummer >= 0 {
		s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
			_, err := tx.Exec(r.Context(), `SELECT openexclusa.ad_nummer_verbraucht($1, $2)`, c.Tenant, *in.Nummer)
			return err
		})
	}
	if in.ZugangAnPerson && a.Mail != "" {
		s.notifyAccess(context.WithoutCancel(r.Context()), c.Tenant, "", a.Name, a.Login, a.UPN, a.Mail, true)
	}
	if in.Antrag != "" {
		s.finishRequestAfterCreate(context.WithoutCancel(r.Context()), sess.UserID, c.Tenant, in.Antrag, a.GUID, false)
	}
	out := map[string]any{"konto": a}
	if generated != "" {
		out["kennwort"] = generated
	}
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleADGroups(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "ad gruppen", err)
		return
	}
	defer c.close()
	if c.dir == nil {
		adFail(w, "ad gruppen", errNoDirectory)
		return
	}
	list, err := c.dir.Groups(c.scope(true), 1000)
	if err != nil {
		adFail(w, "ad gruppen", err)
		return
	}
	out := []ad.Group{}
	for _, g := range list {
		if !g.Privileged {
			out = append(out, g)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"gruppen": out})
}

func (s *Server) handleADPasswordSuggest(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"kennwort": suggestPassword()})
}

// Kennwortvorschlag: drei Wörter mit großem Anfang, Zahl und Zeichen, etwa
// 60 Bit; erfüllt die Komplexitätsregel des AD.
var passwordWords = strings.Fields(`Ahorn Ampel Anker Apfel Bach Balkon Banane Becher Berg Birke Blatt Blume Boot Brief Bruecke Buch
Burg Dach Delfin Drache Eiche Eimer Eisen Elch Ente Erbse Falke Farn Feder Feld Fenster Fichte Fisch Flagge Floss Fluss Forelle
Fuchs Gabel Garten Gras Hafen Hammer Hase Haus Hecht Heft Himmel Hirsch Honig Hund Igel Insel Jacke Kabel Kaffee Kamm Kanal Kerze
Kiesel Kirsche Kissen Koffer Kompass Krone Kupfer Lampe Laterne Lerche Linde Loewe Luchs Marmor Meer Moewe Mond Moos Muehle Nebel
Nest Nuss Oase Ofen Orgel Otter Palme Papier Pfeffer Pinsel Pilz Platane Quelle Rabe Rad Regen Reh Rose Saege Salbei Sand Schaf
Schiff Schnee Segel Sonne Spiegel Stern Strand Tanne Taube Teller Tiger Tinte Tisch Turm Ulme Vogel Wagen Wald Wal Wasser Weide
Wiese Wolke Wolle Zebra Zeder Ziege Zimt Zitrone Zwiebel`)

func suggestPassword() string {
	pick := func(n int) int {
		v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
		if err != nil {
			panic(err)
		}
		return int(v.Int64())
	}
	parts := []string{passwordWords[pick(len(passwordWords))], passwordWords[pick(len(passwordWords))], passwordWords[pick(len(passwordWords))]}
	signs := "!?#+*"
	return strings.Join(parts, "-") + "-" + string(rune('0'+pick(10))) + string(rune('0'+pick(10))) + string(signs[pick(len(signs))])
}
