// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/garrulus-it/openexclusa/internal/ad"
)

// Schutzregeln der Installation für das Paket ad. Jede Verbindung, über die
// OpenExclusa im Verzeichnis liest oder schreibt, entsteht über newDirectory
// und trägt damit dieselben Regeln: Anfragen aus der Oberfläche, die
// Ausführung nach einer Vier-Augen-Freigabe (sie läuft durch dieselben
// Handler) und die geplanten Vorgänge im Hintergrund.

// adPolicy liest, was das Verzeichnis nicht weiß: die Gruppen, die Rechte in
// OpenExclusa vergeben, die Konten von Personen mit Rechten und die
// Schutzliste. Gelesen wird mit der Dienst-Rolle, für jede Person dasselbe.
func (s *Server) adPolicy(ctx context.Context, tenant string) (ad.Policy, error) {
	p := ad.Policy{Rights: map[string]bool{}}
	rows, err := s.svc.Query(ctx, `SELECT openexclusa.ad_rollengruppen()`)
	if err != nil {
		return p, err
	}
	if p.RoleGroups, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return p, err
	}
	rows, err = s.svc.Query(ctx, `SELECT external_id, email FROM openexclusa.ad_konten_mit_rechten()`)
	if err != nil {
		return p, err
	}
	for rows.Next() {
		var id, mail string
		if err := rows.Scan(&id, &mail); err != nil {
			rows.Close()
			return p, err
		}
		if id != "" {
			p.Rights["guid:"+id] = true
		}
		if mail != "" {
			p.Rights["mail:"+mail] = true
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return p, err
	}
	// Schutzliste: die eigenen Einträge des Mandanten und die geerbten.
	rows, err = s.svc.Query(ctx, `SELECT art, object_guid, name FROM openexclusa.ad_schutz_wirksam($1)`, tenant)
	if err != nil {
		return p, err
	}
	for rows.Next() {
		var e ad.ShieldEntry
		if err := rows.Scan(&e.Kind, &e.GUID, &e.Name); err != nil {
			rows.Close()
			return p, err
		}
		p.Shield = append(p.Shield, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return p, err
	}
	// Mail-Domänen der Anbindung des Mandanten.
	rows, err = s.svc.Query(ctx, `SELECT openexclusa.ad_mail_domaenen_fuer($1)`, tenant)
	if err != nil {
		return p, err
	}
	p.MailDomains, err = pgx.CollectRows(rows, pgx.RowTo[string])
	return p, err
}

// newDirectory macht aus einer angemeldeten Verbindung das Verzeichnis mit
// den Schutzregeln, die für den Mandanten gelten. Schlägt das Lesen der
// Regeln fehl, gibt es kein Verzeichnis (und die Verbindung wird geschlossen).
func (s *Server) newDirectory(ctx context.Context, conn *ldap.Conn, d dirRow, tenant string) (*ad.Directory, error) {
	p, err := s.adPolicy(ctx, tenant)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return &ad.Directory{Conn: conn, BaseDN: d.BaseDN, BindDN: d.BindDN, Policy: p}, nil
}

// ---- Schutzliste ------------------------------------------------------------

func (s *Server) schutzRoutes(mux *http.ServeMux, protected func(http.HandlerFunc) http.Handler) {
	mux.Handle("GET /api/v1/ad/{mandant}/schutz", protected(s.handleShieldList))
	mux.Handle("POST /api/v1/ad/{mandant}/schutz", protected(s.handleShieldCreate))
	mux.Handle("DELETE /api/v1/ad/{mandant}/schutz/{id}", protected(s.handleShieldDelete))
	mux.Handle("GET /api/v1/ad/{mandant}/schutz/suche", protected(s.handleShieldSearch))
	mux.Handle("GET /api/v1/ad/{mandant}/mail-domaenen", protected(s.handleMailDomainsGet))
	mux.Handle("PUT /api/v1/ad/{mandant}/mail-domaenen", protected(s.handleMailDomainsPut))
	mux.Handle("GET /api/v1/ad/{mandant}/upn-endungen", protected(s.handleUPNSuffixes))
}

type schutzEintrag struct {
	ID       string    `json:"id"`
	Art      string    `json:"art"`
	Objekt   string    `json:"objekt_id"`
	Name     string    `json:"name"`
	Grund    string    `json:"grund"`
	Geerbt   bool      `json:"geerbt"`
	Seit     time.Time `json:"seit"`
	DN       string    `json:"dn,omitempty"`
	Gefunden bool      `json:"gefunden"`
	guid     []byte
}

// handleShieldList: die Schutzliste, die für den Mandanten gilt (eigene und
// geerbte Einträge), für Admins und Verwalter. Mit Verbindung zum Verzeichnis
// steht bei jedem Eintrag, wo das Objekt heute liegt.
func (s *Server) handleShieldList(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	var ae *apiError
	if errors.As(err, &ae) && ae.status == http.StatusBadGateway {
		// Ohne Verzeichnis bleibt die Liste lesbar.
		c, err = s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), false)
	}
	if err != nil {
		adFail(w, "schutz", err)
		return
	}
	defer c.close()
	if !c.canWrite() {
		writeError(w, http.StatusForbidden, "Keine Berechtigung.")
		return
	}
	list := []schutzEintrag{}
	err = s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT id::text, art, object_guid, name, grund, geerbt, created_at
			FROM openexclusa.ad_schutz_wirksam($1) ORDER BY geerbt DESC, art, lower(name)`, c.Tenant)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e schutzEintrag
			if err := rows.Scan(&e.ID, &e.Art, &e.guid, &e.Name, &e.Grund, &e.Geerbt, &e.Seit); err != nil {
				return err
			}
			e.Objekt = ad.GUIDString(e.guid)
			list = append(list, e)
		}
		return rows.Err()
	})
	if err != nil {
		writeDBError(w, "schutz", err)
		return
	}
	if c.dir != nil {
		for i := range list {
			if o, err := c.dir.Object(list[i].guid); err == nil {
				list[i].DN, list[i].Gefunden = o.DN, true
			}
		}
	}
	out := map[string]any{"eintraege": list, "verbunden": c.dir != nil, "darf_aendern": c.Role == "admin" && c.DirID != ""}
	// Was OpenExclusa von selbst erkennt, mit der Zahl der Konten in den
	// freigegebenen OUs je Merkmal.
	if c.dir != nil {
		if m, err := c.dir.Recognized(c.scope(false)); err == nil {
			out["merkmale"] = m
		} else {
			slog.Warn("schutz merkmale", "fehler", err)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// handleShieldCreate trägt ein Objekt ein (nur Admins). Art und Name kommen
// aus dem Verzeichnis, nicht aus der Anfrage.
func (s *Server) handleShieldCreate(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var in struct {
		Objekt string `json:"objekt_id"`
		Grund  string `json:"grund"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	guid, err := ad.ParseGUID(in.Objekt)
	grund, ok := cleanText(in.Grund, 300, false)
	if err != nil || !ok {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	// Erst die Rolle, dann das Verzeichnis: Wer kein Admin ist, löst keine
	// Verbindung aus.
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
		adFail(w, "schutz", err)
		return
	}
	defer c.close()
	o, err := c.dir.Object(guid)
	if errors.Is(err, ad.ErrNotFound) {
		writeError(w, http.StatusBadRequest, "Auf die Schutzliste können Gruppen, Konten und Organisationseinheiten des Verzeichnisses.")
		return
	}
	if err != nil {
		adFail(w, "schutz", err)
		return
	}
	if !ad.IsUnder(o.DN, c.BaseDN) {
		writeError(w, http.StatusBadRequest, "Das Objekt liegt nicht unter dem Basis-DN der Anbindung.")
		return
	}
	var id string
	err = s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `INSERT INTO openexclusa.ad_schutz (tenant_id, directory_id, art, object_guid, name, grund, erstellt_von)
			VALUES ($1, $2, $3, $4, $5, $6, openexclusa.current_user_id()) RETURNING id::text`,
			c.Tenant, c.DirID, o.Kind, guid, cutUTF8(o.Name, 300), grund).Scan(&id)
	})
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		writeError(w, http.StatusConflict, "Das Objekt steht schon auf der Schutzliste.")
		return
	}
	if err != nil {
		writeDBError(w, "schutz", err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": id, "art": o.Kind, "name": o.Name})
}

// handleShieldDelete entfernt einen eigenen Eintrag des Mandanten (nur
// Admins). Geerbte Einträge entfernt nur der Mandant, der sie eingetragen hat.
func (s *Server) handleShieldDelete(w http.ResponseWriter, r *http.Request) {
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "schutz", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireAdmin(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM openexclusa.ad_schutz WHERE id = $1 AND tenant_id = $2`, id, tenant)
		if err == nil && tag.RowsAffected() != 1 {
			err = errNotFound
		}
		return http.StatusNoContent, nil, err
	})
}

// handleShieldSearch sucht im ganzen Verzeichnis der Anbindung nach Gruppen,
// Konten und OUs für die Schutzliste (nur Admins: Die Suche reicht über die
// Freigaben hinaus).
func (s *Server) handleShieldSearch(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if utf8.RuneCountInString(q) > 64 || strings.ContainsAny(q, "\x00\r\n") {
		writeError(w, http.StatusBadRequest, "Suchtext zu lang.")
		return
	}
	if utf8.RuneCountInString(q) < 2 {
		writeJSON(w, http.StatusOK, map[string]any{"objekte": []ad.Object{}})
		return
	}
	// Erst die Rolle, dann das Verzeichnis: Wer kein Admin ist, löst keine
	// Verbindung aus.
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
		adFail(w, "schutz", err)
		return
	}
	defer c.close()
	list, err := c.dir.Objects(q, 20)
	if err != nil {
		adFail(w, "schutz", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"objekte": list})
}

// ---- Mail-Domänen und UPN-Endungen -------------------------------------------

var mailDomainPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// handleMailDomainsGet: die Mail-Domänen der Anbindung (Admins und Verwalter).
func (s *Server) handleMailDomainsGet(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), false)
	if err != nil {
		adFail(w, "mail-domaenen", err)
		return
	}
	if !c.canWrite() {
		writeError(w, http.StatusForbidden, "Keine Berechtigung.")
		return
	}
	out := []string{}
	if c.DirID != "" {
		err = s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
			rows, err := tx.Query(r.Context(), `SELECT domain FROM openexclusa.ad_mail_domaenen WHERE directory_id = $1 ORDER BY domain`, c.DirID)
			if err != nil {
				return err
			}
			out, err = pgx.CollectRows(rows, pgx.RowTo[string])
			return err
		})
		if err != nil {
			writeDBError(w, "mail-domaenen", err)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"domaenen": out, "darf_aendern": c.Role == "admin" && c.DirID != ""})
}

// handleMailDomainsPut ersetzt die Liste (nur Admins).
func (s *Server) handleMailDomainsPut(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var in struct {
		Domaenen []string `json:"domaenen"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if len(in.Domaenen) > 100 {
		writeError(w, http.StatusBadRequest, "Höchstens 100 Mail-Domänen je Anbindung.")
		return
	}
	want := map[string]bool{}
	for _, d := range in.Domaenen {
		d = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(d), "@")))
		if d == "" {
			continue
		}
		if len(d) > 253 || !mailDomainPattern.MatchString(d) {
			writeError(w, http.StatusBadRequest, "Das ist keine gültige Domäne: "+cutUTF8(d, 80))
			return
		}
		want[d] = true
	}
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), false)
	if err == nil && c.Role != "admin" {
		err = &apiError{http.StatusForbidden, "Keine Berechtigung."}
	}
	if err == nil && c.DirID == "" {
		err = errNoDirectory
	}
	if err != nil {
		adFail(w, "mail-domaenen", err)
		return
	}
	err = s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT domain FROM openexclusa.ad_mail_domaenen WHERE directory_id = $1`, c.DirID)
		if err != nil {
			return err
		}
		have, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, d := range have {
			if want[d] {
				delete(want, d)
				continue
			}
			if _, err := tx.Exec(r.Context(), `DELETE FROM openexclusa.ad_mail_domaenen WHERE directory_id = $1 AND domain = $2`, c.DirID, d); err != nil {
				return err
			}
		}
		for d := range want {
			if _, err := tx.Exec(r.Context(), `INSERT INTO openexclusa.ad_mail_domaenen (directory_id, tenant_id, domain) VALUES ($1, $2, $3)`,
				c.DirID, c.Tenant, d); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		writeDBError(w, "mail-domaenen", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"zustand": "ok"})
}

// handleUPNSuffixes: die UPN-Endungen, die das Verzeichnis für Konten in der
// OU kennt (ohne ou_id: für die ganze Domäne). Für Verwalter und Admins.
func (s *Server) handleUPNSuffixes(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "upn-endungen", err)
		return
	}
	defer c.close()
	if c.dir == nil {
		adFail(w, "upn-endungen", errNoDirectory)
		return
	}
	if !c.canWrite() {
		writeError(w, http.StatusForbidden, "Keine Berechtigung.")
		return
	}
	dn := ""
	if q := r.URL.Query().Get("ou_id"); q != "" {
		guid, err := ad.ParseGUID(q)
		if err != nil {
			writeError(w, http.StatusBadRequest, "Ungültige ID.")
			return
		}
		ou, err := c.dir.OUByGUID(guid)
		if err != nil {
			adFail(w, "upn-endungen", err)
			return
		}
		if !c.inScope(ou.DN, false) {
			adFail(w, "upn-endungen", ad.ErrOutside)
			return
		}
		dn = ou.DN
	}
	list, err := c.dir.UPNSuffixes(dn)
	if err != nil {
		adFail(w, "upn-endungen", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"endungen": list})
}
