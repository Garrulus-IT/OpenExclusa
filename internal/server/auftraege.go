// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/ad"
	"github.com/garrulus-it/openexclusa/internal/mail"
)

// Dienstleister-Aufträge: Bei Eintritt, Austritt oder Wechsel geht an jeden
// aktiven Dienstleister mit einem Auftragstext für diesen Anlass eine Mail
// (über den Postausgang); in OpenExclusa bleibt der Auftrag offen, bis ihn
// jemand abhakt. Funktionspostfächer sind Einträge mit der AD-Gruppe, die
// den Zugriff steuert. OpenExclusa greift nie auf Exchange zu.

func (s *Server) orderRoutes(mux *http.ServeMux, protected func(http.HandlerFunc) http.Handler) {
	mux.Handle("GET /api/v1/ad/{mandant}/dienstleister", protected(s.handleProviderList))
	mux.Handle("POST /api/v1/ad/{mandant}/dienstleister", protected(s.handleProviderSave))
	mux.Handle("PUT /api/v1/ad/{mandant}/dienstleister/{id}", protected(s.handleProviderSave))
	mux.Handle("DELETE /api/v1/ad/{mandant}/dienstleister/{id}", protected(s.handleProviderDelete))
	mux.Handle("GET /api/v1/ad/{mandant}/auftraege", protected(s.handleOrderList))
	mux.Handle("POST /api/v1/ad/{mandant}/auftraege", protected(s.handleOrderCreate))
	mux.Handle("POST /api/v1/ad/{mandant}/auftraege/{id}/erledigt", protected(s.handleOrderDone))
	mux.Handle("GET /api/v1/ad/{mandant}/postfaecher", protected(s.handleMailboxList))
	mux.Handle("POST /api/v1/ad/{mandant}/postfaecher", protected(s.handleMailboxCreate))
	mux.Handle("DELETE /api/v1/ad/{mandant}/postfaecher/{id}", protected(s.handleMailboxDelete))
}

type dienstleister struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Mail        string `json:"mail"`
	BeiEintritt string `json:"bei_eintritt"`
	BeiAustritt string `json:"bei_austritt"`
	BeiWechsel  string `json:"bei_wechsel"`
	Aktiv       bool   `json:"aktiv"`
}

func (s *Server) handleProviderList(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "dienstleister", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		rows, err := tx.Query(ctx, `SELECT id::text, name, mail, bei_eintritt, bei_austritt, bei_wechsel, aktiv
			FROM openexclusa.ad_dienstleister WHERE tenant_id = $1 ORDER BY name`, tenant)
		if err != nil {
			return 0, nil, err
		}
		defer rows.Close()
		out := []dienstleister{}
		for rows.Next() {
			var d dienstleister
			if err := rows.Scan(&d.ID, &d.Name, &d.Mail, &d.BeiEintritt, &d.BeiAustritt, &d.BeiWechsel, &d.Aktiv); err != nil {
				return 0, nil, err
			}
			out = append(out, d)
		}
		return http.StatusOK, map[string]any{"dienstleister": out}, rows.Err()
	})
}

func (s *Server) handleProviderSave(w http.ResponseWriter, r *http.Request) {
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	var in dienstleister
	if !readJSON(w, r, &in) {
		return
	}
	in.Name, in.Mail = strings.TrimSpace(in.Name), strings.TrimSpace(in.Mail)
	for _, x := range []*string{&in.BeiEintritt, &in.BeiAustritt, &in.BeiWechsel} {
		*x = strings.TrimSpace(*x)
		if len(*x) > 1000 || strings.ContainsRune(*x, 0) {
			writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
			return
		}
	}
	if !uuidPattern.MatchString(tenant) || (id != "" && !uuidPattern.MatchString(id)) || in.Name == "" || len(in.Name) > 100 ||
		strings.ContainsAny(in.Name, "\r\n\x00") || !mail.GueltigeAdresse(in.Mail) {
		writeError(w, http.StatusBadRequest, "Name und eine gültige Mail-Adresse angeben.")
		return
	}
	s.handle(w, r, "dienstleister", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireAdmin(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		if id == "" {
			err := tx.QueryRow(ctx, `INSERT INTO openexclusa.ad_dienstleister (tenant_id, name, mail, bei_eintritt, bei_austritt, bei_wechsel, aktiv)
				VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id::text`, tenant, in.Name, in.Mail, in.BeiEintritt, in.BeiAustritt, in.BeiWechsel,
				in.Aktiv).Scan(&id)
			return http.StatusCreated, map[string]string{"id": id}, err
		}
		tag, err := tx.Exec(ctx, `UPDATE openexclusa.ad_dienstleister SET name = $3, mail = $4, bei_eintritt = $5, bei_austritt = $6,
			bei_wechsel = $7, aktiv = $8, updated_at = now() WHERE id = $1 AND tenant_id = $2`, id, tenant, in.Name, in.Mail, in.BeiEintritt,
			in.BeiAustritt, in.BeiWechsel, in.Aktiv)
		if err == nil && tag.RowsAffected() != 1 {
			err = errNotFound
		}
		return http.StatusOK, map[string]string{"id": id}, err
	})
}

func (s *Server) handleProviderDelete(w http.ResponseWriter, r *http.Request) {
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "dienstleister", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireAdmin(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM openexclusa.ad_dienstleister WHERE id = $1 AND tenant_id = $2`, id, tenant)
		if err == nil && tag.RowsAffected() != 1 {
			err = errNotFound
		}
		return http.StatusNoContent, nil, err
	})
}

// Text der Auftragsmail; die Anweisung kommt vom Dienstleister-Eintrag.
var orderMail = map[string]mailText{
	"de": {"{produkt}: Auftrag Nr. {nummer} ({anlass}) – {name}",
		"Guten Tag,\n\nbitte erledigen Sie für {name} ({anmeldename}):\n\n{auftrag}\n\nAnlass: {anlass}, Stichtag {datum}\nEinheit: {einheit}\nMandant: {mandant}\n\nBitte melden Sie die Erledigung an die IT; dort wird der Auftrag Nr. {nummer} abgehakt.\n"},
}

var orderAnlass = map[string]string{"eintritt": "Eintritt", "austritt": "Austritt", "wechsel": "Wechsel", "manuell": "Auftrag"}

// createOrders legt für einen Anlass die Aufträge an und reiht die Mails
// ein. Fehler werden protokolliert, die eigentliche Aktion bleibt gültig.
func (s *Server) createOrders(ctx context.Context, userID string, c *adContext, anlass string, a ad.Account, day time.Time) int {
	col := map[string]string{"eintritt": "bei_eintritt", "austritt": "bei_austritt", "wechsel": "bei_wechsel"}[anlass]
	if col == "" {
		return 0
	}
	type order struct {
		id, provider, mail, text string
		nummer                   int64
	}
	var list []order
	err := s.withUser(ctx, userID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, name, mail, `+col+` FROM openexclusa.ad_dienstleister
			WHERE tenant_id = $1 AND aktiv AND `+col+` <> '' ORDER BY name`, c.Tenant)
		if err != nil {
			return err
		}
		var ps []order
		for rows.Next() {
			var o order
			if err := rows.Scan(&o.id, &o.provider, &o.mail, &o.text); err != nil {
				rows.Close()
				return err
			}
			ps = append(ps, o)
		}
		rows.Close()
		for _, p := range ps {
			if err := tx.QueryRow(ctx, `INSERT INTO openexclusa.ad_auftraege (tenant_id, dienstleister_id, dienstleister, anlass, konto_id, konto_name,
					text, erstellt_von) VALUES ($1, $2, $3, $4, $5, $6, $7, openexclusa.current_user_id()) RETURNING id::text, nummer`,
				c.Tenant, p.id, p.provider, anlass, strings.ToLower(a.GUID), firstNonEmpty(a.Login, a.Name), p.text).Scan(&p.id, &p.nummer); err != nil {
				return err
			}
			list = append(list, p)
		}
		return nil
	})
	if err != nil {
		slog.Warn("aufträge", "anlass", anlass, "fehler", err)
		return 0
	}
	for _, o := range list {
		s.queueOrderMail(ctx, c.Tenant, o.mail, o.nummer, anlass, o.text, a, day)
	}
	return len(list)
}

func (s *Server) queueOrderMail(ctx context.Context, tenant, to string, nummer int64, anlass, text string, a ad.Account, day time.Time) {
	var tname string
	s.svc.QueryRow(ctx, `SELECT tenant_name FROM openexclusa.mail_tenant_settings($1)`, tenant).Scan(&tname)
	name, button := s.brandMailName(ctx, tenant)
	vars := map[string]string{"produkt": name, "nummer": itoa(nummer), "anlass": orderAnlass[anlass], "name": firstNonEmpty(a.Name, a.Login),
		"anmeldename": a.Login, "auftrag": text, "datum": day.Format("02.01.2006"), "einheit": ouOf(a), "mandant": tname}
	tpl := orderMail["de"]
	subject := cutUTF8(renderMail(tpl.Subject, vars, true), 200)
	body := cutUTF8(renderMail(tpl.Body, vars, false), mail.MaxText)
	if _, err := s.svc.Exec(ctx, `SELECT openexclusa.mail_queue($1, 'auftrag', $2, $3, $4, $5, $6)`, tenant, to, subject, body, name, button); err != nil {
		slog.Warn("auftrag mail", "fehler", err)
		return
	}
	s.wakeMail()
}

func ouOf(a ad.Account) string {
	var parts []string
	for _, p := range strings.Split(a.OU, ",") {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(p)), "OU=") {
			parts = append([]string{strings.TrimSpace(p)[3:]}, parts...)
		}
	}
	return strings.Join(parts, " › ")
}

type auftrag struct {
	ID       string     `json:"id"`
	Nummer   int64      `json:"nummer"`
	Anbieter string     `json:"dienstleister"`
	Anlass   string     `json:"anlass"`
	Konto    string     `json:"konto_id"`
	Name     string     `json:"konto"`
	Text     string     `json:"text"`
	Status   string     `json:"status"`
	Von      string     `json:"von"`
	Am       time.Time  `json:"erstellt_am"`
	Erledigt *time.Time `json:"erledigt_am,omitempty"`
	Notiz    string     `json:"notiz,omitempty"`
}

func (s *Server) handleOrderList(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	status := r.URL.Query().Get("status")
	if !uuidPattern.MatchString(tenant) || (status != "" && status != "offen" && status != "erledigt") {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	s.handle(w, r, "auftraege", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		rows, err := tx.Query(ctx, `SELECT a.id::text, a.nummer, a.dienstleister, a.anlass, a.konto_id, a.konto_name, a.text, a.status,
				coalesce(p.name, ''), a.erstellt_am, a.erledigt_am, a.notiz
			FROM openexclusa.ad_auftraege a LEFT JOIN openexclusa.ad_personen($1) p ON p.user_id = a.erstellt_von
			WHERE a.tenant_id = $1 AND ($2 = '' OR a.status = $2)
			ORDER BY (a.status = 'offen') DESC, a.erstellt_am DESC LIMIT 300`, tenant, status)
		if err != nil {
			return 0, nil, err
		}
		defer rows.Close()
		out := []auftrag{}
		for rows.Next() {
			var x auftrag
			if err := rows.Scan(&x.ID, &x.Nummer, &x.Anbieter, &x.Anlass, &x.Konto, &x.Name, &x.Text, &x.Status, &x.Von, &x.Am, &x.Erledigt, &x.Notiz); err != nil {
				return 0, nil, err
			}
			out = append(out, x)
		}
		return http.StatusOK, map[string]any{"auftraege": out}, rows.Err()
	})
}

// handleOrderCreate: Auftrag von Hand, z. B. „Funktionspostfach anlegen“.
func (s *Server) handleOrderCreate(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var in struct {
		Dienstleister string `json:"dienstleister_id"`
		Konto         string `json:"konto_id"`
		Text          string `json:"text"`
	}
	if !s.writes.allow(sess.UserID+"|auftrag", 10, 100, s.now()) {
		writeError(w, http.StatusTooManyRequests, "Zu viele Anfragen in kurzer Zeit. Bitte kurz warten.")
		return
	}
	if !readJSON(w, r, &in) {
		return
	}
	in.Text = strings.TrimSpace(in.Text)
	if !uuidPattern.MatchString(in.Dienstleister) || in.Text == "" || len(in.Text) > 2000 || strings.ContainsRune(in.Text, 0) {
		writeError(w, http.StatusBadRequest, "Dienstleister und Auftragstext angeben.")
		return
	}
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), in.Konto != "")
	if err != nil {
		adFail(w, "auftrag", err)
		return
	}
	defer c.close()
	if !c.canWrite() {
		writeError(w, http.StatusForbidden, "Keine Berechtigung.")
		return
	}
	var a ad.Account
	if in.Konto != "" {
		if c.dir == nil {
			adFail(w, "auftrag", errNoDirectory)
			return
		}
		if a, err = c.account(in.Konto, false); err != nil {
			adFail(w, "auftrag", err)
			return
		}
	}
	var name, to string
	var id string
	var nummer int64
	err = s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(r.Context(), `SELECT name, mail FROM openexclusa.ad_dienstleister WHERE id = $1 AND tenant_id = $2 AND aktiv`,
			in.Dienstleister, c.Tenant).Scan(&name, &to); err != nil {
			return err
		}
		return tx.QueryRow(r.Context(), `INSERT INTO openexclusa.ad_auftraege (tenant_id, dienstleister_id, dienstleister, anlass, konto_id, konto_name,
				text, erstellt_von) VALUES ($1, $2, $3, 'manuell', $4, $5, $6, openexclusa.current_user_id()) RETURNING id::text, nummer`,
			c.Tenant, in.Dienstleister, name, strings.ToLower(a.GUID), firstNonEmpty(a.Login, a.Name), in.Text).Scan(&id, &nummer)
	})
	if err != nil {
		writeDBError(w, "auftrag", err)
		return
	}
	s.queueOrderMail(context.WithoutCancel(r.Context()), c.Tenant, to, nummer, "manuell", in.Text, a, todayBerlin())
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "nummer": nummer})
}

func (s *Server) handleOrderDone(w http.ResponseWriter, r *http.Request) {
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	var in struct {
		Notiz string `json:"notiz"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) || len(in.Notiz) > 500 {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	s.handle(w, r, "auftrag", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		var t string
		if err := tx.QueryRow(ctx, `SELECT tenant_id::text FROM openexclusa.ad_auftraege WHERE id = $1`, id).Scan(&t); err != nil {
			return 0, nil, err
		}
		if t != tenant {
			return 0, nil, errNotFound
		}
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_auftrag_erledigen($1, $2)`, id, strings.TrimSpace(in.Notiz))
		return http.StatusNoContent, nil, err
	})
}

// --- Funktionspostfächer ------------------------------------------------------

type postfach struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Adresse string `json:"adresse"`
	Gruppe  string `json:"gruppe_id"`
	DN      string `json:"gruppe_dn"`
	Einheit string `json:"einheit_dn"`
}

func (s *Server) handleMailboxList(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "postfaecher", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		rows, err := tx.Query(ctx, `SELECT id::text, name, adresse, gruppe_guid, gruppe_dn, einheit_dn FROM openexclusa.ad_postfaecher
			WHERE tenant_id = $1 ORDER BY name`, tenant)
		if err != nil {
			return 0, nil, err
		}
		defer rows.Close()
		out := []postfach{}
		for rows.Next() {
			var p postfach
			var g []byte
			if err := rows.Scan(&p.ID, &p.Name, &p.Adresse, &g, &p.DN, &p.Einheit); err != nil {
				return 0, nil, err
			}
			p.Gruppe = ad.GUIDString(g)
			out = append(out, p)
		}
		return http.StatusOK, map[string]any{"postfaecher": out}, rows.Err()
	})
}

func (s *Server) handleMailboxCreate(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var in struct {
		Name    string `json:"name"`
		Adresse string `json:"adresse"`
		Gruppe  string `json:"gruppe_id"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	in.Name, in.Adresse = strings.TrimSpace(in.Name), strings.TrimSpace(in.Adresse)
	g, err := ad.ParseGUID(in.Gruppe)
	if err != nil || in.Name == "" || len(in.Name) > 100 || strings.ContainsAny(in.Name, "\r\n\x00") || !mail.GueltigeAdresse(in.Adresse) {
		writeError(w, http.StatusBadRequest, "Name, Adresse und Gruppe angeben.")
		return
	}
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "postfach", err)
		return
	}
	defer c.close()
	if c.dir == nil {
		adFail(w, "postfach", errNoDirectory)
		return
	}
	if c.Role != "admin" {
		writeError(w, http.StatusForbidden, "Keine Berechtigung.")
		return
	}
	e, err := c.dir.ByGUID(g, []string{"objectClass"})
	if err != nil || !c.inScope(e.DN, false) {
		writeError(w, http.StatusBadRequest, "Eine Gruppe liegt außerhalb der freigegebenen OUs.")
		return
	}
	// Der Zugriff auf ein Funktionspostfach wird später als Mitgliedschaft
	// vergeben: Was der Schutz nicht vergibt, wird kein Postfach.
	if _, _, err := c.dir.Permit(ad.Grant, nil, g); err != nil {
		adFail(w, "postfach", err)
		return
	}
	var id string
	err = s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `INSERT INTO openexclusa.ad_postfaecher (tenant_id, name, adresse, gruppe_guid, gruppe_dn)
			VALUES ($1, $2, $3, $4, $5) RETURNING id::text`, c.Tenant, in.Name, strings.ToLower(in.Adresse), g, e.DN).Scan(&id)
	})
	if err != nil {
		writeDBError(w, "postfach", err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": id})
}

func (s *Server) handleMailboxDelete(w http.ResponseWriter, r *http.Request) {
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "postfach", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireAdmin(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM openexclusa.ad_postfaecher WHERE id = $1 AND tenant_id = $2`, id, tenant)
		if err == nil && tag.RowsAffected() != 1 {
			err = errNotFound
		}
		return http.StatusNoContent, nil, err
	})
}
