// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"html"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/ad"
	"github.com/garrulus-it/openexclusa/internal/auth"
	"github.com/garrulus-it/openexclusa/internal/mail"
	"github.com/garrulus-it/openexclusa/internal/marke"
)

// Mail über SMTP. Der Betreiber stellt den Server ein; Mandanten-Admins legen
// fest, welche Hinweise gehen und wohin neue Anträge gemeldet werden, und
// können die Texte anpassen. Mails werden nur über die Dienst-Rolle in den
// Postausgang gelegt und im Hintergrund gesendet, mit Wiederholungen.
// Kennwörter stehen nie in einer Mail.

func (s *Server) mailKey() []byte { return deriveKey(s.boxKey, "openexclusa mail v1") }

var mailAAD = []byte("openexclusa mail v1")

// Arten und ihre Platzhalter. {produkt} und {link} gibt es immer.
var mailKinds = map[string][]string{
	"antrag.neu":       {"nummer", "art", "name", "antragsteller", "mandant"},
	"antrag.erledigt":  {"nummer", "art", "name", "antwort", "mandant"},
	"antrag.abgelehnt": {"nummer", "art", "name", "antwort", "mandant"},
	"konto.zugang":     {"name", "anmeldename", "upn", "mandant"},
}

type mailText struct{ Subject, Body string }

// Eingebaute Vorlagen. Kein Kennwort, keine Daten über das Nötige hinaus.
var mailDefaults = map[string]map[string]mailText{
	"antrag.neu": {
		"de": {"{produkt}: neuer Antrag Nr. {nummer} ({art})",
			"Guten Tag,\n\n{antragsteller} hat einen Antrag gestellt:\n\n  Nr. {nummer}: {art} – {name}\n  Mandant: {mandant}\n\nBitte in {produkt} bearbeiten:\n{link}\n"},
		"en": {"{produkt}: new request no. {nummer} ({art})",
			"Hello,\n\n{antragsteller} has submitted a request:\n\n  No. {nummer}: {art} – {name}\n  Tenant: {mandant}\n\nPlease handle it in {produkt}:\n{link}\n"},
	},
	"antrag.erledigt": {
		"de": {"{produkt}: Antrag Nr. {nummer} erledigt",
			"Guten Tag,\n\nIhr Antrag Nr. {nummer} ({art} – {name}) ist erledigt.\n\n{antwort}\n\nÜbersicht Ihrer Anträge:\n{link}\n"},
		"en": {"{produkt}: request no. {nummer} completed",
			"Hello,\n\nyour request no. {nummer} ({art} – {name}) has been completed.\n\n{antwort}\n\nYour requests:\n{link}\n"},
	},
	"antrag.abgelehnt": {
		"de": {"{produkt}: Antrag Nr. {nummer} abgelehnt",
			"Guten Tag,\n\nIhr Antrag Nr. {nummer} ({art} – {name}) wurde abgelehnt.\n\nBegründung: {antwort}\n\nÜbersicht Ihrer Anträge:\n{link}\n"},
		"en": {"{produkt}: request no. {nummer} declined",
			"Hello,\n\nyour request no. {nummer} ({art} – {name}) has been declined.\n\nReason: {antwort}\n\nYour requests:\n{link}\n"},
	},
	"konto.zugang": {
		"de": {"{produkt}: Zugang für {name}",
			"Guten Tag,\n\nfür {name} ist ein Benutzerkonto eingerichtet.\n\n  Anmeldename: {anmeldename}\n  Anmeldung auch als: {upn}\n\nDas Startkennwort gibt die IT persönlich weiter, nie per Mail. Bei der ersten Anmeldung wird es geändert.\n"},
		"en": {"{produkt}: access for {name}",
			"Hello,\n\nan account has been set up for {name}.\n\n  User name: {anmeldename}\n  Sign-in also as: {upn}\n\nThe initial password is handed over in person by IT, never by mail. It must be changed at first sign-in.\n"},
	},
}

var mailArtNames = map[string]map[string]string{
	"de": {"eintritt": "Eintritt", "austritt": "Austritt", "aenderung": "Änderung"},
	"en": {"eintritt": "Joiner", "austritt": "Leaver", "aenderung": "Change"},
}

// renderMail setzt Platzhalter ein. Werte werden für den Betreff von
// Zeilenumbrüchen befreit; unbekannte Platzhalter bleiben stehen.
func renderMail(tpl string, vars map[string]string, oneLine bool) string {
	var b strings.Builder
	for {
		i := strings.IndexByte(tpl, '{')
		if i < 0 {
			b.WriteString(tpl)
			break
		}
		j := strings.IndexByte(tpl[i:], '}')
		if j < 0 {
			b.WriteString(tpl)
			break
		}
		b.WriteString(tpl[:i])
		key := tpl[i+1 : i+j]
		if v, ok := vars[key]; ok {
			if oneLine {
				v = strings.Join(strings.Fields(v), " ")
			}
			b.WriteString(v)
		} else {
			b.WriteString(tpl[i : i+j+1])
		}
		tpl = tpl[i+j+1:]
	}
	return b.String()
}

// checkTemplate: nur bekannte Platzhalter, damit Tippfehler auffallen.
func checkTemplate(kind, text string) error {
	allowed := map[string]bool{"produkt": true, "link": true}
	for _, k := range mailKinds[kind] {
		allowed[k] = true
	}
	for rest := text; ; {
		i := strings.IndexByte(rest, '{')
		if i < 0 {
			return nil
		}
		j := strings.IndexByte(rest[i:], '}')
		if j < 0 {
			return nil
		}
		if key := rest[i+1 : i+j]; !allowed[key] {
			return badRequest("Unbekannter Platzhalter {" + key + "} in der Vorlage.")
		}
		rest = rest[i+j+1:]
	}
}

func mailLang(l string) string {
	if l == "en" {
		return "en"
	}
	return "de"
}

// queueMail rendert eine Vorlage und legt die Mail in den Postausgang. Fehler
// werden geloggt, nicht weitergereicht: ein Hinweis darf die eigentliche
// Aktion nie scheitern lassen.
func (s *Server) queueMail(ctx context.Context, tenant, kind, to, lang string, vars map[string]string) {
	if err := s.queueMailErr(ctx, tenant, kind, to, lang, vars); err != nil {
		slog.Warn("mail einreihen", "art", kind, "fehler", err)
	}
}

func (s *Server) queueMailErr(ctx context.Context, tenant, kind, to, lang string, vars map[string]string) error {
	if !mail.GueltigeAdresse(to) {
		return errors.New("ungültige Empfängeradresse")
	}
	lang = mailLang(lang)
	tpl, ok := mailDefaults[kind][lang]
	if !ok {
		return errors.New("unbekannte Mail-Art")
	}
	var custom mailText
	err := s.svc.QueryRow(ctx, `SELECT subject, body FROM openexclusa.mail_template_for($1, $2, $3)`, tenant, kind, lang).
		Scan(&custom.Subject, &custom.Body)
	switch {
	case err == nil:
		tpl = custom
	case !errors.Is(err, pgx.ErrNoRows):
		return err
	}
	name, button := s.brandMailName(ctx, tenant)
	all := map[string]string{"produkt": name, "link": s.cfg.BaseURL.String()}
	for k, v := range vars {
		all[k] = v
	}
	subject := renderMail(tpl.Subject, all, true)
	subject = cutUTF8(subject, 200)
	body := cutUTF8(renderMail(tpl.Body, all, false), mail.MaxText)
	name = cutUTF8(name, 100)
	var tid any
	if tenant != "" {
		tid = tenant
	}
	if _, err := s.svc.Exec(ctx, `SELECT openexclusa.mail_queue($1, $2, $3, $4, $5, $6, $7)`, tid, kind, to, subject, body, name, button); err != nil {
		return err
	}
	s.wakeMail()
	return nil
}

func (s *Server) wakeMail() {
	select {
	case s.mailWake <- struct{}{}:
	default:
	}
}

// mailSettings lädt die Einstellungen zum Senden.
func (s *Server) mailSettings(ctx context.Context) (mail.Einstellungen, error) {
	var e mail.Einstellungen
	var enc []byte
	var ca string
	if err := s.svc.QueryRow(ctx, `SELECT host, port, security, username, password_enc, sender, sender_name, ca_pem
		FROM openexclusa.mail_settings_for_send()`).Scan(&e.Host, &e.Port, &e.Sicher, &e.Benutzer, &enc, &e.Absender, &e.Name, &ca); err != nil {
		return e, err
	}
	if enc != nil {
		p, err := auth.Open(s.mailKey(), enc, mailAAD)
		if err != nil {
			return e, errors.New("Kennwort des Mailservers lässt sich nicht entschlüsseln (anderer Hauptschlüssel?)")
		}
		e.Passwort = string(p)
	}
	pool, err := mail.Wurzeln(ca)
	if err != nil {
		return e, err
	}
	e.Wurzeln = pool
	return e, nil
}

func newMessageID() string {
	var b [12]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// SendMails sendet fällige Mails aus dem Postausgang.
func (s *Server) SendMails(ctx context.Context) error {
	e, err := s.mailSettings(ctx)
	if err != nil {
		return err
	}
	if e.Host == "" || e.Absender == "" {
		return nil
	}
	rows, err := s.svc.Query(ctx, `SELECT id::text, recipient, subject, body, brand_name, button FROM openexclusa.mail_due(10)`)
	if err != nil {
		return err
	}
	type due struct{ id, to, subject, body, name, button string }
	var list []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.id, &d.to, &d.subject, &d.body, &d.name, &d.button); err != nil {
			rows.Close()
			return err
		}
		list = append(list, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, d := range list {
		n := mail.Nachricht{An: []string{d.to}, Betreff: d.subject, Text: d.body, HTML: mailHTML(d.name, d.button, s.cfg.BaseURL.String(), d.body)}
		err := mail.Sende(ctx, e, s.mailDial(), n, newMessageID())
		msg := ""
		if err != nil {
			msg = err.Error()
			slog.Warn("mail", "an", d.to, "fehler", err)
		}
		if _, err := s.svc.Exec(ctx, `SELECT openexclusa.mail_result($1, $2, $3)`, d.id, err == nil, msg); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) mailDial() mail.Waehler {
	if s.mailDialOverride != nil {
		return s.mailDialOverride
	}
	return s.ldapDial("")
}

// --- Benachrichtigungen ------------------------------------------------------

func requestTitle(art string, daten map[string]any) string {
	str := func(k string) string { v, _ := daten[k].(string); return v }
	if art == "eintritt" {
		return strings.TrimSpace(str("vorname") + " " + str("nachname"))
	}
	return str("name")
}

// notifyRequestNew: an das Sammelpostfach des Mandanten oder an alle Admins
// und Verwalter (auch aus übergeordneten Mandanten).
func (s *Server) notifyRequestNew(ctx context.Context, tenant, requester string, nummer int64, art string, daten map[string]any) {
	var inbox, tname string
	var on bool
	if err := s.svc.QueryRow(ctx, `SELECT request_inbox, on_request, tenant_name FROM openexclusa.mail_tenant_settings($1)`, tenant).
		Scan(&inbox, &on, &tname); err != nil || !on {
		return
	}
	var from string
	s.svc.QueryRow(ctx, `SELECT name FROM openexclusa.mail_user($1)`, requester).Scan(&from)
	vars := func(lang string) map[string]string {
		return map[string]string{"nummer": itoa(nummer), "art": mailArtNames[mailLang(lang)][art], "name": requestTitle(art, daten),
			"antragsteller": from, "mandant": tname}
	}
	if inbox != "" {
		s.queueMail(ctx, tenant, "antrag.neu", inbox, "de", vars("de"))
		return
	}
	rows, err := s.svc.Query(ctx, `SELECT email, lang FROM openexclusa.mail_request_recipients($1)`, tenant)
	if err != nil {
		slog.Warn("mail empfänger", "fehler", err)
		return
	}
	type to struct{ addr, lang string }
	var list []to
	for rows.Next() {
		var x to
		if rows.Scan(&x.addr, &x.lang) == nil {
			list = append(list, x)
		}
	}
	rows.Close()
	for _, x := range list {
		s.queueMail(ctx, tenant, "antrag.neu", x.addr, x.lang, vars(x.lang))
	}
}

// notifyRequestDecided: an die Person, die den Antrag gestellt hat; bei einem
// erledigten Eintritt mit Konto zusätzlich die Zugangsdaten (ohne Kennwort).
func (s *Server) notifyRequestDecided(ctx context.Context, tenant, requester, status string, nummer int64, art string,
	daten map[string]any, answer string) {
	var on bool
	var tname string
	if err := s.svc.QueryRow(ctx, `SELECT on_decision, tenant_name FROM openexclusa.mail_tenant_settings($1)`, tenant).Scan(&on, &tname); err != nil || !on {
		return
	}
	var addr, lang string
	if err := s.svc.QueryRow(ctx, `SELECT email, lang FROM openexclusa.mail_user($1)`, requester).Scan(&addr, &lang); err != nil {
		return
	}
	if answer == "" {
		answer = map[string]string{"de": "(ohne Bemerkung)", "en": "(no remark)"}[mailLang(lang)]
	}
	s.queueMail(ctx, tenant, "antrag."+status, addr, lang, map[string]string{"nummer": itoa(nummer),
		"art": mailArtNames[mailLang(lang)][art], "name": requestTitle(art, daten), "antwort": answer, "mandant": tname})
}

// notifyAccess: Anmeldename an Vorgesetzte (Antragsteller) und, wenn das Konto
// eine Mail-Adresse hat und toPerson gesetzt ist, an die Person selbst.
func (s *Server) notifyAccess(ctx context.Context, tenant, requester, name, login, upn, personMail string, toPerson bool) {
	var on bool
	var tname string
	if err := s.svc.QueryRow(ctx, `SELECT on_access, tenant_name FROM openexclusa.mail_tenant_settings($1)`, tenant).Scan(&on, &tname); err != nil || !on {
		return
	}
	vars := map[string]string{"name": name, "anmeldename": login, "upn": upn, "mandant": tname}
	if upn == "" {
		vars["upn"] = login
	}
	if requester != "" {
		var addr, lang string
		if s.svc.QueryRow(ctx, `SELECT email, lang FROM openexclusa.mail_user($1)`, requester).Scan(&addr, &lang) == nil {
			s.queueMail(ctx, tenant, "konto.zugang", addr, lang, vars)
		}
	}
	if toPerson && personMail != "" {
		s.queueMail(ctx, tenant, "konto.zugang", personMail, "de", vars)
	}
}

func itoa(n int64) string {
	var b [20]byte
	i := len(b)
	neg := n < 0
	if neg {
		n = -n
	}
	for {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
		if n == 0 {
			break
		}
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// --- Einstellungen der Installation (Betreiber) -----------------------------

type mailSettingsView struct {
	Server      string `json:"server"`
	Port        int    `json:"port"`
	Sicherheit  string `json:"sicherheit"`
	Benutzer    string `json:"benutzer"`
	KennwortDa  bool   `json:"kennwort_gesetzt"`
	Absender    string `json:"absender"`
	AbsName     string `json:"absender_name"`
	CA          string `json:"ca_pem"`
	Aktualisier string `json:"aktualisiert"`
}

func (s *Server) handleMailGet(w http.ResponseWriter, r *http.Request) {
	s.handle(w, r, "mail", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		var v mailSettingsView
		var at time.Time
		err := tx.QueryRow(ctx, `SELECT host, port, security, username, openexclusa.mail_password_set(), sender, sender_name, ca_pem, updated_at
			FROM openexclusa.mail_settings`).Scan(&v.Server, &v.Port, &v.Sicherheit, &v.Benutzer, &v.KennwortDa, &v.Absender, &v.AbsName, &v.CA, &at)
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, nil, errNotFound
		}
		if err != nil {
			return 0, nil, err
		}
		v.Aktualisier = at.UTC().Format(time.RFC3339)
		return http.StatusOK, v, nil
	})
}

func (s *Server) handleMailPut(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Server     string  `json:"server"`
		Port       int     `json:"port"`
		Sicherheit string  `json:"sicherheit"`
		Benutzer   string  `json:"benutzer"`
		Kennwort   *string `json:"kennwort"`
		Absender   string  `json:"absender"`
		AbsName    string  `json:"absender_name"`
		CA         string  `json:"ca_pem"`
		Code       string  `json:"code"`
	}
	if !readJSONMax(w, r, &in, 80<<10) {
		return
	}
	in.Server, in.Absender, in.Benutzer, in.AbsName = strings.TrimSpace(in.Server), strings.TrimSpace(in.Absender),
		strings.TrimSpace(in.Benutzer), strings.TrimSpace(in.AbsName)
	if in.Sicherheit != "tls" && in.Sicherheit != "starttls" {
		writeError(w, http.StatusBadRequest, "Verschlüsselung: tls oder starttls.")
		return
	}
	if in.Port < 1 || in.Port > 65535 || len(in.Server) > 253 || strings.ContainsAny(in.Server, " /@\t\r\n") {
		writeError(w, http.StatusBadRequest, "Server und Port prüfen.")
		return
	}
	if in.Absender != "" && !mail.GueltigeAdresse(in.Absender) {
		writeError(w, http.StatusBadRequest, "Die Absenderadresse ist ungültig.")
		return
	}
	if len(in.Benutzer) > 254 || len(in.AbsName) > 100 || strings.ContainsAny(in.Benutzer+in.AbsName, "\r\n\x00") {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	if _, err := mail.Wurzeln(in.CA); err != nil {
		writeError(w, http.StatusBadRequest, "Das CA-Zertifikat ist kein gültiges PEM.")
		return
	}
	if in.Kennwort != nil && len(*in.Kennwort) > 512 {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	if err := s.confirmCode(r, in.Code); err != nil {
		writeDBError(w, "mail", err)
		return
	}
	s.handle(w, r, "mail", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		var op bool
		if err := tx.QueryRow(ctx, `SELECT openexclusa.is_platform_operator()`).Scan(&op); err != nil {
			return 0, nil, err
		}
		if !op {
			return 0, nil, errNotFound
		}
		q := `UPDATE openexclusa.mail_settings SET host = $1, port = $2, security = $3, username = $4, sender = $5, sender_name = $6, ca_pem = $7`
		args := []any{in.Server, in.Port, in.Sicherheit, in.Benutzer, in.Absender, in.AbsName, strings.TrimSpace(in.CA)}
		if in.Kennwort != nil {
			var enc []byte
			if *in.Kennwort != "" {
				var err error
				if enc, err = auth.Seal(s.mailKey(), []byte(*in.Kennwort), mailAAD); err != nil {
					return 0, nil, err
				}
			}
			q += `, password_enc = $8`
			args = append(args, enc)
		}
		if _, err := tx.Exec(ctx, q, args...); err != nil {
			return 0, nil, err
		}
		return http.StatusNoContent, nil, nil
	})
}

// handleMailTest sendet sofort (nicht über den Postausgang) an die eigene
// Adresse und meldet das Ergebnis.
func (s *Server) handleMailTest(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var to, lang string
	err := s.withUser(ctx, sessionFrom(ctx).UserID, func(tx pgx.Tx) error {
		var op bool
		if err := tx.QueryRow(ctx, `SELECT openexclusa.is_platform_operator(), email, language FROM openexclusa.users
			WHERE id = openexclusa.current_user_id()`).Scan(&op, &to, &lang); err != nil {
			return err
		}
		if !op {
			return errNotFound
		}
		return nil
	})
	if err != nil {
		writeDBError(w, "probemail", err)
		return
	}
	e, err := s.mailSettings(ctx)
	if err != nil {
		internalError(w, "probemail", err)
		return
	}
	if e.Host == "" || e.Absender == "" {
		writeError(w, http.StatusConflict, "Der Mailversand ist noch nicht eingerichtet.")
		return
	}
	subj, text := "OpenExclusa: Testmail", "Der Mailversand von OpenExclusa funktioniert.\n\nThe mail delivery of OpenExclusa works.\n"
	err = mail.Sende(ctx, e, s.mailDial(), mail.Nachricht{An: []string{to}, Betreff: subj, Text: text}, newMessageID())
	if err != nil {
		writeError(w, http.StatusBadGateway, "Testmail nicht gesendet: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"an": to})
}

// notifyAccessFromDirectory liest das Konto frisch aus dem Verzeichnis (nicht
// aus der Anfrage) und meldet den Anmeldenamen. Nur wenn Vor- und Nachname
// des Kontos zum Antrag passen: Sonst ginge der Anmeldename eines beliebigen
// Kontos an den Antragsteller.
func (s *Server) notifyAccessFromDirectory(ctx context.Context, userID, tenant, requester, accountID string, toPerson bool, given, surname string) {
	g, err := ad.ParseGUID(accountID)
	if err != nil {
		return
	}
	c, err := s.adOpen(ctx, userID, tenant, true)
	if err != nil {
		slog.Warn("mail zugang", "fehler", err)
		return
	}
	defer c.close()
	if c.dir == nil {
		return
	}
	a, err := c.dir.Account(g)
	if err != nil || !c.inScope(a.DN, false) {
		return
	}
	if !strings.EqualFold(strings.TrimSpace(a.GivenName), strings.TrimSpace(given)) || !strings.EqualFold(strings.TrimSpace(a.Surname), strings.TrimSpace(surname)) {
		slog.Warn("mail zugang", "hinweis", "Konto passt nicht zum Antrag, keine Mail", "konto", a.Login)
		return
	}
	s.notifyAccess(ctx, tenant, requester, a.Name, a.Login, a.UPN, a.Mail, toPerson)
}

// cutUTF8 kürzt auf höchstens n Bytes, ohne ein Zeichen zu zerschneiden.
func cutUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// mailHTML: dieselbe Nachricht als schlichtes HTML. Alles wird maskiert;
// nur ein Absatz, der genau eine Adresse dieser Installation ist (base oder
// darunter), wird zum Knopf in der Knopffarbe (weiße Schrift, Kontrast beim
// Speichern geprüft). Fremde Adressen, etwa aus einer Antwort oder einem
// Auftragstext, bleiben Text: Sonst trügen sie die Marke wie ein Knopf.
func mailHTML(name, button, base, text string) string {
	if name == "" {
		name = "OpenExclusa"
	}
	if _, err := marke.ParseHex(button); err != nil {
		button = "#0b6a8a"
	}
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html><head><meta charset="utf-8"></head><body style="margin:0;padding:24px;background:#eef2f6;font-family:Arial,sans-serif;color:#14202e">`)
	b.WriteString(`<div style="max-width:560px;margin:0 auto;background:#ffffff;border-top:4px solid ` + button + `;padding:24px">`)
	b.WriteString(`<p style="margin:0 0 16px;font-size:13px;color:#526172">` + html.EscapeString(name) + `</p>`)
	for _, para := range strings.Split(strings.TrimSpace(text), "\n\n") {
		p := strings.TrimSpace(para)
		if own := strings.TrimSuffix(base, "/"); own != "" && (p == own || strings.HasPrefix(p, own+"/")) {
			if !strings.ContainsAny(p, " \n\"'<>") {
				b.WriteString(`<p style="margin:24px 0"><a href="` + html.EscapeString(p) + `" style="display:inline-block;background:` + button +
					`;color:#ffffff;text-decoration:none;padding:10px 18px;border-radius:3px">` + html.EscapeString(name) + `</a></p>`)
				continue
			}
		}
		lines := strings.Split(p, "\n")
		for i := range lines {
			lines[i] = html.EscapeString(lines[i])
		}
		b.WriteString(`<p style="margin:0 0 14px;line-height:1.5">` + strings.Join(lines, "<br>") + `</p>`)
	}
	b.WriteString(`</div></body></html>`)
	return b.String()
}
