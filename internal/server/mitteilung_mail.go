// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"log/slog"
	"net/url"
	"strings"
	"time"
)

// Benachrichtigungen zur Eintrittsmeldung. Mails an Leitungen enthalten
// nur Name, ersten Arbeitstag, Einheit, Frist und den Link zum Vorgang; nie
// Personalnummer, nie Kennwort. Der Link ist kein Schlüssel: Er führt zur
// normalen Anmeldung. Ohne Mailversand läuft alles weiter.

func init() {
	for k, v := range map[string][]string{
		"mitteilung.leitung":    {"nummer", "name", "beginn", "einheit", "frist", "mandant"},
		"mitteilung.erinnerung": {"nummer", "name", "beginn", "einheit", "frist", "mandant"},
		"mitteilung.eskalation": {"nummer", "name", "beginn", "einheit", "frist", "mandant"},
		"mitteilung.klaeren":    {"nummer", "name", "grund", "mandant"},
		"antrag.rueckfrage":     {"nummer", "name", "text", "mandant"},
		"antrag.angenommen":     {"nummer", "name", "antwort", "gestrichen", "mandant"},
	} {
		mailKinds[k] = v
	}
	for k, v := range map[string]map[string]mailText{
		"mitteilung.leitung": {
			"de": {"{produkt}: Bitte Berechtigungen für {name} beantragen",
				"Guten Tag,\n\nHR hat eine Einstellung gemeldet:\n\n  {name}\n  Erster Arbeitstag: {beginn}\n  Einheit: {einheit}\n\nBitte wählen Sie bis {frist} aus, welche Berechtigungen die Person braucht. Die Angaben von HR sind schon eingetragen.\n\n{link}\n\nDer Vorgang steht auch ohne diesen Link in {produkt} unter „Anträge“. Sie melden sich wie gewohnt an.\n"},
			"en": {"{produkt}: please request permissions for {name}",
				"Hello,\n\nHR has reported a new employee:\n\n  {name}\n  First working day: {beginn}\n  Unit: {einheit}\n\nPlease choose by {frist} which permissions the person needs. The details from HR are already filled in.\n\n{link}\n\nYou will also find the request in {produkt} under “Requests” without this link. Sign in as usual.\n"},
		},
		"mitteilung.erinnerung": {
			"de": {"{produkt}: Erinnerung – Berechtigungen für {name}",
				"Guten Tag,\n\nfür {name} (erster Arbeitstag {beginn}, {einheit}) fehlen noch die Berechtigungen. Die Frist war {frist}.\n\n{link}\n\nDer Vorgang steht auch ohne diesen Link in {produkt} unter „Anträge“.\n"},
			"en": {"{produkt}: reminder – permissions for {name}",
				"Hello,\n\nthe permissions for {name} (first working day {beginn}, {einheit}) are still missing. The deadline was {frist}.\n\n{link}\n\nYou will also find the request in {produkt} under “Requests”.\n"},
		},
		"mitteilung.eskalation": {
			"de": {"{produkt}: Weitergegeben – Berechtigungen für {name}",
				"Guten Tag,\n\nfür {name} (erster Arbeitstag {beginn}, {einheit}) hat die zuständige Leitung trotz Erinnerung keine Berechtigungen beantragt. Der Vorgang liegt jetzt bei Ihnen; bitte bis {frist}.\n\n{link}\n\nDer Vorgang steht auch ohne diesen Link in {produkt} unter „Anträge“.\n"},
			"en": {"{produkt}: passed on – permissions for {name}",
				"Hello,\n\nthe responsible manager has not requested permissions for {name} (first working day {beginn}, {einheit}) despite a reminder. The request is now with you; please by {frist}.\n\n{link}\n\nYou will also find the request in {produkt} under “Requests”.\n"},
		},
		"mitteilung.klaeren": {
			"de": {"{produkt}: Eintrittsmeldung Nr. {nummer} zu klären",
				"Guten Tag,\n\ndie Eintrittsmeldung Nr. {nummer} ({name}) liegt im Stapel „Zu klären“.\n\n  Grund: {grund}\n  Mandant: {mandant}\n\n{link}\n"},
			"en": {"{produkt}: new employee notice no. {nummer} to clarify",
				"Hello,\n\nnew employee notice no. {nummer} ({name}) is in the “To clarify” queue.\n\n  Reason: {grund}\n  Tenant: {mandant}\n\n{link}\n"},
		},
		"antrag.rueckfrage": {
			"de": {"{produkt}: Rückfrage zu Antrag Nr. {nummer}",
				"Guten Tag,\n\ndie IT hat eine Rückfrage zum Antrag Nr. {nummer} ({name}):\n\n{text}\n\nBitte antworten Sie im Vorgang:\n{link}\n"},
			"en": {"{produkt}: query on request no. {nummer}",
				"Hello,\n\nIT has a query on request no. {nummer} ({name}):\n\n{text}\n\nPlease answer in the request:\n{link}\n"},
		},
		"antrag.angenommen": {
			"de": {"{produkt}: Antrag Nr. {nummer} angenommen",
				"Guten Tag,\n\nIhr Antrag Nr. {nummer} ({name}) ist angenommen. Die IT richtet das Konto jetzt ein.\n\n{antwort}\n\nNicht übernommen:\n{gestrichen}\n\n{link}\n"},
			"en": {"{produkt}: request no. {nummer} accepted",
				"Hello,\n\nyour request no. {nummer} ({name}) has been accepted. IT is now setting up the account.\n\n{antwort}\n\nNot included:\n{gestrichen}\n\n{link}\n"},
		},
	} {
		mailDefaults[k] = v
	}
}

var clarifyReasons = map[string]map[string]string{
	"de": {"einheit_unbekannt": "Einheit unbekannt", "keine_leitung": "keine Leitung eingetragen", "dublette": "mögliche Dublette",
		"pruefung": "Prüfung durch die IT", "zurueck_von_leitung": "von der Leitung zurückgegeben"},
	"en": {"einheit_unbekannt": "unit unknown", "keine_leitung": "no manager entered", "dublette": "possible duplicate",
		"pruefung": "check by IT", "zurueck_von_leitung": "returned by the manager"},
}

type antragInfo struct {
	tenant, vorname, nachname, beginn, einheit, zustaendig, antwort, mitteilung, gestrichen string
	nummer                                                                                  int64
	zustUser, eingereicht, erstellt                                                         *string
	faellig                                                                                 *time.Time
}

func (s *Server) antragInfo(ctx context.Context, id string) (antragInfo, error) {
	var a antragInfo
	var m *string
	err := s.svc.QueryRow(ctx, `SELECT tenant_id::text, nummer, vorname, nachname, beginn, einheit, zustaendig, zustaendig_user::text,
		eingereicht_von::text, erstellt_von::text, faellig_am, antwort, mitteilung_id::text, gestrichen FROM openexclusa.mail_antrag_info($1)`, id).
		Scan(&a.tenant, &a.nummer, &a.vorname, &a.nachname, &a.beginn, &a.einheit, &a.zustaendig, &a.zustUser, &a.eingereicht, &a.erstellt,
			&a.faellig, &a.antwort, &m, &a.gestrichen)
	if m != nil {
		a.mitteilung = *m
	}
	return a, err
}

// requestLink: Adresse des Vorgangs im richtigen Mandanten (eigener Absatz in
// der Mail, damit sie im HTML zum Knopf wird).
func (s *Server) requestLink(tenant, antrag string) string {
	u := s.cfg.BaseURL.JoinPath("antraege", antrag)
	u.RawQuery = url.Values{"mandant": {tenant}}.Encode()
	return u.String()
}

func (s *Server) noticeLink(tenant, notice string) string {
	u := s.cfg.BaseURL.JoinPath("mitteilungen", notice)
	u.RawQuery = url.Values{"mandant": {tenant}}.Encode()
	return u.String()
}

func germanDate(day string, lang string) string {
	t, err := time.Parse(dayFormat, day)
	if err != nil {
		return day
	}
	if mailLang(lang) == "en" {
		return t.Format("2 January 2006")
	}
	return t.Format("02.01.2006")
}

type mailTo struct{ addr, lang string }

// leaderRecipients: benannte Person oder alle Leitungen der zuständigen Ebene.
func (s *Server) leaderRecipients(ctx context.Context, a antragInfo, ebene string) []mailTo {
	var out []mailTo
	if a.zustUser != nil && ebene == a.zustaendig {
		var x mailTo
		if s.svc.QueryRow(ctx, `SELECT email, lang FROM openexclusa.mail_user($1)`, *a.zustUser).Scan(&x.addr, &x.lang) == nil {
			out = append(out, x)
		}
		return out
	}
	var beginn any
	if a.beginn != "" {
		beginn = a.beginn
	}
	rows, err := s.svc.Query(ctx, `SELECT l.email, coalesce(u.lang, 'de') FROM openexclusa.ad_leitungen_der_ebene($1, $2, $3) l
		LEFT JOIN LATERAL openexclusa.mail_user(l.user_id) u ON true`, a.tenant, ebene, beginn)
	if err != nil {
		slog.Warn("mail leitungen", "fehler", err)
		return nil
	}
	defer rows.Close()
	for rows.Next() {
		var x mailTo
		if rows.Scan(&x.addr, &x.lang) == nil && x.addr != "" {
			out = append(out, x)
		}
	}
	return out
}

func (s *Server) itRecipients(ctx context.Context, tenant, inbox string) []mailTo {
	if inbox != "" {
		return []mailTo{{inbox, "de"}}
	}
	rows, err := s.svc.Query(ctx, `SELECT email, lang FROM openexclusa.mail_request_recipients($1)`, tenant)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []mailTo
	for rows.Next() {
		var x mailTo
		if rows.Scan(&x.addr, &x.lang) == nil {
			out = append(out, x)
		}
	}
	return out
}

// mailLeaders: Mail an die Leitungen (Zuordnung, Erinnerung, Weitergabe).
func (s *Server) mailLeaders(ctx context.Context, antrag, kind, ebene string) {
	a, err := s.antragInfo(ctx, antrag)
	if err != nil {
		return
	}
	var inbox, tname string
	var on bool
	if err := s.svc.QueryRow(ctx, `SELECT request_inbox, on_mitteilung, tenant_name FROM openexclusa.mail_mitteilung_settings($1)`, a.tenant).
		Scan(&inbox, &on, &tname); err != nil || !on {
		return
	}
	if ebene == "" {
		ebene = a.zustaendig
	}
	frist := ""
	if a.faellig != nil {
		frist = a.faellig.Format(dayFormat)
	}
	for _, to := range s.leaderRecipients(ctx, a, ebene) {
		s.queueMail(ctx, a.tenant, kind, to.addr, to.lang, map[string]string{"nummer": itoa(a.nummer),
			"name": strings.TrimSpace(a.vorname + " " + a.nachname), "beginn": germanDate(a.beginn, to.lang), "einheit": dnPath(a.einheit),
			"frist": germanDate(frist, to.lang), "mandant": tname, "link": s.requestLink(a.tenant, antrag)})
	}
	if kind == "mitteilung.eskalation" {
		for _, to := range s.itRecipients(ctx, a.tenant, inbox) {
			s.queueMail(ctx, a.tenant, kind, to.addr, to.lang, map[string]string{"nummer": itoa(a.nummer),
				"name": strings.TrimSpace(a.vorname + " " + a.nachname), "beginn": germanDate(a.beginn, to.lang), "einheit": dnPath(a.einheit),
				"frist": germanDate(frist, to.lang), "mandant": tname, "link": s.requestLink(a.tenant, antrag)})
		}
	}
}

// notifyLeaders: nach Zuordnung (kind mitteilung.leitung). Bei Storno gibt es
// keine eigene Mail-Art; der Vorgang zeigt den Stand.
func (s *Server) notifyLeaders(ctx context.Context, tenant, antrag, kind string) {
	if kind == "storno" {
		return
	}
	s.mailLeaders(ctx, antrag, kind, "")
}

// notifyClarify: Mitteilung liegt im Stapel „Zu klären“ (an die IT).
func (s *Server) notifyClarify(ctx context.Context, tenant, notice string) {
	var t, vor, nach, grund string
	var nummer int64
	if err := s.svc.QueryRow(ctx, `SELECT tenant_id::text, nummer, vorname, nachname, klaerung FROM openexclusa.mail_mitteilung_info($1)`, notice).
		Scan(&t, &nummer, &vor, &nach, &grund); err != nil || grund == "" {
		return
	}
	var inbox, tname string
	var on bool
	if err := s.svc.QueryRow(ctx, `SELECT request_inbox, on_mitteilung, tenant_name FROM openexclusa.mail_mitteilung_settings($1)`, t).
		Scan(&inbox, &on, &tname); err != nil || !on {
		return
	}
	for _, to := range s.itRecipients(ctx, t, inbox) {
		s.queueMail(ctx, t, "mitteilung.klaeren", to.addr, to.lang, map[string]string{"nummer": itoa(nummer),
			"name": strings.TrimSpace(vor + " " + nach), "grund": clarifyReasons[mailLang(to.lang)][grund], "mandant": tname,
			"link": s.noticeLink(t, notice)})
	}
}

// notifyRequestEvent: Ereignisse am Antrag.
//
//	antrag.neu          eingereicht oder Antwort auf Rückfrage → IT (wie bisher)
//	antrag.rueckfrage   Rückfrage der IT → einreichende Person und Leitungen
//	antrag.angenommen   Annahme → einreichende Person
//	mitteilung.leitung  neue Zuständigkeit (Abgabe, Weiterleitung) → Leitungen
func (s *Server) notifyRequestEvent(ctx context.Context, antrag, kind string) {
	a, err := s.antragInfo(ctx, antrag)
	if err != nil {
		return
	}
	name := strings.TrimSpace(a.vorname + " " + a.nachname)
	switch kind {
	case "antrag.neu":
		who := a.eingereicht
		if who == nil {
			who = a.erstellt
		}
		if who == nil {
			return
		}
		s.notifyRequestNew(ctx, a.tenant, *who, a.nummer, "eintritt", map[string]any{"vorname": a.vorname, "nachname": a.nachname})
	case "mitteilung.leitung":
		s.mailLeaders(ctx, antrag, kind, "")
	case "antrag.rueckfrage", "antrag.angenommen":
		var on bool
		var tname, inbox string
		if err := s.svc.QueryRow(ctx, `SELECT request_inbox, on_mitteilung, tenant_name FROM openexclusa.mail_mitteilung_settings($1)`, a.tenant).
			Scan(&inbox, &on, &tname); err != nil || !on {
			return
		}
		// Bescheid an die einreichende Person; ohne Mitteilung an die stellende.
		who := a.eingereicht
		if who == nil && a.mitteilung == "" {
			who = a.erstellt
		}
		seen := map[string]bool{}
		var list []mailTo
		if who != nil {
			var x mailTo
			if s.svc.QueryRow(ctx, `SELECT email, lang FROM openexclusa.mail_user($1)`, *who).Scan(&x.addr, &x.lang) == nil {
				seen[x.addr] = true
				list = append(list, x)
			}
		}
		if kind == "antrag.rueckfrage" && a.mitteilung != "" {
			for _, x := range s.leaderRecipients(ctx, a, a.zustaendig) {
				if !seen[x.addr] {
					seen[x.addr] = true
					list = append(list, x)
				}
			}
		}
		for _, to := range list {
			vars := map[string]string{"nummer": itoa(a.nummer), "name": name, "mandant": tname, "link": s.requestLink(a.tenant, antrag)}
			if kind == "antrag.rueckfrage" {
				vars["text"] = a.antwort
			} else {
				vars["antwort"] = a.antwort
				vars["gestrichen"] = a.gestrichen
				if a.gestrichen == "" {
					vars["gestrichen"] = map[string]string{"de": "(nichts)", "en": "(nothing)"}[mailLang(to.lang)]
				}
			}
			s.queueMail(ctx, a.tenant, kind, to.addr, to.lang, vars)
		}
	}
}

// RunNoticeDeadlines: Erinnerungen und Weitergabe nach oben (stündlich).
func (s *Server) RunNoticeDeadlines(ctx context.Context) error {
	rows, err := s.svc.Query(ctx, `SELECT antrag_id::text, aktion, ebene FROM openexclusa.ad_antrag_fristen()`)
	if err != nil {
		return err
	}
	type hit struct{ id, aktion, ebene string }
	var list []hit
	for rows.Next() {
		var h hit
		if err := rows.Scan(&h.id, &h.aktion, &h.ebene); err != nil {
			rows.Close()
			return err
		}
		list = append(list, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, h := range list {
		if h.aktion == "erinnerung" {
			s.mailLeaders(ctx, h.id, "mitteilung.erinnerung", "")
		} else {
			s.mailLeaders(ctx, h.id, "mitteilung.eskalation", h.ebene)
		}
	}
	return nil
}

// ExpireNotices: Löschfrist der Mitteilungen und Anträge.
func (s *Server) ExpireNotices(ctx context.Context) error {
	_, err := s.svc.Exec(ctx, `SELECT * FROM openexclusa.ad_mitteilungen_loeschen()`)
	return err
}
