// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/garrulus-it/openexclusa/internal/ad"
	"github.com/jackc/pgx/v5"
)

// Rezertifizierung durch die Leitung (Etappe Helpdesk, A8). Ein Admin
// startet eine Runde; der Server hält die vergebbaren Gruppen jedes Kontos
// der Freigaben fest und ordnet sie der zuständigen Leitung zu (nächste OU
// nach oben mit Leitung, wie bei Anträgen). Leitungen entscheiden; entfernt
// wird erst, wenn Verwalter oder Admins ausführen, mit ihren Rechten und den
// Prüfungen des Schutzes. Unbeantwortetes bleibt, wie es ist.

const rezertMaxAccounts = 10000

func init() {
	mailKinds["rezert.start"] = []string{"titel", "frist", "anzahl", "mandant"}
	mailDefaults["rezert.start"] = map[string]mailText{
		"de": {"{produkt}: Bitte Berechtigungen bestätigen ({titel})",
			"Guten Tag,\n\nbitte prüfen Sie bis {frist}, ob die Personen Ihrer Einheit ihre Gruppen noch brauchen ({anzahl} Mitgliedschaften).\nFür jede Mitgliedschaft wählen Sie „Behalten“ oder „Entfernen“; entfernt wird erst nach Prüfung durch die IT.\n\n{link}\n\nDie Liste steht in {produkt} unter „Anträge“. Sie melden sich wie gewohnt an.\n"},
		"en": {"{produkt}: Please confirm permissions ({titel})",
			"Hello,\n\nplease check by {frist} whether the people in your unit still need their groups ({anzahl} memberships).\nFor each membership choose “Keep” or “Remove”; removals only happen after the IT has reviewed them.\n\n{link}\n\nThe list is in {produkt} under “Requests”. Sign in as usual.\n"},
	}
}

func (s *Server) rezertRoutes(mux *http.ServeMux, protected func(http.HandlerFunc) http.Handler) {
	mux.Handle("GET /api/v1/ad/{mandant}/rezert", protected(s.handleRezertList))
	mux.Handle("POST /api/v1/ad/{mandant}/rezert", protected(s.handleRezertStart))
	mux.Handle("POST /api/v1/ad/{mandant}/rezert/{id}/ausfuehren", protected(s.handleRezertRun))
	mux.Handle("POST /api/v1/ad/{mandant}/rezert/{id}/abschliessen", protected(s.handleRezertClose))
	mux.Handle("GET /api/v1/rezert/{mandant}", protected(s.handleRezertMine))
	mux.Handle("POST /api/v1/rezert/{mandant}/entscheiden", protected(s.handleRezertDecide))
}

type rezertLead struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Total int64  `json:"gesamt"`
	Keep  int64  `json:"behalten"`
	Drop  int64  `json:"entfernen"`
	Open  int64  `json:"offen"`
	Done  int64  `json:"entfernt"`
	Fail  int64  `json:"fehler"`
}

type rezertRound struct {
	ID       string         `json:"id"`
	Title    string         `json:"titel"`
	Due      string         `json:"frist"`
	Status   string         `json:"status"`
	Created  time.Time      `json:"erstellt_am"`
	Data     map[string]any `json:"daten"`
	Leads    []rezertLead   `json:"leitungen,omitempty"`
	Conflict int64          `json:"uneinig"`
}

func (s *Server) handleRezertList(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "rezert", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if it, err := isIT(ctx, tx, tenant); err != nil || !it {
			return 0, nil, errNotFound
		}
		rows, err := tx.Query(ctx, `SELECT id::text, titel, frist::text, status, erstellt_am, daten FROM openexclusa.ad_rezert_runden
			WHERE tenant_id = $1 ORDER BY (status = 'offen') DESC, erstellt_am DESC LIMIT 30`, tenant)
		if err != nil {
			return 0, nil, err
		}
		out := []rezertRound{}
		for rows.Next() {
			var x rezertRound
			if err := rows.Scan(&x.ID, &x.Title, &x.Due, &x.Status, &x.Created, &x.Data); err != nil {
				rows.Close()
				return 0, nil, err
			}
			out = append(out, x)
		}
		rows.Close()
		for i := range out {
			lr, err := tx.Query(ctx, `SELECT leitung_id::text, coalesce(name, ''), gesamt, behalten, entfernen, offen, entfernt, fehler
				FROM openexclusa.ad_rezert_stand($1)`, out[i].ID)
			if err != nil {
				return 0, nil, err
			}
			for lr.Next() {
				var l rezertLead
				if err := lr.Scan(&l.ID, &l.Name, &l.Total, &l.Keep, &l.Drop, &l.Open, &l.Done, &l.Fail); err != nil {
					lr.Close()
					return 0, nil, err
				}
				out[i].Leads = append(out[i].Leads, l)
			}
			lr.Close()
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM openexclusa.ad_rezert_posten p WHERE p.runde_id = $1 AND p.entscheidung = 'entfernen'
				AND EXISTS (SELECT 1 FROM openexclusa.ad_rezert_posten q WHERE q.runde_id = p.runde_id AND q.konto_guid = p.konto_guid
				            AND q.gruppe_guid = p.gruppe_guid AND q.entscheidung = 'behalten')`, out[i].ID).Scan(&out[i].Conflict); err != nil {
				return 0, nil, err
			}
		}
		return http.StatusOK, map[string]any{"runden": out}, nil
	})
}

type rezertItem struct {
	lead, unit, login, name, accountDN, groupDN string
	account, group                              []byte
}

func (s *Server) handleRezertStart(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Titel string   `json:"titel"`
		Frist string   `json:"frist"`
		OUs   []string `json:"ou_ids"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	in.Titel = strings.TrimSpace(in.Titel)
	due, err := time.ParseInLocation(dayFormat, in.Frist, berlin())
	if err != nil || in.Titel == "" || len([]rune(in.Titel)) > 120 || len(in.OUs) > 50 {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	if due.Before(todayBerlin()) || due.After(todayBerlin().AddDate(1, 0, 0)) {
		writeError(w, http.StatusBadRequest, "Die Frist liegt zwischen heute und in einem Jahr.")
		return
	}
	ctx := r.Context()
	userID := sessionFrom(ctx).UserID
	c, err := s.adOpen(ctx, userID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "rezert", err)
		return
	}
	defer c.close()
	if c.Role != "admin" {
		writeError(w, http.StatusNotFound, "Nicht gefunden.")
		return
	}
	if c.dir == nil {
		adFail(w, "rezert", errNoDirectory)
		return
	}
	// Bereich: alle OUs mit Freigabe „Ändern“ oder eine Auswahl daraus.
	bases := c.scope(true)
	if len(in.OUs) > 0 {
		bases = nil
		for _, id := range in.OUs {
			found := false
			for _, rel := range c.Releases {
				if rel.Found && rel.Mode == "schreiben" && strings.EqualFold(rel.GUID, id) {
					bases, found = append(bases, rel.DN), true
				}
			}
			if !found {
				writeError(w, http.StatusBadRequest, "Eine Rezertifizierung umfasst nur OUs mit Freigabe „Ändern“.")
				return
			}
		}
	}
	if len(bases) == 0 {
		writeError(w, http.StatusBadRequest, "Es gibt keine OU mit Freigabe „Ändern“.")
		return
	}
	// Vergebbare Gruppen: in OUs mit Freigabe „Ändern“, nicht privilegiert,
	// ohne Rolle in OpenExclusa, nicht auf der Schutzliste.
	groups, err := c.dir.Groups(c.scope(true), 2000)
	if err != nil {
		adFail(w, "rezert", err)
		return
	}
	allowed := map[string]ad.Group{}
	for _, g := range groups {
		if !g.Privileged {
			allowed[strings.ToLower(g.DN)] = g
		}
	}
	accounts, more, err := c.dir.AllAccounts(bases, rezertMaxAccounts)
	if err != nil {
		adFail(w, "rezert", err)
		return
	}
	// Zuständige Leitungen je OU (nächste OU nach oben mit Leitung).
	leads := map[string][]string{}
	unitOf := map[string]string{}
	leadsFor := func(accountDN string) ([]string, string) {
		parent := accountDN
		if i := strings.Index(accountDN, ","); i >= 0 {
			parent = accountDN[i+1:]
		}
		key := strings.ToLower(parent)
		if l, ok := leads[key]; ok {
			return l, unitOf[key]
		}
		var unit string
		var list []string
		if err := s.svc.QueryRow(ctx, `SELECT dn FROM openexclusa.ad_leitung_ebene($1, $2, openexclusa.heute())`, c.Tenant, accountDN).Scan(&unit); err == nil {
			rows, err := s.svc.Query(ctx, `SELECT user_id::text FROM openexclusa.ad_leitungen_der_ebene($1, $2, openexclusa.heute())`, c.Tenant, unit)
			if err == nil {
				for rows.Next() {
					var id string
					if rows.Scan(&id) == nil {
						list = append(list, id)
					}
				}
				rows.Close()
			}
		}
		sort.Strings(list)
		leads[key], unitOf[key] = list, unit
		return list, unit
	}
	var items []rezertItem
	withoutLead, protected := 0, 0
	for _, a := range accounts {
		if a.Protected {
			protected++
			continue
		}
		var gs []ad.Group
		for _, dn := range a.Groups {
			if g, ok := allowed[strings.ToLower(dn)]; ok {
				gs = append(gs, g)
			}
		}
		if len(gs) == 0 {
			continue
		}
		list, unit := leadsFor(a.DN)
		if len(list) == 0 {
			withoutLead++
			continue
		}
		guid, _ := ad.ParseGUID(a.GUID)
		for _, l := range list {
			for _, g := range gs {
				gguid, _ := ad.ParseGUID(g.GUID)
				items = append(items, rezertItem{lead: l, unit: unit, login: a.Login, name: firstNonEmpty(a.Name, a.Login), accountDN: a.DN,
					groupDN: g.DN, account: guid, group: gguid})
			}
		}
	}
	if len(items) == 0 {
		writeError(w, http.StatusConflict, "Es gibt keine Mitgliedschaft, die eine Leitung bestätigen könnte (keine Leitungen eingetragen oder keine vergebbaren Gruppen).")
		return
	}
	data := map[string]any{"konten": len(accounts), "mitgliedschaften": len(items), "ohne_leitung": withoutLead, "geschuetzt": protected,
		"gekuerzt": more, "bereich": bases}
	var id string
	err = s.withUser(ctx, userID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO openexclusa.ad_rezert_runden (tenant_id, directory_id, titel, frist, erstellt_von, daten)
			VALUES ($1, $2, $3, $4, openexclusa.current_user_id(), $5) RETURNING id::text`, c.Tenant, c.DirID, in.Titel, in.Frist, data).Scan(&id); err != nil {
			return err
		}
		// COPY ist bei Zeilensicherheit nicht erlaubt: Blöcke über unnest.
		for from := 0; from < len(items); from += 2000 {
			part := items[from:min(from+2000, len(items))]
			var lead, unit, accDN, name, login, grpDN []string
			var acc, grp [][]byte
			for _, it := range part {
				lead, unit, accDN, name, login, grpDN = append(lead, it.lead), append(unit, it.unit), append(accDN, it.accountDN),
					append(name, it.name), append(login, it.login), append(grpDN, it.groupDN)
				acc, grp = append(acc, it.account), append(grp, it.group)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO openexclusa.ad_rezert_posten
				(runde_id, tenant_id, leitung_id, einheit_dn, konto_guid, konto_dn, konto_name, anmeldename, gruppe_guid, gruppe_dn)
				SELECT $1, $2, l, e, k, kd, kn, a, g, gd
				FROM unnest($3::uuid[], $4::text[], $5::bytea[], $6::text[], $7::text[], $8::text[], $9::bytea[], $10::text[])
				     AS t(l, e, k, kd, kn, a, g, gd)`, id, c.Tenant, lead, unit, acc, accDN, name, login, grp, grpDN); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		writeDBError(w, "rezert", err)
		return
	}
	s.notifyRezert(ctx, c.Tenant, in.Titel, in.Frist, items)
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "daten": data})
}

// notifyRezert: je Leitung eine Mail, wenn Mails an Leitungen eingeschaltet sind.
func (s *Server) notifyRezert(ctx context.Context, tenant, title, due string, items []rezertItem) {
	var inbox, tname string
	var on bool
	if err := s.svc.QueryRow(ctx, `SELECT request_inbox, on_mitteilung, tenant_name FROM openexclusa.mail_mitteilung_settings($1)`, tenant).
		Scan(&inbox, &on, &tname); err != nil || !on {
		return
	}
	count := map[string]int64{}
	for _, it := range items {
		count[it.lead]++
	}
	day, _ := time.Parse(dayFormat, due)
	for lead, n := range count {
		var addr, lang, name string
		if err := s.svc.QueryRow(ctx, `SELECT email, lang, coalesce(name, '') FROM openexclusa.mail_user($1)`, lead).Scan(&addr, &lang, &name); err != nil {
			slog.Warn("rezert mail", "fehler", err)
			continue
		}
		frist := day.Format("02.01.2006")
		if mailLang(lang) == "en" {
			frist = day.Format("2 January 2006")
		}
		s.queueMail(ctx, tenant, "rezert.start", addr, lang, map[string]string{"titel": title, "frist": frist, "anzahl": itoa(n), "mandant": tname})
	}
}

type rezertPosten struct {
	ID       string     `json:"id"`
	Round    string     `json:"runde_id"`
	Unit     string     `json:"einheit_dn"`
	Account  string     `json:"konto_id"`
	AccDN    string     `json:"konto_dn"`
	Name     string     `json:"konto_name"`
	Login    string     `json:"anmeldename"`
	Group    string     `json:"gruppe_dn"`
	Decision *string    `json:"entscheidung"`
	Comment  string     `json:"kommentar"`
	Done     *string    `json:"ausfuehrung"`
	Decided  *time.Time `json:"entschieden_am,omitempty"`
}

func (s *Server) handleRezertMine(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "rezert", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		rows, err := tx.Query(ctx, `SELECT r.id::text, r.titel, r.frist::text, r.status, r.erstellt_am FROM openexclusa.ad_rezert_runden r
			WHERE r.tenant_id = $1 AND r.status = 'offen'
			  AND EXISTS (SELECT 1 FROM openexclusa.ad_rezert_posten p WHERE p.runde_id = r.id AND p.leitung_id = openexclusa.current_user_id())
			ORDER BY r.frist`, tenant)
		if err != nil {
			return 0, nil, err
		}
		rounds := []rezertRound{}
		for rows.Next() {
			var x rezertRound
			if err := rows.Scan(&x.ID, &x.Title, &x.Due, &x.Status, &x.Created); err != nil {
				rows.Close()
				return 0, nil, err
			}
			rounds = append(rounds, x)
		}
		rows.Close()
		items := []rezertPosten{}
		if len(rounds) > 0 {
			pr, err := tx.Query(ctx, `SELECT p.id::text, p.runde_id::text, p.einheit_dn, p.konto_guid, p.konto_dn, p.konto_name, p.anmeldename, p.gruppe_dn,
				p.entscheidung, p.kommentar, p.ausfuehrung, p.entschieden_am
				FROM openexclusa.ad_rezert_posten p JOIN openexclusa.ad_rezert_runden r ON r.id = p.runde_id
				WHERE r.tenant_id = $1 AND r.status = 'offen' AND p.leitung_id = openexclusa.current_user_id()
				ORDER BY p.konto_name, p.anmeldename, p.gruppe_dn LIMIT 5000`, tenant)
			if err != nil {
				return 0, nil, err
			}
			defer pr.Close()
			for pr.Next() {
				var x rezertPosten
				var g []byte
				if err := pr.Scan(&x.ID, &x.Round, &x.Unit, &g, &x.AccDN, &x.Name, &x.Login, &x.Group, &x.Decision, &x.Comment, &x.Done, &x.Decided); err != nil {
					return 0, nil, err
				}
				x.Account = ad.GUIDString(g)
				items = append(items, x)
			}
		}
		return http.StatusOK, map[string]any{"runden": rounds, "posten": items}, nil
	})
}

func (s *Server) handleRezertDecide(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	var in struct {
		Posten       []string `json:"posten"`
		Entscheidung string   `json:"entscheidung"`
		Kommentar    string   `json:"kommentar"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !uuidPattern.MatchString(tenant) || len(in.Posten) == 0 || len(in.Posten) > 2000 || (in.Entscheidung != "behalten" && in.Entscheidung != "entfernen") {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	for _, id := range in.Posten {
		if !uuidPattern.MatchString(id) {
			writeError(w, http.StatusBadRequest, "Ungültige ID.")
			return
		}
	}
	s.handle(w, r, "rezert", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		var n int
		err := tx.QueryRow(ctx, `SELECT openexclusa.ad_rezert_entscheiden($1, $2, $3)`, in.Posten, in.Entscheidung, strings.TrimSpace(in.Kommentar)).Scan(&n)
		if err == nil && n == 0 {
			return 0, nil, errNotFound
		}
		return http.StatusOK, map[string]any{"anzahl": n}, err
	})
}

func (s *Server) handleRezertClose(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if err := s.withUser(r.Context(), sessionFrom(r.Context()).UserID, func(tx pgx.Tx) error {
		var t string
		if err := tx.QueryRow(r.Context(), `SELECT tenant_id::text FROM openexclusa.ad_rezert_runden WHERE id = $1`, id).Scan(&t); err != nil || t != r.PathValue("mandant") {
			return errNotFound
		}
		_, err := tx.Exec(r.Context(), `SELECT openexclusa.ad_rezert_abschliessen($1)`, id)
		return err
	}); err != nil {
		writeDBError(w, "rezert", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleRezertRun führt die Entfernungen einer Runde aus (höchstens 500 je
// Aufruf), mit den Rechten der aufrufenden Person. Wo Leitungen uneinig
// sind (eine behält, eine entfernt), bleibt die Mitgliedschaft. Ohne
// Vier-Augen und Drosselung: entfernt wird nur, was eine Leitung entschieden
// hat; der Schutz wird je Mitgliedschaft vor dem Schreiben geprüft.
func (s *Server) handleRezertRun(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	ctx := r.Context()
	userID := sessionFrom(ctx).UserID
	c, err := s.adOpen(ctx, userID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "rezert", err)
		return
	}
	defer c.close()
	if !c.canWrite() || c.dir == nil {
		writeError(w, http.StatusNotFound, "Nicht gefunden.")
		return
	}
	if err := s.adServiceGuard(c); err != nil {
		adFail(w, "rezert", err)
		return
	}
	type todo struct {
		id, login, groupDN, lead string
		account, group           []byte
	}
	var list []todo
	var title string
	err = s.withUser(ctx, userID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT titel FROM openexclusa.ad_rezert_runden WHERE id = $1 AND tenant_id = $2`, id, c.Tenant).Scan(&title); err != nil {
			return errNotFound
		}
		rows, err := tx.Query(ctx, `SELECT p.id::text, p.anmeldename, p.gruppe_dn, p.leitung_id::text, p.konto_guid, p.gruppe_guid
			FROM openexclusa.ad_rezert_posten p
			WHERE p.runde_id = $1 AND p.tenant_id = $2 AND p.entscheidung = 'entfernen' AND (p.ausfuehrung IS NULL OR p.ausfuehrung = 'fehler')
			  AND NOT EXISTS (SELECT 1 FROM openexclusa.ad_rezert_posten q WHERE q.runde_id = p.runde_id AND q.konto_guid = p.konto_guid
			                  AND q.gruppe_guid = p.gruppe_guid AND q.entscheidung = 'behalten')
			ORDER BY p.konto_name LIMIT 500`, id, c.Tenant)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x todo
			if err := rows.Scan(&x.id, &x.login, &x.groupDN, &x.lead, &x.account, &x.group); err != nil {
				return err
			}
			list = append(list, x)
		}
		return rows.Err()
	})
	if err != nil {
		writeDBError(w, "rezert", err)
		return
	}
	result := map[string]int{"entfernt": 0, "schon_weg": 0, "fehler": 0}
	done := map[string]bool{}
	for _, x := range list {
		state, msg := s.rezertRemove(ctx, userID, c, id, title, x.lead, x.account, x.group)
		// Zwei Leitungen, die beide „entfernen“ sagen: einmal im Verzeichnis.
		key := string(x.account) + string(x.group)
		if done[key] && state == "fehler" {
			state, msg = "schon_weg", ""
		}
		done[key] = done[key] || state != "fehler"
		result[state]++
		if err := s.withUser(ctx, userID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `SELECT openexclusa.ad_rezert_ausgefuehrt($1, $2, $3)`, x.id, state, msg)
			return err
		}); err != nil {
			writeDBError(w, "rezert", err)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ergebnis": result, "weitere": len(list) == 500})
}

func (s *Server) rezertRemove(ctx context.Context, userID string, c *adContext, round, title, lead string, account, group []byte) (string, string) {
	a, err := c.account(ad.GUIDString(account), true)
	if err != nil {
		return "fehler", adMessage(err)
	}
	if a.Protected {
		return "fehler", adMessage(ad.ErrProtected)
	}
	g, err := c.dir.GroupByGUID(group)
	if err != nil {
		return "fehler", adMessage(err)
	}
	if !c.inScope(g.DN, true) {
		return "fehler", "Die Gruppe liegt nicht mehr in einer OU mit Freigabe „Ändern“."
	}
	member := false
	for _, x := range a.Groups {
		member = member || strings.EqualFold(x, g.DN)
	}
	if !member {
		return "schon_weg", ""
	}
	if _, _, err := c.dir.Membership(account, group, false); err != nil {
		return "fehler", adMessage(err)
	}
	s.cancelGroupEnd(ctx, userID, c.Tenant, account, group)
	s.adProtocol(ctx, userID, c.Tenant, "ad.konto.gruppe_weg", map[string]any{"konto": a.DN, "anmeldename": a.Login, "id": a.GUID, "gruppe": g.DN,
		"rezertifizierung": round, "runde": title, "leitung": lead})
	return "entfernt", ""
}

// adMessage: ein Fehler des Verzeichnisses als Text für Posten und Protokoll,
// ohne interne Einzelheiten.
func adMessage(err error) string {
	var ae *apiError
	switch {
	case errors.Is(err, ad.ErrNotFound):
		return "Konto oder Gruppe nicht gefunden."
	case errors.As(err, &ae):
		return ae.msg
	}
	for _, known := range []error{ad.ErrProtected, ad.ErrRoleGroup, ad.ErrShieldGroup, ad.ErrShieldOU, ad.ErrKeepMember, ad.ErrPrivGroup, ad.ErrOutside, ad.ErrReadOnly} {
		if errors.Is(err, known) {
			return known.Error() + "."
		}
	}
	slog.Warn("rezert verzeichnis", "fehler", err)
	return "Das Verzeichnis hat die Änderung abgelehnt."
}
