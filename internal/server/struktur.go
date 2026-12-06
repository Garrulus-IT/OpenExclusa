// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/ad"
)

// Organisation mit Stichtag: Vorlagen haben „gültig ab“ und werden von oben
// nach unten zusammengeführt (Gruppen addieren sich, eine Ebene kann geerbte
// Gruppen abwählen; Texte überschreibt die tiefere Ebene). Leitungen legen
// fest, wer für welche OU Anträge stellen darf.

const dayFormat = "2006-01-02"

var alwaysDay = time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC)

type vorlageRow struct {
	ID           string
	OU           []byte
	DN           string
	Gefunden     bool
	GueltigAb    time.Time
	Gruppen      [][]byte
	GruppenOhne  [][]byte
	Abteilung    string
	Titel        string
	UPNSuffix    string
	Beschreibung string
	Wechseln     bool
	Aktiv        bool
}

// wirksamEintrag: ein Wert mit der Ebene, aus der er kommt.
type wirksamEintrag struct {
	Wert     string `json:"wert"`
	Herkunft string `json:"herkunft"` // DN der OU mit der Vorlage
}

type wirksamGruppe struct {
	ID       string `json:"id"`
	Name     string `json:"name,omitempty"`
	DN       string `json:"dn,omitempty"`
	Herkunft string `json:"herkunft"`
}

type wirksameVorlage struct {
	Stichtag     string                    `json:"stichtag"`
	Ebenen       []string                  `json:"ebenen"`
	Gruppen      []wirksamGruppe           `json:"gruppen"`
	Felder       map[string]wirksamEintrag `json:"felder"`
	Wechseln     bool                      `json:"wechseln"`
	Aktiv        bool                      `json:"aktiv"`
	Vorhanden    bool                      `json:"vorhanden"`
	groupsBinary [][]byte
}

// effectiveTemplate führt die Vorlagen zusammen, die am Stichtag für die
// OU targetDN gelten. rows haben aktuelle DNs (frisch aus dem Verzeichnis).
func effectiveTemplate(rows []vorlageRow, targetDN string, day time.Time) wirksameVorlage {
	// Nur das Datum zählt (gültig_ab ist ein Datum ohne Zeitzone).
	day = time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, time.UTC)
	out := wirksameVorlage{Stichtag: day.Format(dayFormat), Felder: map[string]wirksamEintrag{}, Gruppen: []wirksamGruppe{},
		Ebenen: []string{}, Wechseln: true, Aktiv: true}
	latest := map[string]vorlageRow{}
	for _, r := range rows {
		if !r.Gefunden || r.GueltigAb.After(day) || !ad.IsUnder(targetDN, r.DN) {
			continue
		}
		k := string(r.OU)
		if cur, ok := latest[k]; !ok || r.GueltigAb.After(cur.GueltigAb) {
			latest[k] = r
		}
	}
	levels := make([]vorlageRow, 0, len(latest))
	for _, r := range latest {
		levels = append(levels, r)
	}
	sort.Slice(levels, func(i, j int) bool { return len(levels[i].DN) < len(levels[j].DN) })
	type g struct {
		raw    []byte
		origin string
	}
	var groups []g
	for _, l := range levels {
		out.Ebenen = append(out.Ebenen, l.DN)
		out.Vorhanden = true
		for _, drop := range l.GruppenOhne {
			for i := 0; i < len(groups); i++ {
				if string(groups[i].raw) == string(drop) {
					groups = append(groups[:i], groups[i+1:]...)
					i--
				}
			}
		}
		for _, add := range l.Gruppen {
			dup := false
			for _, x := range groups {
				dup = dup || string(x.raw) == string(add)
			}
			if !dup {
				groups = append(groups, g{add, l.DN})
			}
		}
		for k, v := range map[string]string{"abteilung": l.Abteilung, "titel": l.Titel, "upn_suffix": l.UPNSuffix, "beschreibung": l.Beschreibung} {
			if v != "" {
				out.Felder[k] = wirksamEintrag{v, l.DN}
			}
		}
		out.Wechseln, out.Aktiv = l.Wechseln, l.Aktiv
	}
	for _, x := range groups {
		out.Gruppen = append(out.Gruppen, wirksamGruppe{ID: ad.GUIDString(x.raw), Herkunft: x.origin})
		out.groupsBinary = append(out.groupsBinary, x.raw)
	}
	return out
}

// loadTemplates liest alle Vorlagen der Anbindung mit frischen DNs.
func (s *Server) loadTemplates(ctx context.Context, userID string, c *adContext) ([]vorlageRow, error) {
	var rows []vorlageRow
	err := s.withUser(ctx, userID, func(tx pgx.Tx) error {
		q, err := tx.Query(ctx, `SELECT id::text, ou_guid, dn, gueltig_ab, gruppen, gruppen_ohne, abteilung, titel, upn_suffix, beschreibung,
				wechseln, aktiv
			FROM openexclusa.ad_vorlagen WHERE tenant_id = $1 AND directory_id = $2 ORDER BY dn, gueltig_ab`, c.Tenant, c.DirID)
		if err != nil {
			return err
		}
		defer q.Close()
		for q.Next() {
			var x vorlageRow
			if err := q.Scan(&x.ID, &x.OU, &x.DN, &x.GueltigAb, &x.Gruppen, &x.GruppenOhne, &x.Abteilung, &x.Titel, &x.UPNSuffix,
				&x.Beschreibung, &x.Wechseln, &x.Aktiv); err != nil {
				return err
			}
			rows = append(rows, x)
		}
		return q.Err()
	})
	if err != nil {
		return nil, err
	}
	fresh := map[string]string{}
	for i := range rows {
		k := string(rows[i].OU)
		dn, ok := fresh[k]
		if !ok && c.dir != nil {
			if o, err := c.dir.OUByGUID(rows[i].OU); err == nil {
				dn = o.DN
			}
			fresh[k] = dn
		}
		if dn != "" {
			rows[i].DN, rows[i].Gefunden = dn, true
		}
	}
	return rows, nil
}

// templateAt: wirksame Vorlage für eine OU (per GUID) an einem Tag, mit
// Gruppennamen.
func (s *Server) templateAt(ctx context.Context, userID string, c *adContext, ouGUID []byte, day time.Time) (wirksameVorlage, ad.OU, error) {
	ou, err := c.dir.OUByGUID(ouGUID)
	if err != nil {
		return wirksameVorlage{}, ou, err
	}
	rows, err := s.loadTemplates(ctx, userID, c)
	if err != nil {
		return wirksameVorlage{}, ou, err
	}
	w := effectiveTemplate(rows, ou.DN, day)
	for i, raw := range w.groupsBinary {
		if e, err := c.dir.ByGUID(raw, []string{"cn"}); err == nil {
			w.Gruppen[i].Name, w.Gruppen[i].DN = e.GetAttributeValue("cn"), e.DN
		}
	}
	return w, ou, nil
}

func parseStichtag(v string) (time.Time, error) {
	if v == "" {
		y, m, d := time.Now().In(berlin()).Date()
		return time.Date(y, m, d, 0, 0, 0, 0, time.UTC), nil
	}
	t, err := time.Parse(dayFormat, v)
	if err != nil {
		return t, badRequest("Datum bitte als JJJJ-MM-TT.")
	}
	return t, nil
}

func (s *Server) handleADTemplateEffective(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	ou, err := ad.ParseGUID(r.URL.Query().Get("ou_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	day, err := parseStichtag(r.URL.Query().Get("stichtag"))
	if err != nil {
		writeDBError(w, "ad vorlage", err)
		return
	}
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "ad vorlage", err)
		return
	}
	defer c.close()
	if c.dir == nil {
		adFail(w, "ad vorlage", errNoDirectory)
		return
	}
	tpl, o, err := s.templateAt(r.Context(), sess.UserID, c, ou, day)
	if err != nil {
		adFail(w, "ad vorlage", err)
		return
	}
	if !c.inScope(o.DN, false) {
		adFail(w, "ad vorlage", ad.ErrOutside)
		return
	}
	writeJSON(w, http.StatusOK, tpl)
}

// --- Leitungen ---------------------------------------------------------------

type leitung struct {
	ID         string  `json:"id"`
	OU         string  `json:"ou_id"`
	DN         string  `json:"dn"`
	Person     string  `json:"person_id"`
	Name       string  `json:"name"`
	Mail       string  `json:"email"`
	GueltigAb  string  `json:"gueltig_ab"`
	GueltigBis *string `json:"gueltig_bis"`
	Aktiv      bool    `json:"aktiv"`
}

func (s *Server) loadLeadership(ctx context.Context, tx pgx.Tx, tenant string, onlyMine bool, day time.Time) ([]leitung, error) {
	q := `SELECT l.id::text, l.ou_guid, l.dn, l.user_id::text, coalesce(p.name, ''), coalesce(p.email, ''), l.gueltig_ab, l.gueltig_bis
		FROM openexclusa.ad_leitungen l
		LEFT JOIN openexclusa.ad_personen($1) p ON p.user_id = l.user_id
		WHERE l.tenant_id = $1 AND ($2 = false OR l.user_id = openexclusa.current_user_id())
		ORDER BY l.dn, l.gueltig_ab`
	rows, err := tx.Query(ctx, q, tenant, onlyMine)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []leitung{}
	for rows.Next() {
		var x leitung
		var g []byte
		var ab time.Time
		var bis *time.Time
		if err := rows.Scan(&x.ID, &g, &x.DN, &x.Person, &x.Name, &x.Mail, &ab, &bis); err != nil {
			return nil, err
		}
		x.OU, x.GueltigAb = ad.GUIDString(g), ab.Format(dayFormat)
		if bis != nil {
			v := bis.Format(dayFormat)
			x.GueltigBis = &v
		}
		x.Aktiv = !ab.After(day) && (bis == nil || !bis.Before(day))
		out = append(out, x)
	}
	return out, rows.Err()
}

func (s *Server) handleLeadershipList(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	day, err := parseStichtag(r.URL.Query().Get("stichtag"))
	if err != nil {
		writeDBError(w, "leitungen", err)
		return
	}
	s.handle(w, r, "leitungen", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		var role string
		if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT role FROM openexclusa.my_tenant_roles() WHERE tenant_id = $1), '')`, tenant).Scan(&role); err != nil {
			return 0, nil, err
		}
		if role == "" {
			return 0, nil, errNotFound
		}
		list, err := s.loadLeadership(ctx, tx, tenant, role != "admin" && role != "verwalter", day)
		if err != nil {
			return 0, nil, err
		}
		out := map[string]any{"leitungen": list}
		if role == "admin" {
			type person struct {
				ID    string `json:"id"`
				Name  string `json:"name"`
				Mail  string `json:"email"`
				Rolle string `json:"rolle"`
			}
			ps := []person{}
			rows, err := tx.Query(ctx, `SELECT user_id::text, name, email, rolle FROM openexclusa.ad_personen($1) ORDER BY name`, tenant)
			if err != nil {
				return 0, nil, err
			}
			for rows.Next() {
				var p person
				if err := rows.Scan(&p.ID, &p.Name, &p.Mail, &p.Rolle); err != nil {
					rows.Close()
					return 0, nil, err
				}
				ps = append(ps, p)
			}
			rows.Close()
			out["personen"] = ps
		}
		return http.StatusOK, out, nil
	})
}

func (s *Server) handleLeadershipCreate(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var in struct {
		OU         string `json:"ou_id"`
		Person     string `json:"person_id"`
		GueltigAb  string `json:"gueltig_ab"`
		GueltigBis string `json:"gueltig_bis"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	ou, err := ad.ParseGUID(in.OU)
	if err != nil || !uuidPattern.MatchString(in.Person) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	ab := alwaysDay
	if in.GueltigAb != "" {
		if ab, err = time.Parse(dayFormat, in.GueltigAb); err != nil {
			writeError(w, http.StatusBadRequest, "Datum bitte als JJJJ-MM-TT.")
			return
		}
	}
	var bis *time.Time
	if in.GueltigBis != "" {
		b, err := time.Parse(dayFormat, in.GueltigBis)
		if err != nil || b.Before(ab) {
			writeError(w, http.StatusBadRequest, "„Gültig bis“ liegt vor „gültig ab“.")
			return
		}
		bis = &b
	}
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "leitung", err)
		return
	}
	defer c.close()
	if c.dir == nil {
		adFail(w, "leitung", errNoDirectory)
		return
	}
	if c.Role != "admin" {
		writeError(w, http.StatusForbidden, "Keine Berechtigung.")
		return
	}
	o, err := c.dir.OUByGUID(ou)
	if err != nil {
		adFail(w, "leitung", err)
		return
	}
	if !c.inScope(o.DN, true) {
		adFail(w, "leitung", ad.ErrOutside)
		return
	}
	var id string
	err = s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `INSERT INTO openexclusa.ad_leitungen (tenant_id, directory_id, ou_guid, dn, user_id, gueltig_ab, gueltig_bis)
			VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id::text`, c.Tenant, c.DirID, ou, o.DN, in.Person, ab, bis).Scan(&id)
	})
	if err != nil {
		writeDBError(w, "leitung", err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": id})
}

func (s *Server) handleLeadershipDelete(w http.ResponseWriter, r *http.Request) {
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "leitung", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireAdmin(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM openexclusa.ad_leitungen WHERE id = $1 AND tenant_id = $2`, id, tenant)
		if err != nil {
			return 0, nil, err
		}
		if tag.RowsAffected() != 1 {
			return 0, nil, errNotFound
		}
		return http.StatusNoContent, nil, nil
	})
}

// requestScope: Darf die Person (Rolle „antrag“) für diese OU einen Antrag
// stellen? Gibt es im Mandanten Leitungen, nur für OUs, die sie am Tag leitet
// (oder darunter). Ohne Leitungen im Mandanten gilt die bisherige Regel:
// jede freigegebene OU.
func leadsOU(list []leitung, dn string, day time.Time) bool {
	for _, l := range list {
		ab, _ := time.Parse(dayFormat, l.GueltigAb)
		if ab.After(day) {
			continue
		}
		if l.GueltigBis != nil {
			if bis, _ := time.Parse(dayFormat, *l.GueltigBis); bis.Before(day) {
				continue
			}
		}
		if ad.IsUnder(dn, l.DN) {
			return true
		}
	}
	return false
}

// leadershipFilter liefert für Antragsteller die eigenen Leitungen und ob
// der Mandant überhaupt Leitungen hat.
func (s *Server) leadershipFilter(ctx context.Context, tx pgx.Tx, tenant string) (role string, mine []leitung, any bool, err error) {
	if err = tx.QueryRow(ctx, `SELECT coalesce((SELECT role FROM openexclusa.my_tenant_roles() WHERE tenant_id = $1), '')`, tenant).Scan(&role); err != nil {
		return
	}
	if role != "antrag" {
		return
	}
	if err = tx.QueryRow(ctx, `SELECT openexclusa.ad_leitungen_vorhanden($1)`, tenant).Scan(&any); err != nil || !any {
		return
	}
	mine, err = s.loadLeadership(ctx, tx, tenant, true, time.Now())
	return
}

func normalizeNames(s string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == ',' || r == ';' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// abgleichZeile: eine Abweichung des Antrags von der Vorlage.
//
//	=  wie Vorlage   +  zusätzlich (Antrag oder Übernahme)
//	!  anders als die Vorlage oder nicht auflösbar
type abgleichZeile struct {
	Zeichen  string `json:"zeichen"`
	Feld     string `json:"feld"`
	Antrag   string `json:"antrag,omitempty"`
	Vorlage  string `json:"vorlage,omitempty"`
	Herkunft string `json:"herkunft,omitempty"`
	GruppeID string `json:"gruppe_id,omitempty"`
	Hinweis  string `json:"hinweis,omitempty"`
	// Position eines Antrags aus einer Mitteilung (je Position entscheidet die IT).
	Position     string `json:"position_id,omitempty"`
	Art          string `json:"art,omitempty"`
	Begruendung  string `json:"begruendung,omitempty"`
	Entscheidung string `json:"entscheidung,omitempty"`
}

// handleRequestCompare: Antrag gegen die wirksame Vorlage der Ziel-OU zum
// Beginn, dazu die Gruppen des Kontos, das als Vorbild genannt ist
// („Gruppen wie Kollege“). Nur für Admins und Verwalter.
func (s *Server) handleRequestCompare(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	var art string
	var daten map[string]any
	err := s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `SELECT art, daten FROM openexclusa.ad_antraege WHERE id = $1 AND tenant_id = $2`, id, tenant).Scan(&art, &daten)
	})
	if err != nil {
		writeDBError(w, "antrag abgleich", err)
		return
	}
	c, err := s.adOpen(r.Context(), sess.UserID, tenant, true)
	if err != nil {
		adFail(w, "antrag abgleich", err)
		return
	}
	defer c.close()
	if c.dir == nil {
		adFail(w, "antrag abgleich", errNoDirectory)
		return
	}
	if !c.canWrite() {
		writeError(w, http.StatusForbidden, "Keine Berechtigung.")
		return
	}
	str := func(k string) string { v, _ := daten[k].(string); return strings.TrimSpace(v) }
	out := map[string]any{"art": art, "zeilen": []abgleichZeile{}}
	if art != "eintritt" {
		writeJSON(w, http.StatusOK, out)
		return
	}
	day, err := parseStichtag(str("beginn"))
	if err != nil {
		day, _ = parseStichtag("")
	}
	var tpl wirksameVorlage
	if g, err := ad.ParseGUID(str("ou_id")); err == nil {
		if t, o, err := s.templateAt(r.Context(), sess.UserID, c, g, day); err == nil && c.inScope(o.DN, false) {
			tpl = t
			out["ou"] = o.DN
		}
	}
	out["vorlage"] = tpl
	var rows []abgleichZeile
	same := 0
	for _, f := range []string{"abteilung", "titel"} {
		a, v := str(f), tpl.Felder[f]
		switch {
		case a == "":
		case v.Wert == "":
			rows = append(rows, abgleichZeile{Zeichen: "+", Feld: f, Antrag: a})
		case strings.EqualFold(a, v.Wert):
			same++
		default:
			rows = append(rows, abgleichZeile{Zeichen: "!", Feld: f, Antrag: a, Vorlage: v.Wert, Herkunft: v.Herkunft})
		}
	}
	// Positionen (Antrag aus einer Mitteilung): je Position =, + oder !.
	var positions []positionOut
	s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		var err error
		positions, err = loadPositions(r.Context(), tx, id, true)
		return err
	})
	for _, p := range positions {
		row := abgleichZeile{Feld: "position", Position: p.ID, Art: p.Art, Antrag: firstNonEmpty(p.Name, p.Text), Begruendung: p.Begruendung,
			Entscheidung: p.Entscheidung, GruppeID: p.Gruppe}
		switch {
		case p.Herkunft == "sonderwunsch" && len(p.gruppe) != 16:
			row.Zeichen, row.Hinweis = "!", "sonderwunsch"
		default:
			e, err := c.dir.ByGUID(p.gruppe, []string{"objectClass"})
			priv, perr := "", error(nil)
			if err == nil {
				priv, perr = c.dir.GroupPrivileged(p.gruppe)
			}
			switch {
			case err != nil:
				row.Zeichen, row.Hinweis = "!", "nicht_gefunden"
			case !c.inScope(e.DN, true):
				row.Zeichen, row.Hinweis = "!", "ausserhalb"
			case perr != nil || priv != "":
				row.Zeichen, row.Hinweis = "!", "privilegiert"
			case tplHas(tpl, p.gruppe):
				row.Zeichen = "="
				same++
			default:
				row.Zeichen = "+"
			}
			if p.Herkunft == "sonderwunsch" && row.Zeichen != "!" {
				row.Hinweis = "sonderwunsch"
			}
		}
		rows = append(rows, row)
	}
	// Gruppen aus dem Antrag (Namen als Text) gegen die Vorlage.
	all, _ := c.dir.Groups(c.scope(false), 1000)
	byName := map[string]ad.Group{}
	for _, g := range all {
		if !g.Privileged {
			byName[strings.ToLower(g.Name)] = g
		}
	}
	inTpl := map[string]bool{}
	for _, g := range tpl.Gruppen {
		inTpl[strings.ToLower(g.ID)] = true
	}
	for _, name := range normalizeNames(str("gruppen")) {
		g, ok := byName[strings.ToLower(name)]
		switch {
		case !ok:
			rows = append(rows, abgleichZeile{Zeichen: "!", Feld: "gruppe", Antrag: name, Hinweis: "nicht_gefunden"})
		case inTpl[strings.ToLower(g.GUID)]:
			same++
		default:
			rows = append(rows, abgleichZeile{Zeichen: "+", Feld: "gruppe", Antrag: g.Name, GruppeID: g.GUID})
			inTpl[strings.ToLower(g.GUID)] = true // nicht noch einmal als Übernahme
		}
	}
	// Übernahmen: Gruppen des Vorbilds, die nicht schon aus der Vorlage kommen.
	if login := str("wie_konto"); login != "" {
		found := false
		if list, err := c.dir.Search(c.scope(false), ad.Filter{Text: login, Limit: 20, WithDetails: true}); err == nil {
			for _, a := range list {
				if !strings.EqualFold(a.Login, login) && !strings.EqualFold(a.UPN, login) {
					continue
				}
				found = true
				full, err := ad.ParseGUID(a.GUID)
				if err != nil {
					break
				}
				acc, err := c.dir.Account(full)
				if err != nil {
					break
				}
				for _, dn := range acc.Groups {
					for _, g := range all {
						if strings.EqualFold(g.DN, dn) && !g.Privileged && c.inScope(g.DN, false) {
							if inTpl[strings.ToLower(g.GUID)] {
								same++
							} else {
								inTpl[strings.ToLower(g.GUID)] = true
								rows = append(rows, abgleichZeile{Zeichen: "+", Feld: "gruppe", Antrag: g.Name, GruppeID: g.GUID, Herkunft: "wie:" + a.Login})
							}
						}
					}
				}
				break
			}
		}
		if !found {
			rows = append(rows, abgleichZeile{Zeichen: "!", Feld: "wie_konto", Antrag: login, Hinweis: "nicht_gefunden"})
		}
	}
	if rows == nil {
		rows = []abgleichZeile{}
	}
	out["zeilen"], out["gleich"] = rows, same
	writeJSON(w, http.StatusOK, out)
}

func tplHas(t wirksameVorlage, g []byte) bool {
	for _, x := range t.groupsBinary {
		if string(x) == string(g) {
			return true
		}
	}
	return false
}
