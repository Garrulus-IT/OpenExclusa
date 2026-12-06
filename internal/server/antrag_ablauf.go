// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/ad"
)

// Ablauf am Antrag aus einer Eintrittsmeldung: Formular der Leitung,
// einreichen, abgeben, Rückfrage, Annahme je Position durch die IT. Die
// Übergänge prüft die Datenbank (Migration 0016); der Server prüft Eingaben,
// Gruppen gegen das Verzeichnis und antwortet bei „nicht sichtbar“ wie bei
// „gibt es nicht“.

func (s *Server) antragAblaufRoutes(mux *http.ServeMux, protected func(http.HandlerFunc) http.Handler) {
	mux.Handle("GET /api/v1/antraege/{mandant}/{id}/formular", protected(s.handleRequestForm))
	mux.Handle("GET /api/v1/antraege/{mandant}/{id}/verlauf", protected(s.handleRequestHistory))
	mux.Handle("POST /api/v1/antraege/{mandant}/{id}/einreichen", protected(s.handleRequestSubmit))
	mux.Handle("POST /api/v1/antraege/{mandant}/{id}/abgeben", protected(s.handleRequestHandOver))
	mux.Handle("POST /api/v1/antraege/{mandant}/{id}/weiterleiten", protected(s.handleRequestForward))
	mux.Handle("POST /api/v1/antraege/{mandant}/{id}/rueckfrage", protected(s.handleRequestQuery))
	mux.Handle("POST /api/v1/antraege/{mandant}/{id}/antworten", protected(s.handleRequestAnswer))
	mux.Handle("POST /api/v1/antraege/{mandant}/{id}/notiz", protected(s.handleRequestNote))
	mux.Handle("POST /api/v1/antraege/{mandant}/{id}/annehmen", protected(s.handleRequestAccept))
}

// Felder, die von HR kommen und im Antrag fest sind.
var fixedRequestFields = []string{"vorname", "nachname", "beginn", "befristet_bis", "titel"}

// Felder, die die Leitung ergänzen darf (Name → größte Länge).
var leaderFields = map[string]int{"telefon": 64, "bemerkung": 1000, "wie_konto": 128}

type angebotEintrag struct {
	ID           string `json:"id"`
	Herkunft     string `json:"herkunft"`
	Art          string `json:"art"`
	Name         string `json:"name"`
	Beschreibung string `json:"beschreibung"`
	Einheit      string `json:"einheit"`
	Grund        bool   `json:"grundausstattung"`
	gruppe       []byte
}

type positionOut struct {
	ID           string `json:"id"`
	Herkunft     string `json:"herkunft"`
	Eintrag      string `json:"eintrag_id,omitempty"`
	Name         string `json:"name,omitempty"`
	Art          string `json:"art,omitempty"`
	Text         string `json:"text,omitempty"`
	Begruendung  string `json:"begruendung,omitempty"`
	Entscheidung string `json:"entscheidung"`
	Notiz        string `json:"notiz,omitempty"`
	Zustimmung   string `json:"zustimmung,omitempty"`
	Gruppe       string `json:"gruppe_id,omitempty"`
	GruppeDN     string `json:"gruppe_dn,omitempty"`
	gruppe       []byte
}

type verlaufEintrag struct {
	Art      string    `json:"art"`
	Text     string    `json:"text,omitempty"`
	Sichtbar string    `json:"sichtbar"`
	Von      string    `json:"von,omitempty"`
	Am       time.Time `json:"am"`
}

func loadRequest(ctx context.Context, tx pgx.Tx, tenant, id string) (requestRow, error) {
	return scanRequest(tx.QueryRow(ctx, `SELECT `+requestCols+` FROM openexclusa.ad_antraege a
		LEFT JOIN openexclusa.ad_antrag_namen($1) n ON n.id = a.id WHERE a.tenant_id = $1 AND a.id = $2`, tenant, id))
}

func isIT(ctx context.Context, tx pgx.Tx, tenant string) (bool, error) {
	var r *string
	if err := tx.QueryRow(ctx, `SELECT openexclusa.ad_rolle($1)`, tenant).Scan(&r); err != nil {
		return false, err
	}
	return r != nil && (*r == "admin" || *r == "verwalter"), nil
}

func loadPositions(ctx context.Context, tx pgx.Tx, id string, it bool) ([]positionOut, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, herkunft, coalesce(eintrag_id::text, ''), name, art, text, begruendung, entscheidung, notiz,
		zustimmung, gruppe_guid, gruppe_dn FROM openexclusa.ad_antrag_positionen WHERE antrag_id = $1 ORDER BY reihe`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []positionOut{}
	for rows.Next() {
		var p positionOut
		if err := rows.Scan(&p.ID, &p.Herkunft, &p.Eintrag, &p.Name, &p.Art, &p.Text, &p.Begruendung, &p.Entscheidung, &p.Notiz,
			&p.Zustimmung, &p.gruppe, &p.GruppeDN); err != nil {
			return nil, err
		}
		if it {
			p.Gruppe = ad.GUIDString(p.gruppe)
		} else {
			p.GruppeDN = ""
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func loadHistory(ctx context.Context, tx pgx.Tx, id string) ([]verlaufEintrag, error) {
	rows, err := tx.Query(ctx, `SELECT art, text, sichtbar, von, am FROM openexclusa.ad_antrag_verlauf_liste($1)`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []verlaufEintrag{}
	for rows.Next() {
		var v verlaufEintrag
		if err := rows.Scan(&v.Art, &v.Text, &v.Sichtbar, &v.Von, &v.Am); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// offer: Angebot für den Antrag (Katalog und Postfächer), mit Kennzeichen
// „in der Grundausstattung“ (Gruppe steckt in der wirksamen Vorlage zum
// Beginn, gerechnet mit den gespeicherten DNs, ohne AD). Dazu die Zahl der
// übrigen Standardgruppen.
func offer(ctx context.Context, tx pgx.Tx, req requestRow) ([]angebotEintrag, int, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, herkunft, art, name, beschreibung, einheit_dn, gruppe_guid FROM openexclusa.ad_angebot($1)`, req.ID)
	if err != nil {
		return nil, 0, err
	}
	out := []angebotEintrag{}
	for rows.Next() {
		var e angebotEintrag
		if err := rows.Scan(&e.ID, &e.Herkunft, &e.Art, &e.Name, &e.Beschreibung, &e.Einheit, &e.gruppe); err != nil {
			rows.Close()
			return nil, 0, err
		}
		out = append(out, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	tq, err := tx.Query(ctx, `SELECT ou_guid, dn, gueltig_ab, gruppen, gruppen_ohne, abteilung, titel FROM openexclusa.ad_antrag_vorlagen($1)`, req.ID)
	if err != nil {
		return nil, 0, err
	}
	var tpls []vorlageRow
	for tq.Next() {
		var v vorlageRow
		if err := tq.Scan(&v.OU, &v.DN, &v.GueltigAb, &v.Gruppen, &v.GruppenOhne, &v.Abteilung, &v.Titel); err != nil {
			tq.Close()
			return nil, 0, err
		}
		v.Gefunden, v.Aktiv = true, true
		tpls = append(tpls, v)
	}
	tq.Close()
	day, err := time.Parse(dayFormat, str(req.Daten["beginn"]))
	if err != nil {
		day = time.Now()
	}
	ouDN := str(req.Daten["ou"])
	tpl := effectiveTemplate(tpls, ouDN, day)
	inTpl := map[string]bool{}
	for _, g := range tpl.groupsBinary {
		inTpl[string(g)] = true
	}
	matched := map[string]bool{}
	for i := range out {
		if inTpl[string(out[i].gruppe)] {
			out[i].Grund = true
			matched[string(out[i].gruppe)] = true
		}
	}
	return out, len(inTpl) - len(matched), nil
}

func (s *Server) handleRequestForm(w http.ResponseWriter, r *http.Request) {
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "antrag formular", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		req, err := loadRequest(ctx, tx, tenant, id)
		if err != nil {
			return 0, nil, err
		}
		it, err := isIT(ctx, tx, tenant)
		if err != nil {
			return 0, nil, err
		}
		// Eintritte aus einer Mitteilung und solche, in denen die Leitung
		// Berechtigungen angekreuzt hat (Migration 0018).
		if req.Art != "eintritt" || (req.Mitteilung == "" && req.Positionen == 0) {
			return 0, nil, errNotFound
		}
		fest := map[string]any{"einheit": req.Daten["ou"]}
		for _, k := range fixedRequestFields {
			if v, ok := req.Daten[k]; ok {
				fest[k] = v
			}
		}
		res := map[string]any{"antrag": req, "fest": fest, "it": it}
		if req.Handeln || (it && (req.Status == "bei_leitung" || req.Status == "rueckfrage")) {
			list, rest, err := offer(ctx, tx, req)
			if err != nil {
				return 0, nil, err
			}
			res["angebot"], res["weitere_standard"] = list, rest
		}
		if res["positionen"], err = loadPositions(ctx, tx, id, it); err != nil {
			return 0, nil, err
		}
		if res["verlauf"], err = loadHistory(ctx, tx, id); err != nil {
			return 0, nil, err
		}
		return http.StatusOK, res, nil
	})
}

func (s *Server) handleRequestHistory(w http.ResponseWriter, r *http.Request) {
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "antrag verlauf", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		req, err := loadRequest(ctx, tx, tenant, id)
		if err != nil {
			return 0, nil, err
		}
		it, err := isIT(ctx, tx, tenant)
		if err != nil {
			return 0, nil, err
		}
		v, err := loadHistory(ctx, tx, req.ID)
		if err != nil {
			return 0, nil, err
		}
		p, err := loadPositions(ctx, tx, req.ID, it)
		return http.StatusOK, map[string]any{"verlauf": v, "positionen": p}, err
	})
}

func cleanText(s string, max int, multiline bool) (string, bool) {
	s = strings.TrimSpace(s)
	if len([]rune(s)) > max || strings.ContainsRune(s, 0) {
		return "", false
	}
	if strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsControl(r) && !(multiline && (r == '\n' || r == '\r' || r == '\t'))
	}) {
		return "", false
	}
	return s, true
}

// requestAction: gemeinsamer Rahmen der Aktionen (Mandant prüfen, gedrosselt,
// Antrag muss zum Mandanten gehören und sichtbar sein; die Funktion in der
// Datenbank prüft das Recht).
func (s *Server) requestAction(w http.ResponseWriter, r *http.Request, where string, fn func(ctx context.Context, tx pgx.Tx, req requestRow) error) (requestRow, bool) {
	sess := sessionFrom(r.Context())
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return requestRow{}, false
	}
	if !s.writes.allow(sess.UserID+"|antrag", 20, 200, s.now()) {
		writeError(w, http.StatusTooManyRequests, "Zu viele Anfragen in kurzer Zeit. Bitte kurz warten.")
		return requestRow{}, false
	}
	var req requestRow
	err := s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		var err error
		if req, err = loadRequest(r.Context(), tx, tenant, id); err != nil {
			return err
		}
		return fn(r.Context(), tx, req)
	})
	if err != nil {
		writeDBError(w, where, err)
		return req, false
	}
	return req, true
}

func (s *Server) handleRequestSubmit(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Daten          map[string]any `json:"daten"`
		Positionen     []string       `json:"positionen"`
		Sonderwuensche []struct {
			Text        string `json:"text"`
			Begruendung string `json:"begruendung"`
		} `json:"sonderwuensche"`
		Text string `json:"text"`
	}
	if !readJSONMax(w, r, &in, 32<<10) {
		return
	}
	if len(in.Positionen) > 60 || len(in.Sonderwuensche) > 10 {
		writeError(w, http.StatusBadRequest, "Höchstens 60 Berechtigungen und 10 Sonderwünsche.")
		return
	}
	text, ok := cleanText(in.Text, 2000, true)
	if !ok {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	pos := []map[string]string{}
	for _, p := range in.Positionen {
		if !uuidPattern.MatchString(p) {
			writeError(w, http.StatusBadRequest, "Ungültige ID.")
			return
		}
		pos = append(pos, map[string]string{"eintrag": strings.ToLower(p)})
	}
	sonder := []map[string]string{}
	for _, x := range in.Sonderwuensche {
		t, ok1 := cleanText(x.Text, 300, false)
		b, ok2 := cleanText(x.Begruendung, 500, true)
		if !ok1 || !ok2 || len([]rune(t)) < 3 || len([]rune(b)) < 10 || containsAddress(t) {
			writeError(w, http.StatusBadRequest, "Sonderwunsch braucht „Was“ und eine Begründung (mindestens 10 Zeichen).")
			return
		}
		sonder = append(sonder, map[string]string{"text": t, "begruendung": b})
	}
	req, ok := s.requestAction(w, r, "antrag einreichen", func(ctx context.Context, tx pgx.Tx, req requestRow) error {
		if req.Mitteilung == "" {
			return errNotFound
		}
		extra := map[string]any{}
		for k, v := range in.Daten {
			if max, ok := leaderFields[k]; ok {
				str, ok := v.(string)
				clean, ok2 := cleanText(str, max, k == "bemerkung")
				if !ok || !ok2 || (k != "bemerkung" && containsAddress(clean)) {
					return badRequest("Ungültige Eingabe.")
				}
				if clean != "" {
					extra[k] = clean
				}
				continue
			}
			fixed := false
			for _, f := range fixedRequestFields {
				fixed = fixed || f == k
			}
			if !fixed && k != "ou" && k != "ou_id" {
				return badRequest("Unbekanntes Feld im Antrag.")
			}
			// Feste Felder dürfen mitkommen, aber nicht abweichen.
			if str(v) != str(req.Daten[k]) {
				return badRequest("Die Angaben von HR lassen sich hier nicht ändern.")
			}
		}
		pj, _ := json.Marshal(pos)
		sj, _ := json.Marshal(sonder)
		dj, _ := json.Marshal(extra)
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_antrag_einreichen($1, $2, $3, $4, $5)`, req.ID, dj, pj, sj, text)
		return err
	})
	if !ok {
		return
	}
	ctx := context.WithoutCancel(r.Context())
	s.notifyRequestEvent(ctx, req.ID, "antrag.neu")
	writeJSON(w, http.StatusOK, map[string]string{"zustand": "ok"})
}

func (s *Server) handleRequestHandOver(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Wohin string `json:"wohin"`
		Grund string `json:"grund"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	grund, ok := cleanText(in.Grund, 1000, true)
	if !ok || (in.Wohin != "hoeher" && in.Wohin != "it") {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	req, ok := s.requestAction(w, r, "antrag abgeben", func(ctx context.Context, tx pgx.Tx, req requestRow) error {
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_antrag_abgeben($1, $2, $3)`, req.ID, in.Wohin, grund)
		return err
	})
	if !ok {
		return
	}
	ctx := context.WithoutCancel(r.Context())
	if in.Wohin == "hoeher" {
		s.notifyRequestEvent(ctx, req.ID, "mitteilung.leitung")
	} else if req.Mitteilung != "" {
		s.notifyClarify(ctx, r.PathValue("mandant"), req.Mitteilung)
	}
	writeJSON(w, http.StatusOK, map[string]string{"zustand": "ok"})
}

func (s *Server) handleRequestForward(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Einheit string `json:"einheit_id"`
		Person  string `json:"person_id"`
		Grund   string `json:"grund"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	grund, ok := cleanText(in.Grund, 1000, true)
	if !ok || (in.Einheit == "") == (in.Person == "") || (in.Person != "" && !uuidPattern.MatchString(in.Person)) {
		writeError(w, http.StatusBadRequest, "Bitte eine Einheit oder eine Person wählen und einen Grund nennen.")
		return
	}
	req, ok := s.requestAction(w, r, "antrag weiterleiten", func(ctx context.Context, tx pgx.Tx, req requestRow) error {
		if it, err := isIT(ctx, tx, r.PathValue("mandant")); err != nil || !it {
			return errNotFound
		}
		var dir, dn, person any
		var guid []byte
		if in.Person != "" {
			person = in.Person
		} else {
			u, err := s.findUnit(ctx, tx, r.PathValue("mandant"), in.Einheit)
			if err != nil {
				return err
			}
			dir, dn = u.dir, u.DN
			guid, _ = ad.ParseGUID(u.ID)
		}
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_antrag_weiterleiten($1, $2, $3, $4, $5, $6)`, req.ID, dir, guid, dn, person, grund)
		return err
	})
	if !ok {
		return
	}
	s.notifyRequestEvent(context.WithoutCancel(r.Context()), req.ID, "mitteilung.leitung")
	writeJSON(w, http.StatusOK, map[string]string{"zustand": "ok"})
}

func (s *Server) simpleRequestText(w http.ResponseWriter, r *http.Request, where, sql, mail string) {
	var in struct {
		Text string `json:"text"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	text, ok := cleanText(in.Text, 2000, true)
	if !ok {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	req, ok := s.requestAction(w, r, where, func(ctx context.Context, tx pgx.Tx, req requestRow) error {
		_, err := tx.Exec(ctx, sql, req.ID, text)
		return err
	})
	if !ok {
		return
	}
	if mail != "" {
		s.notifyRequestEvent(context.WithoutCancel(r.Context()), req.ID, mail)
	}
	writeJSON(w, http.StatusOK, map[string]string{"zustand": "ok"})
}

func (s *Server) handleRequestQuery(w http.ResponseWriter, r *http.Request) {
	s.simpleRequestText(w, r, "antrag rueckfrage", `SELECT openexclusa.ad_antrag_rueckfrage($1, $2)`, "antrag.rueckfrage")
}

func (s *Server) handleRequestAnswer(w http.ResponseWriter, r *http.Request) {
	s.simpleRequestText(w, r, "antrag antwort", `SELECT openexclusa.ad_antrag_antworten($1, $2)`, "antrag.neu")
}

func (s *Server) handleRequestNote(w http.ResponseWriter, r *http.Request) {
	s.simpleRequestText(w, r, "antrag notiz", `SELECT openexclusa.ad_antrag_notiz($1, $2)`, "")
}

// handleRequestAccept: IT entscheidet je Position. Angenommene Gruppen werden
// gegen das Verzeichnis geprüft (vorhanden, Freigabe „Ändern“, nicht
// privilegiert); ohne Verbindung zum AD keine Annahme von Gruppen.
func (s *Server) handleRequestAccept(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	var in struct {
		Positionen []struct {
			ID           string `json:"id"`
			Entscheidung string `json:"entscheidung"`
			Gruppe       string `json:"gruppe_id"`
			Notiz        string `json:"notiz"`
			Zustimmung   string `json:"zustimmung"`
		} `json:"positionen"`
		Antwort string `json:"antwort"`
	}
	if !readJSONMax(w, r, &in, 32<<10) {
		return
	}
	antwort, ok := cleanText(in.Antwort, 1000, true)
	if !ok || !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) || len(in.Positionen) > 80 {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	// Positionen lesen (Sichtbarkeit und Recht prüft die Datenbank).
	var positions []positionOut
	err := s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		if it, err := isIT(r.Context(), tx, tenant); err != nil || !it {
			return errNotFound
		}
		req, err := loadRequest(r.Context(), tx, tenant, id)
		if err != nil {
			return err
		}
		positions, err = loadPositions(r.Context(), tx, req.ID, true)
		return err
	})
	if err != nil {
		writeDBError(w, "antrag annehmen", err)
		return
	}
	byID := map[string]positionOut{}
	for _, p := range positions {
		byID[p.ID] = p
	}
	type entscheidung struct {
		ID           string `json:"id"`
		Entscheidung string `json:"entscheidung"`
		Notiz        string `json:"notiz,omitempty"`
		Zustimmung   string `json:"zustimmung,omitempty"`
		GruppeGUID   string `json:"gruppe_guid,omitempty"`
		GruppeDN     string `json:"gruppe_dn,omitempty"`
	}
	var out []entscheidung
	var c *adContext
	defer func() {
		if c != nil {
			c.close()
		}
	}()
	for _, x := range in.Positionen {
		p, ok := byID[strings.ToLower(x.ID)]
		notiz, ok1 := cleanText(x.Notiz, 500, true)
		zust, ok2 := cleanText(x.Zustimmung, 300, false)
		if !ok || !ok1 || !ok2 || (x.Entscheidung != "angenommen" && x.Entscheidung != "gestrichen") {
			writeError(w, http.StatusBadRequest, "Bitte über jede Position entscheiden.")
			return
		}
		e := entscheidung{ID: p.ID, Entscheidung: x.Entscheidung, Notiz: notiz, Zustimmung: zust}
		group := p.gruppe
		if p.Herkunft == "sonderwunsch" && x.Gruppe != "" {
			g, err := ad.ParseGUID(x.Gruppe)
			if err != nil {
				writeError(w, http.StatusBadRequest, "Ungültige ID.")
				return
			}
			group = g
		}
		if x.Entscheidung == "angenommen" && len(group) == 16 {
			if c == nil {
				if c, err = s.adOpen(r.Context(), sess.UserID, tenant, true); err != nil {
					adFail(w, "antrag annehmen", err)
					return
				}
				if c.dir == nil {
					adFail(w, "antrag annehmen", errNoDirectory)
					return
				}
				if !c.canWrite() {
					writeError(w, http.StatusForbidden, "Keine Berechtigung.")
					return
				}
			}
			dn, err := grantableGroup(c, group)
			if err != nil {
				adFail(w, "antrag annehmen", err)
				return
			}
			if p.Herkunft == "sonderwunsch" {
				e.GruppeGUID, e.GruppeDN = hex.EncodeToString(group), dn
			}
		}
		out = append(out, e)
	}
	raw, _ := json.Marshal(out)
	if out == nil {
		raw = []byte("[]")
	}
	err = s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), `SELECT openexclusa.ad_antrag_annehmen($1, $2, $3)`, id, raw, antwort)
		return err
	})
	if err != nil {
		writeDBError(w, "antrag annehmen", err)
		return
	}
	s.notifyRequestEvent(context.WithoutCancel(r.Context()), id, "antrag.angenommen")
	writeJSON(w, http.StatusOK, map[string]string{"zustand": "ok"})
}

// finishRequestAfterCreate: Nach dem Anlegen eines Kontos aus einem
// angenommenen Antrag den Antrag abschließen, Protokoll ergänzen, Bescheid
// schicken (auch beim Vier-Augen-Lauf, im Namen der ausführenden Person).
func (s *Server) finishRequestAfterCreate(ctx context.Context, userID, tenant, antrag, konto string, toPerson bool) {
	var requester string
	var nummer int64
	var daten map[string]any
	err := s.withUser(ctx, userID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT openexclusa.ad_antrag_erledigen($1, $2, $3)`, antrag, tenant, strings.ToLower(konto)); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT coalesce(eingereicht_von, erstellt_von)::text, nummer, daten FROM openexclusa.ad_antraege WHERE id = $1`, antrag).
			Scan(&requester, &nummer, &daten)
	})
	if err != nil {
		slog.Warn("antrag abschliessen", "antrag", antrag, "fehler", err)
		return
	}
	s.notifyRequestDecided(ctx, tenant, requester, "erledigt", nummer, "eintritt", daten, "Konto angelegt")
	s.notifyAccessFromDirectory(ctx, userID, tenant, requester, strings.ToLower(konto), toPerson, str(daten["vorname"]), str(daten["nachname"]))
	if _, err := s.svc.Exec(ctx, `SELECT openexclusa.ad_protokoll_antrag($1, $2, $3, $4, $5, $6)`, tenant, strings.ToLower(konto), nummer,
		requester, userID, "Konto angelegt"); err != nil {
		slog.Warn("protokoll antrag", "fehler", err)
	}
	if _, err := s.svc.Exec(ctx, `SELECT openexclusa.ad_protokoll_mitteilung($1, $2, $3)`, tenant, strings.ToLower(konto), antrag); err != nil {
		slog.Warn("protokoll mitteilung", "fehler", err)
	}
}

// requireAcceptedRequest: Für „Konto anlegen“ aus einem Antrag: Antrag gehört
// zum Mandanten, ist ein Eintritt und angenommen.
func (s *Server) requireAcceptedRequest(ctx context.Context, userID, tenant, antrag string) error {
	return s.withUser(ctx, userID, func(tx pgx.Tx) error {
		var art, status string
		err := tx.QueryRow(ctx, `SELECT art, status FROM openexclusa.ad_antraege WHERE id = $1 AND tenant_id = $2`, antrag, tenant).Scan(&art, &status)
		if err != nil {
			return errNotFound
		}
		if art != "eintritt" || status != "angenommen" {
			return badRequest("Ein Konto aus einem Antrag gibt es erst, wenn der Antrag angenommen ist.")
		}
		return nil
	})
}
