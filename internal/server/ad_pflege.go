// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/csv"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/ad"
	"github.com/garrulus-it/openexclusa/internal/protokoll"
)

// Pflege eines Kontos: Angaben, Ablaufdatum, Gruppen, Austritt, Verlauf,
// Export. Gleiche Regeln wie in ad.go: Rolle Verwalter oder Admin, OU mit
// Freigabe „schreiben“, kein geschütztes Konto, Dienstkonto nicht
// privilegiert; jede Änderung ins Audit-Log.

// adWriteContext öffnet die Verbindung und prüft alles, was eine Änderung braucht.
func (s *Server) adWriteContext(w http.ResponseWriter, r *http.Request, where string) (*adContext, ad.Account, bool) {
	sess := sessionFrom(r.Context())
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, where, err)
		return nil, ad.Account{}, false
	}
	fail := func(err error) (*adContext, ad.Account, bool) {
		c.close()
		adFail(w, where, err)
		return nil, ad.Account{}, false
	}
	if c.dir == nil {
		return fail(errNoDirectory)
	}
	if !c.mayAct() {
		return fail(&apiError{http.StatusForbidden, "Keine Berechtigung."})
	}
	if err := s.adServiceGuard(c); err != nil {
		return fail(err)
	}
	a, err := c.account(r.PathValue("id"), true)
	if err != nil {
		return fail(err)
	}
	if a.Protected {
		return fail(ad.ErrProtected)
	}
	return c, a, true
}

func berlin() *time.Location {
	if l, err := time.LoadLocation("Europe/Berlin"); err == nil {
		return l
	}
	return time.Local
}

func (s *Server) handleADUpdate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Felder map[string]string `json:"felder"`
		Grund  string            `json:"grund"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if len(in.Felder) == 0 || len(in.Felder) > len(ad.Editable) || len(in.Grund) > 300 {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	c, a, ok := s.adWriteContext(w, r, "ad bearbeiten")
	if !ok {
		return
	}
	defer c.close()
	if s.gateWrite(w, r, c, "angaben", a, in) {
		return
	}
	guid, _ := ad.ParseGUID(a.GUID)
	after, changes, err := c.dir.Update(guid, in.Felder)
	if err != nil {
		adFail(w, "ad bearbeiten", err)
		return
	}
	if len(changes) > 0 {
		d := map[string]any{"konto": a.DN, "anmeldename": a.Login, "id": a.GUID, "felder": changes}
		if in.Grund != "" {
			d["grund"] = in.Grund
		}
		s.adProtocol(r.Context(), sessionFrom(r.Context()).UserID, c.Tenant, "ad.konto.geaendert", d)
	}
	writeJSON(w, http.StatusOK, map[string]any{"konto": after})
}

// parseDay liest „JJJJ-MM-TT“; leer = nil.
func parseDay(s string) (*time.Time, error) {
	if s == "" {
		return nil, nil
	}
	t, err := time.ParseInLocation("2006-01-02", s, berlin())
	if err != nil || t.Year() < 2000 || t.Year() > 2200 {
		return nil, badRequest("Datum bitte als JJJJ-MM-TT.")
	}
	return &t, nil
}

func (s *Server) handleADExpiry(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Datum string `json:"datum"`
		Grund string `json:"grund"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	day, err := parseDay(in.Datum)
	if err != nil || len(in.Grund) > 300 {
		adFail(w, "ad ablauf", err)
		return
	}
	c, a, ok := s.adWriteContext(w, r, "ad ablauf")
	if !ok {
		return
	}
	defer c.close()
	if s.gateWrite(w, r, c, "ablauf", a, in) {
		return
	}
	guid, _ := ad.ParseGUID(a.GUID)
	after, err := c.dir.SetExpiry(guid, day, berlin())
	if err != nil {
		adFail(w, "ad ablauf", err)
		return
	}
	d := map[string]any{"konto": a.DN, "anmeldename": a.Login, "id": a.GUID, "bis": in.Datum}
	if in.Datum == "" {
		d["bis"] = "nie"
	}
	if in.Grund != "" {
		d["grund"] = in.Grund
	}
	s.adProtocol(r.Context(), sessionFrom(r.Context()).UserID, c.Tenant, "ad.konto.ablauf_gesetzt", d)
	writeJSON(w, http.StatusOK, map[string]any{"konto": after})
}

func (s *Server) handleADMembership(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Gruppe string `json:"gruppe_id"`
		Aktion string `json:"aktion"` // hinzu oder weg
		Grund  string `json:"grund"`
		// Bis: letzter Tag der Mitgliedschaft (nur bei „hinzu“); am Tag
		// danach nimmt der Hintergrundlauf die Gruppe wieder weg.
		Bis string `json:"bis,omitempty"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	group, err := ad.ParseGUID(in.Gruppe)
	if err != nil || (in.Aktion != "hinzu" && in.Aktion != "weg") || len(in.Grund) > 300 {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	var until time.Time
	if in.Bis != "" {
		day, err := time.ParseInLocation(dayFormat, in.Bis, berlin())
		today := todayBerlin()
		switch {
		case in.Aktion != "hinzu" || err != nil:
			writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
			return
		case day.Before(today) || day.After(today.AddDate(3, 0, 0)):
			writeError(w, http.StatusBadRequest, "Der letzte Tag einer befristeten Mitgliedschaft liegt zwischen heute und in drei Jahren.")
			return
		}
		until = day
	}
	c, a, ok := s.adWriteContext(w, r, "ad gruppe")
	if !ok {
		return
	}
	defer c.close()
	// Befristen plant einen Vorgang; das dürfen wie beim Austritt nur
	// Verwalter und Admins, keine eigenen Rollen.
	if in.Bis != "" && !c.canWrite() {
		writeError(w, http.StatusForbidden, "Befristen dürfen nur Verwalter und Admins.")
		return
	}
	ge, err := c.dir.ByGUID(group, []string{"objectClass"})
	if err != nil {
		adFail(w, "ad gruppe", err)
		return
	}
	if !c.inScope(ge.DN, true) {
		writeError(w, http.StatusBadRequest, "Eine Gruppe liegt außerhalb der zum Ändern freigegebenen OUs.")
		return
	}
	guid, _ := ad.ParseGUID(a.GUID)
	// Was der Schutz ablehnt, geht gar nicht erst in die Vier-Augen-Freigabe;
	// Membership fragt ihn vor dem Schreiben noch einmal.
	act := ad.Revoke
	if in.Aktion == "hinzu" {
		act = ad.Grant
	}
	if _, _, err := c.dir.Permit(act, guid, group); err != nil {
		adFail(w, "ad gruppe", err)
		return
	}
	// Gruppe mit Besitzer: Aufnahmen nur mit Zustimmung eines Besitzers (die
	// zugleich die zweite Person ist; Vier-Augen entfällt dann).
	if !c.may("gruppe") {
		writeError(w, http.StatusForbidden, "Keine Berechtigung.")
		return
	}
	if in.Aktion == "hinzu" && s.requestOwnerApproval(w, r, c, a, group, ge.DN, in.Bis, in.Grund) {
		return
	}
	if s.gateWrite(w, r, c, "gruppe", a, in) {
		return
	}
	userID := sessionFrom(r.Context()).UserID
	// Erst planen, dann schreiben: Ist für diese Gruppe schon ein Ende
	// geplant, ändert sich im Verzeichnis nichts.
	var planned string
	if in.Bis != "" {
		data := map[string]any{"gruppe": strings.ToLower(ad.GUIDString(group)), "gruppe_dn": ge.DN, "bis": in.Bis}
		if in.Grund != "" {
			data["grund"] = in.Grund
		}
		planned, err = s.planOperation(r.Context(), userID, c, a, "gruppe_weg", until.AddDate(0, 0, 1), data)
		var ae *apiError
		if errors.As(err, &ae) && ae.status == http.StatusConflict {
			writeError(w, http.StatusConflict, "Für diese Gruppe ist schon ein Ende geplant. Bitte zuerst die geplante Befristung abbrechen.")
			return
		}
		if err != nil {
			writeDBError(w, "ad gruppe", err)
			return
		}
	}
	after, g, err := c.dir.Membership(guid, group, in.Aktion == "hinzu")
	if err != nil {
		if planned != "" {
			s.cancelOperation(r.Context(), userID, planned)
		}
		adFail(w, "ad gruppe", err)
		return
	}
	// Von Hand entfernt: eine geplante Befristung dieser Gruppe hat sich erledigt.
	if in.Aktion == "weg" {
		s.cancelGroupEnd(r.Context(), userID, c.Tenant, guid, group)
	}
	action := "ad.konto.gruppe_hinzu"
	if in.Aktion == "weg" {
		action = "ad.konto.gruppe_weg"
	}
	d := map[string]any{"konto": a.DN, "anmeldename": a.Login, "id": a.GUID, "gruppe": g.DN}
	if in.Grund != "" {
		d["grund"] = in.Grund
	}
	if in.Bis != "" {
		d["bis"], d["vorgang"] = in.Bis, planned
	}
	s.adProtocol(r.Context(), userID, c.Tenant, action, d)
	writeJSON(w, http.StatusOK, map[string]any{"konto": after, "vorgang": planned})
}

// handleADExit: Austritt in einem Schritt. Ablaufdatum setzen (Ende des
// letzten Arbeitstags), Beschreibung ergänzen, auf Wunsch aus den Gruppen der
// freigegebenen OUs nehmen; liegt der Tag nicht in der Zukunft, wird das Konto
// sofort deaktiviert. Gelöscht wird nichts.
func (s *Server) handleADExit(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Datum            string `json:"datum"`
		GruppenEntfernen bool   `json:"gruppen_entfernen"`
		Grund            string `json:"grund"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Datum == "" {
		in.Datum = time.Now().In(berlin()).Format("2006-01-02")
	}
	day, err := parseDay(in.Datum)
	if err != nil || len(in.Grund) > 300 {
		adFail(w, "ad austritt", err)
		return
	}
	c, a, ok := s.adWriteContext(w, r, "ad austritt")
	if !ok {
		return
	}
	defer c.close()
	if s.gateWrite(w, r, c, "austritt", a, in) {
		return
	}
	userID := sessionFrom(r.Context()).UserID
	// Stichtag in der Zukunft: erst den Vorgang planen (scheitert, wenn schon
	// einer geplant ist, ohne dass sich im Verzeichnis etwas geändert hat),
	// dann Ablaufdatum und Vermerk sofort; Gruppen und Deaktivieren erledigt
	// der Hintergrundlauf am Tag.
	planned := ""
	if day.After(todayBerlin()) {
		planned, err = s.planOperation(r.Context(), userID, c, a, "austritt", *day, map[string]any{"gruppen_entfernen": in.GruppenEntfernen,
			"grund": in.Grund})
		if err != nil {
			writeDBError(w, "ad austritt", err)
			return
		}
	}
	res, err := performExit(c, a, day, in.GruppenEntfernen, true)
	if err != nil {
		if planned != "" {
			if e := s.withUser(context.WithoutCancel(r.Context()), userID, func(tx pgx.Tx) error {
				_, err := tx.Exec(r.Context(), `SELECT openexclusa.ad_vorgang_abbrechen($1)`, planned)
				return err
			}); e != nil {
				slog.Warn("ad austritt", "vorgang", planned, "fehler", e)
			}
		}
		s.adProtocol(r.Context(), userID, c.Tenant, "ad.konto.austritt", map[string]any{"konto": a.DN, "anmeldename": a.Login, "id": a.GUID,
			"datum": in.Datum, "schritte": res.Steps, "fehler": []string{err.Error()}})
		adFail(w, "ad austritt", err)
		return
	}
	after, err := c.dir.Account(mustGUID(a.GUID))
	if err != nil {
		adFail(w, "ad austritt", err)
		return
	}
	d := map[string]any{"konto": a.DN, "anmeldename": a.Login, "id": a.GUID, "datum": in.Datum, "schritte": res.Steps,
		"gruppen_entfernt": res.Removed}
	if planned != "" {
		d["vorgang"] = planned
	}
	if len(res.Failed) > 0 {
		d["fehler"] = res.Failed
	}
	if in.Grund != "" {
		d["grund"] = in.Grund
	}
	s.adProtocol(r.Context(), userID, c.Tenant, "ad.konto.austritt", d)
	s.createOrders(context.WithoutCancel(r.Context()), userID, c, "austritt", a, *day)
	if planned == "" {
		s.recordProtocol(r.Context(), userID, c, "austritt", a, *day, protokoll.Inhalt{Schritte: exitSteps(res.Steps, *day),
			GruppenWeg: dnNames(res.Removed), Hinweise: res.Failed, Grund: in.Grund})
	}
	out := map[string]any{"konto": after, "gruppen_entfernt": len(res.Removed), "fehler": res.Failed}
	if planned != "" {
		out["geplant"] = planned
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleADHistory(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	if _, err := ad.ParseGUID(id); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	type entry struct {
		Zeit    time.Time      `json:"zeit"`
		Aktion  string         `json:"aktion"`
		Wer     string         `json:"wer"`
		Details map[string]any `json:"details"`
	}
	out := []entry{}
	err := s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT zeit, aktion, wer, details FROM openexclusa.ad_verlauf($1, $2)`, tenant, strings.ToLower(id))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e entry
			if err := rows.Scan(&e.Zeit, &e.Aktion, &e.Wer, &e.Details); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	if err != nil {
		writeDBError(w, "ad verlauf", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"verlauf": out})
}

// csvSafe entschärft Formeln für Tabellenprogramme.
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

func (s *Server) handleADCSV(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "ad export", err)
		return
	}
	defer c.close()
	if c.dir == nil {
		adFail(w, "ad export", errNoDirectory)
		return
	}
	q := r.URL.Query()
	list, err := c.dir.Search(c.scope(false), ad.Filter{Text: q.Get("q"), OnlyLocked: q.Get("gesperrt") == "1", OnlyDisabl: q.Get("deaktiviert") == "1", Limit: 500})
	if err != nil {
		adFail(w, "ad export", err)
		return
	}
	s.adExportProtocol(r.Context(), sess.UserID, c, len(list))
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="konten.csv"`)
	w.Write([]byte("\xef\xbb\xbf"))
	cw := csv.NewWriter(w)
	cw.Comma = ';'
	f := func(t *time.Time) string {
		if t == nil {
			return ""
		}
		return t.In(berlin()).Format("02.01.2006 15:04")
	}
	b := func(v bool) string {
		if v {
			return "ja"
		}
		return "nein"
	}
	cw.Write([]string{"Name", "Anmeldename", "UPN", "E-Mail", "OU", "Abteilung", "Funktion", "Telefon", "deaktiviert", "gesperrt",
		"Kennwort ändern", "letzte Anmeldung", "läuft ab", "angelegt"})
	for _, a := range list {
		cw.Write([]string{csvSafe(a.Name), csvSafe(a.Login), csvSafe(a.UPN), csvSafe(a.Mail), csvSafe(a.OU), csvSafe(a.Department),
			csvSafe(a.Title), csvSafe(a.Phone), b(a.Disabled), b(a.Locked), b(a.MustChange), f(a.LastLogon), f(a.Expires), f(a.Created)})
	}
	cw.Flush()
}

func (s *Server) adExportProtocol(ctx context.Context, userID string, c *adContext, n int) {
	if err := s.withUser(ctx, userID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_protokoll_lesen($1, $2)`, c.Tenant, n)
		return err
	}); err != nil && !errors.Is(err, context.Canceled) {
		slog.Error("audit", "aktion", "ad.konten.export", "fehler", err)
	}
}
