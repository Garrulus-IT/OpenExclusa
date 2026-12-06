// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/ad"
)

// Eintrittsmeldung von HR (Migration 0016): erfassen, prüfen,
// zuordnen, berichtigen, stornieren. HR (Rolle „personal“) sieht
// Mitteilungen und den Stand des Vorgangs, nie Antrag, Positionen oder das AD.
// Die Übergänge prüft die Datenbank; der Server prüft Eingaben und dasselbe
// noch einmal über die Rolle.

func (s *Server) mitteilungRoutes(mux *http.ServeMux, protected func(http.HandlerFunc) http.Handler) {
	mux.Handle("GET /api/v1/mitteilungen/{mandant}", protected(s.handleNoticeList))
	mux.Handle("POST /api/v1/mitteilungen/{mandant}", protected(s.handleNoticeCreate))
	mux.Handle("GET /api/v1/mitteilungen/{mandant}/einheiten", protected(s.handleNoticeUnits))
	mux.Handle("GET /api/v1/mitteilungen/{mandant}/einstellungen", protected(s.handleNoticeSettingsGet))
	mux.Handle("PUT /api/v1/mitteilungen/{mandant}/einstellungen", protected(s.handleNoticeSettingsPut))
	mux.Handle("GET /api/v1/mitteilungen/{mandant}/{id}", protected(s.handleNoticeGet))
	mux.Handle("PUT /api/v1/mitteilungen/{mandant}/{id}", protected(s.handleNoticeCorrect))
	mux.Handle("POST /api/v1/mitteilungen/{mandant}/{id}/zuordnen", protected(s.handleNoticeAssign))
	mux.Handle("POST /api/v1/mitteilungen/{mandant}/{id}/verwerfen", protected(s.handleNoticeDiscard))
	mux.Handle("POST /api/v1/mitteilungen/{mandant}/{id}/stornieren", protected(s.handleNoticeCancel))
}

var (
	personalnummerPattern = regexp.MustCompile(`^[A-Za-z0-9./-]{0,32}$`)
	noticeFields          = map[string]int{"vorname": 64, "nachname": 64, "beginn": 0, "befristet_bis": 0, "personalnummer": 32,
		"titel": 128, "einheit_text": 200, "hinweis": 500}
)

// containsAddress: Text enthält eine Adresse (Link oder Mail). Solche Werte
// dürfen nie in eine Mail von OpenExclusa gelangen.
func containsAddress(s string) bool {
	l := strings.ToLower(s)
	return strings.Contains(l, "://") || strings.Contains(l, "www.") || strings.Contains(l, "@")
}

func validPersonName(s string) bool {
	if s == "" || containsAddress(s) {
		return false
	}
	for _, r := range s {
		if !(unicode.IsLetter(r) || r == ' ' || r == '-' || r == '\'' || r == '.' || r == '’') {
			return false
		}
	}
	return true
}

func validTitle(s string) bool {
	if containsAddress(s) {
		return false
	}
	for _, r := range s {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(" -'.’()/&,", r)) {
			return false
		}
	}
	return true
}

// validateNotice prüft die Angaben einer Mitteilung und gibt sie bereinigt
// zurück. now: heute (für die Datumsgrenzen).
func validateNotice(in map[string]any, now time.Time) (map[string]any, error) {
	out := map[string]any{}
	for k, v := range in {
		max, ok := noticeFields[k]
		if !ok {
			return nil, badRequest("Unbekanntes Feld in der Mitteilung.")
		}
		str, ok := v.(string)
		if !ok {
			return nil, badRequest("Ungültige Eingabe.")
		}
		str = strings.TrimSpace(str)
		if max == 0 {
			if str != "" {
				if !dayPattern.MatchString(str) {
					return nil, badRequest("Datum bitte als JJJJ-MM-TT.")
				}
				if _, err := time.Parse("2006-01-02", str); err != nil {
					return nil, badRequest("Datum bitte als JJJJ-MM-TT.")
				}
			}
		} else if len([]rune(str)) > max || strings.ContainsRune(str, 0) ||
			(k != "hinweis" && strings.ContainsFunc(str, func(r rune) bool { return r < 0x20 || r == 0x7f })) {
			return nil, badRequest("Ungültige Eingabe.")
		}
		if str != "" {
			out[k] = str
		}
	}
	for _, k := range []string{"vorname", "nachname", "beginn"} {
		if out[k] == nil {
			return nil, badRequest("Bitte Vorname, Nachname und ersten Arbeitstag angeben.")
		}
	}
	if !validPersonName(str(out["vorname"])) || !validPersonName(str(out["nachname"])) {
		return nil, badRequest("Namen bitte nur mit Buchstaben, Leerzeichen, Bindestrich, Apostroph und Punkt.")
	}
	if t := str(out["titel"]); t != "" && !validTitle(t) {
		return nil, badRequest("Die Stellenbezeichnung enthält unzulässige Zeichen.")
	}
	if !personalnummerPattern.MatchString(str(out["personalnummer"])) {
		return nil, badRequest("Die Personalnummer enthält unzulässige Zeichen.")
	}
	if containsAddress(str(out["einheit_text"])) {
		return nil, badRequest("Ungültige Eingabe.")
	}
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	beginn, _ := time.Parse("2006-01-02", str(out["beginn"]))
	if beginn.Before(day.AddDate(0, 0, -60)) || beginn.After(day.AddDate(2, 0, 0)) {
		return nil, badRequest("Der erste Arbeitstag liegt mehr als 60 Tage zurück oder mehr als zwei Jahre voraus.")
	}
	if b := str(out["befristet_bis"]); b != "" {
		bis, _ := time.Parse("2006-01-02", b)
		if !bis.After(beginn) {
			return nil, badRequest("Die Befristung muss nach dem ersten Arbeitstag enden.")
		}
	}
	return out, nil
}

type noticeRow struct {
	ID          string         `json:"id"`
	Nummer      int64          `json:"nummer"`
	Quelle      string         `json:"quelle"`
	Vermerk     string         `json:"quelle_vermerk,omitempty"`
	Status      string         `json:"status"`
	Daten       map[string]any `json:"daten"`
	Einheit     string         `json:"einheit_id,omitempty"`
	EinheitDN   string         `json:"einheit_dn"`
	Klaerung    string         `json:"klaerung,omitempty"`
	KlaerText   string         `json:"klaerung_text,omitempty"`
	Dublette    string         `json:"dublette_von,omitempty"`
	Erstellt    time.Time      `json:"erstellt_am"`
	Von         string         `json:"von"`
	Antrag      string         `json:"antrag_id,omitempty"`
	AntragNr    int64          `json:"antrag_nummer,omitempty"`
	Vorgang     string         `json:"vorgang,omitempty"`
	Zustaendig  string         `json:"zustaendig,omitempty"`
	Eingereicht *time.Time     `json:"eingereicht_am,omitempty"`
	Anonym      bool           `json:"anonymisiert,omitempty"`
}

const noticeCols = `m.id::text, m.nummer, m.quelle, m.quelle_vermerk, m.status, m.daten, m.ou_guid, m.ou_dn, m.klaerung, m.klaerung_text,
	coalesce(m.dublette_von::text, ''), m.erstellt_am, ''::text, m.anonymisiert_am IS NOT NULL,
	coalesce(v.status, ''), coalesce(v.nummer, 0), coalesce(v.zustaendig, ''), v.eingereicht_am`

func scanNotice(row pgx.Row) (noticeRow, error) {
	var n noticeRow
	var g []byte
	err := row.Scan(&n.ID, &n.Nummer, &n.Quelle, &n.Vermerk, &n.Status, &n.Daten, &g, &n.EinheitDN, &n.Klaerung, &n.KlaerText,
		&n.Dublette, &n.Erstellt, &n.Von, &n.Anonym, &n.Vorgang, &n.AntragNr, &n.Zustaendig, &n.Eingereicht)
	n.Einheit = ad.GUIDString(g)
	return n, err
}

// noticeRole: Rolle für Mitteilungen ("it", "personal") oder Fehler 404.
func noticeRole(ctx context.Context, tx pgx.Tx, tenant string) (string, error) {
	var r *string
	if err := tx.QueryRow(ctx, `SELECT openexclusa.ad_mitteilung_rolle($1)`, tenant).Scan(&r); err != nil {
		return "", err
	}
	if r == nil {
		return "", errNotFound
	}
	return *r, nil
}

func (s *Server) noticeQuery(ctx context.Context, tx pgx.Tx, tenant, where string, args ...any) ([]noticeRow, error) {
	role, err := noticeRole(ctx, tx, tenant)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT `+noticeCols+` FROM openexclusa.ad_mitteilungen m
		LEFT JOIN openexclusa.ad_mitteilung_vorgaenge($1) v ON v.mitteilung_id = m.id
		WHERE m.tenant_id = $1 `+where+` ORDER BY (m.status = 'zu_klaeren') DESC, m.erstellt_am DESC LIMIT 300`, append([]any{tenant}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []noticeRow{}
	for rows.Next() {
		n, err := scanNotice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Namen der Erfassenden und Antrags-IDs nur für die IT.
	if role == "it" && len(out) > 0 {
		ids := make([]string, len(out))
		for i, n := range out {
			ids[i] = n.ID
		}
		extra, err := tx.Query(ctx, `SELECT id::text, von, coalesce(antrag_id::text, '') FROM openexclusa.ad_mitteilung_namen($1)
			WHERE id = ANY ($2::uuid[])`, tenant, ids)
		if err != nil {
			return nil, err
		}
		defer extra.Close()
		byID := map[string][2]string{}
		for extra.Next() {
			var id, von, antrag string
			if err := extra.Scan(&id, &von, &antrag); err != nil {
				return nil, err
			}
			byID[id] = [2]string{von, antrag}
		}
		for i := range out {
			out[i].Von, out[i].Antrag = byID[out[i].ID][0], byID[out[i].ID][1]
		}
		return out, extra.Err()
	}
	for i := range out {
		delete(out[i].Daten, "hinweis")
		out[i].Vermerk, out[i].KlaerText, out[i].Dublette = "", "", ""
	}
	return out, nil
}

func (s *Server) handleNoticeList(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	status := r.URL.Query().Get("status")
	if !uuidPattern.MatchString(tenant) || (status != "" && status != "zu_klaeren" && status != "zugeordnet" && status != "verworfen" && status != "storniert") {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	s.handle(w, r, "mitteilungen", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		out, err := s.noticeQuery(ctx, tx, tenant, `AND ($2 = '' OR m.status = $2)`, status)
		return http.StatusOK, map[string]any{"mitteilungen": out}, err
	})
}

func (s *Server) handleNoticeGet(w http.ResponseWriter, r *http.Request) {
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "mitteilung", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		out, err := s.noticeQuery(ctx, tx, tenant, `AND m.id = $2`, id)
		if err == nil && len(out) != 1 {
			err = errNotFound
		}
		if err != nil {
			return 0, nil, err
		}
		res := map[string]any{"mitteilung": out[0]}
		// Für die IT bei einer möglichen Dublette beide Einträge nebeneinander.
		if out[0].Dublette != "" {
			if d, err := s.noticeQuery(ctx, tx, tenant, `AND m.id = $2`, out[0].Dublette); err == nil && len(d) == 1 {
				res["dublette"] = d[0]
			}
		}
		return http.StatusOK, res, nil
	})
}

type noticeUnit struct {
	ID  string `json:"einheit_id"`
	DN  string `json:"dn"`
	dir string
}

func (s *Server) noticeUnits(ctx context.Context, tx pgx.Tx, tenant string) ([]noticeUnit, error) {
	rows, err := tx.Query(ctx, `SELECT directory_id::text, ou_guid, dn FROM openexclusa.ad_mitteilung_einheiten($1) ORDER BY dn`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []noticeUnit{}
	for rows.Next() {
		var u noticeUnit
		var g []byte
		if err := rows.Scan(&u.dir, &g, &u.DN); err != nil {
			return nil, err
		}
		u.ID = ad.GUIDString(g)
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Server) handleNoticeUnits(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "einheiten", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if _, err := noticeRole(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		out, err := s.noticeUnits(ctx, tx, tenant)
		return http.StatusOK, map[string]any{"einheiten": out}, err
	})
}

// findUnit: Einheit aus der Liste der bekannten Einheiten (nie aus dem AD).
func (s *Server) findUnit(ctx context.Context, tx pgx.Tx, tenant, id string) (*noticeUnit, error) {
	if id == "" {
		return nil, nil
	}
	if _, err := ad.ParseGUID(id); err != nil {
		return nil, badRequest("Ungültige ID.")
	}
	units, err := s.noticeUnits(ctx, tx, tenant)
	if err != nil {
		return nil, err
	}
	for _, u := range units {
		if strings.EqualFold(u.ID, id) {
			return &u, nil
		}
	}
	return nil, badRequest("Diese Einheit ist nicht bekannt.")
}

type noticeResult struct {
	ID     string  `json:"id"`
	Nummer int64   `json:"nummer"`
	Status string  `json:"status"`
	Antrag *string `json:"antrag_id,omitempty"`
}

func (s *Server) handleNoticeCreate(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	tenant := r.PathValue("mandant")
	var in struct {
		Daten   map[string]any `json:"daten"`
		Einheit string         `json:"einheit_id"`
		Vermerk string         `json:"quelle_vermerk"`
	}
	if !s.writes.allow(sess.UserID+"|mitteilung", 30, 300, s.now()) {
		writeError(w, http.StatusTooManyRequests, "Zu viele Anfragen in kurzer Zeit. Bitte kurz warten.")
		return
	}
	if !readJSONMax(w, r, &in, 16<<10) {
		return
	}
	in.Vermerk = strings.TrimSpace(in.Vermerk)
	if !uuidPattern.MatchString(tenant) || len([]rune(in.Vermerk)) > 200 || strings.ContainsFunc(in.Vermerk, unicode.IsControl) {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	daten, err := validateNotice(in.Daten, s.now())
	if err != nil {
		writeDBError(w, "mitteilung", err)
		return
	}
	raw, _ := json.Marshal(daten)
	var res noticeResult
	err = s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		if _, err := noticeRole(r.Context(), tx, tenant); err != nil {
			return err
		}
		u, err := s.findUnit(r.Context(), tx, tenant, in.Einheit)
		if err != nil {
			return err
		}
		var dir, dn any
		var guid []byte
		if u != nil {
			dir, dn = u.dir, u.DN
			guid, _ = ad.ParseGUID(u.ID)
		}
		return tx.QueryRow(r.Context(), `SELECT id::text, nummer, status, antrag_id::text FROM openexclusa.ad_mitteilung_anlegen($1, 'maske', $2, $3, $4, $5, $6)`,
			tenant, in.Vermerk, raw, dir, guid, dn).Scan(&res.ID, &res.Nummer, &res.Status, &res.Antrag)
	})
	if err != nil {
		writeDBError(w, "mitteilung", err)
		return
	}
	s.afterNotice(context.WithoutCancel(r.Context()), tenant, res.ID, res.Antrag)
	writeJSON(w, http.StatusCreated, res)
}

func (s *Server) handleNoticeCorrect(w http.ResponseWriter, r *http.Request) {
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	var in struct {
		Daten map[string]any `json:"daten"`
		Grund string         `json:"grund"`
	}
	if !readJSONMax(w, r, &in, 16<<10) {
		return
	}
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) || len([]rune(in.Grund)) > 1000 {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	daten, err := validateNotice(in.Daten, s.now())
	if err != nil {
		writeDBError(w, "mitteilung", err)
		return
	}
	raw, _ := json.Marshal(daten)
	s.handle(w, r, "mitteilung", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		var t string
		if err := tx.QueryRow(ctx, `SELECT tenant_id::text FROM openexclusa.ad_mitteilungen WHERE id = $1`, id).Scan(&t); err != nil || t != tenant {
			return 0, nil, errNotFound
		}
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_mitteilung_berichtigen($1, $2, $3)`, id, raw, strings.TrimSpace(in.Grund))
		return http.StatusOK, map[string]string{"zustand": "ok"}, err
	})
}

func (s *Server) handleNoticeAssign(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	var in struct {
		Einheit string `json:"einheit_id"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	var status string
	var antrag *string
	err := s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		var t string
		if err := tx.QueryRow(r.Context(), `SELECT tenant_id::text FROM openexclusa.ad_mitteilungen WHERE id = $1`, id).Scan(&t); err != nil || t != tenant {
			return errNotFound
		}
		if role, err := noticeRole(r.Context(), tx, tenant); err != nil || role != "it" {
			return errNotFound
		}
		u, err := s.findUnit(r.Context(), tx, tenant, in.Einheit)
		if err != nil {
			return err
		}
		var dir, dn any
		var guid []byte
		if u != nil {
			dir, dn = u.dir, u.DN
			guid, _ = ad.ParseGUID(u.ID)
		}
		return tx.QueryRow(r.Context(), `SELECT status, antrag_id::text FROM openexclusa.ad_mitteilung_zuordnen($1, $2, $3, $4)`, id, dir, guid, dn).
			Scan(&status, &antrag)
	})
	if err != nil {
		writeDBError(w, "mitteilung", err)
		return
	}
	s.afterNotice(context.WithoutCancel(r.Context()), tenant, id, antrag)
	writeJSON(w, http.StatusOK, map[string]any{"status": status, "antrag_id": antrag})
}

func (s *Server) noticeReason(w http.ResponseWriter, r *http.Request, fn string) (string, bool) {
	sess := sessionFrom(r.Context())
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	var in struct {
		Grund string `json:"grund"`
	}
	if !readJSON(w, r, &in) {
		return "", false
	}
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) || len([]rune(in.Grund)) > 1000 {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return "", false
	}
	var antrag *string
	err := s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		var t string
		if err := tx.QueryRow(r.Context(), `SELECT tenant_id::text FROM openexclusa.ad_mitteilungen WHERE id = $1`, id).Scan(&t); err != nil || t != tenant {
			return errNotFound
		}
		if fn == "verwerfen" {
			_, err := tx.Exec(r.Context(), `SELECT openexclusa.ad_mitteilung_verwerfen($1, $2)`, id, strings.TrimSpace(in.Grund))
			return err
		}
		return tx.QueryRow(r.Context(), `SELECT openexclusa.ad_mitteilung_stornieren($1, $2)::text`, id, strings.TrimSpace(in.Grund)).Scan(&antrag)
	})
	if err != nil {
		writeDBError(w, "mitteilung", err)
		return "", false
	}
	writeJSON(w, http.StatusOK, map[string]string{"zustand": "ok"})
	if antrag != nil {
		return *antrag, true
	}
	return "", true
}

func (s *Server) handleNoticeDiscard(w http.ResponseWriter, r *http.Request) {
	s.noticeReason(w, r, "verwerfen")
}

func (s *Server) handleNoticeCancel(w http.ResponseWriter, r *http.Request) {
	if antrag, ok := s.noticeReason(w, r, "stornieren"); ok && antrag != "" {
		s.afterCancel(context.WithoutCancel(r.Context()), r.PathValue("mandant"), antrag)
	}
}

type noticeSettings struct {
	PruefungDurchIT        bool `json:"pruefung_durch_it"`
	EintrittOhneMitteilung bool `json:"eintritt_ohne_mitteilung"`
	FristTage              int  `json:"frist_tage"`
	VorlaufTage            int  `json:"vorlauf_tage"`
	ErinnerungTage         int  `json:"erinnerung_tage"`
	Eskalation             bool `json:"eskalation"`
	FristMitteilungTage    int  `json:"frist_mitteilung_tage"`
	FristVerworfenTage     int  `json:"frist_verworfen_tage"`
	FristAntragMonate      int  `json:"frist_antrag_monate"`
}

func (s *Server) handleNoticeSettingsGet(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "einstellungen", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if role, err := noticeRole(ctx, tx, tenant); err != nil || role != "it" {
			return 0, nil, errNotFound
		}
		var e noticeSettings
		var own bool
		err := tx.QueryRow(ctx, `SELECT pruefung_durch_it, eintritt_ohne_mitteilung, frist_tage, vorlauf_tage, erinnerung_tage, eskalation,
			frist_mitteilung_tage, frist_verworfen_tage, frist_antrag_monate, tenant_id = $1 AND EXISTS (SELECT 1 FROM openexclusa.ad_mitteilung_einstellungen x WHERE x.tenant_id = $1)
			FROM openexclusa.ad_mitteilung_einstellung($1)`, tenant).Scan(&e.PruefungDurchIT, &e.EintrittOhneMitteilung, &e.FristTage, &e.VorlaufTage,
			&e.ErinnerungTage, &e.Eskalation, &e.FristMitteilungTage, &e.FristVerworfenTage, &e.FristAntragMonate, &own)
		return http.StatusOK, map[string]any{"einstellungen": e, "eigene": own}, err
	})
}

func (s *Server) handleNoticeSettingsPut(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	var in noticeSettings
	if !readJSON(w, r, &in) {
		return
	}
	if !uuidPattern.MatchString(tenant) || in.FristTage < 1 || in.FristTage > 30 || in.VorlaufTage < 0 || in.VorlaufTage > 60 ||
		in.ErinnerungTage < 1 || in.ErinnerungTage > 14 || in.FristMitteilungTage < 7 || in.FristMitteilungTage > 730 ||
		in.FristVerworfenTage < 1 || in.FristVerworfenTage > 365 || in.FristAntragMonate < 1 || in.FristAntragMonate > 120 {
		writeError(w, http.StatusBadRequest, "Ein Wert liegt außerhalb der Grenzen.")
		return
	}
	s.handle(w, r, "einstellungen", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireAdmin(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		_, err := tx.Exec(ctx, `INSERT INTO openexclusa.ad_mitteilung_einstellungen (tenant_id, pruefung_durch_it, eintritt_ohne_mitteilung,
			frist_tage, vorlauf_tage, erinnerung_tage, eskalation, frist_mitteilung_tage, frist_verworfen_tage, frist_antrag_monate)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			ON CONFLICT (tenant_id) DO UPDATE SET pruefung_durch_it = EXCLUDED.pruefung_durch_it,
				eintritt_ohne_mitteilung = EXCLUDED.eintritt_ohne_mitteilung, frist_tage = EXCLUDED.frist_tage,
				vorlauf_tage = EXCLUDED.vorlauf_tage, erinnerung_tage = EXCLUDED.erinnerung_tage, eskalation = EXCLUDED.eskalation,
				frist_mitteilung_tage = EXCLUDED.frist_mitteilung_tage, frist_verworfen_tage = EXCLUDED.frist_verworfen_tage,
				frist_antrag_monate = EXCLUDED.frist_antrag_monate, updated_at = now()`,
			tenant, in.PruefungDurchIT, in.EintrittOhneMitteilung, in.FristTage, in.VorlaufTage, in.ErinnerungTage, in.Eskalation,
			in.FristMitteilungTage, in.FristVerworfenTage, in.FristAntragMonate)
		return http.StatusOK, map[string]string{"zustand": "ok"}, err
	})
}

// afterNotice und afterCancel: Benachrichtigungen nach Erfassen, Zuordnen und
// Storno (Mails in mitteilung_mail.go).
func (s *Server) afterNotice(ctx context.Context, tenant, notice string, antrag *string) {
	if antrag != nil && *antrag != "" {
		s.notifyLeaders(ctx, tenant, *antrag, "mitteilung.leitung")
		return
	}
	s.notifyClarify(ctx, tenant, notice)
}

func (s *Server) afterCancel(ctx context.Context, tenant, antrag string) {
	s.notifyLeaders(ctx, tenant, antrag, "storno")
}
