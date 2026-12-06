// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/ad"
)

// Anträge der Vorgesetzten (Rolle „antrag“) an den First Level. Wer einen
// Antrag stellt, sieht nur die eigenen; Verwalter und Admins sehen alle des
// Mandanten und entscheiden. Inhalt ist eine kleine, feste Menge an Feldern,
// geprüft hier und in der Datenbank (Größe).

func (s *Server) antragRoutes(mux *http.ServeMux, protected func(http.HandlerFunc) http.Handler) {
	mux.Handle("GET /api/v1/antraege/{mandant}", protected(s.handleRequestList))
	mux.Handle("POST /api/v1/antraege/{mandant}", protected(s.handleRequestCreate))
	mux.Handle("GET /api/v1/antraege/{mandant}/ziele", protected(s.handleRequestTargets))
	mux.Handle("GET /api/v1/antraege/{mandant}/{id}", protected(s.handleRequestGet))
	mux.Handle("GET /api/v1/antraege/{mandant}/{id}/abgleich", protected(s.handleRequestCompare))
	mux.Handle("POST /api/v1/antraege/{mandant}/{id}/entscheiden", protected(s.handleRequestDecide))
	mux.Handle("POST /api/v1/antraege/{mandant}/{id}/zurueckziehen", protected(s.handleRequestWithdraw))
}

var dayPattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

var requestStatuses = map[string]bool{"bei_leitung": true, "offen": true, "rueckfrage": true, "angenommen": true, "erledigt": true,
	"abgelehnt": true, "zurueckgezogen": true}

// Erlaubte Felder je Art: Name → größte Länge (0 = Datum, -1 = ja/nein).
var requestFields = map[string]map[string]int{
	"eintritt": {"vorname": 64, "nachname": 64, "ou_id": 36, "ou": 1000, "beginn": 0, "befristet_bis": 0, "titel": 128,
		"abteilung": 128, "telefon": 64, "wie_konto": 128, "wie_name": 200, "gruppen": 500, "bemerkung": 1000},
	"austritt":  {"name": 128, "anmeldename": 64, "letzter_tag": 0, "gruppen_entfernen": -1, "bemerkung": 1000},
	"aenderung": {"name": 128, "anmeldename": 64, "ab": 0, "text": 1000},
}

var requestRequired = map[string][]string{
	"eintritt":  {"vorname", "nachname", "beginn"},
	"austritt":  {"name", "letzter_tag"},
	"aenderung": {"name", "text"},
}

func validateRequest(art string, daten map[string]any) error {
	fields, ok := requestFields[art]
	if !ok {
		return badRequest("Art ist eintritt, austritt oder aenderung.")
	}
	for k, v := range daten {
		max, ok := fields[k]
		if !ok {
			return badRequest("Unbekanntes Feld im Antrag.")
		}
		switch max {
		case -1:
			if _, ok := v.(bool); !ok {
				return badRequest("Ungültige Eingabe.")
			}
		case 0:
			str, ok := v.(string)
			if !ok || (str != "" && !dayPattern.MatchString(str)) {
				return badRequest("Datum bitte als JJJJ-MM-TT.")
			}
			if str != "" {
				if _, err := time.Parse("2006-01-02", str); err != nil {
					return badRequest("Datum bitte als JJJJ-MM-TT.")
				}
			}
		default:
			str, ok := v.(string)
			if !ok || len(str) > max || strings.ContainsRune(str, 0) {
				return badRequest("Ungültige Eingabe.")
			}
			if k != "bemerkung" && k != "text" && k != "gruppen" && strings.ContainsAny(str, "\r\n") {
				return badRequest("Ungültige Eingabe.")
			}
			daten[k] = strings.TrimSpace(str)
		}
	}
	for _, k := range requestRequired[art] {
		if str, _ := daten[k].(string); str == "" {
			return badRequest("Bitte alle Pflichtfelder ausfüllen.")
		}
	}
	return nil
}

type requestRow struct {
	ID          string         `json:"id"`
	Nummer      int64          `json:"nummer"`
	Art         string         `json:"art"`
	Status      string         `json:"status"`
	Daten       map[string]any `json:"daten"`
	Erstellt    time.Time      `json:"erstellt_am"`
	Von         string         `json:"von"`
	VonMail     string         `json:"von_mail"`
	Eigener     bool           `json:"eigener"`
	Bearbeitet  *time.Time     `json:"bearbeitet_am,omitempty"`
	Bearbeiter  string         `json:"bearbeiter,omitempty"`
	Antwort     string         `json:"antwort,omitempty"`
	Konto       string         `json:"konto_id,omitempty"`
	Mitteilung  string         `json:"mitteilung_id,omitempty"`
	Zustaendig  string         `json:"zustaendig,omitempty"`
	ZustPerson  string         `json:"zustaendig_person,omitempty"`
	Faellig     *time.Time     `json:"faellig_am,omitempty"`
	Eingereicht *time.Time     `json:"eingereicht_am,omitempty"`
	EingVon     string         `json:"eingereicht_von,omitempty"`
	Angenommen  *time.Time     `json:"angenommen_am,omitempty"`
	AngVon      string         `json:"angenommen_von,omitempty"`
	Stufe       int            `json:"stufe,omitempty"`
	Handeln     bool           `json:"handeln"`
	Positionen  int            `json:"positionen"`
}

const requestCols = `a.id::text, a.nummer, a.art, a.status, a.daten, a.erstellt_am, coalesce(n.von, ''), coalesce(n.von_mail, ''),
	a.erstellt_von = openexclusa.current_user_id() AND a.mitteilung_id IS NULL, a.bearbeitet_am, coalesce(n.bearbeiter, ''), a.antwort, a.konto_id,
	coalesce(a.mitteilung_id::text, ''), a.zustaendig_ou_dn, coalesce(n.zustaendig, ''), a.faellig_am, a.eingereicht_am, coalesce(n.eingereicht, ''),
	a.angenommen_am, coalesce(n.angenommen, ''), a.stufe,
	a.mitteilung_id IS NOT NULL AND a.status IN ('bei_leitung', 'rueckfrage')
	  AND openexclusa.ad_darf_handeln(a.tenant_id, a.ou_dn, a.zustaendig_ou_dn, a.zustaendig_user, a.daten->>'beginn'),
	(SELECT count(*) FROM openexclusa.ad_antrag_positionen p WHERE p.antrag_id = a.id)`

func scanRequest(row pgx.Row) (requestRow, error) {
	var r requestRow
	err := row.Scan(&r.ID, &r.Nummer, &r.Art, &r.Status, &r.Daten, &r.Erstellt, &r.Von, &r.VonMail, &r.Eigener, &r.Bearbeitet,
		&r.Bearbeiter, &r.Antwort, &r.Konto, &r.Mitteilung, &r.Zustaendig, &r.ZustPerson, &r.Faellig, &r.Eingereicht, &r.EingVon,
		&r.Angenommen, &r.AngVon, &r.Stufe, &r.Handeln, &r.Positionen)
	if r.Mitteilung != "" {
		// Wer einen Antrag aus einer Mitteilung nur sieht, weil er handeln darf,
		// braucht die Adresse der zuordnenden Person nicht.
		r.VonMail = ""
	}
	return r, err
}

func (s *Server) handleRequestList(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	status := r.URL.Query().Get("status")
	if status != "" && !requestStatuses[status] {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	out := []requestRow{}
	err := s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT `+requestCols+` FROM openexclusa.ad_antraege a
			LEFT JOIN openexclusa.ad_antrag_namen($1) n ON n.id = a.id
			WHERE a.tenant_id = $1 AND ($2 = '' OR a.status = $2)
			ORDER BY (a.status IN ('bei_leitung', 'offen', 'rueckfrage', 'angenommen')) DESC, a.erstellt_am DESC LIMIT 300`, tenant, status)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			x, err := scanRequest(rows)
			if err != nil {
				return err
			}
			out = append(out, x)
		}
		return rows.Err()
	})
	if err != nil {
		writeDBError(w, "antraege", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"antraege": out})
}

func (s *Server) handleRequestGet(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	var out requestRow
	err := s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		var err error
		out, err = scanRequest(tx.QueryRow(r.Context(), `SELECT `+requestCols+` FROM openexclusa.ad_antraege a
			LEFT JOIN openexclusa.ad_antrag_namen($1) n ON n.id = a.id WHERE a.tenant_id = $1 AND a.id = $2`, tenant, id))
		return err
	})
	if err != nil {
		writeDBError(w, "antrag", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"antrag": out})
}

func (s *Server) handleRequestCreate(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	tenant := r.PathValue("mandant")
	var in struct {
		Art        string         `json:"art"`
		Daten      map[string]any `json:"daten"`
		Positionen []string       `json:"positionen"`
	}
	if !s.writes.allow(sess.UserID+"|antrag", 10, 100, s.now()) {
		writeError(w, http.StatusTooManyRequests, "Zu viele Anfragen in kurzer Zeit. Bitte kurz warten.")
		return
	}
	if !readJSONMax(w, r, &in, 16<<10) {
		return
	}
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	if in.Daten == nil {
		in.Daten = map[string]any{}
	}
	if err := validateRequest(in.Art, in.Daten); err != nil {
		writeDBError(w, "antrag", err)
		return
	}
	if len(in.Positionen) > 0 && in.Art != "eintritt" || len(in.Positionen) > 200 {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	for _, p := range in.Positionen {
		if !uuidPattern.MatchString(p) {
			writeError(w, http.StatusBadRequest, "Ungültige ID.")
			return
		}
	}
	if ou, _ := in.Daten["ou_id"].(string); ou != "" {
		if _, err := ad.ParseGUID(ou); err != nil {
			writeError(w, http.StatusBadRequest, "Ungültige ID.")
			return
		}
	}
	raw, _ := json.Marshal(in.Daten)
	var id string
	var nummer int64
	err := s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		role, mine, has, err := s.leadershipFilter(r.Context(), tx, tenant)
		if err != nil {
			return err
		}
		if role == "antrag" && in.Art == "eintritt" {
			var free bool
			if err := tx.QueryRow(r.Context(), `SELECT eintritt_ohne_mitteilung FROM openexclusa.ad_mitteilung_einstellung($1)`, tenant).Scan(&free); err != nil {
				return err
			}
			if !free {
				return &apiError{http.StatusForbidden, "Eintritte meldet hier HR; Sie bekommen dann eine Mail."}
			}
		}
		if role == "antrag" && has && in.Art == "eintritt" {
			ou, _ := in.Daten["ou_id"].(string)
			g, err := ad.ParseGUID(ou)
			if err != nil {
				return badRequest("Bitte die Einheit wählen.")
			}
			ok := false
			for _, l := range mine {
				ok = ok || (l.Aktiv && strings.EqualFold(l.OU, ad.GUIDString(g)))
			}
			var dn string
			if !ok && tx.QueryRow(r.Context(), `SELECT dn FROM openexclusa.ad_freigaben WHERE tenant_id = $1 AND object_guid = $2`, tenant, g).Scan(&dn) == nil {
				ok = leadsOU(mine, dn, time.Now())
			}
			if !ok {
				return &apiError{http.StatusForbidden, "Für diese Einheit darfst du keine Anträge stellen."}
			}
		}
		if err := tx.QueryRow(r.Context(), `INSERT INTO openexclusa.ad_antraege (tenant_id, art, daten, erstellt_von)
			VALUES ($1, $2, $3, openexclusa.current_user_id()) RETURNING id::text, nummer`, tenant, in.Art, raw).Scan(&id, &nummer); err != nil {
			return err
		}
		if len(in.Positionen) == 0 {
			return nil
		}
		ids, _ := json.Marshal(in.Positionen)
		_, err = tx.Exec(r.Context(), `SELECT openexclusa.ad_antrag_auswahl($1, $2)`, id, ids)
		return err
	})
	if err != nil {
		writeDBError(w, "antrag", err)
		return
	}
	s.notifyRequestNew(context.WithoutCancel(r.Context()), tenant, sess.UserID, nummer, in.Art, in.Daten)
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "nummer": nummer})
}

func (s *Server) handleRequestDecide(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	var in struct {
		Status  string `json:"status"`
		Antwort string `json:"antwort"`
		Konto   string `json:"konto_id"`
		// ZugangPerson: Anmeldename auch an die Mail-Adresse des Kontos.
		ZugangPerson bool `json:"zugang_an_person"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) || len(in.Antwort) > 1000 ||
		(in.Status != "erledigt" && in.Status != "abgelehnt") {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	if in.Konto != "" {
		if _, err := ad.ParseGUID(in.Konto); err != nil {
			writeError(w, http.StatusBadRequest, "Ungültige ID.")
			return
		}
		in.Konto = strings.ToLower(in.Konto)
	}
	var requester, art string
	var nummer int64
	var daten map[string]any
	err := s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		var t string
		if err := tx.QueryRow(r.Context(), `SELECT tenant_id::text, coalesce(eingereicht_von, erstellt_von)::text, nummer, art, daten FROM openexclusa.ad_antraege WHERE id = $1`, id).
			Scan(&t, &requester, &nummer, &art, &daten); err != nil {
			return err
		}
		if t != tenant {
			return errNotFound
		}
		_, err := tx.Exec(r.Context(), `SELECT openexclusa.ad_antrag_entscheiden($1, $2, $3, $4)`, id, in.Status, strings.TrimSpace(in.Antwort), in.Konto)
		return err
	})
	if err != nil {
		writeDBError(w, "antrag", err)
		return
	}
	ctx := context.WithoutCancel(r.Context())
	s.notifyRequestDecided(ctx, tenant, requester, in.Status, nummer, art, daten, strings.TrimSpace(in.Antwort))
	if in.Status == "erledigt" && in.Konto != "" && art == "eintritt" {
		s.notifyAccessFromDirectory(ctx, sess.UserID, tenant, requester, in.Konto, in.ZugangPerson, str(daten["vorname"]), str(daten["nachname"]))
		// Antrag ins Eintrittsprotokoll des Kontos (solange es nicht im DMS liegt).
		if _, err := s.svc.Exec(ctx, `SELECT openexclusa.ad_protokoll_antrag($1, $2, $3, $4, $5, $6)`, tenant, in.Konto, nummer,
			requester, sess.UserID, strings.TrimSpace(in.Antwort)); err != nil {
			slog.Warn("protokoll antrag", "fehler", err)
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"zustand": "ok"})
}

func (s *Server) handleRequestWithdraw(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	err := s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), `SELECT openexclusa.ad_antrag_zurueckziehen($1)`, id)
		return err
	})
	if err != nil {
		writeDBError(w, "antrag", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"zustand": "ok"})
}

// handleRequestTargets: OUs mit Freigabe „schreiben“ als Ziel für einen
// Eintritt, aus der Datenbank (ohne Verbindung zum Verzeichnis; der DN ist der
// zuletzt gesehene).
func (s *Server) handleRequestTargets(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	type target struct {
		ID string `json:"ou_id"`
		DN string `json:"dn"`
	}
	out := []target{}
	err := s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		role, mine, has, err := s.leadershipFilter(r.Context(), tx, tenant)
		if err != nil {
			return err
		}
		rows, err := tx.Query(r.Context(), `SELECT f.object_guid, f.dn FROM openexclusa.ad_freigaben f
			WHERE f.tenant_id = $1 AND f.modus = 'schreiben' ORDER BY f.dn`, tenant)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g []byte
			var x target
			if err := rows.Scan(&g, &x.DN); err != nil {
				return err
			}
			if role == "antrag" && has && !leadsOU(mine, x.DN, time.Now()) {
				continue
			}
			x.ID = ad.GUIDString(g)
			out = append(out, x)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		// Geleitete Einheiten unterhalb einer Freigabe sind eigene Ziele.
		for _, l := range mine {
			dup := false
			for _, x := range out {
				dup = dup || strings.EqualFold(x.ID, l.OU)
			}
			if l.Aktiv && !dup {
				out = append(out, target{ID: l.OU, DN: l.DN})
			}
		}
		return nil
	})
	if err != nil {
		writeDBError(w, "antrag ziele", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ziele": out})
}
