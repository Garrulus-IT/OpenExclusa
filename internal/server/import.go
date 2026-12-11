// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/ad"
	"github.com/garrulus-it/openexclusa/internal/i18n"
)

// Datei-Import der Eintrittsmeldungen (Migration 0020). Jede Zeile wird über
// dieselbe Funktion zur Mitteilung wie eine Eingabe in der Maske
// (ad_mitteilung_anlegen), mit denselben Prüfungen (validateNotice). Die
// Datei wird nie abgelegt: Vorschau und Import bekommen sie jeweils ganz und
// rechnen neu. Importieren darf, wer die Maske benutzen darf.

func (s *Server) importRoutes(mux *http.ServeMux, protected func(http.HandlerFunc) http.Handler) {
	mux.Handle("POST /api/v1/mitteilungen/{mandant}/import/vorschau", protected(s.handleImportPreview))
	mux.Handle("POST /api/v1/mitteilungen/{mandant}/import", protected(s.handleImport))
	mux.Handle("GET /api/v1/mitteilungen/{mandant}/kennungen", protected(s.handleUnitCodeList))
	mux.Handle("POST /api/v1/mitteilungen/{mandant}/kennungen", protected(s.handleUnitCodeCreate))
	mux.Handle("DELETE /api/v1/mitteilungen/{mandant}/kennungen/{id}", protected(s.handleUnitCodeDelete))
}

type importRequest struct {
	Name         string         `json:"datei"`
	Inhalt       string         `json:"inhalt"` // Base64
	Trennzeichen string         `json:"trennzeichen"`
	Zeichensatz  string         `json:"zeichensatz"`
	Kopfzeile    *bool          `json:"kopfzeile"`
	Zuordnung    map[string]int `json:"zuordnung"`
	Zeilen       []int          `json:"zeilen"`
	Bestaetigt   bool           `json:"bestaetigt"`
}

// importRow ist eine Zeile der Vorschau oder des Ergebnisses.
type importRow struct {
	Zeile    int               `json:"zeile"`
	Werte    map[string]string `json:"werte"`
	Ergebnis string            `json:"ergebnis"`          // anlegen, klaeren, fehler; nach dem Import: angelegt, klaeren, fehler, nicht_gewaehlt
	Grund    string            `json:"grund,omitempty"`   // einheit_unbekannt, keine_leitung, dublette, dublette_datei, pruefung
	Meldung  string            `json:"meldung,omitempty"` // bei Fehler
	Einheit  string            `json:"einheit,omitempty"` // DN der erkannten Einheit
	Nummer   int64             `json:"nummer,omitempty"`  // Nummer der Mitteilung nach dem Import
	ID       string            `json:"id,omitempty"`      // Mitteilung nach dem Import
	daten    map[string]any
	unit     *noticeUnit
	antrag   *string
}

type importSaved struct {
	Felder       map[string]string `json:"felder"`
	Trennzeichen string            `json:"trennzeichen"`
	Zeichensatz  string            `json:"zeichensatz"`
}

// importDecode liest Anfrage und Datei. Fehler der Datei kommen als 400 mit
// Meldung zurück.
func importDecode(in *importRequest) (*importTable, []byte, error) {
	raw, err := base64.StdEncoding.DecodeString(in.Inhalt)
	if err != nil {
		return nil, nil, badRequest("Ungültige Eingabe.")
	}
	header := in.Kopfzeile == nil || *in.Kopfzeile
	t, err := readImportTable(raw, in.Trennzeichen, in.Zeichensatz, header)
	if err != nil {
		return nil, nil, badRequest(err.Error())
	}
	return t, raw, nil
}

// importMapping prüft die Zuordnung Feld → Spalte. -1 heißt „nicht belegt“.
func importMapping(m map[string]int, columns int) (map[string]int, error) {
	out := map[string]int{}
	used := map[int]bool{}
	known := map[string]bool{}
	for _, f := range importFields {
		known[f] = true
	}
	for f, i := range m {
		if !known[f] {
			return nil, badRequest("Unbekanntes Feld in der Zuordnung.")
		}
		if i < 0 {
			continue
		}
		if i >= columns || used[i] {
			return nil, badRequest("Jede Spalte lässt sich nur einem Feld zuordnen.")
		}
		out[f], used[i] = i, true
	}
	for _, f := range []string{"vorname", "nachname", "beginn"} {
		if _, ok := out[f]; !ok {
			return nil, badRequest("Bitte Vorname, Nachname und ersten Arbeitstag je einer Spalte zuordnen.")
		}
	}
	return out, nil
}

func unitName(dn string) string {
	first, _, _ := strings.Cut(dn, ",")
	if _, v, ok := strings.Cut(first, "="); ok {
		return strings.ToLower(strings.TrimSpace(v))
	}
	return ""
}

// importEvaluate prüft jede Zeile wie die Maske und sagt, was beim Anlegen
// geschähe. Schreibt nichts.
func (s *Server) importEvaluate(ctx context.Context, tx pgx.Tx, tenant string, t *importTable, mapping map[string]int) ([]importRow, error) {
	units, err := s.noticeUnits(ctx, tx, tenant)
	if err != nil {
		return nil, err
	}
	byID, byName, nameCount := map[string]*noticeUnit{}, map[string]*noticeUnit{}, map[string]int{}
	for i := range units {
		u := &units[i]
		byID[strings.ToLower(u.ID)] = u
		n := unitName(u.DN)
		byName[n] = u
		nameCount[n]++
	}
	codes := map[string]*noticeUnit{}
	rows, err := tx.Query(ctx, `SELECT lower(kennung), ou_guid FROM openexclusa.ad_einheit_kennungen WHERE tenant_id = $1`, tenant)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var k string
		var g []byte
		if err := rows.Scan(&k, &g); err != nil {
			rows.Close()
			return nil, err
		}
		// Eine Kennung, deren Einheit nicht mehr bekannt ist, zählt als unbekannt.
		if u := byID[strings.ToLower(ad.GUIDString(g))]; u != nil {
			codes[k] = u
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	type seen struct {
		pnr, name string
		beginn    time.Time
	}
	var earlier []seen
	out := make([]importRow, 0, len(t.Rows))
	for i, rec := range t.Rows {
		row := importRow{Zeile: t.Lines[i], Werte: map[string]string{}}
		cell := func(f string) string {
			if c, ok := mapping[f]; ok && c < len(rec) {
				return rec[c]
			}
			return ""
		}
		daten := map[string]any{}
		fail := ""
		for _, f := range importFields {
			v := cell(f)
			if v != "" {
				row.Werte[f] = v
			}
			switch f {
			case "beginn", "befristet_bis":
				day, ok := importDay(v)
				if !ok && fail == "" {
					fail = "Datum bitte als TT.MM.JJJJ oder JJJJ-MM-TT."
				}
				daten[f] = day
			case "einheit":
				if v == "" {
					continue
				}
				key := strings.ToLower(v)
				switch {
				case codes[key] != nil:
					row.unit = codes[key]
				case nameCount[key] == 1:
					row.unit = byName[key]
				default:
					daten["einheit_text"] = v
				}
			default:
				daten[f] = v
			}
		}
		if row.unit != nil {
			row.Einheit = row.unit.DN
		}
		if fail == "" {
			clean, err := validateNotice(daten, s.now())
			var ae *apiError
			switch {
			case errors.As(err, &ae):
				fail = ae.msg
			case err != nil:
				return nil, err
			default:
				row.daten = clean
			}
		}
		if fail != "" {
			row.Ergebnis, row.Meldung = "fehler", fail
			out = append(out, row)
			continue
		}
		// Dublette innerhalb der Datei: gleiche Personalnummer, oder gleicher
		// Name mit Beginn im Abstand von höchstens 31 Tagen. Maßgeblich ist
		// die Prüfung der Datenbank beim Anlegen; das hier ist die Vorschau.
		me := seen{pnr: str(row.daten["personalnummer"]),
			name: strings.ToLower(strings.Join(strings.Fields(str(row.daten["vorname"])+"|"+str(row.daten["nachname"])), ""))}
		me.beginn, _ = time.Parse(dayFormat, str(row.daten["beginn"]))
		dup := false
		for _, e := range earlier {
			d := me.beginn.Sub(e.beginn)
			if d < 0 {
				d = -d
			}
			if (me.pnr != "" && me.pnr == e.pnr) || (me.name == e.name && d <= 31*24*time.Hour) {
				dup = true
				break
			}
		}
		earlier = append(earlier, me)
		if dup {
			row.Ergebnis, row.Grund = "klaeren", "dublette_datei"
			out = append(out, row)
			continue
		}
		raw, _ := json.Marshal(row.daten)
		var dn string
		if row.unit != nil {
			dn = row.unit.DN
		}
		if err := tx.QueryRow(ctx, `SELECT openexclusa.ad_mitteilung_vorab($1, $2, $3)`, tenant, raw, dn).Scan(&row.Grund); err != nil {
			return nil, err
		}
		row.Ergebnis = "anlegen"
		if row.Grund != "" {
			row.Ergebnis = "klaeren"
		}
		out = append(out, row)
	}
	return out, nil
}

func translateRows(w http.ResponseWriter, rows []importRow) {
	for i := range rows {
		rows[i].Meldung = i18n.Meldung(langOf(w), rows[i].Meldung)
	}
}

// importSeen: Wann wurde genau diese Datei zuletzt importiert?
func importSeen(ctx context.Context, tx pgx.Tx, tenant string, sum []byte) (*time.Time, error) {
	var at *time.Time
	err := tx.QueryRow(ctx, `SELECT max(erstellt_am) FROM openexclusa.ad_importe WHERE tenant_id = $1 AND sha256 = $2`, tenant, sum).Scan(&at)
	return at, err
}

func (s *Server) handleImportPreview(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	if !s.writes.allow(sess.UserID+"|import-vorschau", 30, 300, s.now()) {
		writeError(w, http.StatusTooManyRequests, "Zu viele Anfragen in kurzer Zeit. Bitte kurz warten.")
		return
	}
	var in importRequest
	if !readJSONMax(w, r, &in, 2<<20) {
		return
	}
	s.handle(w, r, "import vorschau", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		// Erst die Rolle, dann die Datei: Wer nicht importieren darf, erfährt
		// nichts über das Lesen von Dateien.
		if _, err := noticeRole(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		t, raw, err := importDecode(&in)
		if err != nil {
			return 0, nil, err
		}
		sum := sha256.Sum256(raw)
		out := map[string]any{"trennzeichen": t.Delimiter, "zeichensatz": t.Charset, "kopf": t.Header, "spalten": t.Columns,
			"zeilen_gesamt": len(t.Rows), "felder": importFields}
		if at, err := importSeen(ctx, tx, tenant, sum[:]); err != nil {
			return 0, nil, err
		} else if at != nil {
			out["schon_importiert_am"] = at
		}
		// Ein paar Zeilen roh, damit die Zuordnung sich im Browser prüfen lässt.
		n := len(t.Rows)
		if n > 5 {
			n = 5
		}
		out["beispiel"] = t.Rows[:n]
		mapping := in.Zuordnung
		if mapping == nil {
			var saved importSaved
			var js []byte
			if err := tx.QueryRow(ctx, `SELECT zuordnung FROM openexclusa.ad_import_zuordnung WHERE tenant_id = $1`, tenant).Scan(&js); err == nil {
				json.Unmarshal(js, &saved)
			} else if !errors.Is(err, pgx.ErrNoRows) {
				return 0, nil, err
			}
			mapping = suggestMapping(t.Header, saved.Felder)
		}
		out["zuordnung"] = mapping
		checked, err := importMapping(mapping, t.Columns)
		if err != nil {
			var ae *apiError
			if in.Zuordnung == nil && errors.As(err, &ae) {
				// Der Vorschlag reicht nicht: Die Oberfläche fragt die Zuordnung ab.
				out["hinweis"] = i18n.Meldung(langOf(w), ae.msg)
				return http.StatusOK, out, nil
			}
			return 0, nil, err
		}
		rows, err := s.importEvaluate(ctx, tx, tenant, t, checked)
		if err != nil {
			return 0, nil, err
		}
		translateRows(w, rows)
		out["zeilen"] = rows
		return http.StatusOK, out, nil
	})
}

func (s *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	if !s.writes.allow(sess.UserID+"|import", 6, 30, s.now()) {
		writeError(w, http.StatusTooManyRequests, "Zu viele Anfragen in kurzer Zeit. Bitte kurz warten.")
		return
	}
	var in importRequest
	if !readJSONMax(w, r, &in, 2<<20) {
		return
	}
	if len(in.Zeilen) > importMaxRows {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	ctx := r.Context()
	var t *importTable
	var rows []importRow
	var sum [32]byte
	err := s.withUser(ctx, sess.UserID, func(tx pgx.Tx) error {
		if _, err := noticeRole(ctx, tx, tenant); err != nil {
			return err
		}
		var raw []byte
		var err error
		if t, raw, err = importDecode(&in); err != nil {
			return err
		}
		sum = sha256.Sum256(raw)
		if at, err := importSeen(ctx, tx, tenant, sum[:]); err != nil {
			return err
		} else if at != nil && !in.Bestaetigt {
			return &apiError{http.StatusConflict, "Diese Datei wurde schon einmal importiert. Zum erneuten Import bitte bestätigen."}
		}
		mapping, err := importMapping(in.Zuordnung, t.Columns)
		if err != nil {
			return err
		}
		rows, err = s.importEvaluate(ctx, tx, tenant, t, mapping)
		return err
	})
	if err != nil {
		writeDBError(w, "import", err)
		return
	}
	chosen := map[int]bool{}
	for _, z := range in.Zeilen {
		chosen[z] = true
	}
	name := importFileName(in.Name)
	var created, clarify, failed, skipped int
	// Jede Zeile ist ein eigener Schritt: Scheitert eine, stehen die anderen.
	for i := range rows {
		row := &rows[i]
		if row.Ergebnis == "fehler" {
			failed++
			continue
		}
		if len(chosen) > 0 && !chosen[row.Zeile] {
			row.Ergebnis, row.Grund = "nicht_gewaehlt", ""
			skipped++
			continue
		}
		raw, _ := json.Marshal(row.daten)
		vermerk := fmt.Sprintf("Datei %s, Zeile %d", name, row.Zeile)
		if name == "" {
			vermerk = fmt.Sprintf("Datei, Zeile %d", row.Zeile)
		}
		var status string
		err := s.withUser(ctx, sess.UserID, func(tx pgx.Tx) error {
			var dir, dn any
			var guid []byte
			if row.unit != nil {
				dir, dn = row.unit.dir, row.unit.DN
				guid, _ = ad.ParseGUID(row.unit.ID)
			}
			if err := tx.QueryRow(ctx, `SELECT id::text, nummer, status, antrag_id::text FROM openexclusa.ad_mitteilung_anlegen($1, 'import', $2, $3, $4, $5, $6)`,
				tenant, vermerk, raw, dir, guid, dn).Scan(&row.ID, &row.Nummer, &status, &row.antrag); err != nil {
				return err
			}
			return tx.QueryRow(ctx, `SELECT klaerung FROM openexclusa.ad_mitteilungen WHERE id = $1`, row.ID).Scan(&row.Grund)
		})
		if err != nil {
			row.Ergebnis, row.Grund, row.Meldung = "fehler", "", "Diese Zeile ließ sich nicht anlegen."
			var ae *apiError
			if errors.As(err, &ae) {
				row.Meldung = ae.msg
			}
			failed++
			continue
		}
		if status == "zu_klaeren" {
			row.Ergebnis = "klaeren"
			clarify++
		} else {
			row.Ergebnis, row.Grund = "angelegt", ""
			created++
		}
	}
	var saved any
	if len(t.Header) > 0 {
		sv := importSaved{Felder: map[string]string{}, Trennzeichen: t.Delimiter, Zeichensatz: t.Charset}
		for f, c := range in.Zuordnung {
			if c >= 0 && c < len(t.Header) && utf8.RuneCountInString(t.Header[c]) <= 100 {
				sv.Felder[f] = t.Header[c]
			}
		}
		saved, _ = json.Marshal(sv)
	}
	if err := s.withUser(ctx, sess.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_import_abschliessen($1, $2, $3, $4, $5, $6, $7, $8)`,
			tenant, sum[:], name, created, clarify, failed, skipped, saved)
		return err
	}); err != nil {
		// Die Mitteilungen stehen; nur der Vermerk über den Import fehlt.
		slog.Warn("import abschliessen", "fehler", err)
	}
	bg := context.WithoutCancel(ctx)
	for i := range rows {
		if rows[i].ID != "" {
			s.afterNotice(bg, tenant, rows[i].ID, rows[i].antrag)
		}
	}
	translateRows(w, rows)
	writeJSON(w, http.StatusOK, map[string]any{"zeilen": rows, "angelegt": created, "zu_klaeren": clarify, "fehler": failed, "nicht_gewaehlt": skipped})
}

// --- Kennungen für Einheiten -------------------------------------------------

type unitCode struct {
	ID        string    `json:"id"`
	Kennung   string    `json:"kennung"`
	Einheit   string    `json:"einheit_id"`
	DN        string    `json:"dn"`
	Unbekannt bool      `json:"unbekannt,omitempty"` // Die Einheit steht nicht mehr in der Liste der Einheiten.
	Erstellt  time.Time `json:"erstellt_am"`
}

func (s *Server) handleUnitCodeList(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "kennungen", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		role, err := noticeRole(ctx, tx, tenant)
		if err != nil {
			return 0, nil, err
		}
		units, err := s.noticeUnits(ctx, tx, tenant)
		if err != nil {
			return 0, nil, err
		}
		known := map[string]string{}
		for _, u := range units {
			known[strings.ToLower(u.ID)] = u.DN
		}
		rows, err := tx.Query(ctx, `SELECT id::text, kennung, ou_guid, ou_dn, erstellt_am FROM openexclusa.ad_einheit_kennungen
			WHERE tenant_id = $1 ORDER BY lower(kennung)`, tenant)
		if err != nil {
			return 0, nil, err
		}
		defer rows.Close()
		out := []unitCode{}
		for rows.Next() {
			var c unitCode
			var g []byte
			if err := rows.Scan(&c.ID, &c.Kennung, &g, &c.DN, &c.Erstellt); err != nil {
				return 0, nil, err
			}
			c.Einheit = ad.GUIDString(g)
			if dn, ok := known[strings.ToLower(c.Einheit)]; ok {
				c.DN = dn
			} else {
				c.Unbekannt = true
			}
			out = append(out, c)
		}
		return http.StatusOK, map[string]any{"kennungen": out, "darf_aendern": role == "it"}, rows.Err()
	})
}

func (s *Server) handleUnitCodeCreate(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	tenant := r.PathValue("mandant")
	var in struct {
		Kennung string `json:"kennung"`
		Einheit string `json:"einheit_id"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	in.Kennung = strings.TrimSpace(in.Kennung)
	if !uuidPattern.MatchString(tenant) || in.Kennung == "" || utf8.RuneCountInString(in.Kennung) > 64 ||
		strings.ContainsFunc(in.Kennung, func(r rune) bool { return r < 0x20 || r == 0x7f }) || in.Einheit == "" {
		writeError(w, http.StatusBadRequest, "Bitte eine Kennung (höchstens 64 Zeichen) und eine Einheit angeben.")
		return
	}
	s.handle(w, r, "kennung", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if role, err := noticeRole(ctx, tx, tenant); err != nil || role != "it" {
			return 0, nil, errNotFound
		}
		u, err := s.findUnit(ctx, tx, tenant, in.Einheit)
		if err != nil {
			return 0, nil, err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM openexclusa.ad_einheit_kennungen WHERE tenant_id = $1 AND lower(kennung) = lower($2))`,
			tenant, in.Kennung).Scan(&exists); err != nil {
			return 0, nil, err
		}
		if exists {
			return 0, nil, &apiError{http.StatusConflict, "Diese Kennung gibt es schon."}
		}
		guid, _ := ad.ParseGUID(u.ID)
		var id string
		err = tx.QueryRow(ctx, `INSERT INTO openexclusa.ad_einheit_kennungen (tenant_id, kennung, directory_id, ou_guid, ou_dn, erstellt_von)
			VALUES ($1, $2, $3, $4, $5, $6) RETURNING id::text`, tenant, in.Kennung, u.dir, guid, u.DN, sess.UserID).Scan(&id)
		return http.StatusCreated, map[string]string{"id": id}, err
	})
}

func (s *Server) handleUnitCodeDelete(w http.ResponseWriter, r *http.Request) {
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "kennung", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if role, err := noticeRole(ctx, tx, tenant); err != nil || role != "it" {
			return 0, nil, errNotFound
		}
		tag, err := tx.Exec(ctx, `DELETE FROM openexclusa.ad_einheit_kennungen WHERE id = $1 AND tenant_id = $2`, id, tenant)
		if err == nil && tag.RowsAffected() != 1 {
			err = errNotFound
		}
		return http.StatusNoContent, nil, err
	})
}
