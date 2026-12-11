// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/garrulus-it/openexclusa/internal/ad"
)

// Sicherheit schreibender Aktionen: Drosselung je Person (Minute und
// Stunde, einstellbar je Mandant) und Vier-Augen-Prinzip für ausgewählte
// Aktionen: Die Anfrage wird ohne Kennwort gespeichert und erst ausgeführt,
// wenn eine zweite Person mit Rolle Admin oder Verwalter bestätigt; sie läuft
// dann im Namen dieser Person durch denselben Handler (alle Prüfungen
// gelten noch einmal).

var fourEyesActions = []string{"anlegen", "entsperren", "kennwort", "deaktivieren", "aktivieren", "gruppe", "austritt", "wechsel", "ablauf", "angaben"}

type fourEyesKeyT struct{}

type fourEyesApproval struct {
	ID          string
	RequestedBy string
}

func approvalFrom(ctx context.Context) *fourEyesApproval {
	a, _ := ctx.Value(fourEyesKeyT{}).(*fourEyesApproval)
	return a
}

// writeGate: gleitende Zählung schreibender Aktionen je Person.
type writeGate struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

func newWriteGate() *writeGate { return &writeGate{hits: map[string][]time.Time{}} }

// allow bucht zuerst und prüft dann (Familienregel „erst buchen, dann
// prüfen“), damit gleichzeitige Anfragen nicht alle durchrutschen.
func (g *writeGate) allow(key string, perMinute, perHour int, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	list := g.hits[key]
	keep := list[:0]
	for _, t := range list {
		if now.Sub(t) < time.Hour {
			keep = append(keep, t)
		}
	}
	keep = append(keep, now)
	g.hits[key] = keep
	if len(g.hits) > 20000 {
		for k, v := range g.hits {
			if len(v) == 0 || now.Sub(v[len(v)-1]) >= time.Hour {
				delete(g.hits, k)
			}
		}
	}
	minute := 0
	for _, t := range keep {
		if now.Sub(t) < time.Minute {
			minute++
		}
	}
	return minute <= perMinute && len(keep) <= perHour
}

type securitySettings struct {
	FourEyes  []string `json:"vier_augen"`
	PerMinute int      `json:"drossel_minute"`
	PerHour   int      `json:"drossel_stunde"`
}

func (s *Server) securityFor(ctx context.Context, userID, tenant string) (securitySettings, error) {
	st := securitySettings{FourEyes: []string{}, PerMinute: 20, PerHour: 200}
	err := s.withUser(ctx, userID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT vier_augen, drossel_minute, drossel_stunde FROM openexclusa.ad_sicherheit_fuer($1)`, tenant).
			Scan(&st.FourEyes, &st.PerMinute, &st.PerHour)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return st, err
}

// gateWrite prüft Drosselung und Vier-Augen vor einer schreibenden Aktion.
// Gibt true zurück, wenn die Antwort schon geschrieben ist (gedrosselt oder
// zur Bestätigung gestellt). body ist die gelesene Anfrage.
func (s *Server) gateWrite(w http.ResponseWriter, r *http.Request, c *adContext, art string, a ad.Account, body any) bool {
	ctx := r.Context()
	userID := sessionFrom(ctx).UserID
	// Jede ändernde Aktion kommt hier vorbei: Wer sie nicht darf (feste Rolle
	// oder eigene Rolle), kommt nicht weiter.
	if !c.may(art) {
		writeError(w, http.StatusForbidden, "Keine Berechtigung.")
		return true
	}
	st, err := s.securityFor(ctx, userID, c.Tenant)
	if err != nil {
		writeDBError(w, "sicherheit", err)
		return true
	}
	// Bei einer Bestätigung hat handleConfirmRun die Drosselung schon gezählt.
	if approvalFrom(ctx) == nil && !s.writes.allow(userID, st.PerMinute, st.PerHour, s.now()) {
		s.adProtocol(ctx, userID, c.Tenant, "ad.drosselung", map[string]any{"art": art, "id": a.GUID, "minute": st.PerMinute, "stunde": st.PerHour})
		writeError(w, http.StatusTooManyRequests, "Zu viele Änderungen in kurzer Zeit. Bitte kurz warten; die Grenze stellt ein Admin unter Verwaltung › Active Directory ein.")
		return true
	}
	if approvalFrom(ctx) != nil {
		return false
	}
	need := false
	for _, x := range st.FourEyes {
		need = need || x == art
	}
	if !need {
		return false
	}
	raw, _ := json.Marshal(body)
	var data map[string]any
	json.Unmarshal(raw, &data)
	delete(data, "kennwort")
	path := "konten"
	if a.GUID != "" {
		action := art
		switch art {
		case "gruppe":
			action = "gruppen"
		case "angaben":
			action = "angaben"
		}
		path = "konten/" + strings.ToLower(a.GUID) + "/" + action
	}
	shown := describeRequest(c, a, data)
	var id string
	err = s.withUser(ctx, userID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO openexclusa.ad_bestaetigungen (tenant_id, art, pfad, konto_id, konto_name, daten, anzeige, beantragt_von)
			VALUES ($1, $2, $3, $4, $5, $6, $7, openexclusa.current_user_id()) RETURNING id::text`,
			c.Tenant, art, path, strings.ToLower(a.GUID), firstNonEmpty(a.Login, str(data["anmeldename"])), data, shown).Scan(&id)
	})
	if err != nil {
		writeDBError(w, "vier augen", err)
		return true
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"bestaetigung": id, "zustand": "wartet"})
	return true
}

// shownField ist eine Zeile dessen, was die zweite Person bestätigt.
type shownField struct {
	Field string `json:"feld"`
	Old   string `json:"alt,omitempty"`
	Value string `json:"wert"`
}

var guidValue = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// describeRequest macht aus den gespeicherten Daten einer Anfrage lesbare
// Zeilen: jedes Feld (Kennungen von OUs und Gruppen aufgelöst zum DN, bei
// Angaben alt → neu), damit die zweite Person sieht, was sie freigibt. Die
// Zeilen ergeben sich vollständig aus daten; ausgeführt wird genau daten.
func describeRequest(c *adContext, a ad.Account, data map[string]any) []shownField {
	resolve := func(v string) string {
		if !guidValue.MatchString(v) || c.dir == nil {
			return v
		}
		raw, err := ad.ParseGUID(v)
		if err != nil {
			return v
		}
		if e, err := c.dir.ByGUID(raw, []string{"distinguishedName"}); err == nil {
			return e.DN
		}
		return v + " (nicht gefunden)"
	}
	var format func(v any) string
	format = func(v any) string {
		switch x := v.(type) {
		case nil:
			return ""
		case string:
			return resolve(x)
		case bool:
			if x {
				return "ja"
			}
			return "nein"
		case float64:
			return strconv.FormatFloat(x, 'f', -1, 64)
		case []any:
			parts := make([]string, 0, len(x))
			for _, y := range x {
				parts = append(parts, format(y))
			}
			return strings.Join(parts, "; ")
		}
		b, _ := json.Marshal(v)
		return string(b)
	}
	current := map[string]string{"titel": a.Title, "abteilung": a.Department, "telefon": a.Phone, "mobil": a.Mobile, "mail": a.Mail,
		"buero": a.Office, "beschreibung": a.Description}
	keys := make([]string, 0, len(data))
	for k := range data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := []shownField{}
	for _, k := range keys {
		if k == "kennwort" {
			continue
		}
		if f, ok := data[k].(map[string]any); ok && k == "felder" {
			sub := make([]string, 0, len(f))
			for n := range f {
				sub = append(sub, n)
			}
			sort.Strings(sub)
			for _, n := range sub {
				out = append(out, shownField{Field: n, Old: current[n], Value: format(f[n])})
			}
			continue
		}
		out = append(out, shownField{Field: k, Value: format(data[k])})
	}
	if a.DN != "" {
		out = append([]shownField{{Field: "konto", Value: a.DN}}, out...)
	}
	return out
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}

type bestaetigung struct {
	ID         string         `json:"id"`
	Art        string         `json:"art"`
	Konto      string         `json:"konto_id,omitempty"`
	Name       string         `json:"konto"`
	Daten      map[string]any `json:"daten"`
	Anzeige    []shownField   `json:"anzeige"`
	Von        string         `json:"von"`
	VonID      string         `json:"von_id"`
	Am         time.Time      `json:"beantragt_am"`
	Status     string         `json:"status"`
	Eigene     bool           `json:"eigene"`
	Entschied  string         `json:"entschieden_von,omitempty"`
	Ergebnis   map[string]any `json:"ergebnis,omitempty"`
	Abgelaufen bool           `json:"abgelaufen"`
}

func (s *Server) handleConfirmList(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "vier augen", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		var role *string
		if err := tx.QueryRow(ctx, `SELECT openexclusa.ad_rolle($1)`, tenant).Scan(&role); err != nil {
			return 0, nil, err
		}
		if role == nil || (*role != "admin" && *role != "verwalter") {
			return 0, nil, errNotFound
		}
		rows, err := tx.Query(ctx, `SELECT b.id::text, b.art, b.konto_id, b.konto_name, b.daten, b.anzeige, coalesce(p.name, ''), b.beantragt_von::text,
				b.beantragt_am, b.status, b.beantragt_von = openexclusa.current_user_id(), coalesce(q.name, ''), b.ergebnis,
				b.beantragt_am < now() - interval '7 days'
			FROM openexclusa.ad_bestaetigungen b
			LEFT JOIN openexclusa.ad_personen($1) p ON p.user_id = b.beantragt_von
			LEFT JOIN openexclusa.ad_personen($1) q ON q.user_id = b.entschieden_von
			WHERE b.tenant_id = $1 AND (b.status IN ('offen', 'laeuft') OR b.entschieden_am > now() - interval '7 days')
			ORDER BY (b.status = 'offen') DESC, b.beantragt_am DESC LIMIT 200`, tenant)
		if err != nil {
			return 0, nil, err
		}
		defer rows.Close()
		out := []bestaetigung{}
		for rows.Next() {
			var b bestaetigung
			if err := rows.Scan(&b.ID, &b.Art, &b.Konto, &b.Name, &b.Daten, &b.Anzeige, &b.Von, &b.VonID, &b.Am, &b.Status, &b.Eigene, &b.Entschied,
				&b.Ergebnis, &b.Abgelaufen); err != nil {
				return 0, nil, err
			}
			out = append(out, b)
		}
		return http.StatusOK, map[string]any{"bestaetigungen": out}, rows.Err()
	})
}

func (s *Server) handleConfirmReject(w http.ResponseWriter, r *http.Request) {
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "vier augen", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		var t string
		if err := tx.QueryRow(ctx, `SELECT tenant_id::text FROM openexclusa.ad_bestaetigungen WHERE id = $1`, id).Scan(&t); err != nil {
			return 0, nil, err
		}
		if t != tenant {
			return 0, nil, errNotFound
		}
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_bestaetigung_ablehnen($1)`, id)
		return http.StatusNoContent, nil, err
	})
}

// handleConfirmRun: zweite Person bestätigt; die gespeicherte Anfrage läuft
// in ihrem Namen durch den passenden Handler.
func (s *Server) handleConfirmRun(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sess := sessionFrom(ctx)
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	// Drosselung vor dem Übernehmen: Gedrosselt bleibt die Anfrage offen.
	st, err := s.securityFor(ctx, sess.UserID, tenant)
	if err != nil {
		writeDBError(w, "vier augen", err)
		return
	}
	if !s.writes.allow(sess.UserID, st.PerMinute, st.PerHour, s.now()) {
		writeError(w, http.StatusTooManyRequests, "Zu viele Änderungen in kurzer Zeit. Bitte kurz warten; die Grenze stellt ein Admin unter Verwaltung › Active Directory ein.")
		return
	}
	var art, path, requester string
	var data map[string]any
	expired := false
	err = s.withUser(ctx, sess.UserID, func(tx pgx.Tx) error {
		var t string
		if err := tx.QueryRow(ctx, `SELECT tenant_id::text FROM openexclusa.ad_bestaetigungen WHERE id = $1`, id).Scan(&t); err != nil {
			return err
		}
		if t != tenant {
			return errNotFound
		}
		err := tx.QueryRow(ctx, `SELECT art, pfad, daten, beantragt_von::text FROM openexclusa.ad_bestaetigung_uebernehmen($1)`, id).
			Scan(&art, &path, &data, &requester)
		if errors.Is(err, pgx.ErrNoRows) {
			// Verfallen: Den Status „abgelaufen“ festschreiben (kein Fehler,
			// sonst rollt die Transaktion ihn zurück).
			expired = true
			return nil
		}
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "42501" {
			return &apiError{http.StatusForbidden, "Eine eigene Anfrage muss eine zweite Person bestätigen."}
		}
		if errors.As(err, &pe) && pe.Code == "55000" {
			return &apiError{http.StatusConflict, "Darüber ist schon entschieden."}
		}
		return err
	})
	if err == nil && expired {
		err = &apiError{http.StatusGone, "Die Anfrage ist älter als sieben Tage und verfallen."}
	}
	if err != nil {
		writeDBError(w, "vier augen", err)
		return
	}
	// Ab hier nicht mehr abbrechen, wenn der Browser die Verbindung trennt:
	// Die Änderung im Verzeichnis und ihr Ergebnis gehören zusammen.
	ctx = context.WithoutCancel(ctx)
	body, _ := json.Marshal(data)
	req := r.Clone(context.WithValue(ctx, fourEyesKeyT{}, &fourEyesApproval{ID: id, RequestedBy: requester}))
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	req.Header.Set("Content-Type", "application/json")
	req.SetPathValue("mandant", tenant)
	var handler http.HandlerFunc
	parts := strings.Split(path, "/")
	switch {
	case path == "konten":
		req.Method = http.MethodPost
		handler = s.handleADCreate
	case len(parts) == 3:
		req.SetPathValue("id", parts[1])
		req.Method = http.MethodPost
		switch parts[2] {
		case "gruppen":
			handler = s.handleADMembership
		case "austritt":
			handler = s.handleADExit
		case "wechsel":
			handler = s.handleADMove
		case "ablauf":
			handler = s.handleADExpiry
		case "angaben":
			req.Method = http.MethodPatch
			handler = s.handleADUpdate
		default:
			req.SetPathValue("aktion", parts[2])
			handler = s.handleADChange
		}
	}
	rec := httptest.NewRecorder()
	if handler == nil {
		writeError(rec, http.StatusBadRequest, "Unbekannte Aktion.")
	} else {
		handler(rec, req)
	}
	status := "ausgefuehrt"
	result := map[string]any{"status": rec.Code}
	if rec.Code >= 300 {
		status = "fehler"
		var e struct {
			Fehler string `json:"fehler"`
		}
		json.Unmarshal(rec.Body.Bytes(), &e)
		result["fehler"] = e.Fehler
	}
	if err := s.withUser(ctx, sess.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_bestaetigung_ergebnis($1, $2, $3)`, id, status, result)
		return err
	}); err != nil {
		slog.Error("vier augen", "bestaetigung", id, "fehler", err)
	}
	for k, v := range rec.Header() {
		w.Header()[k] = v
	}
	w.WriteHeader(rec.Code)
	w.Write(rec.Body.Bytes())
}

func (s *Server) handleSecurityGet(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "sicherheit", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		var role *string
		if err := tx.QueryRow(ctx, `SELECT openexclusa.ad_rolle($1)`, tenant).Scan(&role); err != nil {
			return 0, nil, err
		}
		if role == nil {
			return 0, nil, errNotFound
		}
		st := securitySettings{FourEyes: []string{}, PerMinute: 20, PerHour: 200}
		err := tx.QueryRow(ctx, `SELECT vier_augen, drossel_minute, drossel_stunde FROM openexclusa.ad_sicherheit_fuer($1)`, tenant).
			Scan(&st.FourEyes, &st.PerMinute, &st.PerHour)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return 0, nil, err
		}
		var own bool
		tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM openexclusa.ad_sicherheit WHERE tenant_id = $1)`, tenant).Scan(&own)
		// Vorgabe der übergeordneten Mandanten: Sie lässt sich hier nur
		// verschärfen, nicht lockern.
		var up securitySettings
		var have bool
		if err := tx.QueryRow(ctx, `SELECT vier_augen, drossel_minute, drossel_stunde, vorhanden FROM openexclusa.ad_sicherheit_fuer($1, 1)`, tenant).
			Scan(&up.FourEyes, &up.PerMinute, &up.PerHour, &have); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return 0, nil, err
		}
		out := map[string]any{"vier_augen": st.FourEyes, "drossel_minute": st.PerMinute, "drossel_stunde": st.PerHour,
			"eigene": own, "aktionen": fourEyesActions, "darf_aendern": *role == "admin"}
		if have {
			out["vorgabe"] = up
		}
		return http.StatusOK, out, nil
	})
}

func (s *Server) handleSecurityPut(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	var in securitySettings
	if !readJSON(w, r, &in) {
		return
	}
	known := map[string]bool{}
	for _, a := range fourEyesActions {
		known[a] = true
	}
	for _, a := range in.FourEyes {
		if !known[a] {
			writeError(w, http.StatusBadRequest, "Unbekannte Aktion.")
			return
		}
	}
	if in.FourEyes == nil {
		in.FourEyes = []string{}
	}
	if !uuidPattern.MatchString(tenant) || in.PerMinute < 1 || in.PerMinute > 1000 || in.PerHour < in.PerMinute || in.PerHour > 10000 {
		writeError(w, http.StatusBadRequest, "Grenzen: 1 bis 1000 je Minute, je Stunde mindestens so viele, höchstens 10000.")
		return
	}
	s.handle(w, r, "sicherheit", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireAdmin(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		_, err := tx.Exec(ctx, `INSERT INTO openexclusa.ad_sicherheit (tenant_id, vier_augen, drossel_minute, drossel_stunde) VALUES ($1, $2, $3, $4)
			ON CONFLICT (tenant_id) DO UPDATE SET vier_augen = EXCLUDED.vier_augen, drossel_minute = EXCLUDED.drossel_minute,
			drossel_stunde = EXCLUDED.drossel_stunde, updated_at = now()`, tenant, in.FourEyes, in.PerMinute, in.PerHour)
		return http.StatusNoContent, nil, err
	})
}

// --- Anker der Audit-Kette ---------------------------------------------------

type auditAnchor struct {
	Schema     int    `json:"schema"`
	Produkt    string `json:"produkt"`
	Nummer     int64  `json:"nummer"`
	Hash       string `json:"hash"`
	Zeit       string `json:"zeit"`
	Eintraege  int64  `json:"eintraege"`
	Pruefsumme string `json:"pruefsumme"`
	Signatur   string `json:"signatur"`
}

func (a auditAnchor) payload() string {
	return "openexclusa-audit-anker|1|" + itoa(a.Nummer) + "|" + a.Hash + "|" + a.Zeit + "|" + itoa(a.Eintraege)
}

func (s *Server) anchorKey() []byte { return deriveKey(s.boxKey, "openexclusa audit-anker v1") }

func (s *Server) handleAnchorCreate(w http.ResponseWriter, r *http.Request) {
	var a auditAnchor
	err := s.withUser(r.Context(), sessionFrom(r.Context()).UserID, func(tx pgx.Tx) error {
		var h []byte
		var at time.Time
		if err := tx.QueryRow(r.Context(), `SELECT chain_seq, hash, at, anzahl FROM openexclusa.audit_anker_setzen()`).Scan(&a.Nummer, &h, &at, &a.Eintraege); err != nil {
			return err
		}
		a.Hash, a.Zeit = hex.EncodeToString(h), at.UTC().Format(time.RFC3339Nano)
		return nil
	})
	if err != nil {
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "42501" {
			err = errNotFound
		}
		writeDBError(w, "audit anker", err)
		return
	}
	a.Schema, a.Produkt = 1, "OpenExclusa"
	sum := sha256.Sum256([]byte(a.payload()))
	a.Pruefsumme = hex.EncodeToString(sum[:])
	m := hmac.New(sha256.New, s.anchorKey())
	m.Write([]byte(a.payload()))
	a.Signatur = hex.EncodeToString(m.Sum(nil))
	w.Header().Set("Content-Disposition", `attachment; filename="audit-anker-`+itoa(a.Nummer)+`.json"`)
	writeJSON(w, http.StatusOK, a)
}

// VerifyAnchorFile prüft Form und Prüfsumme einer Anker-Datei (ohne
// Schlüssel; die Signatur prüft der Server).
func VerifyAnchorFile(b []byte) (seq int64, hash []byte, err error) {
	var a auditAnchor
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil || a.Schema != 1 {
		return 0, nil, errors.New("keine gültige Anker-Datei")
	}
	sum := sha256.Sum256([]byte(a.payload()))
	if !strings.EqualFold(hex.EncodeToString(sum[:]), a.Pruefsumme) {
		return 0, nil, errors.New("Prüfsumme der Anker-Datei stimmt nicht (Datei verändert?)")
	}
	h, err := hex.DecodeString(a.Hash)
	if err != nil || len(h) != 32 || a.Nummer < 1 {
		return 0, nil, errors.New("keine gültige Anker-Datei")
	}
	return a.Nummer, h, nil
}

// AnchorSigned prüft die Signatur einer Anker-Datei mit dem Hauptschlüssel
// (für audit-pruefen -anker … -schluessel …).
func AnchorSigned(master, file []byte) bool {
	var a auditAnchor
	if json.Unmarshal(file, &a) != nil {
		return false
	}
	m := hmac.New(sha256.New, deriveKey(deriveKey(master, "openexclusa secretbox v1"), "openexclusa audit-anker v1"))
	m.Write([]byte(a.payload()))
	return hmac.Equal([]byte(hex.EncodeToString(m.Sum(nil))), []byte(strings.ToLower(a.Signatur)))
}

func (s *Server) handleAnchorVerify(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "Datei zu groß.")
		return
	}
	seq, hash, err := VerifyAnchorFile(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var a auditAnchor
	json.Unmarshal(body, &a)
	m := hmac.New(sha256.New, s.anchorKey())
	m.Write([]byte(a.payload()))
	signed := hmac.Equal([]byte(hex.EncodeToString(m.Sum(nil))), []byte(strings.ToLower(a.Signatur)))
	s.handle(w, r, "audit anker", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		var op bool
		if err := tx.QueryRow(ctx, `SELECT openexclusa.is_platform_operator()`).Scan(&op); err != nil {
			return 0, nil, err
		}
		if !op {
			return 0, nil, errNotFound
		}
		var result string
		var brk *int64
		if err := tx.QueryRow(ctx, `SELECT ergebnis, bruch FROM openexclusa.audit_anker_pruefen($1, $2)`, seq, hash).Scan(&result, &brk); err != nil {
			return 0, nil, err
		}
		// ok heißt: Kette passt und die Datei stammt von dieser Installation.
		ok := result == "ok" && signed
		return http.StatusOK, map[string]any{"ergebnis": result, "bruch": brk, "signatur_gueltig": signed, "nummer": seq, "ok": ok}, nil
	})
}

// --- Fehlender Antrag --------------------------------------------------------

// handleMissingRequests: Konten in den freigegebenen OUs, die in den letzten
// Tagen angelegt wurden und zu keinem erledigten Eintritt gehören, mit der
// zuständigen (nächsthöheren) Leitung.
func (s *Server) handleMissingRequests(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	days := 90
	if v := r.URL.Query().Get("tage"); v != "" {
		n := 0
		for _, c := range v {
			if c < '0' || c > '9' || n > 10000 {
				writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
				return
			}
			n = n*10 + int(c-'0')
		}
		if n < 1 || n > 3650 {
			writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
			return
		}
		days = n
	}
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "ohne antrag", err)
		return
	}
	defer c.close()
	if c.dir == nil {
		adFail(w, "ohne antrag", errNoDirectory)
		return
	}
	known := map[string]bool{}
	var leads []leitung
	err = s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT k FROM openexclusa.ad_konten_mit_antrag($1) k`, c.Tenant)
		if err != nil {
			return err
		}
		for rows.Next() {
			var k string
			if rows.Scan(&k) == nil {
				known[strings.ToLower(k)] = true
			}
		}
		rows.Close()
		if c.Role == "admin" || c.Role == "verwalter" {
			leads, err = s.loadLeadership(r.Context(), tx, c.Tenant, false, time.Now())
		}
		return err
	})
	if err != nil {
		writeDBError(w, "ohne antrag", err)
		return
	}
	list, err := c.dir.Search(c.scope(false), ad.Filter{Limit: 2000, WithDetails: true})
	if err != nil {
		adFail(w, "ohne antrag", err)
		return
	}
	since := time.Now().AddDate(0, 0, -days)
	type row struct {
		ad.Account
		Leitung string `json:"leitung,omitempty"`
	}
	out := []row{}
	for _, a := range list {
		if a.Created == nil || a.Created.Before(since) || known[strings.ToLower(a.GUID)] {
			continue
		}
		x := row{Account: a}
		best := ""
		for _, l := range leads {
			if l.Aktiv && ad.IsUnder(a.DN, l.DN) && len(l.DN) > len(best) {
				best, x.Leitung = l.DN, firstNonEmpty(l.Name, l.Mail)
			}
		}
		out = append(out, x)
	}
	writeJSON(w, http.StatusOK, map[string]any{"konten": out, "tage": days})
}

func sha256hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
