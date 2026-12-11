// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/ad"
	"github.com/garrulus-it/openexclusa/internal/protokoll"
)

// Lebenszyklus: Wechsel (Verschieben zwischen OUs mit Gruppenabgleich nach
// Vorlage), Austritt und Wechsel mit Stichtag in der Zukunft (der
// Hintergrundlauf führt sie am Tag aus), Namensregeln mit Nummernkreis.

func todayBerlin() time.Time {
	y, m, d := time.Now().In(berlin()).Date()
	return time.Date(y, m, d, 0, 0, 0, 0, berlin())
}

// exitResult: was ein Austritt getan hat.
type exitResult struct {
	Steps   []string
	Removed []string
	Failed  []string
}

// performExit: Ablaufdatum, Vermerk in der Beschreibung, Gruppen entfernen
// (nur freigegebene), deaktivieren, wenn der Tag erreicht ist. Mit
// deferGroups bleiben Gruppen und Deaktivieren für den Tag selbst.
func performExit(c *adContext, a ad.Account, day *time.Time, removeGroups, deferToDay bool) (exitResult, error) {
	var res exitResult
	guid, _ := ad.ParseGUID(a.GUID)
	if _, err := c.dir.SetExpiry(guid, day, berlin()); err != nil {
		return res, err
	}
	res.Steps = append(res.Steps, "ablauf")
	note := "Austritt " + day.Format("02.01.2006")
	desc := strings.TrimSpace(a.Description)
	if !strings.Contains(desc, note) {
		if desc != "" {
			desc = note + " · " + desc
		} else {
			desc = note
		}
		desc = cutUTF8(desc, 256)
		if _, _, err := c.dir.Update(guid, map[string]string{"beschreibung": desc}); err == nil {
			res.Steps = append(res.Steps, "beschreibung")
		}
	}
	if deferToDay && day.After(todayBerlin()) {
		return res, nil
	}
	if removeGroups {
		for _, gdn := range a.Groups {
			if !c.inScope(gdn, true) {
				continue
			}
			g, err := c.dir.ByGUIDDN(gdn)
			if err != nil {
				res.Failed = append(res.Failed, gdn)
				continue
			}
			if _, _, err := c.dir.Membership(guid, g, false); err != nil {
				// Was der Schutz nicht entfernt (etwa „Protected Users“),
				// bleibt und steht mit dem Grund im Ergebnis.
				if ad.Denied(err) {
					gdn += " (" + err.Error() + ")"
				}
				res.Failed = append(res.Failed, gdn)
				continue
			}
			res.Removed = append(res.Removed, gdn)
		}
	}
	if !day.After(todayBerlin()) {
		if _, err := c.dir.Apply(guid, ad.Disable, "", false); err != nil {
			res.Failed = append(res.Failed, "deaktivieren: "+err.Error())
		} else {
			res.Steps = append(res.Steps, "deaktiviert")
		}
	}
	return res, nil
}

// moveResult: Ergebnis eines Wechsels.
type moveResult struct {
	From, To string
	Added    []string
	Removed  []string
	Failed   []string
}

// performMove verschiebt das Konto und gleicht die Gruppen ab: Gruppen, die
// die Vorlage der alten OU gibt und die der neuen nicht, fallen weg; was die
// neue Vorlage gibt, kommt dazu. Andere Gruppen bleiben.
func (s *Server) performMove(ctx context.Context, userID string, c *adContext, a ad.Account, target []byte, align bool, day time.Time) (moveResult, error) {
	res := moveResult{From: a.OU}
	guid, _ := ad.ParseGUID(a.GUID)
	ou, err := c.dir.OUByGUID(target)
	if err != nil {
		return res, err
	}
	if !c.inScope(ou.DN, true) || !c.inScope(a.DN, true) {
		return res, ad.ErrOutside
	}
	var oldGroups, newGroups map[string]bool
	if align {
		rows, err := s.loadTemplates(ctx, userID, c)
		if err != nil {
			return res, err
		}
		set := func(dn string) map[string]bool {
			m := map[string]bool{}
			for _, g := range effectiveTemplate(rows, dn, day).groupsBinary {
				m[string(g)] = true
			}
			return m
		}
		oldGroups, newGroups = set(a.OU), set(ou.DN)
		// Vor dem Verschieben: Verlangt der Abgleich eine Gruppe, die der
		// Schutz nicht vergibt oder nicht entfernt, scheitert der ganze
		// Wechsel, bevor sich im Verzeichnis etwas ändert (nicht halb).
		member := map[string]bool{}
		for _, dn := range a.Groups {
			if g, err := c.dir.ByGUIDDN(dn); err == nil {
				member[string(g)] = true
			}
		}
		check := func(g string, act ad.Action) error {
			if _, _, err := c.dir.Permit(act, nil, []byte(g)); ad.Denied(err) {
				return err
			}
			return nil
		}
		for g := range oldGroups {
			if !newGroups[g] && member[g] {
				if err := check(g, ad.Revoke); err != nil {
					return res, err
				}
			}
		}
		for g := range newGroups {
			if !member[g] {
				if err := check(g, ad.Grant); err != nil {
					return res, err
				}
			}
		}
	}
	after, err := c.dir.Move(guid, target)
	if err != nil {
		return res, err
	}
	res.To = after.OU
	if !align {
		return res, nil
	}
	member := map[string]bool{}
	for _, dn := range after.Groups {
		if g, err := c.dir.ByGUIDDN(dn); err == nil {
			member[string(g)] = true
		}
	}
	for g := range oldGroups {
		if newGroups[g] || !member[g] {
			continue
		}
		// Erst den Bereich prüfen, dann ändern: Gruppen außerhalb der
		// Freigaben zum Ändern bleiben unberührt (und stehen als nicht
		// abgeglichen im Ergebnis).
		e, err := c.dir.ByGUID([]byte(g), []string{"objectClass"})
		if err != nil || !c.inScope(e.DN, true) {
			res.Failed = append(res.Failed, ad.GUIDString([]byte(g)))
			continue
		}
		if _, gr, err := c.dir.Membership(guid, []byte(g), false); err != nil {
			res.Failed = append(res.Failed, e.DN)
		} else {
			res.Removed = append(res.Removed, gr.DN)
		}
	}
	for g := range newGroups {
		if member[g] {
			continue
		}
		e, err := c.dir.ByGUID([]byte(g), []string{"objectClass"})
		if err != nil || !c.inScope(e.DN, true) {
			res.Failed = append(res.Failed, ad.GUIDString([]byte(g)))
			continue
		}
		if _, gr, err := c.dir.Membership(guid, []byte(g), true); err != nil {
			res.Failed = append(res.Failed, gr.DN)
		} else {
			res.Added = append(res.Added, gr.DN)
		}
	}
	return res, nil
}

// planOperation legt einen Vorgang für einen späteren Tag an.
func (s *Server) planOperation(ctx context.Context, userID string, c *adContext, a ad.Account, kind string, day time.Time, data map[string]any) (string, error) {
	guid, _ := ad.ParseGUID(a.GUID)
	var id string
	err := s.withUser(ctx, userID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO openexclusa.ad_vorgaenge (tenant_id, directory_id, konto_guid, konto_name, art, faellig_am, daten, erstellt_von)
			VALUES ($1, $2, $3, $4, $5, $6, $7, openexclusa.current_user_id()) RETURNING id::text`,
			c.Tenant, c.DirID, guid, a.Login, kind, day.Format(dayFormat), data).Scan(&id)
	})
	var pe interface{ SQLState() string }
	if errors.As(err, &pe) && pe.SQLState() == "23505" {
		return "", &apiError{http.StatusConflict, "Für dieses Konto ist schon ein Vorgang dieser Art geplant."}
	}
	return id, err
}

// cancelOperation bricht einen eben geplanten Vorgang ab (wenn der Schritt
// im Verzeichnis danach scheitert).
func (s *Server) cancelOperation(ctx context.Context, userID, id string) {
	if err := s.withUser(ctx, userID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_vorgang_abbrechen($1)`, id)
		return err
	}); err != nil {
		slog.Warn("vorgang abbrechen", "id", id, "fehler", err)
	}
}

// cancelGroupEnd bricht die geplante Befristung einer Gruppe an einem Konto
// ab, wenn die Gruppe schon vorher entfernt wurde.
func (s *Server) cancelGroupEnd(ctx context.Context, userID, tenant string, account, group []byte) {
	if err := s.withUser(ctx, userID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT openexclusa.ad_vorgang_abbrechen(v.id) FROM openexclusa.ad_vorgaenge v
			WHERE v.tenant_id = $1 AND v.konto_guid = $2 AND v.art = 'gruppe_weg' AND v.status = 'geplant' AND v.daten->>'gruppe' = $3`,
			tenant, account, strings.ToLower(ad.GUIDString(group)))
		return err
	}); err != nil {
		slog.Warn("befristung abbrechen", "fehler", err)
	}
}

func (s *Server) handleADMove(w http.ResponseWriter, r *http.Request) {
	var in struct {
		OU     string `json:"ou_id"`
		Datum  string `json:"datum"`
		Gruppe bool   `json:"gruppen_abgleichen"`
		Grund  string `json:"grund"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	target, err := ad.ParseGUID(in.OU)
	if err != nil || len(in.Grund) > 300 || strings.ContainsAny(in.Grund, "\r\n\x00") {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	day := todayBerlin()
	if in.Datum != "" {
		d, err := parseDay(in.Datum)
		if err != nil || d == nil {
			writeError(w, http.StatusBadRequest, "Datum bitte als JJJJ-MM-TT.")
			return
		}
		day = *d
	}
	c, a, ok := s.adWriteContext(w, r, "ad wechsel")
	if !ok {
		return
	}
	defer c.close()
	if s.gateWrite(w, r, c, "wechsel", a, in) {
		return
	}
	userID := sessionFrom(r.Context()).UserID
	ou, err := c.dir.OUByGUID(target)
	if err != nil {
		adFail(w, "ad wechsel", err)
		return
	}
	if !c.inScope(ou.DN, true) {
		adFail(w, "ad wechsel", ad.ErrOutside)
		return
	}
	if day.After(todayBerlin()) {
		id, err := s.planOperation(r.Context(), userID, c, a, "wechsel", day, map[string]any{"ziel": in.OU, "ziel_dn": ou.DN,
			"gruppen_abgleichen": in.Gruppe, "grund": in.Grund})
		if err != nil {
			writeDBError(w, "ad wechsel", err)
			return
		}
		s.createOrders(context.WithoutCancel(r.Context()), userID, c, "wechsel", a, day)
		writeJSON(w, http.StatusAccepted, map[string]any{"geplant": id, "datum": day.Format(dayFormat)})
		return
	}
	res, err := s.performMove(r.Context(), userID, c, a, target, in.Gruppe, day)
	d := map[string]any{"konto": a.DN, "anmeldename": a.Login, "id": a.GUID, "von": res.From, "nach": ou.DN,
		"gruppen_dazu": res.Added, "gruppen_weg": res.Removed}
	if in.Grund != "" {
		d["grund"] = in.Grund
	}
	if err != nil {
		d["fehler"] = err.Error()
		s.adProtocol(r.Context(), userID, c.Tenant, "ad.konto.fehlgeschlagen.wechsel", d)
		adFail(w, "ad wechsel", err)
		return
	}
	if len(res.Failed) > 0 {
		d["fehler"] = res.Failed
	}
	s.adProtocol(r.Context(), userID, c.Tenant, "ad.konto.wechsel", d)
	s.createOrders(context.WithoutCancel(r.Context()), userID, c, "wechsel", a, day)
	s.recordProtocol(r.Context(), userID, c, "wechsel", a, day, protokoll.Inhalt{Von: dnPath(res.From), Nach: dnPath(ou.DN),
		GruppenDazu: dnNames(res.Added), GruppenWeg: dnNames(res.Removed), Hinweise: res.Failed, Grund: in.Grund})
	after, _ := c.dir.Account(mustGUID(a.GUID))
	writeJSON(w, http.StatusOK, map[string]any{"konto": after, "gruppen_dazu": len(res.Added), "gruppen_weg": len(res.Removed), "fehler": res.Failed})
}

func mustGUID(s string) []byte {
	g, _ := ad.ParseGUID(s)
	return g
}

// --- Vorgänge ---------------------------------------------------------------

type vorgang struct {
	ID       string         `json:"id"`
	Konto    string         `json:"konto_id"`
	Name     string         `json:"konto"`
	Art      string         `json:"art"`
	Faellig  string         `json:"faellig_am"`
	Daten    map[string]any `json:"daten"`
	Status   string         `json:"status"`
	Von      string         `json:"von"`
	Erstellt time.Time      `json:"erstellt_am"`
	Ergebnis map[string]any `json:"ergebnis,omitempty"`
}

func (s *Server) handleOperations(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	konto := r.URL.Query().Get("konto")
	var kg []byte
	if konto != "" {
		var err error
		if kg, err = ad.ParseGUID(konto); err != nil {
			writeError(w, http.StatusBadRequest, "Ungültige ID.")
			return
		}
	}
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "vorgaenge", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		var role *string
		if err := tx.QueryRow(ctx, `SELECT openexclusa.ad_rolle($1)`, tenant).Scan(&role); err != nil {
			return 0, nil, err
		}
		if role == nil {
			return 0, nil, errNotFound
		}
		rows, err := tx.Query(ctx, `SELECT v.id::text, v.konto_guid, v.konto_name, v.art, v.faellig_am, v.daten, v.status,
				coalesce(p.name, ''), v.erstellt_am, v.ergebnis
			FROM openexclusa.ad_vorgaenge v LEFT JOIN openexclusa.ad_personen($1) p ON p.user_id = v.erstellt_von
			WHERE v.tenant_id = $1 AND ($2::bytea IS NULL OR v.konto_guid = $2)
			  AND (v.status IN ('geplant', 'laeuft', 'fehler') OR v.erledigt_am > now() - interval '30 days')
			ORDER BY (v.status IN ('geplant', 'laeuft')) DESC, v.faellig_am LIMIT 200`, tenant, kg)
		if err != nil {
			return 0, nil, err
		}
		defer rows.Close()
		out := []vorgang{}
		for rows.Next() {
			var v vorgang
			var g []byte
			var day time.Time
			if err := rows.Scan(&v.ID, &g, &v.Name, &v.Art, &day, &v.Daten, &v.Status, &v.Von, &v.Erstellt, &v.Ergebnis); err != nil {
				return 0, nil, err
			}
			v.Konto, v.Faellig = ad.GUIDString(g), day.Format(dayFormat)
			out = append(out, v)
		}
		return http.StatusOK, map[string]any{"vorgaenge": out}, rows.Err()
	})
}

func (s *Server) handleOperationCancel(w http.ResponseWriter, r *http.Request) {
	tenant, id := r.PathValue("mandant"), r.PathValue("id")
	if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	var storno []stornoOrder
	s.handle(w, r, "vorgang", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		var t string
		if err := tx.QueryRow(ctx, `SELECT tenant_id::text FROM openexclusa.ad_vorgaenge WHERE id = $1`, id).Scan(&t); err != nil {
			return 0, nil, err
		}
		if t != tenant {
			return 0, nil, errNotFound
		}
		if _, err := tx.Exec(ctx, `SELECT openexclusa.ad_vorgang_abbrechen($1)`, id); err != nil {
			return 0, nil, err
		}
		cancelled, err := cancelOrders(ctx, tx, tenant, id)
		if err != nil {
			return 0, nil, err
		}
		storno = cancelled
		return http.StatusNoContent, nil, nil
	})
	for _, o := range storno {
		s.queueOrderMail(context.WithoutCancel(r.Context()), tenant, o.mail, o.nummer, "manuell", o.text, ad.Account{Login: o.konto}, todayBerlin())
	}
}

type stornoOrder struct {
	mail, text, konto string
	nummer            int64
}

// cancelOrders: Aufträge, die beim Planen des Vorgangs an Dienstleister
// gingen und noch offen sind, werden mit Vermerk abgehakt; jeder Dienstleister
// bekommt einen Storno-Auftrag (Mail nach dem Speichern).
func cancelOrders(ctx context.Context, tx pgx.Tx, tenant, opID string) ([]stornoOrder, error) {
	var kind, name string
	var guid []byte
	var created time.Time
	if err := tx.QueryRow(ctx, `SELECT art, konto_guid, konto_name, erstellt_am FROM openexclusa.ad_vorgaenge WHERE id = $1`, opID).
		Scan(&kind, &guid, &name, &created); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT a.id::text, a.nummer, a.dienstleister_id::text, a.dienstleister, d.mail
		FROM openexclusa.ad_auftraege a JOIN openexclusa.ad_dienstleister d ON d.id = a.dienstleister_id
		WHERE a.tenant_id = $1 AND a.anlass = $2 AND a.konto_id = $3 AND a.status = 'offen' AND a.erstellt_am >= $4::timestamptz - interval '1 minute'`,
		tenant, kind, strings.ToLower(ad.GUIDString(guid)), created)
	if err != nil {
		return nil, err
	}
	type open struct {
		id, provider, providerName, mail string
		nummer                           int64
	}
	var list []open
	for rows.Next() {
		var o open
		if err := rows.Scan(&o.id, &o.nummer, &o.provider, &o.providerName, &o.mail); err != nil {
			rows.Close()
			return nil, err
		}
		list = append(list, o)
	}
	rows.Close()
	var out []stornoOrder
	for _, o := range list {
		if _, err := tx.Exec(ctx, `SELECT openexclusa.ad_auftrag_erledigen($1, $2)`, o.id, "storniert: geplanter Vorgang abgebrochen"); err != nil {
			return nil, err
		}
		text := "Storno: Auftrag Nr. " + strconv.FormatInt(o.nummer, 10) + " (" + orderAnlass[kind] + ", " + name + ") entfällt, der Vorgang wurde abgebrochen."
		var nr int64
		if err := tx.QueryRow(ctx, `INSERT INTO openexclusa.ad_auftraege (tenant_id, dienstleister_id, dienstleister, anlass, konto_id, konto_name,
				text, erstellt_von) VALUES ($1, $2, $3, 'manuell', $4, $5, $6, openexclusa.current_user_id()) RETURNING nummer`,
			tenant, o.provider, o.providerName, strings.ToLower(ad.GUIDString(guid)), name, text).Scan(&nr); err != nil {
			return nil, err
		}
		out = append(out, stornoOrder{mail: o.mail, text: text, konto: name, nummer: nr})
	}
	return out, nil
}

// RunOperations führt fällige Vorgänge aus (Hintergrundlauf).
func (s *Server) RunOperations(ctx context.Context) error {
	rows, err := s.svc.Query(ctx, `SELECT id::text, tenant_id::text, directory_id::text, konto_guid, konto_name, art, daten, erstellt_von::text
		FROM openexclusa.ad_vorgaenge_holen(10)`)
	if err != nil {
		return err
	}
	type op struct {
		id, tenant, dir, name, kind, creator string
		guid                                 []byte
		data                                 map[string]any
	}
	var list []op
	for rows.Next() {
		var o op
		if err := rows.Scan(&o.id, &o.tenant, &o.dir, &o.guid, &o.name, &o.kind, &o.data, &o.creator); err != nil {
			rows.Close()
			return err
		}
		list = append(list, o)
	}
	rows.Close()
	for _, o := range list {
		action, details, err := s.runOperation(ctx, o.id, o.tenant, o.dir, o.creator, o.kind, o.guid, o.data)
		if details == nil {
			details = map[string]any{}
		}
		details["id"], details["anmeldename"] = ad.GUIDString(o.guid), o.name
		if err != nil {
			details["fehler"] = err.Error()
			action = "ad.konto.fehlgeschlagen." + o.kind
			slog.Warn("vorgang", "id", o.id, "art", o.kind, "fehler", err)
		}
		if _, e := s.svc.Exec(ctx, `SELECT openexclusa.ad_vorgang_ergebnis($1, $2, $3, $4)`, o.id, err == nil, action, details); e != nil {
			return e
		}
	}
	return nil
}

func (s *Server) runOperation(ctx context.Context, id, tenant, dirID, creator, kind string, guid []byte, data map[string]any) (string, map[string]any, error) {
	var d dirRow
	var ca string
	var rel [][]byte
	var modes []string
	var allowed bool
	if err := s.svc.QueryRow(ctx, `SELECT url, ca_pem, bind_dn, bind_pass_enc, base_dn, freigaben, modi, berechtigt FROM openexclusa.ad_vorgang_anbindung($1)`, id).
		Scan(&d.URL, &ca, &d.BindDN, &d.PassEnc, &d.BaseDN, &rel, &modes, &allowed); err != nil {
		return "", nil, errors.New("Anbindung ans Verzeichnis nicht mehr vorhanden oder abgeschaltet")
	}
	if !allowed {
		return "", nil, errors.New("Die Person, die den Vorgang geplant hat, ist deaktiviert oder nicht mehr Admin oder Verwalter; bitte neu planen")
	}
	d.ID, d.Tenant = dirID, tenant
	if ca != "" {
		d.CAPEM = &ca
	}
	cfg, err := s.dirConfig(d)
	if err != nil {
		return "", nil, err
	}
	cfg.Timeout = 15 * time.Second
	conn, err := cfg.Session(ctx)
	if err != nil {
		return "", nil, err
	}
	dir, err := s.newDirectory(ctx, conn, d, tenant)
	if err != nil {
		return "", nil, err
	}
	c := &adContext{Tenant: tenant, Role: "verwalter", DirID: dirID, BaseDN: d.BaseDN, BindDN: d.BindDN, dir: dir, connected: true}
	defer c.close()
	for i, g := range rel {
		r := adRelease{guidRaw: g, GUID: ad.GUIDString(g), Mode: modes[i]}
		if ou, err := c.dir.OUByGUID(g); err == nil {
			r.DN, r.Found = ou.DN, true
		}
		c.Releases = append(c.Releases, r)
	}
	if err := s.adServiceGuard(c); err != nil {
		return "", nil, err
	}
	a, err := c.dir.Account(guid)
	if err != nil {
		return "", nil, err
	}
	if a.Protected {
		return "", nil, ad.ErrProtected
	}
	if !c.inScope(a.DN, true) {
		return "", nil, ad.ErrOutside
	}
	switch kind {
	case "austritt":
		day := todayBerlin()
		remove, _ := data["gruppen_entfernen"].(bool)
		res, err := performExit(c, a, &day, remove, false)
		if err != nil {
			return "", nil, err
		}
		out := map[string]any{"konto": a.DN, "datum": day.Format(dayFormat), "schritte": res.Steps, "gruppen_entfernt": res.Removed}
		if len(res.Failed) > 0 {
			out["fehler"] = res.Failed
		}
		s.recordProtocol(ctx, creator, c, "austritt", a, day, protokoll.Inhalt{Schritte: exitSteps(res.Steps, day),
			GruppenWeg: dnNames(res.Removed), Hinweise: res.Failed, Grund: str(data["grund"]), Automatisch: true})
		return "ad.konto.austritt", out, nil
	case "wechsel":
		target, err := ad.ParseGUID(str(data["ziel"]))
		if err != nil {
			return "", nil, err
		}
		align, _ := data["gruppen_abgleichen"].(bool)
		res, err := s.performMove(ctx, creator, c, a, target, align, todayBerlin())
		out := map[string]any{"konto": a.DN, "von": res.From, "nach": res.To, "gruppen_dazu": res.Added, "gruppen_weg": res.Removed}
		if err != nil {
			return "", out, err
		}
		if len(res.Failed) > 0 {
			out["fehler"] = res.Failed
		}
		s.recordProtocol(ctx, creator, c, "wechsel", a, todayBerlin(), protokoll.Inhalt{Von: dnPath(res.From), Nach: dnPath(res.To),
			GruppenDazu: dnNames(res.Added), GruppenWeg: dnNames(res.Removed), Hinweise: res.Failed, Grund: str(data["grund"]), Automatisch: true})
		return "ad.konto.wechsel", out, nil
	case "gruppe_weg":
		group, err := ad.ParseGUID(str(data["gruppe"]))
		if err != nil {
			return "", nil, err
		}
		out := map[string]any{"konto": a.DN, "gruppe": str(data["gruppe_dn"]), "befristet_bis": str(data["bis"])}
		g, err := c.dir.GroupByGUID(group)
		if errors.Is(err, ad.ErrNotFound) {
			// Die Gruppe gibt es nicht mehr: nichts zu entfernen.
			out["ergebnis"] = "gruppe_fehlt"
			return "ad.konto.gruppe_weg", out, nil
		}
		if err != nil {
			return "", out, err
		}
		out["gruppe"] = g.DN
		if !c.inScope(g.DN, true) {
			return "", out, ad.ErrOutside
		}
		member := false
		for _, x := range a.Groups {
			member = member || strings.EqualFold(x, g.DN)
		}
		if !member {
			out["ergebnis"] = "schon_entfernt"
			return "ad.konto.gruppe_weg", out, nil
		}
		// Membership fragt den Schutz unmittelbar vor dem Schreiben: Ist die
		// Gruppe inzwischen eine Gruppe mit Rolle, bleibt alles, wie es ist.
		if _, _, err := c.dir.Membership(guid, group, false); err != nil {
			return "", out, err
		}
		if str(data["grund"]) != "" {
			out["grund"] = str(data["grund"])
		}
		return "ad.konto.gruppe_weg", out, nil
	}
	return "", nil, errors.New("unbekannter Vorgang")
}

func str(v any) string { s, _ := v.(string); return s }

// --- Namensregel -------------------------------------------------------------

var mustertoken = regexp.MustCompile(`\{(vorname|nachname|v|n|nr)\}`)

// Umschrift für Anmeldenamen: deutsche Umlaute ausgeschrieben, sonst der
// Grundbuchstabe (häufige lateinische Zeichen).
var loginReplacer = strings.NewReplacer("ä", "ae", "ö", "oe", "ü", "ue", "ß", "ss", " ", "-", "'", "",
	"à", "a", "á", "a", "â", "a", "ã", "a", "å", "a", "æ", "ae", "ç", "c", "č", "c", "ć", "c", "è", "e", "é", "e", "ê", "e", "ë", "e",
	"ě", "e", "ę", "e", "ì", "i", "í", "i", "î", "i", "ï", "i", "ł", "l", "ñ", "n", "ń", "n", "ň", "n", "ò", "o", "ó", "o", "ô", "o",
	"õ", "o", "ø", "o", "œ", "oe", "ř", "r", "š", "s", "ś", "s", "ş", "s", "ù", "u", "ú", "u", "û", "u", "ů", "u", "ý", "y", "ÿ", "y",
	"ž", "z", "ź", "z", "ż", "z", "ğ", "g", "ı", "i", "đ", "d")

// loginPart macht aus einem Namen einen Teil des Anmeldenamens: klein,
// Umlaute umschrieben, Akzente entfernt, nur a–z, 0–9 und Bindestrich.
func loginPart(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = loginReplacer.Replace(s)
	var b strings.Builder
	for _, c := range s {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' {
			b.WriteRune(c)
		}
	}
	return strings.Trim(b.String(), "-")
}

// renderLogin setzt ein Muster ein; nr < 0 heißt: {nr} leer lassen.
func renderLogin(pattern, vorname, nachname string, nr int64, digits int) string {
	v, n := loginPart(vorname), loginPart(nachname)
	out := mustertoken.ReplaceAllStringFunc(pattern, func(t string) string {
		switch t {
		case "{vorname}":
			return v
		case "{nachname}":
			return n
		case "{v}":
			if v == "" {
				return ""
			}
			return v[:1]
		case "{n}":
			if n == "" {
				return ""
			}
			return n[:1]
		case "{nr}":
			if nr < 0 {
				return ""
			}
			s := strconv.FormatInt(nr, 10)
			for len(s) < digits {
				s = "0" + s
			}
			return s
		}
		return ""
	})
	if len(out) > 20 {
		out = out[:20]
	}
	return strings.Trim(out, ".-_")
}

func (s *Server) handleNameRuleGet(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "namensregel", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		var role *string
		if err := tx.QueryRow(ctx, `SELECT openexclusa.ad_rolle($1)`, tenant).Scan(&role); err != nil {
			return 0, nil, err
		}
		if role == nil {
			return 0, nil, errNotFound
		}
		out := map[string]any{"muster": "{vorname}.{nachname}", "stellen": 3, "naechste_nummer": 1, "eigene": false, "darf_aendern": *role == "admin"}
		var m string
		var st int
		var nn int64
		err := tx.QueryRow(ctx, `SELECT muster, stellen, naechste_nummer FROM openexclusa.ad_namensregel WHERE tenant_id = $1`, tenant).Scan(&m, &st, &nn)
		if err == nil {
			out["muster"], out["stellen"], out["naechste_nummer"], out["eigene"] = m, st, nn, true
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return 0, nil, err
		}
		return http.StatusOK, out, nil
	})
}

func (s *Server) handleNameRulePut(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	var in struct {
		Muster  string `json:"muster"`
		Stellen int    `json:"stellen"`
		Nummer  int64  `json:"naechste_nummer"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	in.Muster = strings.TrimSpace(in.Muster)
	if !uuidPattern.MatchString(tenant) || in.Stellen < 1 || in.Stellen > 8 || in.Nummer < 0 || in.Nummer > 99999999 || len(in.Muster) > 60 ||
		!regexp.MustCompile(`^([a-z0-9._-]|\{(vorname|nachname|v|n|nr)\})+$`).MatchString(in.Muster) ||
		!strings.Contains(in.Muster, "{") {
		writeError(w, http.StatusBadRequest, "Muster aus Kleinbuchstaben, Ziffern, . _ - und {vorname} {nachname} {v} {n} {nr}.")
		return
	}
	s.handle(w, r, "namensregel", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireAdmin(ctx, tx, tenant); err != nil {
			return 0, nil, err
		}
		_, err := tx.Exec(ctx, `INSERT INTO openexclusa.ad_namensregel (tenant_id, muster, stellen, naechste_nummer) VALUES ($1, $2, $3, $4)
			ON CONFLICT (tenant_id) DO UPDATE SET muster = EXCLUDED.muster, stellen = EXCLUDED.stellen,
			naechste_nummer = EXCLUDED.naechste_nummer, updated_at = now()`, tenant, in.Muster, in.Stellen, in.Nummer)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusNoContent, nil, nil
	})
}

// handleLoginSuggest: freier Anmeldename nach der Regel des Mandanten. Ist
// er schon vergeben, wird hochgezählt (mit {nr}) oder eine Zahl angehängt.
func (s *Server) handleLoginSuggest(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	if !s.writes.allow(sess.UserID+"|vorschlag", 30, 600, s.now()) {
		writeError(w, http.StatusTooManyRequests, "Zu viele Anfragen in kurzer Zeit. Bitte kurz warten.")
		return
	}
	var in struct {
		Vorname  string `json:"vorname"`
		Nachname string `json:"nachname"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if len(in.Vorname) > 64 || len(in.Nachname) > 64 {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "anmeldename", err)
		return
	}
	defer c.close()
	if c.dir == nil {
		adFail(w, "anmeldename", errNoDirectory)
		return
	}
	pattern, digits, next := "{vorname}.{nachname}", 3, int64(1)
	s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		tx.QueryRow(r.Context(), `SELECT muster, stellen, naechste_nummer FROM openexclusa.ad_namensregel WHERE tenant_id = $1`, c.Tenant).
			Scan(&pattern, &digits, &next)
		return nil
	})
	withNr := strings.Contains(pattern, "{nr}")
	for i := 0; i < 50; i++ {
		var login string
		nr := int64(-1)
		if withNr {
			nr = next + int64(i)
			login = renderLogin(pattern, in.Vorname, in.Nachname, nr, digits)
		} else {
			login = renderLogin(pattern, in.Vorname, in.Nachname, -1, digits)
			if i > 0 {
				suffix := strconv.Itoa(i + 1)
				if len(login)+len(suffix) > 20 {
					login = login[:20-len(suffix)]
				}
				login += suffix
			}
		}
		if login == "" {
			writeError(w, http.StatusBadRequest, "Aus dem Namen lässt sich kein Anmeldename bilden.")
			return
		}
		taken, err := c.dir.LoginTaken(login)
		if err != nil {
			adFail(w, "anmeldename", err)
			return
		}
		if !taken {
			out := map[string]any{"anmeldename": login, "muster": pattern}
			if withNr {
				out["nummer"] = nr
			}
			writeJSON(w, http.StatusOK, out)
			return
		}
	}
	writeError(w, http.StatusConflict, "Kein freier Anmeldename gefunden.")
}
