// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/ad"
)

// Vorlagen je OU für neue Konten. Die Oberfläche wählt beim Anlegen die
// Vorlage der nächsten OU nach oben; der Server prüft beim Anlegen ohnehin
// jede Gruppe und die Freigabe.

type adVorlage struct {
	ID           string     `json:"id"`
	OU           string     `json:"ou_id"`
	DN           string     `json:"dn"`
	Gefunden     bool       `json:"gefunden"`
	Gruppen      []ad.Group `json:"gruppen"`
	Abteilung    string     `json:"abteilung"`
	Titel        string     `json:"titel"`
	UPNSuffix    string     `json:"upn_suffix"`
	Beschreibung string     `json:"beschreibung"`
	Wechseln     bool       `json:"wechseln"`
	Aktiv        bool       `json:"aktiv"`
	GueltigAb    string     `json:"gueltig_ab"`
	GruppenOhne  []ad.Group `json:"gruppen_ohne"`
	// UPNUnzulaessig: Die gespeicherte UPN-Endung kennt das Verzeichnis für
	// diese OU nicht (mehr); beim Anlegen damit lehnt der Server ab.
	UPNUnzulaessig bool `json:"upn_unzulaessig,omitempty"`
}

func (s *Server) handleADTemplates(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	c, err := s.adOpen(r.Context(), sess.UserID, r.PathValue("mandant"), true)
	if err != nil {
		adFail(w, "ad vorlagen", err)
		return
	}
	defer c.close()
	if c.dir == nil {
		adFail(w, "ad vorlagen", errNoDirectory)
		return
	}
	type row struct {
		v      adVorlage
		ou     []byte
		groups [][]byte
		ohne   [][]byte
		ab     time.Time
	}
	var rows []row
	err = s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		q, err := tx.Query(r.Context(), `SELECT id::text, ou_guid, dn, gruppen, abteilung, titel, upn_suffix, beschreibung, wechseln, aktiv,
				gueltig_ab, gruppen_ohne
			FROM openexclusa.ad_vorlagen WHERE tenant_id = $1 AND directory_id = $2 ORDER BY dn, gueltig_ab`, c.Tenant, c.DirID)
		if err != nil {
			return err
		}
		defer q.Close()
		for q.Next() {
			var x row
			if err := q.Scan(&x.v.ID, &x.ou, &x.v.DN, &x.groups, &x.v.Abteilung, &x.v.Titel, &x.v.UPNSuffix, &x.v.Beschreibung,
				&x.v.Wechseln, &x.v.Aktiv, &x.ab, &x.ohne); err != nil {
				return err
			}
			rows = append(rows, x)
		}
		return q.Err()
	})
	if err != nil {
		writeDBError(w, "ad vorlagen", err)
		return
	}
	out := []adVorlage{}
	for _, x := range rows {
		x.v.OU = ad.GUIDString(x.ou)
		if o, err := c.dir.OUByGUID(x.ou); err == nil {
			x.v.DN, x.v.Gefunden = o.DN, true
			x.v.UPNUnzulaessig = errors.Is(c.dir.CheckUPNSuffix(x.v.UPNSuffix, o.DN), ad.ErrUPNSuffix)
		}
		x.v.GueltigAb = x.ab.Format(dayFormat)
		x.v.Gruppen, x.v.GruppenOhne = []ad.Group{}, []ad.Group{}
		for _, g := range x.groups {
			if e, err := c.dir.ByGUID(g, []string{"cn"}); err == nil {
				x.v.Gruppen = append(x.v.Gruppen, ad.Group{GUID: ad.GUIDString(g), DN: e.DN, Name: e.GetAttributeValue("cn")})
			}
		}
		for _, g := range x.ohne {
			if e, err := c.dir.ByGUID(g, []string{"cn"}); err == nil {
				x.v.GruppenOhne = append(x.v.GruppenOhne, ad.Group{GUID: ad.GUIDString(g), DN: e.DN, Name: e.GetAttributeValue("cn")})
			}
		}
		out = append(out, x.v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"vorlagen": out})
}

func (s *Server) handleADTemplatePut(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	var in struct {
		OU           string   `json:"ou_id"`
		Gruppen      []string `json:"gruppen"`
		Abteilung    string   `json:"abteilung"`
		Titel        string   `json:"titel"`
		UPNSuffix    string   `json:"upn_suffix"`
		Beschreibung string   `json:"beschreibung"`
		Wechseln     bool     `json:"wechseln"`
		Aktiv        bool     `json:"aktiv"`
		GueltigAb    string   `json:"gueltig_ab"`
		GruppenOhne  []string `json:"gruppen_ohne"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	ab := alwaysDay
	if in.GueltigAb != "" {
		var err error
		if ab, err = time.Parse(dayFormat, in.GueltigAb); err != nil {
			writeError(w, http.StatusBadRequest, "Datum bitte als JJJJ-MM-TT.")
			return
		}
	}
	ou, err := ad.ParseGUID(in.OU)
	if err != nil || len(in.Gruppen) > 50 || len(in.GruppenOhne) > 50 {
		writeError(w, http.StatusBadRequest, "Ungültige Eingabe.")
		return
	}
	for _, v := range []*string{&in.Abteilung, &in.Titel, &in.UPNSuffix, &in.Beschreibung} {
		*v = strings.TrimSpace(*v)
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
	if c.Role != "admin" {
		writeError(w, http.StatusForbidden, "Keine Berechtigung.")
		return
	}
	o, err := c.dir.OUByGUID(ou)
	if err != nil {
		adFail(w, "ad vorlage", err)
		return
	}
	if !c.inScope(o.DN, true) {
		adFail(w, "ad vorlage", ad.ErrOutside)
		return
	}
	// UPN-Endung: nur, was das Verzeichnis für die Domäne oder diese OU kennt.
	if err := c.dir.CheckUPNSuffix(in.UPNSuffix, o.DN); err != nil {
		adFail(w, "ad vorlage", err)
		return
	}
	groups := [][]byte{}
	for _, g := range in.Gruppen {
		gg, err := ad.ParseGUID(g)
		if err != nil {
			writeError(w, http.StatusBadRequest, "Ungültige ID.")
			return
		}
		// Wie beim Vergeben: vorhanden, zum Ändern freigegeben und vom Schutz
		// zugelassen. Was später dazukommt (eine Gruppe wird Rollengruppe),
		// fängt die Prüfung beim Anwenden ab.
		if _, err := grantableGroup(c, gg); err != nil {
			adFail(w, "ad vorlage", err)
			return
		}
		groups = append(groups, gg)
	}
	// Abgewählte Gruppen: nur GUIDs, sie müssen nicht im Bereich liegen (sie
	// werden nur nicht vererbt).
	without := [][]byte{}
	for _, g := range in.GruppenOhne {
		gg, err := ad.ParseGUID(g)
		if err != nil {
			writeError(w, http.StatusBadRequest, "Ungültige ID.")
			return
		}
		without = append(without, gg)
	}
	var id string
	err = s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `INSERT INTO openexclusa.ad_vorlagen (tenant_id, directory_id, ou_guid, dn, gruppen, abteilung, titel,
				upn_suffix, beschreibung, wechseln, aktiv, gueltig_ab, gruppen_ohne)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
			ON CONFLICT (directory_id, ou_guid, gueltig_ab) DO UPDATE SET dn = EXCLUDED.dn, gruppen = EXCLUDED.gruppen, abteilung = EXCLUDED.abteilung,
				titel = EXCLUDED.titel, upn_suffix = EXCLUDED.upn_suffix, beschreibung = EXCLUDED.beschreibung,
				wechseln = EXCLUDED.wechseln, aktiv = EXCLUDED.aktiv, gruppen_ohne = EXCLUDED.gruppen_ohne, updated_at = now()
			RETURNING id::text`, c.Tenant, c.DirID, ou, o.DN, groups, in.Abteilung, in.Titel, in.UPNSuffix, in.Beschreibung,
			in.Wechseln, in.Aktiv, ab, without).Scan(&id)
	})
	if err != nil {
		writeDBError(w, "ad vorlage", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": id})
}

func (s *Server) handleADTemplateDelete(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	id, tenant := r.PathValue("id"), r.PathValue("mandant")
	if !uuidPattern.MatchString(id) || !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	err := s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		if err := requireAdmin(r.Context(), tx, tenant); err != nil {
			return err
		}
		tag, err := tx.Exec(r.Context(), `DELETE FROM openexclusa.ad_vorlagen WHERE id = $1 AND tenant_id = $2`, id, tenant)
		if err == nil && tag.RowsAffected() != 1 {
			return errNotFound
		}
		return err
	})
	if err != nil {
		writeDBError(w, "ad vorlage", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"zustand": "ok"})
}
