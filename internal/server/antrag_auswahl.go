// SPDX-License-Identifier: AGPL-3.0-only

package server

// Formular „Eintritt melden“ ohne Mitteilung (Migration 0018): Angebot zum
// Ankreuzen (Katalog und Funktionspostfächer der eigenen Einheiten) und
// Vorschläge für „Rechte wie bei“ aus dem Verzeichnis.

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/ad"
)

func (s *Server) antragAuswahlRoutes(mux *http.ServeMux, protected func(http.HandlerFunc) http.Handler) {
	mux.Handle("GET /api/v1/antraege/{mandant}/angebot", protected(s.handleRequestOwnOffer))
	mux.Handle("GET /api/v1/antraege/{mandant}/kollegen", protected(s.handleRequestColleagues))
}

type ownOffer struct {
	ID           string `json:"id"`
	Herkunft     string `json:"herkunft"`
	Art          string `json:"art"`
	Name         string `json:"name"`
	Beschreibung string `json:"beschreibung,omitempty"`
	Einheit      string `json:"einheit"`
}

func loadOwnOffer(ctx context.Context, tx pgx.Tx, tenant string) ([]ownOffer, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, herkunft, art, name, beschreibung, einheit_dn FROM openexclusa.ad_angebot_eigen($1)`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ownOffer{}
	for rows.Next() {
		var o ownOffer
		if err := rows.Scan(&o.ID, &o.Herkunft, &o.Art, &o.Name, &o.Beschreibung, &o.Einheit); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Server) handleRequestOwnOffer(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	s.handle(w, r, "antrag angebot", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		list, err := loadOwnOffer(ctx, tx, tenant)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, map[string]any{"angebot": list}, nil
	})
}

// kollege: nur, was zum Auswählen nötig ist.
type kollege struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Login       string `json:"anmeldename"`
	Titel       string `json:"titel,omitempty"`
	Abteilung   string `json:"abteilung,omitempty"`
	Einheit     string `json:"einheit,omitempty"`
	Deaktiviert bool   `json:"deaktiviert,omitempty"`
}

// handleRequestColleagues sucht Konten für „Rechte wie bei“: IT in allen
// freigegebenen OUs, eine Leitung nur unter den Einheiten, die sie heute
// leitet. Mindestens zwei Zeichen, höchstens zehn Treffer.
func (s *Server) handleRequestColleagues(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	tenant := r.PathValue("mandant")
	if !uuidPattern.MatchString(tenant) {
		writeError(w, http.StatusBadRequest, "Ungültige ID.")
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if utf8.RuneCountInString(q) < 2 {
		writeJSON(w, http.StatusOK, map[string]any{"kollegen": []kollege{}})
		return
	}
	if utf8.RuneCountInString(q) > 64 || strings.ContainsAny(q, "\x00\r\n") {
		writeError(w, http.StatusBadRequest, "Suchtext zu lang.")
		return
	}
	if !s.writes.allow(sess.UserID+"|kollegen", 60, 2000, s.now()) {
		writeError(w, http.StatusTooManyRequests, "Zu viele Anfragen in kurzer Zeit. Bitte kurz warten.")
		return
	}
	dir, bases, done, err := s.requestDirectory(r.Context(), sess.UserID, tenant)
	if err != nil {
		adFail(w, "antrag kollegen", err)
		return
	}
	defer done()
	if dir == nil {
		writeJSON(w, http.StatusOK, map[string]any{"kollegen": []kollege{}})
		return
	}
	if len(bases) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"kollegen": []kollege{}})
		return
	}
	list, err := dir.Search(bases, ad.Filter{Text: q, Limit: 10})
	if err != nil {
		adFail(w, "antrag kollegen", err)
		return
	}
	out := make([]kollege, 0, len(list))
	for _, a := range list {
		if a.Login == "" {
			continue
		}
		out = append(out, kollege{ID: a.GUID, Name: a.Name, Login: a.Login, Titel: a.Title, Abteilung: a.Department, Einheit: ouPath(a.OU), Deaktiviert: a.Disabled})
	}
	writeJSON(w, http.StatusOK, map[string]any{"kollegen": out})
}

// requestDirectory öffnet das Verzeichnis für Anträge: Verwalter und Admins
// mit ihren Freigaben (lesen), eine Leitung nur unter den Einheiten, die sie
// heute leitet, über die Anbindung für Leitungen. dir ist nil, wenn es
// nichts zu suchen gibt; done schließt die Verbindung.
func (s *Server) requestDirectory(ctx context.Context, userID, tenant string) (dir *ad.Directory, bases []string, done func(), err error) {
	done = func() {}
	var role string
	var d dirRow
	var haveDir bool
	err = s.withUser(ctx, userID, func(tx pgx.Tx) error {
		var mine []leitung
		var err error
		role, mine, _, err = s.leadershipFilter(ctx, tx, tenant)
		if err != nil {
			return err
		}
		if role != "antrag" {
			return nil
		}
		day := time.Now().In(berlin())
		for _, l := range mine {
			if leadsOU([]leitung{l}, l.DN, day) {
				bases = append(bases, l.DN)
			}
		}
		if len(bases) == 0 {
			return nil
		}
		err = tx.QueryRow(ctx, `SELECT id::text, tenant_id::text, url, ca_pem, bind_dn, bind_pass_enc, base_dn FROM openexclusa.ad_anbindung_leitung($1)`,
			tenant).Scan(&d.ID, &d.Tenant, &d.URL, &d.CAPEM, &d.BindDN, &d.PassEnc, &d.BaseDN)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		haveDir = err == nil
		return err
	})
	if err != nil {
		return nil, nil, done, err
	}
	switch role {
	case "admin", "verwalter":
		c, err := s.adOpen(ctx, userID, tenant, true)
		if err != nil {
			return nil, nil, done, err
		}
		if c.dir == nil {
			c.close()
			return nil, nil, done, nil
		}
		bases = c.scope(false)
		if len(bases) == 0 {
			c.close()
			return nil, nil, done, nil
		}
		return c.dir, bases, c.close, nil
	case "antrag":
		if !haveDir || len(bases) == 0 {
			return nil, nil, done, nil
		}
		cfg, err := s.dirConfig(d)
		if err != nil {
			return nil, nil, done, &apiError{http.StatusBadGateway, "Das Verzeichnis ist nicht erreichbar."}
		}
		cfg.Timeout = 10 * time.Second
		conn, err := cfg.Session(ctx)
		if err != nil {
			slog.Warn("verzeichnis", "anbindung", d.ID, "fehler", err)
			return nil, nil, done, &apiError{http.StatusBadGateway, "Das Verzeichnis ist nicht erreichbar."}
		}
		dir, err := s.newDirectory(ctx, conn, d, tenant)
		if err != nil {
			conn.Close()
			return nil, nil, done, err
		}
		return dir, bases, func() { conn.Close() }, nil
	default:
		return nil, nil, done, &apiError{http.StatusForbidden, "Keine Berechtigung."}
	}
}

// ouPath macht aus einem DN einen lesbaren Pfad („Firma › Vertrieb“).
func ouPath(dn string) string {
	var parts []string
	for _, p := range strings.Split(dn, ",") {
		p = strings.TrimSpace(p)
		if len(p) > 3 && strings.EqualFold(p[:3], "OU=") {
			parts = append([]string{p[3:]}, parts...)
		}
	}
	return strings.Join(parts, " › ")
}
