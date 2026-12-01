// SPDX-License-Identifier: AGPL-3.0-only

package server

// Personenakte: Zu einem Konto zeigt OpenExclusa auf einer Seite, was die
// anderen Programme über die Person wissen. Schlüssel ist die objectGUID;
// gespeichert wird hier nichts, jedes Öffnen fragt neu (Verweise statt
// Kopien). Nur Admins und Verwalter; jedes Öffnen steht im Audit-Log.
//
//   - OpenInventar: Geräte, die die Person hat und hatte
//   - OpenPforte: Tickets mit Bezug auf die Person (nicht selbst gemeldete)
//   - OpenChronik: Anleitungen zur Organisationseinheit, ohne Personendaten

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/ad"
	"github.com/garrulus-it/openexclusa/internal/i18n"
)

// aktenTeil: Stand einer Quelle. aus = nicht angebunden, ok, unbekannt =
// nicht erreichbar oder abgelehnt (fehler sagt warum).
type aktenTeil struct {
	Status string `json:"status"`
	Fehler string `json:"fehler,omitempty"`
	Daten  any    `json:"daten,omitempty"`
}

// wikiQuery setzt Einheit und Abteilung in die Vorlage für die Suche ein.
// Mehr über die Person geht nicht an das Wiki.
func wikiQuery(tpl string, a ad.Account) string {
	einheit := ""
	if a.OU != "" {
		einheit = dnName(a.OU)
	}
	q := strings.NewReplacer("{einheit}", einheit, "{abteilung}", a.Department).Replace(tpl)
	return strings.Join(strings.Fields(q), " ")
}

func (s *Server) handlePersonRecord(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	tenant := r.PathValue("mandant")
	c, err := s.adOpen(r.Context(), sess.UserID, tenant, true)
	if err != nil {
		adFail(w, "personenakte", err)
		return
	}
	defer c.close()
	if c.Role != "admin" && c.Role != "verwalter" {
		writeError(w, http.StatusForbidden, "Die Personenakte sehen nur Admins und Verwalter.")
		return
	}
	if c.dir == nil {
		adFail(w, "personenakte", errNoDirectory)
		return
	}
	a, err := c.account(r.PathValue("id"), false)
	if err != nil {
		adFail(w, "personenakte", err)
		return
	}
	l, err := s.loadLinks(r.Context(), c.Tenant)
	if err != nil {
		internalError(w, "personenakte", err)
		return
	}
	// Erst ins Audit-Log, dann die Daten: Ohne Eintrag keine Akte.
	quellen := []string{}
	for _, q := range []struct {
		name string
		an   bool
	}{{"inventar", l.InvAktiv}, {"tickets", l.TicketAktiv}, {"wissen", l.WikiAktiv}} {
		if q.an {
			quellen = append(quellen, q.name)
		}
	}
	if err := s.withUser(r.Context(), sess.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), `SELECT openexclusa.ad_protokoll($1, $2, $3)`, c.Tenant, "ad.personenakte.angesehen",
			map[string]any{"konto": a.DN, "anmeldename": a.Login, "id": a.GUID, "quellen": quellen})
		return err
	}); err != nil {
		slog.Error("personenakte audit", "fehler", err)
		writeError(w, http.StatusInternalServerError, "Die Akte kann gerade nicht ins Audit-Log; deshalb wird sie nicht gezeigt.")
		return
	}
	lang := langOf(w)
	guid := strings.ToLower(a.GUID)
	out := map[string]*aktenTeil{"geraete": {Status: "aus"}, "tickets": {Status: "aus"}, "wissen": {Status: "aus"}}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	run := func(teil *aktenTeil, fn func() (any, error)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d, err := fn()
			if err != nil {
				teil.Status, teil.Fehler = "unbekannt", i18n.Meldung(lang, err.Error())
				return
			}
			teil.Status, teil.Daten = "ok", d
		}()
	}
	if l.InvAktiv {
		run(out["geraete"], func() (any, error) { return s.inventarFor(l).Personengeraete(ctx, guid) })
	}
	if l.TicketAktiv {
		run(out["tickets"], func() (any, error) { return s.pforteFor(l).ZuPerson(ctx, guid) })
	}
	suche := ""
	if l.WikiAktiv {
		suche = wikiQuery(l.WikiSuche, a)
		if suche != "" {
			run(out["wissen"], func() (any, error) { return s.wikiFor(l).Suche(ctx, suche, 5) })
		}
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"geraete": out["geraete"], "tickets": out["tickets"], "wissen": out["wissen"],
		"wissen_suche": suche, "frist_monate": l.FristMonate})
}

// ExpireProtocols: Löschfrist der Protokolle (täglicher Lauf).
func (s *Server) ExpireProtocols(ctx context.Context) error {
	var n int
	if err := s.svc.QueryRow(ctx, `SELECT openexclusa.ad_protokolle_frist()`).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		slog.Info("löschfrist protokolle", "anonymisiert", n)
	}
	return nil
}
