// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"net/http"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
)

// Sicherung im Betrieb mit Docker (Verwaltung › Installation › Sicherung).
//
// Das Abbild von OpenExclusa enthält kein pg_dump. Gesichert wird im
// Container der Datenbank (deploy/docker/compose.yaml): Dort liest eine
// Schleife den Plan aus openexclusa.container_sicherung, arbeitet Aufträge aus
// openexclusa.container_sicherung_lauf ab und trägt das Ergebnis ein. Der
// Server zeigt nur an und legt Aufträge an. Ohne Docker gibt es diese Seite
// nicht (unter systemd: docs/installation.md, Schritt 4).

var uhrzeitMuster = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

type sicherungPlan struct {
	Aktiv                bool   `json:"aktiv"`
	Uhrzeit              string `json:"uhrzeit"`
	Aufbewahrung         int    `json:"aufbewahrung"`
	SchluesselMitsichern bool   `json:"schluessel_mitsichern"`
}

type sicherungLauf struct {
	ID          int64      `json:"id"`
	Art         string     `json:"art"`
	Status      string     `json:"status"`
	Angefordert time.Time  `json:"angefordert"`
	Beendet     *time.Time `json:"beendet,omitempty"`
	Datei       *string    `json:"datei,omitempty"`
	Groesse     *int64     `json:"groesse,omitempty"`
	SHA256      *string    `json:"sha256,omitempty"`
	Schluessel  *bool      `json:"schluessel,omitempty"`
	Fehler      *string    `json:"fehler,omitempty"`
	VonVersion  *string    `json:"von_version,omitempty"`
	NachVersion *string    `json:"nach_version,omitempty"`
	Entfernt    *time.Time `json:"entfernt,omitempty"`
}

// Die Schleife im Datenbank-Container meldet sich alle 30 Sekunden; nach
// drei Minuten ohne Lebenszeichen gilt sie als ausgefallen.
const sicherungLebenszeichen = 3 * time.Minute

func (s *Server) handleSicherungGet(w http.ResponseWriter, r *http.Request) {
	s.handle(w, r, "installation", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireOperator(ctx, tx); err != nil {
			return 0, nil, err
		}
		if !s.cfg.Container {
			return http.StatusOK, map[string]any{"container": false}, nil
		}
		var p sicherungPlan
		var lz *time.Time
		var ziel *string
		var frei *int64
		if err := tx.QueryRow(ctx, `SELECT aktiv, uhrzeit, aufbewahrung, schluessel_mitsichern, lebenszeichen, ziel, frei_bytes
			FROM openexclusa.container_sicherung_lesen()`).Scan(&p.Aktiv, &p.Uhrzeit, &p.Aufbewahrung, &p.SchluesselMitsichern,
			&lz, &ziel, &frei); err != nil {
			return 0, nil, err
		}
		rows, err := tx.Query(ctx, `SELECT id, art, status, angefordert, beendet, datei, groesse, sha256, schluessel, fehler,
			von_version, nach_version, entfernt FROM openexclusa.container_sicherung_laeufe(30)`)
		if err != nil {
			return 0, nil, err
		}
		laeufe, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (sicherungLauf, error) {
			var l sicherungLauf
			err := row.Scan(&l.ID, &l.Art, &l.Status, &l.Angefordert, &l.Beendet, &l.Datei, &l.Groesse, &l.SHA256,
				&l.Schluessel, &l.Fehler, &l.VonVersion, &l.NachVersion, &l.Entfernt)
			return l, err
		})
		if err != nil {
			return 0, nil, err
		}
		erreichbar := lz != nil && s.now().Sub(*lz) < sicherungLebenszeichen
		return http.StatusOK, map[string]any{"container": true, "plan": p, "lebenszeichen": lz, "schleife_aktiv": erreichbar,
			"ziel": ziel, "frei_bytes": frei, "laeufe": laeufe}, nil
	})
}

// handleSicherungPut ändert den Plan, nur mit frischem Code aus der App.
func (s *Server) handleSicherungPut(w http.ResponseWriter, r *http.Request) {
	var in struct {
		sicherungPlan
		Code string `json:"code"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	fail := func(err error) { writeDBError(w, "installation", err) }
	if !s.cfg.Container {
		fail(badRequest("Die Sicherung im Browser gibt es nur im Betrieb mit Docker."))
		return
	}
	if err := s.withUser(r.Context(), sessionFrom(r.Context()).UserID, func(tx pgx.Tx) error {
		return requireOperator(r.Context(), tx)
	}); err != nil {
		fail(err)
		return
	}
	if !uhrzeitMuster.MatchString(in.Uhrzeit) {
		fail(badRequest("Uhrzeit bitte als HH:MM, z. B. 02:30."))
		return
	}
	if in.Aufbewahrung < 1 || in.Aufbewahrung > 365 {
		fail(badRequest("Aufbewahrung bitte zwischen 1 und 365 Sicherungen."))
		return
	}
	if err := s.confirmCode(r, in.Code); err != nil {
		fail(err)
		return
	}
	s.handle(w, r, "installation", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if _, err := tx.Exec(ctx, `SELECT openexclusa.container_sicherung_setzen($1, $2::time, $3, $4)`,
			in.Aktiv, in.Uhrzeit, in.Aufbewahrung, in.SchluesselMitsichern); err != nil {
			return 0, nil, err
		}
		return http.StatusOK, map[string]any{"ok": true}, nil
	})
}

// handleSicherungJetzt legt einen Auftrag „Jetzt sichern“ an. Kein Code
// nötig: Eine zusätzliche Sicherung ändert nichts und schadet nicht.
func (s *Server) handleSicherungJetzt(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.Container {
		writeDBError(w, "installation", badRequest("Die Sicherung im Browser gibt es nur im Betrieb mit Docker."))
		return
	}
	s.handle(w, r, "installation", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		var id int64
		if err := tx.QueryRow(ctx, `SELECT openexclusa.container_sicherung_anfordern()`).Scan(&id); err != nil {
			return 0, nil, err
		}
		return http.StatusAccepted, map[string]any{"lauf": id}, nil
	})
}
