// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"

	"github.com/go-ldap/ldap/v3"
	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/ad"
)

// Schutzregeln der Installation für das Paket ad. Jede Verbindung, über die
// OpenExclusa im Verzeichnis liest oder schreibt, entsteht über newDirectory
// und trägt damit dieselben Regeln: Anfragen aus der Oberfläche, die
// Ausführung nach einer Vier-Augen-Freigabe (sie läuft durch dieselben
// Handler) und die geplanten Vorgänge im Hintergrund.

// adPolicy liest, was das Verzeichnis nicht weiß: die Gruppen, die Rechte in
// OpenExclusa vergeben, und die Konten von Personen mit Rechten. Gelesen wird
// mit der Dienst-Rolle, für jede Person dasselbe.
func (s *Server) adPolicy(ctx context.Context) (ad.Policy, error) {
	p := ad.Policy{Rights: map[string]bool{}}
	rows, err := s.svc.Query(ctx, `SELECT openexclusa.ad_rollengruppen()`)
	if err != nil {
		return p, err
	}
	if p.RoleGroups, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return p, err
	}
	rows, err = s.svc.Query(ctx, `SELECT external_id, email FROM openexclusa.ad_konten_mit_rechten()`)
	if err != nil {
		return p, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, mail string
		if err := rows.Scan(&id, &mail); err != nil {
			return p, err
		}
		if id != "" {
			p.Rights["guid:"+id] = true
		}
		if mail != "" {
			p.Rights["mail:"+mail] = true
		}
	}
	return p, rows.Err()
}

// newDirectory macht aus einer angemeldeten Verbindung das Verzeichnis mit
// den Schutzregeln. Schlägt das Lesen der Regeln fehl, gibt es kein
// Verzeichnis (und die Verbindung wird geschlossen).
func (s *Server) newDirectory(ctx context.Context, conn *ldap.Conn, d dirRow) (*ad.Directory, error) {
	p, err := s.adPolicy(ctx)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return &ad.Directory{Conn: conn, BaseDN: d.BaseDN, BindDN: d.BindDN, Policy: p}, nil
}
