// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net/url"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/garrulus-it/openexclusa/internal/demoad"
	"github.com/garrulus-it/openexclusa/internal/server"
)

// aufbauen lädt das Beispiel-AD aus der Tabelle demo.verzeichnis und startet
// den echten Server mit diesem Verzeichnis statt einer Netzverbindung. Jede
// Änderung am Verzeichnis wird zurück in die Tabelle geschrieben (zusammen-
// gefasst, im Hintergrund).
func aufbauen(ctx context.Context, pool *pgxpool.Pool, base *url.URL, key []byte) (*server.Server, error) {
	var stand []byte
	var zert, schl string
	if err := pool.QueryRow(ctx, `SELECT stand, zert, schluessel FROM demo.verzeichnis WHERE id = 1`).Scan(&stand, &zert, &schl); err != nil {
		return nil, err
	}
	v, err := demoad.Laden(stand)
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair([]byte(zert), []byte(schl))
	if err != nil {
		return nil, err
	}
	spar := make(chan struct{}, 1)
	v.Geaendert = func() {
		select {
		case spar <- struct{}{}:
		default:
		}
	}
	go func() {
		for range spar {
			raw, err := v.Speichern()
			if err == nil {
				_, err = pool.Exec(ctx, `UPDATE demo.verzeichnis SET stand = $1 WHERE id = 1`, raw)
			}
			if err != nil {
				slog.Warn("demo: Verzeichnis nicht gespeichert", "fehler", err)
			}
		}
	}()
	return server.New(server.Config{BaseURL: base, DirectoryDial: v.Dialer(cert)}, pool, pool, key)
}
