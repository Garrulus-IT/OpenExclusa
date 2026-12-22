// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/garrulus-it/openexclusa/internal/auth"
	"github.com/garrulus-it/openexclusa/internal/server"
)

// cmdVerbund: `openexclusa verbund …` (docs/verbund.md). Im Container genügt
// `docker compose exec -T openexclusa /usr/bin/openexclusa verbund …`; sonst
// braucht der Befehl die Verbindungen des Servers aus der Umgebung.
func cmdVerbund(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	appDSN, svcDSN, keyFile := os.Getenv("OPENEXCLUSA_DB"), os.Getenv("OPENEXCLUSA_DB_DIENST"), envOr("OPENEXCLUSA_SCHLUESSEL", "/etc/openexclusa/schluessel")
	if appDSN == "" && imContainerUmgebung() {
		c := containerFromEnv()
		app, err := leseGeheim(ctx, c.geheim, "server", time.Now())
		if err != nil {
			return err
		}
		svc, err := leseGeheim(ctx, c.geheim, "dienst", time.Now())
		if err != nil {
			return err
		}
		appDSN, svcDSN, keyFile = dsnFuer(c.host, "openexclusa_server", app), dsnFuer(c.host, "openexclusa_service", svc), filepath.Join(c.geheim, "schluessel")
	}
	if appDSN == "" || svcDSN == "" {
		return errors.New("OPENEXCLUSA_DB und OPENEXCLUSA_DB_DIENST setzen (wie für den Dienst) oder die Seite Verwaltung › Verbund benutzen")
	}
	key, err := auth.LoadKeyFile(keyFile)
	if err != nil {
		return err
	}
	pool, err := pgxpool.New(ctx, appDSN)
	if err != nil {
		return err
	}
	defer pool.Close()
	svc, err := pgxpool.New(ctx, svcDSN)
	if err != nil {
		return err
	}
	defer svc.Close()
	open, err := server.SetupOpen(ctx, svc)
	if err != nil {
		return err
	}
	if open {
		return errors.New("Erst die Einrichtung im Browser abschließen")
	}
	// Adresse wie beim Start des Servers: Startoptionen, Betriebsart hinter
	// einem Proxy oder die Adresse aus der Einrichtung samt eigener Wurzel.
	cfg := server.Config{}
	adresse := os.Getenv("OPENEXCLUSA_BASIS_URL")
	if adresse == "" {
		b, err := server.ReadBetrieb(ctx, svc)
		if err != nil {
			return err
		}
		adresse = b.ProxyURL
	}
	if adresse == "" {
		i, err := server.ReadInstall(ctx, svc)
		if err != nil {
			return err
		}
		if i.BaseURL == nil {
			return errors.New("Keine Adresse gespeichert: erst Adresse und HTTPS einrichten")
		}
		adresse = *i.BaseURL
		if cfg.HTTPS, err = server.LoadHTTPS(ctx, svc, key); err != nil {
			return err
		}
	}
	if cfg.BaseURL, err = url.Parse(adresse); err != nil {
		return err
	}
	srv, err := server.New(cfg, pool, svc, key)
	if err != nil {
		return err
	}
	return srv.VerbundBefehl(ctx, args, in, out)
}
