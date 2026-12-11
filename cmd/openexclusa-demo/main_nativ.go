// SPDX-License-Identifier: AGPL-3.0-only

//go:build !(js && wasm)

// Für den Bau der Klick-Demo (demo/bauen.mjs) läuft dasselbe Programm auf dem
// Rechner:
//
//	openexclusa-demo anlegen      # Beispiel-AD und Zertifikate als JSON
//	openexclusa-demo starten -dsn … -adresse 127.0.0.1:port -basis-url … -schluessel datei
//
// starten ist der Server der Demo mit HTTP statt Service Worker; über ihn legt
// bauen.mjs die Beispieldaten an, wie die Oberfläche es täte.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/garrulus-it/openexclusa/internal/auth"
	"github.com/garrulus-it/openexclusa/internal/demoad"
	"github.com/garrulus-it/openexclusa/internal/server"
)

// Rechnername des Beispiel-Domänencontrollers (wird nie aufgelöst).
const host = "dc1.beispiel.example"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "openexclusa-demo:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("anlegen oder starten")
	}
	switch args[0] {
	case "anlegen":
		fs := flag.NewFlagSet("anlegen", flag.ContinueOnError)
		kennwort := fs.String("dienst-kennwort", "", "Kennwort des Dienstkontos im Beispiel-AD")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *kennwort == "" {
			return errors.New("-dienst-kennwort fehlt")
		}
		v, b := demoad.NeuesBeispiel(*kennwort)
		z, err := demoad.NeueZertifikate(host)
		if err != nil {
			return err
		}
		stand, err := v.Speichern()
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{
			"stand": string(stand), "zert": z.Zert, "schluessel": z.Schluessel, "ca": z.CA, "url": "ldaps://" + host,
			"basis": b.Basis, "dienstkonto": b.Dienstkonto, "suffix": b.Suffix, "netbios": b.NetBIOS,
			"rollengruppe": v.DN("OpenExclusa-Admins"),
			"ous": map[string]string{"mitarbeitende": v.DN("Mitarbeitende"), "gruppen": v.DN("Gruppen"),
				"vertrieb": v.DN("Vertrieb"), "technik": v.DN("Technik"), "verwaltung": v.DN("Verwaltung"),
				"werkstatt": v.DN("Werkstatt"), "ausgeschieden": v.DN("Ausgeschieden")},
		})
	case "starten":
		fs := flag.NewFlagSet("starten", flag.ContinueOnError)
		dsn := fs.String("dsn", "", "Verbindung zu PGlite (pglite-socket)")
		adresse := fs.String("adresse", "127.0.0.1:8099", "Adresse")
		basis := fs.String("basis-url", "", "öffentliche Adresse")
		schluessel := fs.String("schluessel", "", "Datei mit dem Hauptschlüssel")
		rolle := fs.String("rolle", "demo_server", "Datenbankrolle")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		key, err := auth.LoadKeyFile(*schluessel)
		if err != nil {
			return err
		}
		base, err := url.Parse(*basis)
		if err != nil {
			return err
		}
		cfg, err := pgxpool.ParseConfig(*dsn + " pool_max_conns=1")
		if err != nil {
			return err
		}
		cfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeCacheDescribe
		cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
			_, err := c.Exec(ctx, "SET ROLE "+pgx.Identifier{*rolle}.Sanitize())
			return err
		}
		ctx := context.Background()
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			return err
		}
		if err := server.CheckAppRole(ctx, pool); err != nil {
			return err
		}
		srv, err := aufbauen(ctx, pool, base, key)
		if err != nil {
			return err
		}
		go srv.Maintain(ctx)
		slog.Info("Demo-Server", "adresse", *adresse)
		hs := &http.Server{Addr: *adresse, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
		return hs.ListenAndServe()
	}
	return errors.New("anlegen oder starten")
}
