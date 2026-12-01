// SPDX-License-Identifier: AGPL-3.0-only

//go:build js && wasm

// openexclusa-demo ist der echte Server von OpenExclusa für die Klick-Demo im
// Browser. Er läuft als WebAssembly in einem Service Worker (demo/sw.js).
// Statt TCP spricht er das PostgreSQL-Protokoll mit PGlite (PostgreSQL als
// WebAssembly) im selben Worker, statt eines HTTP-Listeners beantwortet er die
// Anfragen, die der Service Worker abfängt, und statt eines Domänencontrollers
// antwortet ein AD im Speicher (internal/demoad), dessen Stand in PGlite
// liegt. Alles andere ist derselbe Code wie im ausgelieferten Programm:
// dieselben Handler, dieselben Migrationen, dieselben Zeilenrichtlinien (RLS).
//
// Vom Service Worker erwartet:
//
//	globalThis.ocDemo = {
//	  pg(bytes: Uint8Array): Promise<Uint8Array>   // Nachrichten an PGlite
//	  schluessel: Uint8Array                         // 32 Byte, aus dem Demo-Bau
//	  basis: string                                  // Ursprung, z. B. https://demo.example
//	  rolle: string                                  // Datenbankrolle des Servers
//	  bereit(fetch: Function): void                  // meldet den Handler
//	}
package main

import (
	"context"
	"log/slog"
	"net"
	"net/url"
	"os"
	"syscall/js"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/garrulus-it/openexclusa/internal/server"
)

func main() {
	demo := js.Global().Get("ocDemo")
	if demo.IsUndefined() {
		panic("ocDemo fehlt")
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
	if err := run(demo); err != nil {
		demo.Call("fehler", err.Error())
		return
	}
	select {}
}

func run(demo js.Value) error {
	ctx := context.Background()
	key := make([]byte, demo.Get("schluessel").Length())
	js.CopyBytesToGo(key, demo.Get("schluessel"))
	base, err := url.Parse(demo.Get("basis").String())
	if err != nil {
		return err
	}
	rolle := demo.Get("rolle").String()
	debug = demo.Get("debug").Truthy()

	// Ein Backend, eine Verbindung: PGlite hat nur eine Sitzung. Beschreibungen
	// statt benannter vorbereiteter Anweisungen, damit nach einem Neustart des
	// Workers keine alten Namen im Weg stehen.
	cfg, err := pgxpool.ParseConfig("host=pglite user=" + rolle + " dbname=postgres sslmode=disable pool_max_conns=1")
	if err != nil {
		return err
	}
	cfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeCacheDescribe
	cfg.ConnConfig.LookupFunc = func(ctx context.Context, host string) ([]string, error) {
		return []string{host}, nil
	}
	cfg.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return newPGConn(demo.Get("pg")), nil
	}
	// PGlite meldet sich immer als Superuser an; der Server arbeitet wie im
	// Betrieb als Rolle in openexclusa_app (CheckAppRole prüft das gleich).
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "SET ROLE "+pgx.Identifier{rolle}.Sanitize())
		return err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return err
	}
	if err := server.CheckAppRole(ctx, pool); err != nil {
		return err
	}
	// PGlite hat nur eine Sitzung: Die Demo-Rolle ist Mitglied beider Rollen,
	// Sitzungs- und Dienst-Verbindung sind hier dieselbe.
	if err := server.CheckServiceRole(ctx, pool, pool); err != nil {
		return err
	}
	srv, err := aufbauen(ctx, pool, base, key)
	if err != nil {
		return err
	}
	go srv.Maintain(ctx)
	h := newBridge(srv.Handler())
	demo.Call("bereit", h.fn)
	return nil
}
