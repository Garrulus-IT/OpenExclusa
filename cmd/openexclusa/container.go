// SPDX-License-Identifier: AGPL-3.0-only

package main

// Betrieb mit Docker (deploy/docker/compose.yaml):
//
//	openexclusa container
//
// Ein Aufruf erledigt, was unter Linux `installieren` und systemd tun:
//
//  1. Zugangsdaten und Hauptschlüssel aus dem Ordner OPENEXCLUSA_GEHEIM
//     (Vorgabe /geheim) lesen. Der Container der Datenbank legt sie beim
//     ersten Start an (Dateien mit Rechten 0400, nie in compose.yaml).
//  2. Warten, bis die Datenbank antwortet (höchstens zwei Minuten).
//  3. Stehen Migrationen an und gibt es schon Daten: vorher eine Sicherung
//     im Container der Datenbank anfordern und abwarten. Schlägt sie fehl,
//     wird nichts migriert.
//  4. Migrieren.
//  5. Solange die Einrichtung offen ist, den Einmal-Link ins Log schreiben
//     (docker compose logs).
//  6. Starten: HTTPS durch OpenExclusa auf Port 8443 im Container oder,
//     nach Umstellen im Browser, hinter einem Reverse Proxy auf Port 8080
//     (HTTP). Ein Neustart für eine neue Adresse geschieht im Prozess.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/garrulus-it/openexclusa/internal/auth"
	"github.com/garrulus-it/openexclusa/internal/db"
	"github.com/garrulus-it/openexclusa/internal/server"
	"github.com/garrulus-it/openexclusa/internal/version"
)

// Ports im Container; nach außen legt sie compose.yaml fest.
const (
	containerHTTPS = ":8443"
	containerProxy = ":8080"
)

// imContainer: Betrieb mit `openexclusa container` (Sicherung im Browser,
// feste Ports im Container).
var imContainer bool

// containerConfig: alles, was der Container aus der Umgebung und dem Ordner
// mit den Geheimnissen braucht.
type containerConfig struct {
	geheim     string // Ordner mit eigentuemer, server, dienst, schluessel
	host       string // Name des Datenbank-Containers
	portAussen string // Port des Docker-Hosts für den Link
	namen      []string
}

// imContainerUmgebung: läuft der Befehl im Container (docker compose exec)?
func imContainerUmgebung() bool {
	_, err := os.Stat("/.dockerenv")
	return err == nil || os.Getenv("OPENEXCLUSA_GEHEIM") != ""
}

func containerFromEnv() containerConfig {
	c := containerConfig{
		geheim:     envOr("OPENEXCLUSA_GEHEIM", "/geheim"),
		host:       envOr("OPENEXCLUSA_DB_HOST", "db"),
		portAussen: envOr("OPENEXCLUSA_PORT", "8443"),
	}
	for _, n := range strings.Split(os.Getenv("OPENEXCLUSA_NAMEN"), ",") {
		if n = strings.TrimSpace(strings.ToLower(n)); n != "" {
			c.namen = append(c.namen, n)
		}
	}
	return c
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

// dsnFuer baut die Verbindung für eine Rolle. Das Passwort steht in
// einfachen Anführungszeichen (libpq-Format), damit kein Zeichen die Angabe
// aufbricht. Die Verbindung bleibt im Netz der Compose-Datei; die Datenbank
// ist nach außen nicht veröffentlicht.
func dsnFuer(host, rolle, passwort string) string {
	esc := strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(passwort)
	return fmt.Sprintf("host=%s port=5432 user=%s password='%s' dbname=openexclusa sslmode=disable connect_timeout=5", host, rolle, esc)
}

// leseGeheim liest eine Datei aus dem Ordner mit den Geheimnissen und wartet,
// bis der Container der Datenbank sie angelegt hat.
func leseGeheim(ctx context.Context, dir, name string, bis time.Time) (string, error) {
	p := filepath.Join(dir, name)
	for {
		b, err := os.ReadFile(p)
		if err == nil && len(strings.TrimSpace(string(b))) > 0 {
			return strings.TrimSpace(string(b)), nil
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("%s: %w", p, err)
		}
		if time.Now().After(bis) {
			return "", fmt.Errorf("%s fehlt: Der Container der Datenbank legt die Datei beim ersten Start an (docker compose logs db)", p)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

func cmdContainer(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("container", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	c := containerFromEnv()
	bis := time.Now().Add(2 * time.Minute)
	pw := map[string]string{}
	for _, n := range []string{"eigentuemer", "server", "dienst"} {
		v, err := leseGeheim(ctx, c.geheim, n, bis)
		if err != nil {
			return err
		}
		pw[n] = v
	}
	keyFile := filepath.Join(c.geheim, "schluessel")
	if _, err := leseGeheim(ctx, c.geheim, "schluessel", bis); err != nil {
		return err
	}
	key, err := auth.LoadKeyFile(keyFile)
	if err != nil {
		return err
	}
	ownerDSN := dsnFuer(c.host, "openexclusa_owner", pw["eigentuemer"])
	conn, err := waitForDB(ctx, ownerDSN, bis)
	if err != nil {
		return err
	}
	if err := migrateWithBackup(ctx, conn, out); err != nil {
		conn.Close(ctx)
		return err
	}
	appDSN := dsnFuer(c.host, "openexclusa_server", pw["server"])
	svcDSN := dsnFuer(c.host, "openexclusa_service", pw["dienst"])
	if err := printContainerLink(ctx, conn, svcDSN, key, c, out); err != nil {
		conn.Close(ctx)
		return err
	}
	conn.Close(ctx)

	// cmdServe liest die Verbindungen aus der Umgebung, wie unter systemd.
	os.Setenv("OPENEXCLUSA_DB", appDSN)
	os.Setenv("OPENEXCLUSA_DB_DIENST", svcDSN)
	os.Setenv("OPENEXCLUSA_SCHLUESSEL", keyFile)
	os.Unsetenv("OPENEXCLUSA_BASIS_URL") // Betriebsart kommt aus dem Browser
	imContainer = true
	if p, err := strconv.Atoi(c.portAussen); err == nil && p > 0 && p < 65536 {
		server.PortAussen = p
	}
	for {
		err := cmdServe(ctx, nil)
		if !errors.Is(err, errRestart) {
			return err
		}
		slog.Info("Neustart im Container für die neue Adresse bzw. Betriebsart")
		if open, _ := setupOpenWith(ctx, svcDSN); open {
			// Nach dem Zurücksetzen der Betriebsart ist die Einrichtung nie
			// offen; dieser Fall tritt nicht ein, schadet aber nicht.
			slog.Warn("Einrichtung ist wieder offen")
		}
	}
}

func waitForDB(ctx context.Context, dsn string, bis time.Time) (*pgx.Conn, error) {
	var last error
	for {
		conn, err := pgx.Connect(ctx, dsn)
		if err == nil {
			return conn, nil
		}
		last = err
		if time.Now().After(bis) {
			return nil, fmt.Errorf("Datenbank nicht erreichbar: %w", last)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// migrateWithBackup: Stehen Migrationen an und gibt es schon Daten, zuerst
// eine Sicherung im Container der Datenbank (Auftrag „vor-update“) abwarten.
func migrateWithBackup(ctx context.Context, conn *pgx.Conn, out io.Writer) error {
	pending, fresh, err := db.Pending(ctx, conn)
	if err != nil {
		return err
	}
	if pending > 0 && !fresh {
		if err := backupBeforeUpdate(ctx, conn, 30*time.Minute); err != nil {
			return err
		}
	}
	n, err := db.Migrate(ctx, conn)
	if err != nil {
		return err
	}
	if n > 0 {
		fmt.Fprintf(out, "%d Migration(en) eingespielt (OpenExclusa %s).\n", n, version.Version)
	}
	return nil
}

// backupBeforeUpdate legt den Auftrag an und wartet auf das Ergebnis. Gibt es
// die Tabelle noch nicht (Version vor dem Betrieb mit Docker), ist dies kein
// Update im Container, sondern ein Wechsel; dann ohne Sicherung weiter, mit
// Hinweis.
func backupBeforeUpdate(ctx context.Context, conn *pgx.Conn, warten time.Duration) error {
	var da bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass('openexclusa.container_sicherung_lauf') IS NOT NULL`).Scan(&da); err != nil {
		return err
	}
	if !da {
		slog.Warn("keine Sicherung vor dem Update: Die Datenbank stammt aus einer Version ohne Sicherung im Container; bitte vorher selbst sichern")
		return nil
	}
	var alt string
	_ = conn.QueryRow(ctx, `SELECT coalesce('Schema ' || max(version), '') FROM openexclusa.schema_migrations`).Scan(&alt)
	var id int64
	if err := conn.QueryRow(ctx, `INSERT INTO openexclusa.container_sicherung_lauf (art, von_version, nach_version)
		VALUES ('vor-update', nullif($1, ''), $2) RETURNING id`, alt, version.Version).Scan(&id); err != nil {
		return err
	}
	slog.Info("Sicherung vor dem Update angefordert, warte auf den Container der Datenbank", "lauf", id)
	bis := time.Now().Add(warten)
	for {
		var status string
		var fehler, datei *string
		if err := conn.QueryRow(ctx, `SELECT status, fehler, datei FROM openexclusa.container_sicherung_lauf WHERE id = $1`, id).
			Scan(&status, &fehler, &datei); err != nil {
			return err
		}
		switch status {
		case "fertig":
			slog.Info("Sicherung vor dem Update fertig", "datei", deref(datei))
			return nil
		case "fehler":
			return fmt.Errorf("Sicherung vor dem Update fehlgeschlagen, nichts migriert: %s", deref(fehler))
		}
		if time.Now().After(bis) {
			_, _ = conn.Exec(ctx, `UPDATE openexclusa.container_sicherung_lauf SET status = 'fehler', beendet = now(),
				fehler = 'nicht abgearbeitet (Zeitüberschreitung)' WHERE id = $1 AND status = 'offen'`, id)
			return errors.New("Sicherung vor dem Update kam nicht zustande (läuft der Container der Datenbank mit der Sicherungsschleife?); nichts migriert")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func setupOpenWith(ctx context.Context, svcDSN string) (bool, error) {
	pool, err := pgxpool.New(ctx, svcDSN)
	if err != nil {
		return false, err
	}
	defer pool.Close()
	return server.SetupOpen(ctx, pool)
}

// printContainerLink: Solange die Einrichtung offen ist, das vorläufige
// Zertifikat anlegen und den Einmal-Link ausgeben. Die Namen im Container
// kennt der Browser nicht; deshalb steht als erste Zeile die Adresse des
// Docker-Hosts mit dem Port aus compose.yaml.
func printContainerLink(ctx context.Context, owner *pgx.Conn, svcDSN string, key []byte, c containerConfig, out io.Writer) error {
	pool, err := pgxpool.New(ctx, svcDSN)
	if err != nil {
		return err
	}
	defer pool.Close()
	open, err := server.SetupOpen(ctx, pool)
	if err != nil || !open {
		return err
	}
	names := append(append([]string{}, c.namen...), server.HostNames()...)
	if err := server.EnsureSetupCert(ctx, pool, key, dedupe(names)); err != nil {
		return fmt.Errorf("vorläufiges Zertifikat: %w", err)
	}
	l, err := newSetupLink(ctx, owner, 5)
	if err != nil || !l.Offen {
		return err
	}
	fmt.Fprintf(out, "\nEinrichtung im Browser öffnen (gilt %d Minuten, nur einmal bis „Fertig“):\n\n", int(server.SetupTokenTTL/time.Minute))
	hosts := c.namen
	if len(hosts) == 0 {
		hosts = []string{"<Adresse des Docker-Hosts>"}
	}
	for _, h := range hosts {
		if a, err := netip.ParseAddr(h); err == nil && a.Is6() {
			h = "[" + h + "]"
		}
		fmt.Fprintf(out, "    https://%s:%s/einrichtung#%s\n", h, c.portAussen, l.Token)
	}
	if l.Fingerabdruck != "" {
		fmt.Fprintf(out, "\nDer Browser warnt vor dem vorläufigen Zertifikat. Weiter nur, wenn er diesen\nSHA-256-Fingerabdruck zeigt:\n\n    %s\n", l.Fingerabdruck)
	}
	fmt.Fprintf(out, "\nNeuer Link (macht den alten ungültig): docker compose restart openexclusa\n\n")
	return nil
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
