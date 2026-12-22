// SPDX-License-Identifier: AGPL-3.0-only

// openexclusa ist das Programm der Benutzerverwaltung: Server, Migrationen
// und die Befehle für den Betrieb.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/garrulus-it/openexclusa/internal/auth"
	"github.com/garrulus-it/openexclusa/internal/db"
	"github.com/garrulus-it/openexclusa/internal/server"
	"github.com/garrulus-it/openexclusa/internal/version"
)

const programName = "openexclusa"

const usage = `Aufruf: openexclusa <befehl> [optionen]

Befehle:
  installieren alles einrichten bzw. aktualisieren (root): Systembenutzer, Schlüssel,
               PostgreSQL-Rollen und Datenbank, Migrationen, Dienste; gibt den Link zur
               Einrichtung im Browser aus. Läuft beim Installieren des Pakets von selbst.
  verbund      Anträge für Verbindungen zu anderen Programmen stellen, annehmen und zustellen;
               bestätigt wird nur im Browser (docs/verbund.md)
  einrichtungslink  neuen Link zur Einrichtung im Browser ausgeben (root)
  migrieren    Datenbankschema anlegen oder aktualisieren (OPENEXCLUSA_DB_EIGENTUEMER)
  einrichten   Hauptmandant und ersten Admin anlegen (OPENEXCLUSA_DB_EIGENTUEMER),
               Passwort am Terminal verdeckt (zweimal), sonst eine Zeile von der Standardeingabe
  schluessel   neuen Hauptschlüssel ausgeben (in eine Datei mit Rechten 0600 schreiben),
               mit -datei <pfad> direkt in die Datei (0400; eine vorhandene bleibt)
  container    Betrieb mit Docker: Geheimnisse aus /geheim, Sicherung vor dem Update,
               Migrationen, Link zur Einrichtung im Log, Server (deploy/docker/compose.yaml)
  starten      Server starten (OPENEXCLUSA_DB, Rolle in openexclusa_app, und
               OPENEXCLUSA_DB_DIENST, Rolle in openexclusa_dienst)
  betreiber    Betreiber festlegen, entziehen oder anzeigen (OPENEXCLUSA_DB_EIGENTUEMER)
  betriebsart-zuruecksetzen  die im Browser eingestellte Betriebsart „hinter einem Reverse Proxy“
               löschen: wieder HTTPS durch OpenExclusa (Notfall, OPENEXCLUSA_DB_EIGENTUEMER)
  entsperren   Sperren nach Fehlversuchen für ein Konto aufheben (-email; OPENEXCLUSA_DB_EIGENTUEMER)
  zweifaktor-zuruecksetzen  Zwei-Faktor-Anmeldung eines Kontos zurücksetzen (-email; OPENEXCLUSA_DB_EIGENTUEMER)
  audit-pruefen  Hash-Kette des Audit-Logs prüfen, mit -anker <datei> auch gegen einen
               exportierten Anker, mit -schluessel auch dessen Signatur (OPENEXCLUSA_DB_EIGENTUEMER)
  erscheinungsbild  erscheinungsbild.json als Vorgabe der Installation einspielen
               (-datei <pfad>; gleiche Prüfungen wie in der Oberfläche; OPENEXCLUSA_DB_EIGENTUEMER)
  pruefen      Installation prüfen: Einstellungen, Schlüssel, Datenbank, Rolle, Schema,
               Erreichbarkeit (liest /etc/openexclusa/openexclusa.env wie der Dienst, als root auch
               eigentuemer.env für die Einrichtung; ändert nichts)
  signatur-pruefen  SHA256SUMS gegen SHA256SUMS.sig prüfen (Offline-Paket; Code 3: kein Schlüssel eingebaut)
  paket-pruefen  heruntergeladenes Paket vor dem Installieren prüfen: Signatur (SHA256SUMS.sig),
               Prüfsumme, neuere Version (-paket <datei.deb>; ändert nichts)
  version      Version ausgeben
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	ctx := context.Background()
	var err error
	switch args[0] {
	case "-version", "--version", "version":
		fmt.Fprintln(stdout, version.String(programName))
	case "installieren":
		err = cmdInstall(ctx, args[1:], stdout)
	case "intern-postgres":
		err = cmdInternPostgres(ctx, args[1:], stdout)
	case "verbund":
		err = cmdVerbund(ctx, args[1:], stdin, stdout)
	case "einrichtungslink":
		err = cmdSetupLink(ctx, args[1:], stdout)
	case "migrieren":
		err = cmdMigrate(ctx, args[1:], stdout)
	case "einrichten":
		err = cmdSetup(ctx, args[1:], stdin, stdout)
	case "schluessel":
		err = cmdKey(args[1:], stdout)
	case "starten":
		err = cmdServe(ctx, args[1:])
	case "container":
		err = cmdContainer(ctx, args[1:], stdout)
	case "betreiber":
		err = cmdOperator(ctx, args[1:], stdout)
	case "betriebsart-zuruecksetzen":
		err = cmdResetMode(ctx, args[1:], stdout)
	case "entsperren":
		err = cmdUnlock(ctx, args[1:], stdout)
	case "zweifaktor-zuruecksetzen":
		err = cmd2FAReset(ctx, args[1:], stdout)
	case "audit-pruefen":
		err = cmdAuditVerify(ctx, args[1:], stdout)
	case "erscheinungsbild":
		err = cmdBrand(ctx, args[1:], stdout)
	case "pruefen":
		err = cmdCheck(ctx, args[1:], os.Getenv, stdout)
	case "paket-pruefen":
		err = cmdPackageCheck(args[1:], stdout)
	case "signatur-pruefen":
		err = cmdSignatureCheck(args[1:], stdout)
	case "-h", "--help", "hilfe":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "Unbekannter Befehl %q.\n\n%s", args[0], usage)
		return 2
	}
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintln(stderr, "Fehler:", err)
		if errors.Is(err, errKeinSchluessel) {
			return 3
		}
		return 1
	}
	return 0
}

func connectEnv(ctx context.Context, env string) (*pgx.Conn, error) {
	dsn := os.Getenv(env)
	if dsn == "" && env == "OPENEXCLUSA_DB_EIGENTUEMER" {
		// Installation aus dem Paket: als root reicht „sudo openexclusa …“,
		// die Verbindung steht in /etc/openexclusa/eigentuemer.env (nur root).
		if e, err := readEnv(ownerEnvFile); err == nil {
			dsn = e[env]
		}
	}
	if dsn == "" && env == "OPENEXCLUSA_DB_EIGENTUEMER" {
		// Im Container (docker compose exec openexclusa openexclusa …): das
		// Passwort des Eigentümers liegt im Ordner mit den Geheimnissen.
		c := containerFromEnv()
		if b, err := os.ReadFile(filepath.Join(c.geheim, "eigentuemer")); err == nil {
			dsn = dsnFuer(c.host, "openexclusa_owner", strings.TrimSpace(string(b)))
		}
	}
	if dsn == "" {
		return nil, fmt.Errorf("Umgebungsvariable %s ist nicht gesetzt (als root liest OpenExclusa sie aus %s)", env, ownerEnvFile)
	}
	return pgx.Connect(ctx, dsn)
}

// ownerEnvFile: Verbindung des Eigentümers bei der Installation aus dem Paket.
var ownerEnvFile = "/etc/openexclusa/eigentuemer.env"

func cmdMigrate(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("migrieren", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	conn, err := connectEnv(ctx, "OPENEXCLUSA_DB_EIGENTUEMER")
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	n, err := db.Migrate(ctx, conn)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%d Migration(en) angewendet.\n", n)
	return nil
}

func cmdSetup(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	fs := flag.NewFlagSet("einrichten", flag.ContinueOnError)
	tenant := fs.String("mandant", "", "Name des Hauptmandanten, z. B. \"Beispiel GmbH\"")
	email := fs.String("email", "", "E-Mail-Adresse des ersten Admins")
	name := fs.String("name", "", "Anzeigename des ersten Admins")
	nets := fs.String("netzfreigabe", "", "Netze, in die der Server Verbindungen aufbauen darf (Domänencontroller), kommagetrennt, z. B. 10.0.0.0/8")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var prefixes []string
	for _, p := range strings.Split(*nets, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		pf, err := netip.ParsePrefix(p)
		if err != nil {
			return fmt.Errorf("Netzfreigabe: %w", err)
		}
		prefixes = append(prefixes, pf.Masked().String())
	}
	if *tenant == "" || *email == "" || *name == "" {
		return errors.New("-mandant, -email und -name sind Pflicht")
	}
	conn, err := connectEnv(ctx, "OPENEXCLUSA_DB_EIGENTUEMER")
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	password, err := readPassword(in, out)
	if err != nil {
		return err
	}
	if err := server.Bootstrap(ctx, conn, *tenant, *email, *name, password, auth.DefaultParams); err != nil {
		return err
	}
	if len(prefixes) > 0 {
		if _, err := conn.Exec(ctx, `UPDATE openexclusa.settings SET outbound_networks = $1::cidr[]`, prefixes); err != nil {
			return fmt.Errorf("Netzfreigabe: %w", err)
		}
		fmt.Fprintf(out, "Netzfreigabe: %s\n", strings.Join(prefixes, ", "))
	}
	fmt.Fprintf(out, "Eingerichtet: Hauptmandant %q, Admin %s.\nBeim ersten Anmelden muss die Zwei-Faktor-Anmeldung eingerichtet werden.\n", *tenant, *email)
	return nil
}

func readPassword(in io.Reader, out io.Writer) (string, error) {
	r := bufio.NewReader(in)
	line := func() (string, error) {
		l, err := r.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		return strings.TrimRight(l, "\r\n"), nil
	}
	f, isFile := in.(*os.File)
	var restore func()
	terminal := false
	if isFile {
		restore, terminal = echoOff(f)
	}
	if !terminal {
		fmt.Fprintln(out, "Passwort für den ersten Admin eingeben (eine Zeile, mindestens 12 Zeichen):")
		return line()
	}
	defer restore()
	fmt.Fprint(out, "Passwort für den ersten Admin (mindestens 12 Zeichen, wird nicht angezeigt): ")
	first, err := line()
	fmt.Fprintln(out)
	if err != nil {
		return "", err
	}
	fmt.Fprint(out, "Passwort wiederholen: ")
	second, err := line()
	fmt.Fprintln(out)
	if err != nil {
		return "", err
	}
	if first != second {
		return "", errors.New("die beiden Eingaben stimmen nicht überein")
	}
	return first, nil
}

func cmdKey(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("schluessel", flag.ContinueOnError)
	file := fs.String("datei", "", "Schlüssel in diese Datei schreiben (Rechte 0400); eine vorhandene Datei bleibt unverändert")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *file != "" {
		if _, err := os.Stat(*file); err == nil {
			fmt.Fprintf(out, "Schlüsseldatei %s ist schon da, bleibt unverändert.\n", *file)
			return nil
		}
	}
	k, err := auth.GenerateKeyText()
	if err != nil {
		return err
	}
	if *file == "" {
		fmt.Fprintln(out, k)
		return nil
	}
	f, err := os.OpenFile(*file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(f, k); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprintf(out, "Schlüssel geschrieben: %s (gleich sichern, getrennt von der Datenbank).\n", *file)
	return nil
}

// cmdOperator vergibt oder entzieht das Kennzeichen „Betreiber“, nur auf der
// Shell: Wer ein Admin-Konto übernimmt, soll sich nicht selbst dazu machen.
func cmdOperator(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("betreiber", flag.ContinueOnError)
	email := fs.String("email", "", "E-Mail-Adresse des Kontos (im Hauptmandanten)")
	revoke := fs.Bool("entziehen", false, "Kennzeichen entziehen statt vergeben")
	if err := fs.Parse(args); err != nil {
		return err
	}
	conn, err := connectEnv(ctx, "OPENEXCLUSA_DB_EIGENTUEMER")
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	if *email == "" {
		rows, err := conn.Query(ctx, `SELECT email, totp_enabled, disabled FROM openexclusa.users WHERE platform_operator ORDER BY lower(email)`)
		if err != nil {
			return err
		}
		defer rows.Close()
		n := 0
		for rows.Next() {
			var e string
			var totp, disabled bool
			if err := rows.Scan(&e, &totp, &disabled); err != nil {
				return err
			}
			note := ""
			if !totp {
				note = " (unwirksam: ohne Zwei-Faktor-Anmeldung)"
			}
			if disabled {
				note = " (unwirksam: gesperrt)"
			}
			fmt.Fprintf(out, "%s%s\n", e, note)
			n++
		}
		if n == 0 {
			fmt.Fprintln(out, "Kein Betreiber. Festlegen mit: openexclusa betreiber -email <adresse>")
		}
		return rows.Err()
	}
	var totp bool
	err = conn.QueryRow(ctx, `UPDATE openexclusa.users SET platform_operator = $2 WHERE lower(email) = lower($1) RETURNING totp_enabled`,
		strings.TrimSpace(*email), !*revoke).Scan(&totp)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("kein Konto mit der E-Mail-Adresse %q", *email)
	}
	if err != nil {
		return err
	}
	if *revoke {
		fmt.Fprintf(out, "%s ist kein Betreiber mehr.\n", *email)
		return nil
	}
	fmt.Fprintf(out, "%s ist Betreiber.\n", *email)
	if !totp {
		fmt.Fprintln(out, "Hinweis: Wirksam erst mit eingerichteter Zwei-Faktor-Anmeldung.")
	}
	return nil
}

func cmdUnlock(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("entsperren", flag.ContinueOnError)
	email := fs.String("email", "", "E-Mail-Adresse des Kontos")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*email) == "" {
		return errors.New("-email ist Pflicht")
	}
	conn, err := connectEnv(ctx, "OPENEXCLUSA_DB_EIGENTUEMER")
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	var n *int
	if err := conn.QueryRow(ctx, `SELECT openexclusa.auth_unlock($1)`, *email).Scan(&n); err != nil {
		return err
	}
	if n == nil {
		return fmt.Errorf("kein Konto mit der E-Mail-Adresse %q", *email)
	}
	fmt.Fprintf(out, "%s entsperrt (%d gesperrte Quelle(n) aufgehoben).\n", *email, *n)
	return nil
}

func cmd2FAReset(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("zweifaktor-zuruecksetzen", flag.ContinueOnError)
	email := fs.String("email", "", "E-Mail-Adresse des Kontos")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*email) == "" {
		return errors.New("-email ist Pflicht")
	}
	conn, err := connectEnv(ctx, "OPENEXCLUSA_DB_EIGENTUEMER")
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	var had *bool
	if err := conn.QueryRow(ctx, `SELECT openexclusa.auth_2fa_reset($1)`, *email).Scan(&had); err != nil {
		return err
	}
	if had == nil {
		return fmt.Errorf("kein Konto mit der E-Mail-Adresse %q", *email)
	}
	fmt.Fprintf(out, "Zwei-Faktor-Anmeldung von %s zurückgesetzt, alle Sitzungen beendet. Vorher die Identität der Person prüfen.\n", *email)
	return nil
}

func cmdAuditVerify(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("audit-pruefen", flag.ContinueOnError)
	anchor := fs.String("anker", "", "Anker-Datei (audit-anker-<nummer>.json) zusätzlich prüfen")
	keyFile := fs.String("schluessel", "", "Hauptschlüssel: prüft auch die Signatur der Anker-Datei")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var seq int64
	var hash []byte
	if *anchor != "" {
		b, err := os.ReadFile(*anchor)
		if err != nil {
			return err
		}
		if seq, hash, err = server.VerifyAnchorFile(b); err != nil {
			return err
		}
		if *keyFile != "" {
			key, err := auth.LoadKeyFile(*keyFile)
			if err != nil {
				return err
			}
			if !server.AnchorSigned(key, b) {
				return errors.New("Signatur der Anker-Datei stimmt nicht: Sie stammt nicht von dieser Installation oder wurde verändert")
			}
			fmt.Fprintln(out, "Signatur der Anker-Datei stimmt.")
		}
	}
	conn, err := connectEnv(ctx, "OPENEXCLUSA_DB_EIGENTUEMER")
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	var bad *int64
	var n int64
	if err := conn.QueryRow(ctx, `SELECT openexclusa.audit_verify(), (SELECT count(*) FROM openexclusa.audit_log)`).Scan(&bad, &n); err != nil {
		return err
	}
	if bad != nil {
		return fmt.Errorf("Hash-Kette gebrochen ab Eintrag %d", *bad)
	}
	if *anchor != "" {
		var result string
		var brk *int64
		if err := conn.QueryRow(ctx, `SELECT ergebnis, bruch FROM openexclusa.audit_anker_pruefen($1, $2)`, seq, hash).Scan(&result, &brk); err != nil {
			return err
		}
		if result != "ok" {
			return fmt.Errorf("Anker %d passt nicht zum Audit-Log (%s): Einträge bis dahin wurden verändert oder entfernt", seq, result)
		}
		fmt.Fprintf(out, "Anker %d passt: Das Audit-Log ist bis dahin unverändert.\n", seq)
	}
	fmt.Fprintf(out, "Audit-Log unverändert (%d Einträge).\n", n)
	return nil
}

func cmdServe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("starten", flag.ContinueOnError)
	env := func(k, d string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return d
	}
	// Vorgaben aus der Umgebung (systemd: /etc/openexclusa/openexclusa.env).
	addr := fs.String("adresse", env("OPENEXCLUSA_ADRESSE", ""), "Adresse und Port (OPENEXCLUSA_ADRESSE); hinter einem Reverse Proxy Vorgabe 127.0.0.1:8080, "+
		"mit HTTPS durch OpenExclusa kommt Port 443 von openexclusa.socket")
	base := fs.String("basis-url", env("OPENEXCLUSA_BASIS_URL", ""), "öffentliche Adresse hinter einem Reverse Proxy oder im Container, z. B. https://konten.example.com "+
		"(OPENEXCLUSA_BASIS_URL); leer: HTTPS durch OpenExclusa mit Adresse und Zertifikat aus der Einrichtung im Browser")
	keyFile := fs.String("schluessel", env("OPENEXCLUSA_SCHLUESSEL", "/etc/openexclusa/schluessel"), "Datei mit dem Hauptschlüssel (OPENEXCLUSA_SCHLUESSEL)")
	certFile := fs.String("zertifikat", env("OPENEXCLUSA_ZERTIFIKAT", ""), "TLS-Zertifikat (PEM); \"selbst\" = selbst signiert beim Start (nur zum Ausprobieren); leer = HTTP, nur hinter einem Reverse Proxy oder für localhost (OPENEXCLUSA_ZERTIFIKAT)")
	certKey := fs.String("zertifikat-schluessel", env("OPENEXCLUSA_ZERTIFIKAT_SCHLUESSEL", ""), "privater Schlüssel zum Zertifikat (PEM, OPENEXCLUSA_ZERTIFIKAT_SCHLUESSEL)")
	proxies := fs.String("vertraute-proxies", env("OPENEXCLUSA_VERTRAUTE_PROXIES", ""), "Netze, deren X-Forwarded-For übernommen wird, kommagetrennt (OPENEXCLUSA_VERTRAUTE_PROXIES)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var bu *url.URL
	if *base != "" {
		var err error
		if bu, err = url.Parse(*base); err != nil || bu.Host == "" {
			return errors.New("-basis-url ist keine gültige Adresse")
		}
	} else if *certFile != "" {
		return errors.New("-zertifikat nur zusammen mit -basis-url; ohne -basis-url macht OpenExclusa HTTPS mit dem Zertifikat aus der Einrichtung")
	}
	key, err := auth.LoadKeyFile(*keyFile)
	if err != nil {
		return err
	}
	var trusted []netip.Prefix
	for _, p := range strings.Split(*proxies, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		pf, err := netip.ParsePrefix(p)
		if err != nil {
			return fmt.Errorf("vertraute Proxies: %w", err)
		}
		trusted = append(trusted, pf)
	}
	dsn := os.Getenv("OPENEXCLUSA_DB")
	if dsn == "" {
		return errors.New("Umgebungsvariable OPENEXCLUSA_DB ist nicht gesetzt")
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := server.CheckAppRole(ctx, pool); err != nil {
		return err
	}
	// Zweite Verbindung mit der Dienst-Rolle: Anmeldung, Sitzungen, Hintergrund.
	svcDSN := os.Getenv("OPENEXCLUSA_DB_DIENST")
	if svcDSN == "" {
		return errors.New("Umgebungsvariable OPENEXCLUSA_DB_DIENST ist nicht gesetzt (Rolle in openexclusa_dienst, siehe docs/betrieb.md)")
	}
	svc := pool
	if svcDSN == dsn {
		slog.Warn("OPENEXCLUSA_DB_DIENST ist dieselbe Verbindung wie OPENEXCLUSA_DB: Sitzungs- und Dienst-Rolle sind nicht getrennt")
	} else {
		if svc, err = pgxpool.New(ctx, svcDSN); err != nil {
			return err
		}
		defer svc.Close()
	}
	if err := server.CheckServiceRole(ctx, pool, svc); err != nil {
		return err
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return err
	}
	pending, fresh, err := db.Pending(ctx, conn.Conn())
	conn.Release()
	if err != nil {
		return err
	}
	if fresh || pending > 0 {
		return fmt.Errorf("Datenbankschema nicht aktuell (%d Migration(en) offen): erst openexclusa migrieren", pending)
	}
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// Betriebsart aus dem Browser (Verwaltung › Installation), wenn die
	// Startoptionen keine Adresse nennen.
	fromEnv := bu != nil
	if !fromEnv {
		b, err := server.ReadBetrieb(ctx, svc)
		if err != nil {
			return err
		}
		if b.ProxyURL != "" {
			if bu, err = url.Parse(b.ProxyURL); err != nil {
				return err
			}
			if imContainer {
				// Im Container lauscht OpenExclusa immer auf Port 8080;
				// wohin er nach außen geht, legt compose.yaml fest.
				*addr = containerProxy
			} else if *addr == "" {
				*addr = b.ProxyAdresse
			}
			for _, n := range b.VertrauteProxies {
				if pf, err := netip.ParsePrefix(n); err == nil {
					trusted = append(trusted, pf)
				}
			}
		}
	}
	if bu == nil {
		if imContainer {
			*addr = containerHTTPS
		}
		return serveOwnHTTPS(ctx, *addr, pool, svc, key)
	}

	// Hinter einem Reverse Proxy (oder TLS aus Dateien): wie bisher.
	if *addr == "" {
		*addr = "127.0.0.1:8080"
	}
	restartCh := make(chan struct{})
	var restartOnce sync.Once
	srv, err := server.New(server.Config{BaseURL: bu, TrustedProxies: trusted, ModeFromEnv: fromEnv, Container: imContainer,
		Restart: func() { restartOnce.Do(func() { close(restartCh) }) }}, pool, svc, key)
	if err != nil {
		return err
	}
	hs := newHTTPServer(srv.Handler())
	// Port 443 von openexclusa.socket gehört nur dem Betrieb mit eigenem
	// HTTPS; hinter einem Proxy lauscht der Server selbst (meist 127.0.0.1).
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	// Startet systemd den Dienst über openexclusa.socket, wartet Port 443
	// sonst ohne Antwort; Verbindungen dort sofort schließen.
	if sl, ok, err := listenSystemdTCP(); err != nil {
		slog.Warn("Socket von systemd nicht übernommen", "fehler", err)
	} else if ok {
		defer sl.Close()
		go refuseSocket(sl)
	}
	errc := make(chan error, 1)
	go srv.Maintain(ctx)
	go func() {
		if *certFile != "" {
			var cert tls.Certificate
			var err error
			if *certFile == "selbst" {
				cert, err = selfSigned(bu.Hostname())
				slog.Warn("selbst signiertes Zertifikat: nur zum Ausprobieren, der Browser warnt", "name", bu.Hostname())
			} else {
				cert, err = tls.LoadX509KeyPair(*certFile, *certKey)
			}
			if err != nil {
				errc <- err
				return
			}
			hs.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
			errc <- hs.ServeTLS(ln, "", "")
			return
		}
		errc <- hs.Serve(ln)
	}()
	slog.Info("OpenExclusa läuft", "adresse", ln.Addr().String(), "basis", bu.String(), "version", version.Version)
	restarting := false
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	case <-restartCh:
		restarting = true
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := hs.Shutdown(sctx); err != nil {
		return err
	}
	if restarting {
		return errRestart
	}
	return nil
}

// cmdResetMode: Notausgang, wenn die im Browser eingestellte Betriebsart
// „hinter einem Reverse Proxy“ den Zugang versperrt.
func cmdResetMode(ctx context.Context, args []string, out io.Writer) error {
	if len(args) > 0 {
		return errors.New("betriebsart-zuruecksetzen hat keine Optionen")
	}
	conn, err := connectEnv(ctx, "OPENEXCLUSA_DB_EIGENTUEMER")
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE openexclusa.settings SET proxy_url = NULL, proxy_adresse = NULL, vertraute_proxies = NULL, updated_at = now()`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT openexclusa.audit_write(NULL, 'installation.betriebsart', '{"zurueckgesetzt": true, "quelle": "befehl"}'::jsonb)`); err != nil {
			return err
		}
		fmt.Fprintln(out, "Betriebsart zurückgesetzt: HTTPS durch OpenExclusa. Bitte den Dienst neu starten (systemctl restart openexclusa).")
		return nil
	})
}
