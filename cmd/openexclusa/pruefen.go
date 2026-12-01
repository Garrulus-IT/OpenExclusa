// SPDX-License-Identifier: AGPL-3.0-only

package main

// „openexclusa pruefen“: prüft eine Installation, bevor oder während sie
// läuft, mit denselben Einstellungen wie „starten“ (Umgebung und
// /etc/openexclusa/openexclusa.env). Jede Prüfung meldet ok, Hinweis oder
// Fehler und sagt, was zu tun ist. Der Befehl ändert nichts: Er legt keinen
// Ordner an und schreibt nur eine Probedatei, die er sofort wieder löscht.

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/garrulus-it/openexclusa/internal/auth"
	"github.com/garrulus-it/openexclusa/internal/db"
	"github.com/garrulus-it/openexclusa/internal/pki"
	"github.com/garrulus-it/openexclusa/internal/server"
	"github.com/garrulus-it/openexclusa/internal/version"
)

const (
	defaultEnvFile      = "/etc/openexclusa/openexclusa.env"
	defaultOwnerEnvFile = "/etc/openexclusa/eigentuemer.env"
)

type checkLevel int

const (
	checkOK checkLevel = iota
	checkHint
	checkFail
)

type checkReport struct {
	out          io.Writer
	hints, fails int
}

func (r *checkReport) add(l checkLevel, what, format string, a ...any) {
	mark := "ok     "
	switch l {
	case checkHint:
		mark = "Hinweis"
		r.hints++
	case checkFail:
		mark = "FEHLER "
		r.fails++
	}
	fmt.Fprintf(r.out, "[%s] %-14s %s\n", mark, what, fmt.Sprintf(format, a...))
}

// readEnvFile liest eine Datei im Format von systemds EnvironmentFile
// (KEY=WERT je Zeile, # für Kommentare). Anführungszeichen um den ganzen
// Wert werden entfernt.
func readEnvFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	vals := map[string]string{}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k = strings.TrimSpace(strings.TrimPrefix(k, "export "))
		if !ok || k == "" {
			return nil, fmt.Errorf("%s, Zeile %d: erwartet NAME=WERT", path, n)
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		vals[k] = v
	}
	return vals, sc.Err()
}

// cmdCheck: getenv liefert die Umgebung (Tests geben eine eigene mit).
func cmdCheck(ctx context.Context, args []string, getenv func(string) string, out io.Writer) error {
	fl := flag.NewFlagSet("pruefen", flag.ContinueOnError)
	fl.SetOutput(out)
	envFile := fl.String("umgebung", defaultEnvFile, "Datei mit den Startoptionen wie für systemd; Werte aus der Umgebung haben Vorrang")
	ownerFile := fl.String("eigentuemer-umgebung", defaultOwnerEnvFile, "Datei mit OPENEXCLUSA_DB_EIGENTUEMER (nur root liest sie); damit prüft der Befehl auch die Einrichtung")
	noNet := fl.Bool("ohne-netz", false, "nicht prüfen, ob der Server unter der Basis-Adresse antwortet")
	// Werte nach dem Einlesen der Datei, deshalb erst als Zeichenkette ohne Vorgabe.
	addr := fl.String("adresse", "", "wie bei starten")
	base := fl.String("basis-url", "", "wie bei starten")
	keyFile := fl.String("schluessel", "", "wie bei starten")
	proxies := fl.String("vertraute-proxies", "", "wie bei starten")
	certFile := fl.String("zertifikat", "", "wie bei starten")
	certKey := fl.String("zertifikat-schluessel", "", "wie bei starten")
	if err := fl.Parse(args); err != nil {
		return err
	}
	set := map[string]bool{}
	fl.Visit(func(f *flag.Flag) { set[f.Name] = true })

	r := &checkReport{out: out}
	fmt.Fprintf(out, "%s: Prüfung der Installation\n\n", version.String(programName))

	fileVals := map[string]string{}
	switch v, err := readEnvFile(*envFile); {
	case err == nil:
		fileVals = v
		r.add(checkOK, "Einstellungen", "%s gelesen (%d Werte)", *envFile, len(v))
		if fi, err := os.Stat(*envFile); err == nil && fi.Mode().Perm()&0o007 != 0 {
			r.add(checkHint, "Einstellungen", "%s ist für alle lesbar (Rechte %o); sie kann ein Datenbank-Passwort enthalten: chmod 0640, Gruppe svc_openexclusa", *envFile, fi.Mode().Perm())
		}
	case errors.Is(err, fs.ErrNotExist) && !set["umgebung"]:
		r.add(checkHint, "Einstellungen", "%s fehlt, es gilt nur die Umgebung", *envFile)
	default:
		r.add(checkFail, "Einstellungen", "%v", err)
	}
	// Die Datei des Eigentümers ist nur für root lesbar; fehlt sie oder ist sie
	// nicht lesbar, prüft der Befehl die Einrichtung eben nicht.
	if v, err := readEnvFile(*ownerFile); err == nil {
		if o := v["OPENEXCLUSA_DB_EIGENTUEMER"]; o != "" && fileVals["OPENEXCLUSA_DB_EIGENTUEMER"] == "" {
			fileVals["OPENEXCLUSA_DB_EIGENTUEMER"] = o
		}
	} else if set["eigentuemer-umgebung"] {
		r.add(checkFail, "Einstellungen", "%v", err)
	}
	get := func(k, d string) string {
		if v := getenv(k); v != "" {
			return v
		}
		if v := fileVals[k]; v != "" {
			return v
		}
		return d
	}
	pick := func(flagSet bool, v *string, k, d string) string {
		if flagSet {
			return *v
		}
		return get(k, d)
	}
	*addr = pick(set["adresse"], addr, "OPENEXCLUSA_ADRESSE", "127.0.0.1:8080")
	*base = pick(set["basis-url"], base, "OPENEXCLUSA_BASIS_URL", "")
	*keyFile = pick(set["schluessel"], keyFile, "OPENEXCLUSA_SCHLUESSEL", "/etc/openexclusa/schluessel")
	*proxies = pick(set["vertraute-proxies"], proxies, "OPENEXCLUSA_VERTRAUTE_PROXIES", "")

	if os.Geteuid() == 0 {
		r.add(checkHint, "Benutzer", "geprüft als root; der Dienst läuft als svc_openexclusa, genauer: sudo -u svc_openexclusa openexclusa pruefen")
	}

	// Basis-Adresse. Ohne sie macht OpenExclusa HTTPS selbst (Port 443 von
	// openexclusa.socket, Adresse und Zertifikat aus der Einrichtung).
	var bu *url.URL
	ownHTTPS := *base == ""
	if ownHTTPS {
		r.add(checkOK, "Betriebsart", "HTTPS durch OpenExclusa (Port 443, openexclusa.socket); Adresse und Zertifikat aus der Einrichtung")
	} else if u, err := url.Parse(*base); err != nil {
		r.add(checkFail, "Basis-Adresse", "%q ist keine Adresse: %v", *base, err)
	} else if err := server.CheckBaseURL(u); err != nil {
		r.add(checkFail, "Basis-Adresse", "%v", err)
	} else {
		bu = u
		r.add(checkOK, "Basis-Adresse", "%s", u)
		if strings.TrimSuffix(u.Path, "/") != "" {
			r.add(checkHint, "Basis-Adresse", "Unterpfad: teilt sich den Ursprung mit allem anderen auf %s, nur neben Seiten, denen du vertraust (docs/betrieb.md)", u.Host)
		}
	}

	// Adresse, TLS und Proxies (nur hinter einem Reverse Proxy)
	host, _, err := net.SplitHostPort(*addr)
	loopback := false
	if ownHTTPS {
		// Port und Zertifikat prüft checkOwnHTTPS.
	} else if err != nil {
		r.add(checkFail, "Adresse", "%q: %v (erwartet Host:Port, z. B. 127.0.0.1:8080)", *addr, err)
	} else {
		ip, perr := netip.ParseAddr(host)
		loopback = host == "localhost" || (perr == nil && ip.IsLoopback())
		switch {
		case *certFile != "":
			r.add(checkOK, "Adresse", "%s mit eigenem TLS", *addr)
		case loopback:
			r.add(checkOK, "Adresse", "%s, nur lokal (HTTP hinter einem Reverse Proxy)", *addr)
		default:
			r.add(checkHint, "Adresse", "%s spricht HTTP ohne TLS und ist nicht nur lokal erreichbar; 127.0.0.1:8080 hinter einem Reverse Proxy oder -zertifikat verwenden", *addr)
		}
	}
	var trusted int
	proxyOK := true
	for _, p := range strings.Split(*proxies, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		if _, err := netip.ParsePrefix(p); err != nil {
			r.add(checkFail, "Proxies", "%q: %v (erwartet Netze wie 127.0.0.1/32)", p, err)
			proxyOK = false
			continue
		}
		trusted++
	}
	switch {
	case !proxyOK, ownHTTPS:
	case trusted > 0:
		r.add(checkOK, "Proxies", "%d vertraute Netze", trusted)
	case loopback && *certFile == "":
		r.add(checkHint, "Proxies", "keine vertrauten Proxies: hinter einem Reverse Proxy sieht der Server nur dessen Adresse, Sperren nach Fehlversuchen träfen dann alle; OPENEXCLUSA_VERTRAUTE_PROXIES=127.0.0.1/32")
	}
	if *certFile != "" {
		cert, err := tls.LoadX509KeyPair(*certFile, *certKey)
		if err != nil {
			r.add(checkFail, "Zertifikat", "%v", err)
		} else if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err != nil {
			r.add(checkFail, "Zertifikat", "%v", err)
		} else if left := time.Until(leaf.NotAfter); left < 0 {
			r.add(checkFail, "Zertifikat", "abgelaufen am %s", leaf.NotAfter.Format("2006-01-02"))
		} else if left < 14*24*time.Hour {
			r.add(checkHint, "Zertifikat", "läuft am %s ab", leaf.NotAfter.Format("2006-01-02"))
		} else {
			r.add(checkOK, "Zertifikat", "gültig bis %s", leaf.NotAfter.Format("2006-01-02"))
		}
	}

	// Hauptschlüssel
	if _, err := auth.LoadKeyFile(*keyFile); err != nil {
		hint := ""
		if errors.Is(err, fs.ErrNotExist) {
			hint = "; anlegen: (umask 077; openexclusa schluessel > " + *keyFile + ") und chown svc_openexclusa"
		}
		r.add(checkFail, "Schlüssel", "%v%s", err, hint)
	} else {
		r.add(checkOK, "Schlüssel", "%s lesbar, nur für den Eigentümer; Sicherung nicht vergessen, ohne ihn sind Geheimnisse verloren", *keyFile)
	}

	// Datenbank (Anwendungsrolle)
	checkDatabase(ctx, r, get("OPENEXCLUSA_DB", ""))
	checkServiceDatabase(ctx, r, get("OPENEXCLUSA_DB", ""), get("OPENEXCLUSA_DB_DIENST", ""))
	if owner := get("OPENEXCLUSA_DB_EIGENTUEMER", ""); owner != "" {
		checkSetup(ctx, r, owner, ownHTTPS)
	}

	// Läuft der Server?
	if ownHTTPS {
		checkOwnHTTPS(ctx, r, get("OPENEXCLUSA_DB_DIENST", ""), !*noNet)
	} else if bu != nil && !*noNet {
		checkHealth(ctx, r, bu, nil)
	}

	fmt.Fprintf(out, "\n%d Fehler, %d Hinweise.\n", r.fails, r.hints)
	if r.fails > 0 {
		return fmt.Errorf("%d Prüfung(en) fehlgeschlagen", r.fails)
	}
	return nil
}

// probeWrite legt eine Probedatei an und löscht sie wieder.
func probeWrite(dir string) error {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	p := filepath.Join(dir, ".openexclusa-pruefen-"+hex.EncodeToString(b))
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	return os.Remove(p)
}

// checkServiceDatabase: zweite Verbindung mit der Dienst-Rolle (seit 0.1.0).
func checkServiceDatabase(ctx context.Context, r *checkReport, appDSN, dsn string) {
	if dsn == "" {
		r.add(checkFail, "Dienst", "OPENEXCLUSA_DB_DIENST fehlt, z. B. host=/run/postgresql user=openexclusa_service dbname=openexclusa (docs/installation.md, Schritt 2)")
		return
	}
	if dsn == appDSN {
		r.add(checkFail, "Dienst", "OPENEXCLUSA_DB_DIENST ist dieselbe Verbindung wie OPENEXCLUSA_DB; die beiden Rollen müssen getrennt sein")
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	open := func(d string) (*pgxpool.Pool, error) {
		cfg, err := pgxpool.ParseConfig(d)
		if err != nil {
			return nil, err
		}
		cfg.MaxConns = 1
		p, err := pgxpool.NewWithConfig(cctx, cfg)
		if err != nil {
			return nil, err
		}
		if err := p.Ping(cctx); err != nil {
			p.Close()
			return nil, err
		}
		return p, nil
	}
	svc, err := open(dsn)
	if err != nil {
		var pe *pgconn.PgError
		if os.Geteuid() == 0 && errors.As(err, &pe) && pe.Code == "28000" {
			r.add(checkHint, "Dienst", "als root keine Verbindung (so gewollt mit peer); prüfen mit sudo -u svc_openexclusa openexclusa pruefen")
			return
		}
		r.add(checkFail, "Dienst", "keine Verbindung mit OPENEXCLUSA_DB_DIENST: %v (Rolle angelegt? Zeilen in pg_hba.conf und pg_ident.conf, docs/installation.md)", err)
		return
	}
	defer svc.Close()
	app, err := open(appDSN)
	if err != nil {
		return // meldet checkDatabase
	}
	defer app.Close()
	if err := server.CheckServiceRole(cctx, app, svc); err != nil {
		r.add(checkFail, "Dienst", "%v", err)
		return
	}
	r.add(checkOK, "Dienst", "Mitglied von openexclusa_dienst, getrennt von der Sitzungsrolle")
}

func checkDatabase(ctx context.Context, r *checkReport, dsn string) {
	if dsn == "" {
		r.add(checkFail, "Datenbank", "OPENEXCLUSA_DB fehlt, z. B. host=/run/postgresql user=openexclusa_server dbname=openexclusa")
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		r.add(checkFail, "Datenbank", "OPENEXCLUSA_DB ist ungültig: %v", err)
		return
	}
	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(cctx, cfg)
	if err == nil {
		defer pool.Close()
		err = pool.Ping(cctx)
	}
	if err != nil {
		var pe *pgconn.PgError
		if os.Geteuid() == 0 && errors.As(err, &pe) && pe.Code == "28000" {
			// peer mit Zuordnung: root bekommt die Server-Rolle absichtlich nicht.
			r.add(checkHint, "Datenbank", "als root keine Verbindung als %s (so gewollt mit peer); die Server-Rolle prüft sudo -u svc_openexclusa openexclusa pruefen", cfg.ConnConfig.User)
			return
		}
		r.add(checkFail, "Datenbank", "keine Verbindung als %s: %v (läuft PostgreSQL? Zeilen in pg_hba.conf und pg_ident.conf, docs/installation.md)", cfg.ConnConfig.User, err)
		return
	}
	var ver int
	var serverVersion string
	if err := pool.QueryRow(cctx, `SELECT current_setting('server_version_num')::int, current_setting('server_version')`).Scan(&ver, &serverVersion); err != nil {
		r.add(checkFail, "Datenbank", "%v", err)
		return
	}
	if ver < 160000 {
		r.add(checkHint, "Datenbank", "PostgreSQL %s; geprüft wird mit 16", serverVersion)
	} else {
		r.add(checkOK, "Datenbank", "verbunden als %s, PostgreSQL %s", cfg.ConnConfig.User, serverVersion)
	}
	if err := server.CheckAppRole(cctx, pool); err != nil {
		r.add(checkFail, "Rolle", "%v", err)
	} else {
		r.add(checkOK, "Rolle", "Mitglied von openexclusa_app, kein Eigentümer, Row-Level Security gilt")
	}
	conn, err := pool.Acquire(cctx)
	if err != nil {
		r.add(checkFail, "Schema", "%v", err)
		return
	}
	pending, fresh, err := db.Pending(cctx, conn.Conn())
	conn.Release()
	switch {
	case err != nil:
		r.add(checkFail, "Schema", "%v", err)
	case fresh:
		r.add(checkFail, "Schema", "noch leer: openexclusa migrieren (mit OPENEXCLUSA_DB_EIGENTUEMER)")
	case pending > 0:
		r.add(checkFail, "Schema", "%d Migration(en) offen: openexclusa migrieren (mit OPENEXCLUSA_DB_EIGENTUEMER)", pending)
	default:
		r.add(checkOK, "Schema", "aktuell")
	}
}

// checkSetup: mit der Eigentümer-Rolle (nur wenn bekannt) prüfen, ob der
// Hauptmandant mit einem Admin eingerichtet ist.
func checkSetup(ctx context.Context, r *checkReport, ownerDSN string, ownHTTPS bool) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	oc, err := pgx.Connect(cctx, ownerDSN)
	if err != nil {
		r.add(checkFail, "Einrichtung", "keine Verbindung als Eigentümer: %v", err)
		return
	}
	var exists bool
	if err := oc.QueryRow(cctx, `SELECT to_regclass('openexclusa.tenants') IS NOT NULL`).Scan(&exists); err != nil || !exists {
		r.add(checkFail, "Einrichtung", "Schema fehlt: openexclusa migrieren")
		oc.Close(ctx)
		return
	}
	defer oc.Close(ctx)
	var tenants, admins int
	err = oc.QueryRow(cctx, `
		SELECT (SELECT count(*) FROM openexclusa.tenants WHERE parent_id IS NULL),
		       (SELECT count(*) FROM openexclusa.role_assignments ra
		          JOIN openexclusa.tenants t ON t.id = ra.tenant_id
		         WHERE t.parent_id IS NULL AND ra.role = 'admin')`).Scan(&tenants, &admins)
	switch {
	case err != nil:
		r.add(checkHint, "Einrichtung", "nicht prüfbar: %v", err)
	case tenants == 0 && ownHTTPS:
		r.add(checkHint, "Einrichtung", "noch offen: im Browser einrichten, Link mit sudo openexclusa einrichtungslink")
	case tenants == 0:
		r.add(checkFail, "Einrichtung", "kein Hauptmandant: openexclusa einrichten -mandant … -email … -name …")
	case admins == 0:
		r.add(checkFail, "Einrichtung", "Hauptmandant ohne Admin")
	default:
		r.add(checkOK, "Einrichtung", "Hauptmandant mit %d Admin(s)", admins)
	}
}

// checkOwnHTTPS: Einrichtung, Adresse und Zertifikat aus der Datenbank (mit
// der Dienst-Rolle), dann Abruf über die Adresse. Mit eigener Wurzel prüft
// der Abruf gegen diese Wurzel.
func checkOwnHTTPS(ctx context.Context, r *checkReport, svcDSN string, online bool) {
	if svcDSN == "" {
		return // meldet checkServiceDatabase
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := pgx.Connect(cctx, svcDSN)
	if err != nil {
		return // meldet checkServiceDatabase
	}
	defer c.Close(ctx)
	var open bool
	if err := c.QueryRow(cctx, `SELECT openexclusa.setup_open()`).Scan(&open); err != nil {
		r.add(checkHint, "HTTPS", "nicht prüfbar: %v", err)
		return
	}
	if open {
		r.add(checkHint, "HTTPS", "Einrichtung im Browser noch offen (vorläufiges Zertifikat); Link: sudo openexclusa einrichtungslink")
		return
	}
	var base *string
	if err := c.QueryRow(cctx, `SELECT base_url FROM openexclusa.runtime_install()`).Scan(&base); err != nil || base == nil {
		r.add(checkFail, "HTTPS", "keine Adresse gespeichert (Einrichtung auf der Shell?); hinter einem Reverse Proxy OPENEXCLUSA_BASIS_URL setzen")
		return
	}
	var kind, certPEM string
	var caPEM *string
	if err := c.QueryRow(cctx, `SELECT kind, cert_pem, ca_cert_pem FROM openexclusa.https_get()`).Scan(&kind, &certPEM, &caPEM); err != nil {
		r.add(checkFail, "HTTPS", "kein Zertifikat gespeichert: %v", err)
		return
	}
	var roots *x509.CertPool
	if leaf, err := pki.ParseCertPEM([]byte(certPEM)); err != nil {
		r.add(checkFail, "HTTPS", "Zertifikat nicht lesbar: %v", err)
	} else {
		left := time.Until(leaf.NotAfter)
		art := map[string]string{"eigene-ca": "eigene Wurzel, erneuert sich selbst", "hochgeladen": "hochgeladen"}[kind]
		switch {
		case left < 0:
			r.add(checkFail, "HTTPS", "%s: abgelaufen am %s", *base, leaf.NotAfter.Format("2006-01-02"))
		case left < 14*24*time.Hour && kind == "hochgeladen":
			r.add(checkHint, "HTTPS", "%s: Zertifikat (%s) läuft am %s ab; neues unter Verwaltung → Installation hochladen", *base, art, leaf.NotAfter.Format("2006-01-02"))
		default:
			r.add(checkOK, "HTTPS", "%s, Zertifikat %s, gültig bis %s", *base, art, leaf.NotAfter.Format("2006-01-02"))
		}
	}
	if caPEM != nil {
		if ca, err := pki.ParseCertPEM([]byte(*caPEM)); err == nil {
			roots = x509.NewCertPool()
			roots.AddCert(ca)
		}
	}
	if !online {
		return
	}
	if bu, err := url.Parse(*base); err == nil {
		checkHealth(ctx, r, bu, roots)
	}
}

func checkHealth(ctx context.Context, r *checkReport, bu *url.URL, roots *x509.CertPool) {
	u := strings.TrimSuffix(bu.String(), "/") + "/api/v1/gesund"
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, u, nil)
	if err != nil {
		r.add(checkHint, "Erreichbar", "%v", err)
		return
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if roots != nil {
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	}
	resp, err := client.Do(req)
	if err != nil {
		r.add(checkHint, "Erreichbar", "%s antwortet nicht: %v (läuft der Dienst? Reverse Proxy, DNS, Zertifikat?)", u, err)
		return
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	switch {
	case resp.StatusCode != http.StatusOK:
		r.add(checkHint, "Erreichbar", "%s antwortet mit %s (Reverse Proxy schneidet den Pfad ab oder leitet um?)", u, resp.Status)
	case resp.Header.Get("Content-Security-Policy") == "":
		r.add(checkHint, "Erreichbar", "%s antwortet, aber ohne die Kopfzeilen von OpenExclusa (anderer Dienst unter dieser Adresse?)", u)
	default:
		r.add(checkOK, "Erreichbar", "%s antwortet", u)
	}
}
