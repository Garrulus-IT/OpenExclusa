// SPDX-License-Identifier: AGPL-3.0-only

package main

// Installation ohne Handarbeit:
//
//	openexclusa installieren      alles anlegen bzw. prüfen (root, mehrfach ausführbar)
//
// `installieren` läuft als root. Rollen und Datenbank legt es als postgres an
// (es startet sich dafür selbst als postgres neu), Migrationen laufen als root
// mit der Eigentümer-Rolle über den Unix-Socket (peer, pg_ident.conf). So gibt
// es keine Datenbankpasswörter.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/auth"
	"github.com/garrulus-it/openexclusa/internal/db"
	"github.com/garrulus-it/openexclusa/internal/einheiten"
)

// Feste Namen und Pfade der Installation.
const (
	userSvc      = "svc_openexclusa"
	etcDir       = "/etc/openexclusa"
	dataDir      = "/var/lib/openexclusa"
	keyPath      = etcDir + "/schluessel"
	envPath      = etcDir + "/openexclusa.env"
	ownerEnvPath = etcDir + "/eigentuemer.env"
	unitDirPkg   = "/usr/lib/systemd/system"
	unitDirEtc   = "/etc/systemd/system"
	unitMarker   = "# Verwaltet von openexclusa installieren"
)

// dsnSocket: Verbindung über den Unix-Socket (peer).
func dsnSocket(socket, role string) string {
	return "host=" + socket + " user=" + role + " dbname=openexclusa"
}

type installer struct {
	out       io.Writer
	pkg       bool   // aus dem Debian-Paket: Units liegen schon in /usr/lib/systemd/system
	services  bool   // systemctl aufrufen
	link      bool   // Einrichtungslink ausgeben
	pgSocket  string // Verzeichnis des PostgreSQL-Sockets
	self      string // Pfad dieses Programms
	root      string // nur für Tests: Präfix für alle Pfade
	systemctl func(args ...string) error
}

func (in *installer) path(p string) string { return filepath.Join(in.root, p) }

func (in *installer) step(format string, a ...any) { fmt.Fprintf(in.out, "  ✓ "+format+"\n", a...) }
func (in *installer) note(format string, a ...any) { fmt.Fprintf(in.out, "  ! "+format+"\n", a...) }

func cmdInstall(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("installieren", flag.ContinueOnError)
	pkg := fs.Bool("paket", false, "aus dem Debian-Paket aufgerufen (postinst): Units nicht selbst schreiben")
	noServices := fs.Bool("ohne-dienste", false, "systemd-Dienste weder einrichten noch starten")
	noLink := fs.Bool("ohne-link", false, "keinen Einrichtungslink ausgeben")
	socket := fs.String("pg-socket", "/run/postgresql", "Verzeichnis des PostgreSQL-Sockets")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("installieren braucht root (sudo openexclusa installieren)")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return err
	}
	in := &installer{out: out, pkg: *pkg, services: !*noServices, link: !*noLink, pgSocket: *socket, self: self,
		systemctl: func(a ...string) error {
			c := exec.Command("systemctl", a...)
			c.Stdout, c.Stderr = io.Discard, os.Stderr
			return c.Run()
		}}
	// Von Hand aufgerufen, aber aus dem Paket installiert: Die Units liegen
	// schon in /usr/lib/systemd/system; eigene in /etc würden sie verdecken.
	if !in.pkg && self == einheiten.Programm {
		if _, err := os.Stat(filepath.Join(unitDirPkg, "openexclusa.service")); err == nil {
			in.pkg = true
		}
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil && in.services {
		in.services = false
		defer in.note("kein systemd: Dienste nicht eingerichtet und nicht gestartet")
	}
	return in.run(ctx)
}

func (in *installer) run(ctx context.Context) error {
	fmt.Fprintln(in.out, "OpenExclusa einrichten:")
	if err := in.ensureUser(userSvc); err != nil {
		return err
	}
	in.step("Systembenutzer %s", userSvc)
	if err := in.ensureDirs(); err != nil {
		return err
	}
	if err := in.ensureKey(); err != nil {
		return err
	}
	if err := in.ensureEnv(); err != nil {
		return err
	}
	ownerDSN, local, err := in.ownerDSN()
	if err != nil {
		return err
	}
	if local {
		pg, err := in.asUser(ctx, "postgres", []string{"intern-postgres", "-pg-socket", in.pgSocket})
		if err != nil {
			return fmt.Errorf("PostgreSQL (installiert und gestartet? apt install postgresql): %w", err)
		}
		var info pgInfo
		if err := json.Unmarshal(pg, &info); err != nil {
			return fmt.Errorf("PostgreSQL: %w", err)
		}
		in.step("PostgreSQL %s: Rollen und Datenbank openexclusa", info.Version)
		changed, err := in.ensurePgAuth(info)
		if err != nil {
			return err
		}
		if changed {
			if _, err := in.asUser(ctx, "postgres", []string{"intern-postgres", "-pg-socket", in.pgSocket, "-neu-laden"}); err != nil {
				return fmt.Errorf("pg_hba/pg_ident neu laden: %w", err)
			}
			in.step("pg_hba.conf und pg_ident.conf ergänzt (Sicherung: *.vor-openexclusa)")
		} else {
			in.step("pg_hba.conf und pg_ident.conf schon passend")
		}
	} else {
		in.step("Datenbank auf einem anderen Rechner (%s): Rollen und Zugang dort nach docs/betrieb.md", ownerEnvPath)
	}
	if err := in.migrate(ctx, ownerDSN); err != nil {
		return err
	}
	if err := in.ensureUnits(); err != nil {
		return err
	}
	proxy := in.proxyMode()
	if err := in.startServices(proxy); err != nil {
		return err
	}
	if !in.link {
		return nil
	}
	return in.printLink(ctx, ownerDSN, proxy)
}

func (in *installer) ensureUser(name string) error {
	if _, err := user.Lookup(name); err == nil {
		return nil
	}
	c := exec.Command("useradd", "--system", "--user-group", "--home-dir", dataDir, "--no-create-home",
		"--shell", "/usr/sbin/nologin", name)
	if b, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("useradd %s: %v: %s", name, err, bytes.TrimSpace(b))
	}
	return nil
}

func lookupIDs(name string) (int, int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, err
	}
	gid, err := strconv.Atoi(u.Gid)
	return uid, gid, err
}

// ensureDir legt ein Verzeichnis an und setzt Eigentümer und Rechte.
func ensureDir(p string, uid, gid int, mode os.FileMode) error {
	if err := os.MkdirAll(p, mode); err != nil {
		return err
	}
	if err := os.Chown(p, uid, gid); err != nil {
		return err
	}
	return os.Chmod(p, mode)
}

// ensureDirs: /etc/openexclusa gehört root (auch nach einem Update): Das
// Dienstkonto liest dort, ersetzt aber keine Datei. Gehörte ihm der Ordner,
// könnte es eigentuemer.env ersetzen, die root in die Shell lädt.
func (in *installer) ensureDirs() error {
	uS, gS, err := lookupIDs(userSvc)
	if err != nil {
		return err
	}
	if err := ensureDir(in.path(etcDir), 0, gS, 0o750); err != nil {
		return err
	}
	if err := ensureDir(in.path(dataDir), uS, gS, 0o750); err != nil {
		return err
	}
	in.step("Verzeichnisse %s, %s", etcDir, dataDir)
	return nil
}

// writeNew schreibt eine Datei nur, wenn es sie noch nicht gibt.
func writeNew(p string, data []byte, uid, gid int, mode os.FileMode) (bool, error) {
	// O_EXCL|O_NOFOLLOW: kein vorhandener Name und kein Symlink; Eigentümer
	// und Rechte über die offene Datei, nie über den Namen (der Ordner kann
	// einem anderen Konto gehören, etwa postgres).
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	fail := func(err error) (bool, error) {
		f.Close()
		os.Remove(p)
		return false, err
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Chown(uid, gid); err != nil {
		return fail(err)
	}
	if err := f.Chmod(mode); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	return true, f.Close()
}

func (in *installer) ensureKey() error {
	uS, gS, err := lookupIDs(userSvc)
	if err != nil {
		return err
	}
	k, err := auth.GenerateKeyText()
	if err != nil {
		return err
	}
	made, err := writeNew(in.path(keyPath), []byte(k+"\n"), uS, gS, 0o600)
	if err != nil {
		return err
	}
	if made {
		in.step("Hauptschlüssel %s erzeugt – bitte gleich getrennt sichern (Passwortmanager, Tresor)", keyPath)
	} else {
		in.step("Hauptschlüssel %s vorhanden", keyPath)
	}
	return nil
}

// newEnv: Startoptionen einer neuen Installation. Adresse und Zertifikat
// kommen aus der Einrichtung im Browser.
const newEnv = `# Startoptionen für openexclusa.service (root:svc_openexclusa, 0640).
# Angelegt von openexclusa installieren. Werte ohne Anführungszeichen.
# Nach Änderungen: sudo openexclusa installieren (oder systemctl restart openexclusa)
# Prüfen: sudo -u svc_openexclusa openexclusa pruefen
# Datenbank über den Unix-Socket mit peer und pg_ident.conf, ohne Passwort.
OPENEXCLUSA_DB=host=/run/postgresql user=openexclusa_server dbname=openexclusa
# Zweite Verbindung für Anmeldung, Sitzungen und Hintergrundläufe (Dienst-Rolle).
OPENEXCLUSA_DB_DIENST=host=/run/postgresql user=openexclusa_service dbname=openexclusa
# HTTPS macht OpenExclusa selbst auf Port 443 (openexclusa.socket); Adresse
# und Zertifikat kommen aus der Einrichtung im Browser.
# Hinter einem Reverse Proxy stattdessen diese drei Zeilen setzen (docs/betrieb.md):
#OPENEXCLUSA_BASIS_URL=https://konten.example.com
#OPENEXCLUSA_ADRESSE=127.0.0.1:8080
#OPENEXCLUSA_VERTRAUTE_PROXIES=127.0.0.1/32
`

const newOwnerEnv = `# Verbindung des Eigentümers für die Shell (migrieren, Sicherung, einrichtungslink),
# nur für root. Laden: set -a; . /etc/openexclusa/eigentuemer.env; set +a
OPENEXCLUSA_DB_EIGENTUEMER='host=/run/postgresql user=openexclusa_owner dbname=openexclusa'
`

const dienstLine = "OPENEXCLUSA_DB_DIENST=host=/run/postgresql user=openexclusa_service dbname=openexclusa"

func (in *installer) ensureEnv() error {
	_, gS, err := lookupIDs(userSvc)
	if err != nil {
		return err
	}
	made, err := writeNew(in.path(envPath), []byte(newEnv), 0, gS, 0o640)
	if err != nil {
		return err
	}
	if made {
		in.step("Startoptionen %s angelegt", envPath)
	} else {
		// Ältere Einstellungen ohne Dienst-Rolle: die Zeile ergänzen, wenn
		// die Verbindung über den Socket läuft (sonst trägt der Betreiber sie
		// nach docs/betrieb.md selbst ein).
		b, err := os.ReadFile(in.path(envPath))
		if err != nil {
			return err
		}
		if !hasEnvKey(string(b), "OPENEXCLUSA_DB_DIENST") &&
			strings.Contains(string(b), "\nOPENEXCLUSA_DB=host=/run/postgresql user=openexclusa_server dbname=openexclusa\n") {
			text := string(b)
			if !strings.HasSuffix(text, "\n") {
				text += "\n"
			}
			text += "# Zweite Verbindung für Anmeldung, Sitzungen und Hintergrundläufe (Dienst-Rolle).\n" + dienstLine + "\n"
			if _, err := rewrite(in.path(envPath), text); err != nil {
				return err
			}
			in.step("Startoptionen %s: Dienst-Rolle ergänzt", envPath)
		} else {
			in.step("Startoptionen %s vorhanden (unverändert)", envPath)
		}
	}
	if made, err := writeNew(in.path(ownerEnvPath), []byte(newOwnerEnv), 0, 0, 0o600); err != nil {
		return err
	} else if made {
		in.step("Verbindung des Eigentümers %s angelegt (nur root)", ownerEnvPath)
	}
	return nil
}

// proxyMode: Steht OPENEXCLUSA_BASIS_URL in den Startoptionen, läuft die
// Oberfläche hinter einem Reverse Proxy; dann bleibt Port 443 aus.
func (in *installer) proxyMode() bool {
	e, err := readEnv(in.path(envPath))
	return err == nil && e["OPENEXCLUSA_BASIS_URL"] != ""
}

// ownerDSN: Verbindung des Eigentümers aus eigentuemer.env. local = über den
// Socket dieses Rechners (dann legt installieren Rollen und Datenbank an).
func (in *installer) ownerDSN() (string, bool, error) {
	e, err := readEnv(in.path(ownerEnvPath))
	if err != nil {
		return "", false, err
	}
	dsn := e["OPENEXCLUSA_DB_EIGENTUEMER"]
	if dsn == "" {
		return "", false, fmt.Errorf("%s: OPENEXCLUSA_DB_EIGENTUEMER fehlt", ownerEnvPath)
	}
	def := dsnSocket("/run/postgresql", "openexclusa_owner")
	if dsn == def {
		return dsnSocket(in.pgSocket, "openexclusa_owner"), true, nil
	}
	return dsn, false, nil
}

func (in *installer) migrate(ctx context.Context, dsn string) error {
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return fmt.Errorf("Verbindung als Eigentümer (%s): %w", ownerEnvPath, err)
	}
	defer conn.Close(ctx)
	n, err := db.Migrate(ctx, conn)
	if err != nil {
		return fmt.Errorf("Migrationen: %w", err)
	}
	if n == 0 {
		in.step("Datenbankschema aktuell")
	} else {
		in.step("Datenbankschema: %d Migration(en) angewendet", n)
	}
	return nil
}

// --- PostgreSQL -------------------------------------------------------------------

type pgInfo struct {
	Version string `json:"version"`
	HBA     string `json:"hba"`
	Ident   string `json:"ident"`
}

const hbaLine = "local   openexclusa     openexclusa_server,openexclusa_service,openexclusa_owner    peer map=openexclusa"

var identLines = [][3]string{
	{"openexclusa", userSvc, "openexclusa_server"},
	{"openexclusa", userSvc, "openexclusa_service"},
	{"openexclusa", "root", "openexclusa_owner"},
}

// editHBA fügt die Zeile für OpenExclusa vor der ersten „local“-Zeile ein
// (die erste passende Zeile gilt) bzw. ersetzt eine ältere Fassung.
// Unverändert = gleicher Text.
func editHBA(text string) string {
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		f := strings.Fields(l)
		if len(f) > 0 && !strings.HasPrefix(f[0], "#") && strings.Contains(l, "map=openexclusa") {
			if strings.Join(f, " ") == strings.Join(strings.Fields(hbaLine), " ") {
				return text
			}
			lines[i] = hbaLine
			return strings.Join(lines, "\n")
		}
	}
	for i, l := range lines {
		f := strings.Fields(l)
		if len(f) > 0 && f[0] == "local" {
			out := append([]string{}, lines[:i]...)
			out = append(out, "# OpenExclusa (openexclusa installieren)", hbaLine)
			return strings.Join(append(out, lines[i:]...), "\n")
		}
	}
	if !strings.HasSuffix(text, "\n") && text != "" {
		text += "\n"
	}
	return text + "# OpenExclusa (openexclusa installieren)\n" + hbaLine + "\n"
}

// editIdent hängt fehlende Zuordnungen an.
func editIdent(text string) string {
	have := map[[3]string]bool{}
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) == 3 && !strings.HasPrefix(f[0], "#") {
			have[[3]string{f[0], f[1], f[2]}] = true
		}
	}
	var add []string
	for _, m := range identLines {
		if !have[m] {
			add = append(add, fmt.Sprintf("%-16s %-20s %s", m[0], m[1], m[2]))
		}
	}
	if len(add) == 0 {
		return text
	}
	if !strings.HasSuffix(text, "\n") && text != "" {
		text += "\n"
	}
	return text + "# OpenExclusa (openexclusa installieren)\n" + strings.Join(add, "\n") + "\n"
}

// plainFile: p ist eine gewöhnliche Datei und kein Teil des Pfads ein
// Symlink (root bearbeitet sonst womöglich eine fremde Datei).
func plainFile(p string) error {
	st, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s ist keine gewöhnliche Datei (Symlink?); bitte von Hand prüfen", p)
	}
	if real, err := filepath.EvalSymlinks(p); err != nil || real != filepath.Clean(p) {
		return fmt.Errorf("%s liegt hinter einem Symlink; bitte von Hand prüfen", p)
	}
	return nil
}

// rewrite schreibt eine Konfigurationsdatei atomar neu (Rechte und Eigentümer
// bleiben); vorher einmalig eine Sicherung *.vor-openexclusa.
func rewrite(p, newText string) (bool, error) {
	if err := plainFile(p); err != nil {
		return false, err
	}
	old, err := os.ReadFile(p)
	if err != nil {
		return false, err
	}
	if string(old) == newText {
		return false, nil
	}
	st, err := os.Stat(p)
	if err != nil {
		return false, err
	}
	sys := st.Sys().(*syscall.Stat_t)
	if _, err := os.Stat(p + ".vor-openexclusa"); errors.Is(err, fs.ErrNotExist) {
		if _, err := writeNew(p+".vor-openexclusa", old, int(sys.Uid), int(sys.Gid), st.Mode().Perm()); err != nil {
			return false, err
		}
	}
	tmp := p + ".neu-openexclusa"
	os.Remove(tmp) // Rest eines abgebrochenen Laufs (Remove folgt keinem Symlink)
	made, err := writeNew(tmp, []byte(newText), int(sys.Uid), int(sys.Gid), st.Mode().Perm())
	if err != nil {
		return false, err
	}
	if !made {
		return false, fmt.Errorf("%s ist im Weg", tmp)
	}
	return true, os.Rename(tmp, p)
}

// pgOwned: Die Pfade von pg_hba/pg_ident meldet PostgreSQL selbst. root
// bearbeitet nur Dateien, die ohnehin dem Konto postgres gehören; so kann
// ein übernommenes Konto postgres über diese Pfade nichts gewinnen.
func (in *installer) pgOwned(p string) error {
	if in.root != "" {
		return nil // Tests mit eigenem Wurzelverzeichnis
	}
	uid, _, err := lookupIDs("postgres")
	if err != nil {
		return err
	}
	st, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if int(st.Sys().(*syscall.Stat_t).Uid) != uid {
		return fmt.Errorf("%s gehört nicht dem Konto postgres; bitte von Hand ergänzen (siehe docs/installation.md)", p)
	}
	return nil
}

func (in *installer) ensurePgAuth(info pgInfo) (bool, error) {
	changed := false
	for _, f := range []struct {
		path string
		edit func(string) string
	}{{info.HBA, editHBA}, {info.Ident, editIdent}} {
		if f.path == "" {
			return false, errors.New("PostgreSQL nennt keinen Pfad für pg_hba/pg_ident")
		}
		b, err := os.ReadFile(in.path(f.path))
		if err != nil {
			return false, err
		}
		if err := in.pgOwned(f.path); err != nil {
			return false, err
		}
		c, err := rewrite(in.path(f.path), f.edit(string(b)))
		if err != nil {
			return false, err
		}
		changed = changed || c
	}
	return changed, nil
}

// cmdInternPostgres läuft als postgres: Rollen und Datenbank anlegen (nur
// fehlende), Pfade von pg_hba/pg_ident melden; mit -neu-laden die Dateien
// prüfen und neu laden. Ausgabe JSON auf stdout.
func cmdInternPostgres(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("intern-postgres", flag.ContinueOnError)
	socket := fs.String("pg-socket", "/run/postgresql", "Socket-Verzeichnis")
	reload := fs.Bool("neu-laden", false, "pg_hba/pg_ident prüfen und neu laden")
	if err := fs.Parse(args); err != nil {
		return err
	}
	conn, err := pgx.Connect(ctx, "host="+*socket+" user=postgres dbname=postgres")
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	if *reload {
		var bad int
		if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL`).Scan(&bad); err != nil {
			return err
		}
		if bad > 0 {
			return fmt.Errorf("pg_hba.conf enthält %d fehlerhafte Zeile(n), nicht neu geladen", bad)
		}
		var ok bool
		if err := conn.QueryRow(ctx, `SELECT pg_reload_conf()`).Scan(&ok); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]bool{"neu_geladen": ok})
	}
	if _, err := conn.Exec(ctx, `DO $$ BEGIN
		IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openexclusa_app') THEN CREATE ROLE openexclusa_app NOLOGIN; END IF;
		IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openexclusa_dienst') THEN CREATE ROLE openexclusa_dienst NOLOGIN; END IF;
		IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openexclusa_owner') THEN CREATE ROLE openexclusa_owner LOGIN; END IF;
		IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openexclusa_server') THEN CREATE ROLE openexclusa_server LOGIN IN ROLE openexclusa_app; END IF;
		IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openexclusa_service') THEN CREATE ROLE openexclusa_service LOGIN IN ROLE openexclusa_dienst; END IF;
	END $$`); err != nil {
		return err
	}
	var exists bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'openexclusa')`).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		if _, err := conn.Exec(ctx, `CREATE DATABASE openexclusa OWNER openexclusa_owner ENCODING 'UTF8' TEMPLATE template0`); err != nil {
			return err
		}
	}
	for _, stmt := range []string{
		`REVOKE ALL ON DATABASE openexclusa FROM PUBLIC`,
		`GRANT CONNECT ON DATABASE openexclusa TO openexclusa_server, openexclusa_service`,
	} {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	var info pgInfo
	if err := conn.QueryRow(ctx, `SELECT current_setting('server_version'), current_setting('hba_file'), current_setting('ident_file')`).
		Scan(&info.Version, &info.HBA, &info.Ident); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(info)
}

// asUser startet dieses Programm als anderer Benutzer (ohne Umgebung von root).
func (in *installer) asUser(ctx context.Context, name string, args []string) ([]byte, error) {
	uid, gid, err := lookupIDs(name)
	if err != nil {
		return nil, err
	}
	c := exec.CommandContext(ctx, in.self, args...)
	c.Dir = "/"
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{}}}
	var stdout, stderr bytes.Buffer
	c.Stdout, c.Stderr = &stdout, &stderr
	if err := c.Run(); err != nil {
		msg := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(stderr.String()), "Fehler:"))
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(msg)
	}
	return stdout.Bytes(), nil
}

// --- systemd ------------------------------------------------------------------

// ensureUnits: Mit Paket liegen die Units unter /usr/lib/systemd/system. Ohne
// Paket schreibt installieren sie mit dem Pfad dieses Programms nach
// /etc/systemd/system (und ersetzt nur eigene).
func (in *installer) ensureUnits() error {
	if in.pkg {
		// Früher ohne Paket geschriebene eigene Units würden die aus dem
		// Paket verdecken: weg damit (fremde Dateien bleiben).
		var removed []string
		for _, n := range einheiten.Namen {
			p := in.path(filepath.Join(unitDirEtc, n))
			if b, err := os.ReadFile(p); err == nil && bytes.HasPrefix(b, []byte(unitMarker)) {
				if err := os.Remove(p); err != nil {
					return err
				}
				removed = append(removed, n)
			}
		}
		if len(removed) > 0 {
			in.step("Eigene Units aus %s entfernt (das Paket bringt sie mit): %s", unitDirEtc, strings.Join(removed, ", "))
		}
		return nil
	}
	if err := os.MkdirAll(in.path(unitDirEtc), 0o755); err != nil {
		return err
	}
	for _, n := range einheiten.Namen {
		text, _ := einheiten.Inhalt(n)
		p := in.path(filepath.Join(unitDirEtc, n))
		if b, err := os.ReadFile(p); err == nil && !bytes.HasPrefix(b, []byte(unitMarker)) {
			in.note("%s ist eine eigene Datei und bleibt unverändert", p)
			continue
		}
		text = unitMarker + "\n" + strings.ReplaceAll(text, einheiten.Programm, in.self)
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			return err
		}
	}
	in.step("Units nach %s geschrieben", unitDirEtc)
	return nil
}

func (in *installer) startServices(proxy bool) error {
	if !in.services {
		return nil
	}
	sc := in.systemctl
	if err := sc("daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w", err)
	}
	if err := sc("enable", "openexclusa.service"); err != nil {
		return fmt.Errorf("systemctl enable: %w", err)
	}
	if proxy {
		// Port 443 gehört dem Reverse Proxy; Socket aus.
		sc("disable", "--now", "openexclusa.socket")
		in.note("OPENEXCLUSA_BASIS_URL in %s: Oberfläche hinter dem Reverse Proxy, Port 443 bleibt aus", envPath)
	} else {
		// Läuft der Dienst schon (Update), startet systemd den Socket nicht
		// („already active, refusing“). Er startet unten ohnehin neu.
		sc("stop", "openexclusa.service")
		if err := sc("enable", "--now", "openexclusa.socket"); err != nil {
			return fmt.Errorf("Port 443 (openexclusa.socket) belegt? ss -ltnp 'sport = :443': %w", err)
		}
	}
	if err := sc("restart", "openexclusa.service"); err != nil {
		return fmt.Errorf("openexclusa starten (journalctl -u openexclusa): %w", err)
	}
	in.step("Dienst eingerichtet und gestartet")
	return nil
}

// --- Einrichtungslink ----------------------------------------------------------

func (in *installer) printLink(ctx context.Context, ownerDSN string, proxy bool) error {
	conn, err := pgx.Connect(ctx, ownerDSN)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	wait := 0
	if in.services && !proxy {
		wait = 30
	}
	l, err := newSetupLink(ctx, conn, wait)
	if err != nil {
		return fmt.Errorf("Einrichtungslink: %w", err)
	}
	printSetupLink(in.out, l, proxy)
	return nil
}
