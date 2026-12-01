// SPDX-License-Identifier: AGPL-3.0-only

package main

// Debian-Paket der Zentrale, nur mit der Standardbibliothek (CONTRIBUTING.md:
// keine neue Abhängigkeit wie nFPM). Ein .deb ist ein ar-Archiv mit drei
// Teilen: debian-binary ("2.0"), control.tar.gz und data.tar.gz. Alle Zeiten
// sind die Commit-Zeit, Eigentümer root, Reihenfolge fest: Der Build bleibt
// reproduzierbar.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const debPostinst = `#!/bin/sh
# OpenExclusa: Systembenutzer, Ordner, Hauptschlüssel und eine Vorlage für die
# Startoptionen anlegen. Vorhandenes bleibt unverändert. Die Datenbank richtet
# der Betreiber nach docs/installation.md ein; den Dienst startet er selbst,
# wenn "openexclusa pruefen" keine Fehler mehr meldet.
set -e
case "$1" in
    configure)
        if ! getent passwd svc_openexclusa >/dev/null; then
            useradd --system --home-dir /var/lib/openexclusa --shell /usr/sbin/nologin svc_openexclusa
        fi
        install -d -m 0750 -o svc_openexclusa -g svc_openexclusa /var/lib/openexclusa
        # Der Ordner mit den Einstellungen gehört root (auch nach einem Update):
        # Das Dienstkonto liest dort, ersetzt aber keine Datei.
        install -d -m 0750 -o root -g svc_openexclusa /etc/openexclusa
        if [ ! -e /etc/openexclusa/schluessel ]; then
            (umask 077; /usr/bin/openexclusa schluessel > /etc/openexclusa/schluessel.neu)
            chown svc_openexclusa:svc_openexclusa /etc/openexclusa/schluessel.neu
            mv /etc/openexclusa/schluessel.neu /etc/openexclusa/schluessel
        fi
        if [ ! -e /etc/openexclusa/openexclusa.env ]; then
            (umask 027; cat > /etc/openexclusa/openexclusa.env.neu <<'ENDE'
# Startoptionen für openexclusa.service, Anleitung: docs/installation.md
# Werte ohne Anführungszeichen. Nach Änderungen: systemctl restart openexclusa
# Prüfen: sudo -u svc_openexclusa openexclusa pruefen
# Datenbank über den Unix-Socket mit peer und pg_ident.conf, ohne Passwort.
OPENEXCLUSA_DB=host=/run/postgresql user=openexclusa_server dbname=openexclusa
# Zweite Verbindung für Anmeldung, Sitzungen und Hintergrundläufe (Dienst-Rolle).
OPENEXCLUSA_DB_DIENST=host=/run/postgresql user=openexclusa_service dbname=openexclusa
#OPENEXCLUSA_BASIS_URL=https://konten.example.com
OPENEXCLUSA_ADRESSE=127.0.0.1:8080
OPENEXCLUSA_VERTRAUTE_PROXIES=127.0.0.1/32
ENDE
            )
            chown root:svc_openexclusa /etc/openexclusa/openexclusa.env.neu
            mv /etc/openexclusa/openexclusa.env.neu /etc/openexclusa/openexclusa.env
        fi
        # Ältere Einstellungen ohne Dienst-Rolle: Die Zeile für die Dienst-Rolle ergänzen, wenn sie
        # fehlt (nur bei Verbindung über den Socket; sonst trägt der Betreiber
        # sie nach docs/betrieb.md selbst ein).
        if ! grep -q '^OPENEXCLUSA_DB_DIENST=' /etc/openexclusa/openexclusa.env \
           && grep -q '^OPENEXCLUSA_DB=host=/run/postgresql user=openexclusa_server dbname=openexclusa$' /etc/openexclusa/openexclusa.env; then
            printf '%s\n' '# Zweite Verbindung für Anmeldung, Sitzungen und Hintergrundläufe (Dienst-Rolle).' \
                'OPENEXCLUSA_DB_DIENST=host=/run/postgresql user=openexclusa_service dbname=openexclusa' >> /etc/openexclusa/openexclusa.env
        fi
        if [ ! -e /etc/openexclusa/eigentuemer.env ]; then
            (umask 077; cat > /etc/openexclusa/eigentuemer.env.neu <<'ENDE'
# Verbindung des Eigentümers für die Shell (migrieren, einrichten, Sicherung),
# nur für root. Laden: set -a; . /etc/openexclusa/eigentuemer.env; set +a
OPENEXCLUSA_DB_EIGENTUEMER='host=/run/postgresql user=openexclusa_owner dbname=openexclusa'
ENDE
            )
            mv /etc/openexclusa/eigentuemer.env.neu /etc/openexclusa/eigentuemer.env
        fi
        if [ -d /run/systemd/system ]; then
            systemctl daemon-reload >/dev/null 2>&1 || true
        fi
        ;;
esac
exit 0
`

const debPrerm = `#!/bin/sh
# OpenExclusa: Beim Entfernen den Dienst anhalten.
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
    systemctl disable --now openexclusa.service >/dev/null 2>&1 || true
fi
exit 0
`

const debPostrm = `#!/bin/sh
# OpenExclusa: Datenbank, Schlüssel (/etc/openexclusa) und Daten
# (/var/lib/openexclusa) bleiben auch bei purge erhalten: Sie sind die Daten.
set -e
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
exit 0
`

// debUnit: systemd-Dienst. Startoptionen stehen in /etc/openexclusa/openexclusa.env.
const debUnit = `[Unit]
Description=OpenExclusa (Benutzerverwaltung im Active Directory)
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
Type=simple
User=svc_openexclusa
Group=svc_openexclusa
EnvironmentFile=/etc/openexclusa/openexclusa.env
ExecStart=/usr/bin/openexclusa starten
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadWritePaths=/var/lib/openexclusa
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
SystemCallArchitectures=native
LockPersonality=yes
MemoryDenyWriteExecute=yes

[Install]
WantedBy=multi-user.target
`

type debFile struct {
	path string // ohne führendes "/"
	data []byte
	mode int64
}

// commitTime: Zeit des Commits (reproduzierbar), sonst 0.
func commitTime() time.Time {
	if v := os.Getenv("SOURCE_DATE_EPOCH"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return time.Unix(n, 0).UTC()
		}
	}
	out, err := exec.Command("git", "log", "-1", "--format=%ct").Output()
	if err == nil {
		if n, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64); err == nil {
			return time.Unix(n, 0).UTC()
		}
	}
	return time.Unix(0, 0).UTC()
}

// debVersion: Debian-Version aus der Versionsnummer (- ist dort Trenner der
// Paketrevision, deshalb ~ für Vorabstände wie 0.21.0-dev).
func debVersion(v string) string {
	return strings.ReplaceAll(strings.TrimPrefix(v, "v"), "-", "~")
}

// tarGz schreibt Dateien samt aller Elternordner sortiert als tar.gz.
func tarGz(files []debFile, mtime time.Time) ([]byte, error) {
	dirs := map[string]bool{}
	for _, f := range files {
		for d := path.Dir(f.path); d != "." && d != "/"; d = path.Dir(d) {
			dirs[d] = true
		}
	}
	type entry struct {
		name string
		dir  bool
		f    debFile
	}
	var entries []entry
	for d := range dirs {
		entries = append(entries, entry{name: d, dir: true})
	}
	for _, f := range files {
		entries = append(entries, entry{name: f.path, f: f})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: "./", Mode: 0o755, ModTime: mtime,
		Uname: "root", Gname: "root", Format: tar.FormatGNU}); err != nil {
		return nil, err
	}
	for _, e := range entries {
		h := &tar.Header{Name: "./" + e.name, ModTime: mtime, Uname: "root", Gname: "root", Format: tar.FormatGNU}
		if e.dir {
			h.Typeflag, h.Name, h.Mode = tar.TypeDir, h.Name+"/", 0o755
		} else {
			h.Typeflag, h.Mode, h.Size = tar.TypeReg, e.f.mode, int64(len(e.f.data))
		}
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
		if !e.dir {
			if _, err := tw.Write(e.f.data); err != nil {
				return nil, err
			}
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// arArchive schreibt das ar-Format, wie dpkg es erwartet.
func arArchive(members []debFile, mtime time.Time) []byte {
	var b bytes.Buffer
	b.WriteString("!<arch>\n")
	for _, m := range members {
		fmt.Fprintf(&b, "%-16s%-12d%-6d%-6d%-8o%-10d`\n", m.path, mtime.Unix(), 0, 0, 0o100644, len(m.data))
		b.Write(m.data)
		if len(m.data)%2 == 1 {
			b.WriteByte('\n')
		}
	}
	return b.Bytes()
}

// pkgSpec beschreibt ein Paket (für .deb und .rpm gleich).
type pkgSpec struct {
	name, version, summary, description string
	depends                             []string // nur .deb
	files                               []debFile
	postinst, prerm, postrm             string // .deb-Skripte
}

// docsDir: Ordner mit den Handbüchern (Tests laufen in tools/build).
var docsDir = "docs"

// buildDeb baut openexclusa_<version>_<arch>.deb aus dem gebauten Programm
// binName im Ordner out. Rückgabe: Dateiname.
func buildDeb(out, binName, goarch, ver string, mtime time.Time) (string, error) {
	bin, err := os.ReadFile(filepath.Join(out, binName))
	if err != nil {
		return "", err
	}
	data := []debFile{
		{"usr/bin/openexclusa", bin, 0o755},
		{"usr/share/doc/openexclusa/copyright", copyrightFile("openexclusa"), 0o644},
		{"usr/lib/systemd/system/openexclusa.service", []byte(debUnit), 0o644},
	}
	// Handbuch als HTML (Deutsch und Englisch), aus tools/handbuch.
	for _, h := range []string{"handbuch.html", "handbook.html"} {
		b, err := os.ReadFile(filepath.Join(docsDir, h))
		if err != nil {
			return "", err
		}
		data = append(data, debFile{"usr/share/doc/openexclusa/" + h, b, 0o644})
	}
	return writeDeb(out, goarch, mtime, pkgSpec{
		name: "openexclusa", version: ver,
		summary: "OpenExclusa (Benutzerverwaltung im Active Directory)",
		description: `Benutzerverwaltung im Active Directory für den First Level, zum
Selbstbetreiben: Konten suchen, entsperren, Kennwort setzen, anlegen, wechseln
und austreten lassen, nur in freigegebenen OUs und mit einem Dienstkonto mit
delegierten Rechten. Läuft ohne Internet, Daten in PostgreSQL mit
Row-Level Security.`,
		depends: []string{"passwd"},
		files:   data, postinst: debPostinst, prerm: debPrerm, postrm: debPostrm,
	})
}

// writeDeb schreibt <name>_<version>_<arch>.deb.
func writeDeb(out, goarch string, mtime time.Time, p pkgSpec) (string, error) {
	data := slices.Clone(p.files)
	var size int64
	var sums strings.Builder
	sort.Slice(data, func(i, j int) bool { return data[i].path < data[j].path })
	for _, f := range data {
		size += int64(len(f.data))
		s := md5.Sum(f.data)
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(s[:]), f.path)
	}
	dv := debVersion(p.version)
	var desc strings.Builder
	for _, l := range strings.Split(strings.TrimSpace(p.description), "\n") {
		if l = strings.TrimSpace(l); l == "" {
			l = "."
		}
		desc.WriteString(" " + l + "\n")
	}
	control := fmt.Sprintf(`Package: %s
Version: %s
Architecture: %s
Maintainer: Garrulus IT <info@garrulus.de>
Installed-Size: %d
Depends: %s
Section: web
Priority: optional
Homepage: https://github.com/garrulus-it/openexclusa
Description: %s
%s`, p.name, dv, goarch, (size+1023)/1024, strings.Join(p.depends, ", "), p.summary, desc.String())
	ctrl, err := tarGz([]debFile{
		{"control", []byte(control), 0o644},
		{"md5sums", []byte(sums.String()), 0o644},
		{"postinst", []byte(p.postinst), 0o755},
		{"postrm", []byte(p.postrm), 0o755},
		{"prerm", []byte(p.prerm), 0o755},
	}, mtime)
	if err != nil {
		return "", err
	}
	dat, err := tarGz(data, mtime)
	if err != nil {
		return "", err
	}
	name := fmt.Sprintf("%s_%s_%s.deb", p.name, dv, goarch)
	deb := arArchive([]debFile{{"debian-binary", []byte("2.0\n"), 0}, {"control.tar.gz", ctrl, 0}, {"data.tar.gz", dat, 0}}, mtime)
	fmt.Printf("baue %-40s (Debian-Paket)\n", name)
	return name, os.WriteFile(filepath.Join(out, name), deb, 0o644)
}
