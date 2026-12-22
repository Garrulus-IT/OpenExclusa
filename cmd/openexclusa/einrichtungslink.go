// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/pki"
	"github.com/garrulus-it/openexclusa/internal/server"
)

// Einrichtungslink: für `installieren` und `einrichtungslink`.

type setupLink struct {
	Offen         bool
	Token         string
	Fingerabdruck string
	Namen         []string
	Adresse       string
	Port          string // Port des Docker-Hosts, leer = 443
}

func printSetupLink(out io.Writer, l setupLink, proxy bool) {
	if !l.Offen {
		if l.Adresse != "" {
			fmt.Fprintf(out, "\nOpenExclusa ist eingerichtet: %s\n", l.Adresse)
		} else {
			fmt.Fprintln(out, "\nOpenExclusa ist eingerichtet.")
		}
		return
	}
	if proxy {
		fmt.Fprintln(out, "\nHinter einem Reverse Proxy gibt es keine Einrichtung im Browser. Hauptmandant und ersten Admin anlegen:")
		fmt.Fprintln(out, "\n    set -a; . /etc/openexclusa/eigentuemer.env; set +a")
		fmt.Fprintln(out, "    openexclusa einrichten -mandant \"Beispiel GmbH\" -email admin@example.com -name \"Alex Admin\"")
		return
	}
	fmt.Fprintf(out, "\nEinrichtung im Browser öffnen (gilt %d Minuten, nur einmal bis „Fertig“):\n\n", int(server.SetupTokenTTL/time.Minute))
	hosts := l.Namen
	if len(hosts) == 0 {
		hosts = server.HostNames() // Server noch nicht gestartet (ohne systemd)
	}
	for _, h := range hosts {
		if a, err := netip.ParseAddr(h); err == nil && a.Is6() {
			h = "[" + h + "]"
		}
		if l.Port != "" && l.Port != "443" {
			h += ":" + l.Port
		}
		fmt.Fprintf(out, "    https://%s/einrichtung#%s\n", h, l.Token)
	}
	if l.Fingerabdruck != "" {
		fmt.Fprintf(out, "\nDer Browser warnt vor dem vorläufigen Zertifikat. Weiter nur, wenn er diesen\nSHA-256-Fingerabdruck zeigt:\n\n    %s\n", l.Fingerabdruck)
	}
	if l.Port != "" {
		fmt.Fprintln(out, "\nNeuer Link: docker compose exec openexclusa openexclusa einrichtungslink")
		return
	}
	fmt.Fprintln(out, "\nNeuer Link: sudo openexclusa einrichtungslink")
}

// newSetupLink setzt ein neues Token, wenn die Einrichtung offen ist (der
// alte Link wird ungültig), und liest den Fingerabdruck des vorläufigen
// Zertifikats; waitSec: so lange warten, bis der Server es angelegt hat.
// conn: Verbindung des Eigentümers.
func newSetupLink(ctx context.Context, conn *pgx.Conn, waitSec int) (setupLink, error) {
	var l setupLink
	raw, hash, err := server.NewSetupToken()
	if err != nil {
		return l, err
	}
	tag, err := conn.Exec(ctx, `UPDATE openexclusa.setup_state SET token_hash = $1, expires_at = now() + $2::interval
		WHERE done_at IS NULL AND NOT EXISTS (SELECT 1 FROM openexclusa.tenants WHERE parent_id IS NULL)`,
		hash, fmt.Sprintf("%d seconds", int(server.SetupTokenTTL/time.Second)))
	if err != nil {
		return l, err
	}
	if tag.RowsAffected() == 0 {
		var base *string
		_ = conn.QueryRow(ctx, `SELECT base_url FROM openexclusa.settings`).Scan(&base)
		if base != nil {
			l.Adresse = *base
		}
		return l, nil
	}
	l.Offen, l.Token = true, raw
	deadline := time.Now().Add(time.Duration(waitSec) * time.Second)
	for {
		var certPEM string
		var names []string
		err := conn.QueryRow(ctx, `SELECT cert_pem, names FROM openexclusa.https_material WHERE kind = 'einrichtung'`).Scan(&certPEM, &names)
		if err == nil {
			if c, err := pki.ParseCertPEM([]byte(certPEM)); err == nil {
				l.Fingerabdruck, l.Namen = pki.SHA256Hex(c), names
			}
			break
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return l, err
		}
		if time.Now().After(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return l, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	return l, nil
}

// cmdSetupLink: neuer Einrichtungslink (der alte wird ungültig). Verbindung
// des Eigentümers aus OPENEXCLUSA_DB_EIGENTUEMER oder, als root, aus
// /etc/openexclusa/eigentuemer.env.
func cmdSetupLink(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("einrichtungslink", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	dsn := os.Getenv("OPENEXCLUSA_DB_EIGENTUEMER")
	container := dsn == "" && imContainerUmgebung()
	if container {
		// docker compose exec openexclusa openexclusa einrichtungslink
		c := containerFromEnv()
		b, err := os.ReadFile(filepath.Join(c.geheim, "eigentuemer"))
		if err != nil {
			return err
		}
		dsn = dsnFuer(c.host, "openexclusa_owner", strings.TrimSpace(string(b)))
	}
	system := dsn == "" // Installation aus dem Paket: Betriebsart aus /etc/openexclusa
	if system {
		e, err := readEnv(ownerEnvFile)
		if err != nil {
			return errors.New("als root aufrufen (sudo openexclusa einrichtungslink) oder OPENEXCLUSA_DB_EIGENTUEMER setzen")
		}
		dsn = e["OPENEXCLUSA_DB_EIGENTUEMER"]
	}
	if dsn == "" {
		return errors.New("OPENEXCLUSA_DB_EIGENTUEMER fehlt")
	}
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	l, err := newSetupLink(ctx, conn, 0)
	if err != nil {
		return err
	}
	if container {
		c := containerFromEnv()
		if l.Namen, l.Port = c.namen, c.portAussen; len(l.Namen) == 0 {
			l.Namen = []string{"<Adresse des Docker-Hosts>"}
		}
	}
	proxy := false
	if system {
		if e, err := readEnv("/etc/openexclusa/openexclusa.env"); err == nil {
			proxy = e["OPENEXCLUSA_BASIS_URL"] != ""
		}
	} else {
		proxy = os.Getenv("OPENEXCLUSA_BASIS_URL") != ""
	}
	printSetupLink(out, l, proxy)
	return nil
}

// readEnv liest die Zuweisungen einer env-Datei (ohne Kommentare); Werte in
// einfachen oder doppelten Anführungszeichen werden ausgepackt.
func readEnv(p string) (map[string]string, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '\'' || v[0] == '"') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		out[strings.TrimSpace(k)] = v
	}
	return out, nil
}

func hasEnvKey(text, key string) bool {
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), key+"=") {
			return true
		}
	}
	return false
}
