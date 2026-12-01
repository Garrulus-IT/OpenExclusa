// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const hbaDebian = `# Database administrative login by Unix domain socket
local   all             postgres                                peer

# TYPE  DATABASE        USER            ADDRESS                 METHOD
local   all             all                                     peer
host    all             all             127.0.0.1/32            scram-sha-256
`

func TestEditHBA(t *testing.T) {
	out := editHBA(hbaDebian)
	lines := strings.Split(out, "\n")
	// vor der ersten „local“-Zeile, denn die erste passende Zeile gilt
	first := -1
	for i, l := range lines {
		if strings.HasPrefix(l, "local") {
			first = i
			break
		}
	}
	if first < 0 || !strings.Contains(lines[first], "map=openexclusa") {
		t.Fatalf("Zeile nicht vor der ersten local-Zeile:\n%s", out)
	}
	if editHBA(out) != out {
		t.Fatal("zweiter Lauf ändert")
	}
	// Die Zeile aus der früheren Anleitung (andere Abstände) gilt als passend.
	manual := "local   openexclusa     openexclusa_server,openexclusa_service,openexclusa_owner    peer map=openexclusa\n" + hbaDebian
	if editHBA(manual) != manual {
		t.Fatal("Zeile der Anleitung ersetzt")
	}
	// Eine ältere Fassung ohne Dienst-Rolle wird ersetzt, nicht verdoppelt.
	old := "local openexclusa openexclusa_server,openexclusa_owner peer map=openexclusa\n" + hbaDebian
	got := editHBA(old)
	if strings.Count(got, "map=openexclusa") != 1 || !strings.Contains(got, "openexclusa_service") {
		t.Fatalf("ältere Fassung:\n%s", got)
	}
	if !strings.Contains(editHBA(""), hbaLine) {
		t.Fatal("leere Datei")
	}
}

func TestEditIdent(t *testing.T) {
	out := editIdent("# MAPNAME SYSTEM-USERNAME PG-USERNAME\n")
	for _, m := range identLines {
		if !strings.Contains(out, m[1]) || !strings.Contains(out, m[2]) {
			t.Fatalf("%v fehlt:\n%s", m, out)
		}
	}
	if editIdent(out) != out {
		t.Fatal("zweiter Lauf ändert")
	}
	// Vorhandene Zeilen aus der Anleitung bleiben, nur Fehlendes kommt dazu.
	part := "openexclusa     svc_openexclusa     openexclusa_server\nopenexclusa     root                openexclusa_owner\n"
	got := editIdent(part)
	if !strings.HasPrefix(got, part) || strings.Count(got, "openexclusa_server") != 1 || !strings.Contains(got, "openexclusa_service") {
		t.Fatalf("ergänzt:\n%s", got)
	}
}

func TestRewriteSichert(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "pg_hba.conf")
	os.WriteFile(p, []byte("alt\n"), 0o640)
	if changed, err := rewrite(p, "alt\n"); err != nil || changed {
		t.Fatalf("gleicher Text: %v %v", changed, err)
	}
	if changed, err := rewrite(p, "neu\n"); err != nil || !changed {
		t.Fatalf("neu: %v %v", changed, err)
	}
	if changed, err := rewrite(p, "neuer\n"); err != nil || !changed {
		t.Fatal(err)
	}
	// Die Sicherung ist die allererste Fassung und wird nicht überschrieben.
	b, _ := os.ReadFile(p + ".vor-openexclusa")
	if string(b) != "alt\n" {
		t.Fatalf("Sicherung: %q", b)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o640 {
		t.Fatalf("Rechte: %o", st.Mode().Perm())
	}
}

// Ein Symlink im Ordner von postgres darf root nicht auf fremde Dateien lenken.
func TestRewriteSymlink(t *testing.T) {
	dir := t.TempDir()
	fremd := filepath.Join(dir, "fremd")
	os.WriteFile(fremd, []byte("geheim\n"), 0o600)
	p := filepath.Join(dir, "pg_hba.conf")
	os.WriteFile(p, []byte("alt\n"), 0o640)
	for _, rest := range []string{".neu-openexclusa", ".vor-openexclusa"} {
		os.Remove(p + rest)
		if err := os.Symlink(fremd, p+rest); err != nil {
			t.Fatal(err)
		}
	}
	rewrite(p, "neu\n")
	if b, _ := os.ReadFile(fremd); string(b) != "geheim\n" {
		t.Fatalf("fremde Datei überschrieben: %q", b)
	}
	q := filepath.Join(dir, "link.conf")
	os.Symlink(fremd, q)
	if _, err := rewrite(q, "neu\n"); err == nil {
		t.Fatal("Symlink als Ziel angenommen")
	}
	if b, _ := os.ReadFile(fremd); string(b) != "geheim\n" {
		t.Fatalf("fremde Datei überschrieben: %q", b)
	}
}

func TestBetriebsartUndEigentuemer(t *testing.T) {
	dir := t.TempDir()
	in := &installer{root: dir, pgSocket: "/var/run/pg"}
	os.MkdirAll(filepath.Join(dir, etcDir), 0o755)
	os.WriteFile(filepath.Join(dir, envPath), []byte(newEnv), 0o640)
	os.WriteFile(filepath.Join(dir, ownerEnvPath), []byte(newOwnerEnv), 0o600)
	if in.proxyMode() {
		t.Fatal("neue Installation gilt als Proxy-Betrieb")
	}
	dsn, local, err := in.ownerDSN()
	if err != nil || !local || dsn != "host=/var/run/pg user=openexclusa_owner dbname=openexclusa" {
		t.Fatalf("Eigentümer: %q %v %v", dsn, local, err)
	}
	os.WriteFile(filepath.Join(dir, envPath), []byte(newEnv+"OPENEXCLUSA_BASIS_URL=https://konten.example.com\n"), 0o640)
	if !in.proxyMode() {
		t.Fatal("BASIS_URL gesetzt, aber kein Proxy-Betrieb")
	}
	os.WriteFile(filepath.Join(dir, ownerEnvPath), []byte("OPENEXCLUSA_DB_EIGENTUEMER='host=db.example.com user=openexclusa_owner password=x dbname=openexclusa'\n"), 0o600)
	if dsn, local, err := in.ownerDSN(); err != nil || local || !strings.HasPrefix(dsn, "host=db.example.com") {
		t.Fatalf("anderer Rechner: %q %v %v", dsn, local, err)
	}
	// Die Vorlage ist für systemd lesbar: eine Zuweisung je Zeile, ohne Anführungszeichen.
	e, _ := readEnv(filepath.Join(dir, envPath))
	if e["OPENEXCLUSA_DB_DIENST"] != "host=/run/postgresql user=openexclusa_service dbname=openexclusa" || strings.ContainsAny(e["OPENEXCLUSA_DB"], `'"`) {
		t.Fatalf("Vorlage: %v", e)
	}
}
