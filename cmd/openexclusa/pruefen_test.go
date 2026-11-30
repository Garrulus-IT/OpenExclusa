// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/auth"
	"github.com/garrulus-it/openexclusa/internal/db"
	"github.com/garrulus-it/openexclusa/internal/dbtest"
)

func dsnOf(c *pgx.ConnConfig) string {
	return fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=disable", c.Host, c.Port, c.User, c.Password, c.Database)
}

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func writeKey(t *testing.T, dir string, mode os.FileMode) string {
	t.Helper()
	k, err := auth.GenerateKeyText()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "schluessel")
	if err := os.WriteFile(p, []byte(k+"\n"), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func lineWith(out, what string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, what) {
			return l
		}
	}
	return ""
}

func TestPruefenOhneDatenbank(t *testing.T) {
	dir := t.TempDir()
	key := writeKey(t, dir, 0o644)
	env := filepath.Join(dir, "openexclusa.env")
	os.WriteFile(env, []byte("# Kommentar\nOPENEXCLUSA_BASIS_URL=\"http://inventar.example.com\"\nOPENEXCLUSA_ADRESSE=0.0.0.0:8080\n"), 0o640)
	leer := filepath.Join(dir, "leer.env")
	os.WriteFile(leer, nil, 0o600)

	var out bytes.Buffer
	err := cmdCheck(context.Background(), []string{"-umgebung", env, "-eigentuemer-umgebung", leer, "-schluessel", key}, envMap(nil), &out)
	if err == nil {
		t.Fatalf("Fehler erwartet:\n%s", out.String())
	}
	o := out.String()
	for what, want := range map[string]string{
		"] Einstellungen": "[ok     ]",
		"] Basis-Adresse": "[FEHLER ]",
		"] Adresse":       "[Hinweis]",
		"] Schlüssel":     "[FEHLER ]",
		"] Datenbank":     "[FEHLER ]",
		"vertraute":       "",
		"Prüfung(en)":     "",
		"Fehler, ":        "4 Fehler",
		"OPENEXCLUSA_DB":  "fehlt",
	} {
		l := lineWith(o, what)
		if want == "" {
			if what == "vertraute" && l != "" {
				t.Errorf("kein Hinweis auf Proxies erwartet bei 0.0.0.0: %q", l)
			}
			continue
		}
		if !strings.Contains(l, want) {
			t.Errorf("%s: %q erwartet, Zeile %q\n%s", what, want, l, o)
		}
	}
	// Umgebung schlägt Datei, Flag schlägt Umgebung.
	out.Reset()
	cmdCheck(context.Background(), []string{"-umgebung", env, "-eigentuemer-umgebung", leer, "-adresse", "127.0.0.1:9", "-ohne-netz", "-schluessel", key}, envMap(map[string]string{"OPENEXCLUSA_BASIS_URL": "https://inventar.example.com/inventar", "OPENEXCLUSA_ADRESSE": "0.0.0.0:1"}), &out)
	if l := lineWith(out.String(), "Basis-Adresse"); !strings.Contains(l, "[ok     ]") || !strings.Contains(l, "/inventar") {
		t.Errorf("Basis-Adresse aus der Umgebung erwartet: %q", l)
	}
	if !strings.Contains(out.String(), "Unterpfad") || !strings.Contains(lineWith(out.String(), "] Adresse"), "127.0.0.1:9, nur lokal") {
		t.Errorf("Unterpfad-Hinweis und lokale Adresse erwartet:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "OPENEXCLUSA_VERTRAUTE_PROXIES=127.0.0.1/32") {
		t.Errorf("Hinweis auf vertraute Proxies erwartet:\n%s", out.String())
	}
	// Ausdrücklich genannte Datei fehlt: Fehler; Standardpfad fehlt: nur Hinweis.
	out.Reset()
	cmdCheck(context.Background(), []string{"-umgebung", filepath.Join(dir, "fehlt.env"), "-eigentuemer-umgebung", leer, "-ohne-netz", "-schluessel", key}, envMap(nil), &out)
	if !strings.Contains(lineWith(out.String(), "Einstellungen"), "FEHLER") {
		t.Errorf("Fehler für fehlende Datei erwartet:\n%s", out.String())
	}
}

func TestPruefenMitDatenbank(t *testing.T) {
	ctx := context.Background()
	d, err := dbtest.New(ctx)
	if errors.Is(err, dbtest.ErrSkip) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	dir := t.TempDir()
	key := writeKey(t, dir, 0o600)
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/gesund" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Write([]byte(`{"zustand":"ok"}`))
	}))
	defer hs.Close()
	env := map[string]string{
		"OPENEXCLUSA_BASIS_URL":         hs.URL,
		"OPENEXCLUSA_SCHLUESSEL":        key,
		"OPENEXCLUSA_VERTRAUTE_PROXIES": "127.0.0.1/32",
		"OPENEXCLUSA_DB":                dsnOf(d.AppCfg),
		"OPENEXCLUSA_DB_DIENST":         dsnOf(d.SvcCfg),
		"OPENEXCLUSA_DB_EIGENTUEMER":    dsnOf(d.OwnerCfg),
	}
	leer := filepath.Join(dir, "leer.env")
	os.WriteFile(leer, nil, 0o600)
	var args []string
	check := func() (string, error) {
		var out bytes.Buffer
		err := cmdCheck(ctx, args, envMap(env), &out)
		return out.String(), err
	}
	// Leere Datenbank: Schema fehlt.
	args = []string{"-umgebung", leer, "-eigentuemer-umgebung", leer}
	o, err := check()
	if err == nil || !strings.Contains(lineWith(o, "Schema"), "noch leer") {
		t.Fatalf("leeres Schema erwartet:\n%s", o)
	}
	if !strings.Contains(lineWith(o, "Rolle"), "[ok") || !strings.Contains(lineWith(o, "Einrichtung"), "Schema fehlt") {
		t.Errorf("Rolle ok und fehlendes Schema bei der Einrichtung erwartet:\n%s", o)
	}
	if !strings.Contains(lineWith(o, "] Dienst"), "[ok") {
		t.Errorf("Dienst-Rolle ok erwartet:\n%s", o)
	}
	// Dieselbe Verbindung für beide Rollen: keine Trennung, Fehler.
	env["OPENEXCLUSA_DB_DIENST"] = dsnOf(d.AppCfg)
	if o, _ := check(); !strings.Contains(lineWith(o, "] Dienst"), "getrennt") {
		t.Errorf("gleiche Verbindung muss ein Fehler sein:\n%s", o)
	}
	env["OPENEXCLUSA_DB_DIENST"] = dsnOf(d.SvcCfg)
	// Als Eigentümer verbunden: Rolle falsch.
	owner, err := pgx.ConnectConfig(ctx, d.OwnerCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	if _, err := db.Migrate(ctx, owner); err != nil {
		t.Fatal(err)
	}
	env["OPENEXCLUSA_DB"] = dsnOf(d.OwnerCfg)
	o, _ = check()
	if !strings.Contains(lineWith(o, "Rolle"), "Eigentümer") {
		t.Errorf("Eigentümer-Fehler erwartet:\n%s", o)
	}
	env["OPENEXCLUSA_DB"] = dsnOf(d.AppCfg)
	// Migriert, aber nicht eingerichtet.
	o, err = check()
	if err == nil || !strings.Contains(lineWith(o, "Einrichtung"), "kein Hauptmandant") {
		t.Fatalf("fehlende Einrichtung erwartet:\n%s", o)
	}
	if !strings.Contains(lineWith(o, "Schema"), "aktuell") || !strings.Contains(lineWith(o, "Erreichbar"), "[ok") {
		t.Errorf("Schema aktuell und Server erreichbar erwartet:\n%s", o)
	}
	t.Setenv("OPENEXCLUSA_DB_EIGENTUEMER", dsnOf(d.OwnerCfg))
	var so, se bytes.Buffer
	if rc := run([]string{"einrichten", "-mandant", "Prüf GmbH", "-email", "pruef@example.com", "-name", "Pia Prüf"}, strings.NewReader("ein-langes-testpasswort-123\n"), &so, &se); rc != 0 {
		t.Fatalf("einrichten: %s %s", so.String(), se.String())
	}
	o, err = check()
	if err != nil {
		t.Fatalf("keine Fehler erwartet: %v\n%s", err, o)
	}
	if !strings.Contains(lineWith(o, "Einrichtung"), "1 Admin") {
		t.Errorf("Hauptmandant mit Admin erwartet:\n%s", o)
	}
	// Eigentümer aus der eigenen Datei (mit Anführungszeichen wie für die Shell),
	// auch ohne Verbindung der Server-Rolle.
	ownerFile := filepath.Join(dir, "eigentuemer.env")
	os.WriteFile(ownerFile, []byte("# nur root\nOPENEXCLUSA_DB_EIGENTUEMER='"+dsnOf(d.OwnerCfg)+"'\n"), 0o600)
	delete(env, "OPENEXCLUSA_DB_EIGENTUEMER")
	env["OPENEXCLUSA_DB"] = ""
	args = []string{"-umgebung", leer, "-eigentuemer-umgebung", ownerFile, "-ohne-netz"}
	o, _ = check()
	if !strings.Contains(lineWith(o, "Einrichtung"), "1 Admin") || !strings.Contains(lineWith(o, "] Datenbank"), "OPENEXCLUSA_DB fehlt") {
		t.Errorf("Einrichtung aus der Datei des Eigentümers erwartet:\n%s", o)
	}
	env["OPENEXCLUSA_DB"] = dsnOf(d.AppCfg)
	env["OPENEXCLUSA_DB_EIGENTUEMER"] = dsnOf(d.OwnerCfg)
	args = []string{"-umgebung", leer, "-eigentuemer-umgebung", leer}
	// Server antwortet nicht wie OpenExclusa.
	env["OPENEXCLUSA_BASIS_URL"] = hs.URL + "/anders"
	o, _ = check()
	if !strings.Contains(lineWith(o, "Erreichbar"), "404") {
		t.Errorf("404 erwartet:\n%s", o)
	}
}
