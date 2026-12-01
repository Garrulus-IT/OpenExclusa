// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/db"
	"github.com/garrulus-it/openexclusa/internal/dbtest"
)

func TestErscheinungsbildEinspielen(t *testing.T) {
	ctx := context.Background()
	d, err := dbtest.New(ctx)
	if errors.Is(err, dbtest.ErrSkip) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	conn, err := pgx.ConnectConfig(ctx, d.OwnerCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := db.Migrate(ctx, conn); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENEXCLUSA_DB_EIGENTUEMER", dsnOf(d.OwnerCfg))
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(s), 0o600)
		return p
	}
	var out bytes.Buffer
	if err := cmdBrand(ctx, []string{"-datei", write("gut.json", `{"schema":1,"name":"Beispiel GmbH","markenfarbe":"#1f4e9c","gesperrt":["schrift"]}`)}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Version 1") {
		t.Fatal(out.String())
	}
	var name, action string
	conn.QueryRow(ctx, `SELECT data->>'name', action FROM openexclusa.brand_versions WHERE tenant_id IS NULL`).Scan(&name, &action)
	if name != "Beispiel GmbH" || action != "eingespielt" {
		t.Fatalf("%q %q", name, action)
	}
	var audits int
	conn.QueryRow(ctx, `SELECT count(*) FROM openexclusa.audit_log WHERE action = 'erscheinungsbild.eingespielt'`).Scan(&audits)
	if audits != 1 {
		t.Fatalf("Audit: %d", audits)
	}
	for _, bad := range []string{`{"schema":1,"css":"x"}`, `{"schema":1,"mail":{"knopffarbe":"#ffff00"}}`, `{"name":"ohne Schema"}`} {
		if err := cmdBrand(ctx, []string{"-datei", write("schlecht.json", bad)}, &out); err == nil {
			t.Errorf("angenommen: %s", bad)
		}
	}
}
