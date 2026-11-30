// SPDX-License-Identifier: AGPL-3.0-only

package db_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/db"
	"github.com/garrulus-it/openexclusa/internal/dbtest"
)

// fresh legt eine Testdatenbank an und migriert sie.
func fresh(t *testing.T) (*dbtest.DB, *pgx.Conn) {
	t.Helper()
	ctx := context.Background()
	d, err := dbtest.New(ctx)
	if errors.Is(err, dbtest.ErrSkip) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	owner, err := pgx.ConnectConfig(ctx, d.OwnerCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { owner.Close(ctx) })
	if _, err := db.Migrate(ctx, owner); err != nil {
		t.Fatal(err)
	}
	return d, owner
}

func TestMigrationenLaufen(t *testing.T) {
	_, owner := fresh(t)
	ctx := context.Background()
	n, _, err := db.Pending(ctx, owner)
	if err != nil || n != 0 {
		t.Fatalf("offen: %d, %v", n, err)
	}
	// Zweiter Lauf ändert nichts.
	if applied, err := db.Migrate(ctx, owner); err != nil || applied != 0 {
		t.Fatalf("zweiter Lauf: %d, %v", applied, err)
	}
}
