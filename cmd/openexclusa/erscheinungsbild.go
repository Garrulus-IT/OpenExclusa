// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/jackc/pgx/v5"

	"github.com/garrulus-it/openexclusa/internal/marke"
)

// cmdBrand spielt eine erscheinungsbild.json als Vorgabe der Installation
// ein (bei der Einrichtung beim Kunden). Gleiche Prüfungen wie in der
// Oberfläche, eigene Version mit Audit-Eintrag.
func cmdBrand(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("erscheinungsbild", flag.ContinueOnError)
	file := fs.String("datei", "", "erscheinungsbild.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *file == "" {
		return errors.New("-datei ist Pflicht")
	}
	raw, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	d, err := marke.LeseDatei(raw, true)
	if err != nil {
		return err
	}
	tok, err := marke.Ableiten(d.Markenfarbe, d.Leiste, d.Mail.Knopffarbe)
	if err != nil {
		return err
	}
	if !tok.OK() {
		return fmt.Errorf("Kontrast nicht erreicht: %s", tok.Fehlend())
	}
	conn, err := connectEnv(ctx, "OPENEXCLUSA_DB_EIGENTUEMER")
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	logo, dark := d.Logo, d.LogoDunkel
	var lb, db []byte
	if logo != nil {
		lb = logo.Daten
		d.Logo = &marke.Bild{Typ: logo.Typ, SHA256: logo.SHA256}
	}
	if dark != nil {
		db = dark.Daten
		d.LogoDunkel = &marke.Bild{Typ: dark.Typ, SHA256: dark.SHA256}
	}
	data, err := json.Marshal(d)
	if err != nil {
		return err
	}
	var v int
	err = pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('openexclusa.brand.installation'))`); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT coalesce(max(version), 0) + 1 FROM openexclusa.brand_versions WHERE tenant_id IS NULL`).Scan(&v); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO openexclusa.brand_versions (tenant_id, version, data, logo, logo_dark, derivation, action)
			VALUES (NULL, $1, $2, $3, $4, $5, 'eingespielt')`, v, data, lb, db, marke.Ableitung); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM openexclusa.brand_versions WHERE tenant_id IS NULL AND version <= $1 - 10`, v); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `SELECT openexclusa.audit_write(NULL, 'erscheinungsbild.eingespielt',
			jsonb_build_object('version', $1::int, 'quelle', 'befehl', 'name', $2::text, 'markenfarbe', $3::text, 'gesperrt', $4::text[]))`,
			v, d.Name, d.Markenfarbe, d.Gesperrt)
		return err
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Erscheinungsbild als Vorgabe der Installation eingespielt (Version %d).\n", v)
	return nil
}
