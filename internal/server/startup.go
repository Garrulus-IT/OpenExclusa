// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

// CheckAppRole verweigert den Start, wenn die Datenbankverbindung des
// Servers Row-Level Security umgehen würde: als Superuser, mit BYPASSRLS oder
// als (Mitglied der) Eigentümer-Rolle der Tabellen. Das ist die wichtigste
// Betriebsregel der Mandantentrennung, deshalb prüft der Server sie selbst.
func CheckAppRole(ctx context.Context, pool *pgxpool.Pool) error {
	var super, bypass, owner, member bool
	err := pool.QueryRow(ctx, `
		SELECT r.rolsuper, r.rolbypassrls,
		       EXISTS (SELECT 1 FROM pg_tables t
		                WHERE t.schemaname = 'openexclusa' AND pg_has_role(current_user, t.tableowner, 'USAGE')),
		       pg_has_role(current_user, 'openexclusa_app', 'MEMBER')
		  FROM pg_roles r WHERE r.rolname = current_user`).Scan(&super, &bypass, &owner, &member)
	if err != nil {
		return fmt.Errorf("Rollenprüfung: %w", err)
	}
	switch {
	case super:
		return errors.New("der Server darf nicht als Superuser verbunden sein")
	case bypass:
		return errors.New("die Datenbankrolle des Servers hat BYPASSRLS")
	case owner:
		return errors.New("der Server ist als Eigentümer der Tabellen verbunden und würde die Mandantentrennung umgehen; bitte eine Rolle in openexclusa_app verwenden")
	case !member:
		return errors.New("die Datenbankrolle des Servers ist kein Mitglied von openexclusa_app")
	}
	return nil
}

// CheckServiceRole prüft die zweite Verbindung: Die Dienst-Rolle ruft
// Anmeldung, Sitzungen und Hintergrundläufe auf und sonst nichts. Sie ist
// Mitglied von openexclusa_dienst, nicht Superuser, ohne BYPASSRLS und nicht
// Eigentümer; und die Sitzungsrolle ist ihrerseits kein Mitglied von
// openexclusa_dienst, sonst wäre die Trennung wirkungslos. Sind pool und svc
// dieselbe Verbindung (Tests), entfällt die letzte Prüfung.
func CheckServiceRole(ctx context.Context, pool, svc *pgxpool.Pool) error {
	var super, bypass, owner, member, app bool
	err := svc.QueryRow(ctx, `
		SELECT r.rolsuper, r.rolbypassrls,
		       EXISTS (SELECT 1 FROM pg_tables t
		                WHERE t.schemaname = 'openexclusa' AND pg_has_role(current_user, t.tableowner, 'USAGE')),
		       pg_has_role(current_user, 'openexclusa_dienst', 'MEMBER'),
		       pg_has_role(current_user, 'openexclusa_app', 'MEMBER')
		  FROM pg_roles r WHERE r.rolname = current_user`).Scan(&super, &bypass, &owner, &member, &app)
	if err != nil {
		return fmt.Errorf("Rollenprüfung (Dienst): %w", err)
	}
	switch {
	case super:
		return errors.New("die Dienst-Verbindung darf nicht als Superuser verbunden sein")
	case bypass:
		return errors.New("die Dienst-Rolle hat BYPASSRLS")
	case owner:
		return errors.New("die Dienst-Verbindung ist als Eigentümer der Tabellen verbunden; bitte eine Rolle in openexclusa_dienst verwenden")
	case !member:
		return errors.New("die Rolle der Dienst-Verbindung ist kein Mitglied von openexclusa_dienst")
	}
	if pool == svc {
		return nil
	}
	if app {
		return errors.New("die Dienst-Rolle ist auch Mitglied von openexclusa_app; die beiden Rollen müssen getrennt sein")
	}
	var both bool
	if err := pool.QueryRow(ctx, `SELECT pg_has_role(current_user, 'openexclusa_dienst', 'MEMBER')`).Scan(&both); err != nil {
		return fmt.Errorf("Rollenprüfung: %w", err)
	}
	if both {
		return errors.New("die Rolle in OPENEXCLUSA_DB ist auch Mitglied von openexclusa_dienst; die beiden Rollen müssen getrennt sein")
	}
	return nil
}
