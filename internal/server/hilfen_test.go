// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"os"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/garrulus-it/openexclusa/internal/verzeichnis"
)

// expectAudit: Es gibt einen Eintrag mit dieser Aktion für den Gegenstand.
func (f *fixture) expectAudit(t *testing.T, action, subject, detail string) {
	t.Helper()
	var n int
	err := f.owner.QueryRow(context.Background(), `SELECT count(*) FROM openexclusa.audit_log
		WHERE action = $1 AND details::text LIKE '%' || $2 || '%' AND details::text LIKE '%' || $3 || '%'`, action, subject, detail).Scan(&n)
	if err != nil || n == 0 {
		t.Errorf("kein Audit-Eintrag %s für %s mit %s", action, subject, detail)
	}
}

// deleteTestAccount entfernt ein im Test angelegtes Konto wieder.
func deleteTestAccount(t *testing.T, p []string, dn string) {
	if dn == "" {
		return
	}
	cfg := verzeichnis.Config{URL: p[0], BindDN: p[1], BindPassword: p[2], BaseDN: p[3], CAPEM: os.Getenv("OPENEXCLUSA_TEST_AD_CA")}
	conn, err := cfg.Session(context.Background())
	if err != nil {
		t.Log(err)
		return
	}
	defer conn.Close()
	if err := conn.Del(ldap.NewDelRequest(dn, nil)); err != nil {
		t.Log(err)
	}
}
