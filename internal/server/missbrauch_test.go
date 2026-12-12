// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/garrulus-it/openexclusa/internal/ad"
	"github.com/garrulus-it/openexclusa/internal/verzeichnis"
)

// Missbrauch durch den First Level (Rolle Verwalter), gegen das Test-AD:
//   - Gruppe in einer freigegebenen OU, die selbst Mitglied der Domänen-Admins
//     ist (tools/testad: „IT-Admins“): darf nie vergeben werden.
//   - Konten von Personen mit Rechten in OpenExclusa (Admin, Verwalter,
//     Betreiber) ändert OpenExclusa nicht: sonst setzt ein Verwalter das
//     AD-Kennwort eines Admins und meldet sich als Admin an.
//   - Kennwort setzen und Anlegen durch Verwalter immer mit Wechsel bei der
//     nächsten Anmeldung: kein stilles Weiterbenutzen eines fremden Kontos.
//   - Gruppen, die in OpenExclusa eine Rolle vergeben, und ihre Mitglieder
//     (missbrauch_schutz_test.go).
func TestMissbrauchVerwalterAD(t *testing.T) {
	env := os.Getenv("OPENEXCLUSA_TEST_AD")
	if env == "" {
		t.Skip("OPENEXCLUSA_TEST_AD nicht gesetzt")
	}
	f := shared(t)
	ctx := context.Background()
	base, ous, groups := setupTestAD(t, f, env)
	tenant := f.tenants["IT"]
	admin, verw := f.login("A"), f.login("V")
	f.srv.writes = newWriteGate()
	t.Cleanup(func() { f.srv.writes = newWriteGate() })

	konto := func(q string) string {
		_, b := verw.get(base + "/konten?q=" + q)
		var l struct{ Konten []struct{ ID string } }
		json.Unmarshal([]byte(b), &l)
		if len(l.Konten) == 0 {
			t.Fatalf("Konto %s fehlt: %s", q, b)
		}
		return l.Konten[0].ID
	}

	// 1. Verschachtelte privilegierte Gruppe: nicht in der Auswahl, nicht
	// vergebbar, auch nicht direkt über die API.
	p := strings.Split(env, "|")
	cfg := verzeichnis.Config{URL: p[0], BindDN: p[1], BindPassword: p[2], BaseDN: p[3], CAPEM: os.Getenv("OPENEXCLUSA_TEST_AD_CA")}
	conn, err := cfg.Session(ctx)
	if err != nil {
		t.Fatal(err)
	}
	res, err := conn.Search(ldap.NewSearchRequest(p[3], ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, 10, false, "(&(objectClass=group)(cn=IT-Admins))",
		[]string{"objectGUID"}, nil))
	conn.Close()
	if err != nil || len(res.Entries) == 0 {
		t.Skip("Test-AD ohne Gruppe IT-Admins (tools/testad/einrichten.sh neu laufen lassen)")
	}
	groups["IT-Admins"] = ad.GUIDString(res.Entries[0].GetRawAttributeValue("objectGUID"))
	if _, b := verw.get(base + "/gruppen"); strings.Contains(b, "IT-Admins") {
		t.Errorf("IT-Admins zur Auswahl angeboten: %s", b)
	}
	otto := konto("max.dachs")
	if code, b := verw.do(http.MethodPost, base+"/konten/"+otto+"/gruppen", map[string]any{"gruppe_id": groups["IT-Admins"], "aktion": "hinzu"}); code < 400 {
		t.Errorf("Verwalter macht ein Konto über eine verschachtelte Gruppe zum Domänen-Admin: %d %s", code, b)
		verw.do(http.MethodPost, base+"/konten/"+otto+"/gruppen", map[string]any{"gruppe_id": groups["IT-Admins"], "aktion": "weg"})
	}
	code, b := verw.do(http.MethodPost, base+"/konten", map[string]any{"ou_id": ous["OU=Test,"], "vorname": "Hinter", "nachname": "Tuer",
		"anmeldename": "hinter.tuer", "upn_suffix": "bs.test", "aktiv": true, "kennwort": "Hinter!Tuer-2026-xy", "gruppen": []string{groups["IT-Admins"]}})
	if code < 400 {
		var n struct{ Konto struct{ DN string } }
		json.Unmarshal([]byte(b), &n)
		t.Cleanup(func() { deleteTestAccount(t, p, n.Konto.DN) })
		t.Errorf("Verwalter legt ein Konto in einer verschachtelten Admin-Gruppe an: %d %s", code, b)
	}

	// 2. Konto eines OpenExclusa-Admins (über das Verzeichnis angemeldet).
	eva := konto("eva.fuchs")
	raw, _ := ad.ParseGUID(eva)
	var dir string
	f.owner.QueryRow(ctx, `SELECT id::text FROM openexclusa.directories WHERE tenant_id = $1 AND ad_verwaltung`, tenant).Scan(&dir)
	var uid string
	if err := f.owner.QueryRow(ctx, `INSERT INTO openexclusa.users (tenant_id, email, display_name, directory_id, external_id, auth_source)
		VALUES ($1, 'eva.fuchs@bs.test', 'Eva Fuchs', $2, $3, 'ldap') RETURNING id::text`, tenant, dir, hex.EncodeToString(raw)).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	f.exec(ctx, `INSERT INTO openexclusa.role_assignments (user_id, tenant_id, role) VALUES ($1, $2, 'admin')`, uid, tenant)
	t.Cleanup(func() {
		f.exec(ctx, `DELETE FROM openexclusa.role_assignments WHERE user_id = $1`, uid)
		f.exec(ctx, `UPDATE openexclusa.users SET disabled = true, directory_id = NULL, external_id = NULL WHERE id = $1`, uid)
	})
	for _, a := range []struct{ path, method string }{{"/kennwort", http.MethodPost}, {"/deaktivieren", http.MethodPost}, {"/ablauf", http.MethodPost}} {
		body := map[string]any{"kennwort": "Uebernahme!2026-xy", "wechseln": false, "datum": "2026-01-01"}
		if code, b := verw.do(a.method, base+"/konten/"+eva+a.path, body); code < 400 {
			t.Errorf("Verwalter ändert das AD-Konto eines OpenExclusa-Admins (%s): %d %s", a.path, code, b)
		}
	}
	if code, b := verw.do(http.MethodPatch, base+"/konten/"+eva, map[string]any{"felder": map[string]string{"mail": "angreifer@example.com"}}); code < 400 {
		t.Errorf("Verwalter ändert die Mail-Adresse eines OpenExclusa-Admins: %d %s", code, b)
	}
	if _, b := verw.get(base + "/konten/" + eva); !strings.Contains(b, `"darf_aendern":false`) {
		t.Errorf("Konto des Admins als änderbar angezeigt: %s", b)
	}
	// Auch Admins ändern es nicht über OpenExclusa (nur im AD selbst).
	if code, _ := admin.do(http.MethodPost, base+"/konten/"+eva+"/entsperren", map[string]any{}); code < 400 {
		t.Errorf("Admin ändert das Konto einer Person mit Rechten: %d", code)
	}
	f.exec(ctx, `UPDATE openexclusa.users SET disabled = true WHERE id = $1`, uid)
	if code, b := verw.do(http.MethodPost, base+"/konten/"+eva+"/entsperren", map[string]any{}); code != http.StatusOK {
		t.Errorf("nach Deaktivieren der Person wieder änderbar erwartet: %d %s", code, b)
	}

	// 3. Kennwort durch den Verwalter: immer Wechsel bei der nächsten Anmeldung.
	max := konto("max.dachs")
	code, b = verw.do(http.MethodPost, base+"/konten/"+max+"/kennwort", map[string]any{"kennwort": "Still!Weiter-2026-xy", "wechseln": false})
	if code != http.StatusOK || !strings.Contains(b, `"kennwort_aendern":true`) {
		t.Errorf("Verwalter setzt ein Kennwort ohne Wechsel bei der nächsten Anmeldung: %d %s", code, b)
	}
	f.expectAudit(t, "ad.konto.kennwort_gesetzt", "max.dachs", `"wechsel_erzwungen": true`)

	// 4. Gruppen, die in OpenExclusa eine Rolle vergeben.
	t.Run("Rollengruppen", func(t *testing.T) { f.probeRollengruppen(t, env, base, ous, groups) })

	// 5. Schutzliste der Anbindung.
	t.Run("Schutzliste", func(t *testing.T) { f.probeSchutzliste(t, env, base, ous, groups) })

	// 6. Merkmale, die OpenExclusa von selbst erkennt.
	t.Run("Merkmale", func(t *testing.T) { f.probeMerkmale(t, env, base, ous, groups) })

	// 7. Freigaben besonderer Orte.
	t.Run("Freigaben", func(t *testing.T) { f.probeFreigaben(t, env, base, ous, groups) })

	// 8. Entfernen aus Gruppen, die ein Konto schützen.
	t.Run("Entfernen", func(t *testing.T) { f.probeEntfernen(t, env, base, ous, groups) })

	// 9. UPN-Endung und Mail-Adresse.
	t.Run("Adressen", func(t *testing.T) { f.probeAdressen(t, env, base, ous, groups) })
	// 10. Eigene Rollen, Gruppen anlegen und Gruppen berechtigen.
	t.Run("EigeneRollen", func(t *testing.T) { f.probeEigeneRollen(t, env, base, ous, groups) })
	// 11. Gruppen ansehen: Mitglieder, Wege, leere und ungenutzte Gruppen.
	t.Run("GruppenAnsicht", func(t *testing.T) { f.probeGruppenAnsicht(t, env, base, ous, groups) })
	// 12. Befristete Mitgliedschaft.
	t.Run("Befristung", func(t *testing.T) { f.probeBefristung(t, env, base, ous, groups) })
	// 13. Gruppen mit Besitzer.
	t.Run("Besitzer", func(t *testing.T) { f.probeBesitzer(t, env, base, ous, groups) })
	// 14. Rezertifizierung durch die Leitung.
	t.Run("Rezert", func(t *testing.T) { f.probeRezert(t, env, base, ous, groups) })
	// 15. Berechtigungsantrag für Bestandskonten.
	t.Run("Rechte", func(t *testing.T) { f.probeRechte(t, env, base, ous, groups) })
	// 16. Mitglieder pflegen in der Gruppenansicht.
	t.Run("Verteiler", func(t *testing.T) { f.probeVerteiler(t, env, base) })
}
