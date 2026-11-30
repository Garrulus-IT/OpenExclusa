// SPDX-License-Identifier: AGPL-3.0-only

package ad

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/garrulus-it/openexclusa/internal/verzeichnis"
)

func TestGUID(t *testing.T) {
	raw := []byte{0x67, 0x45, 0x23, 0x01, 0xab, 0x89, 0xef, 0xcd, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	s := GUIDString(raw)
	if s != "01234567-89ab-cdef-0123-456789abcdef" {
		t.Fatalf("GUIDString = %s", s)
	}
	back, err := ParseGUID(strings.ToUpper(s))
	if err != nil || !bytes.Equal(back, raw) {
		t.Fatalf("ParseGUID = %x, %v", back, err)
	}
	for _, bad := range []string{"", "x", "01234567-89ab-cdef-0123-456789abcdeg", "0123456789abcdef0123456789abcdef"} {
		if _, err := ParseGUID(bad); err == nil {
			t.Errorf("ParseGUID(%q) ohne Fehler", bad)
		}
	}
}

func TestIsUnder(t *testing.T) {
	cases := []struct {
		dn, base string
		want     bool
	}{
		{"CN=A B,OU=Test,DC=x,DC=y", "OU=Test,DC=x,DC=y", true},
		{"cn=a b,ou=test,dc=X,dc=Y", "OU=Test,DC=x,DC=y", true},
		{"OU=Test,DC=x,DC=y", "OU=Test,DC=x,DC=y", true},
		{"CN=A,OU=Testing,DC=x,DC=y", "OU=Test,DC=x,DC=y", false},
		{"CN=A,OU=Test\\,X,DC=x,DC=y", "OU=Test,DC=x,DC=y", false},
		{"CN=A,DC=x,DC=y", "OU=Test,DC=x,DC=y", false},
		{"kaputt", "OU=Test,DC=x,DC=y", false},
	}
	for _, c := range cases {
		if got := IsUnder(c.dn, c.base); got != c.want {
			t.Errorf("IsUnder(%q, %q) = %v", c.dn, c.base, got)
		}
	}
}

func TestEncodePassword(t *testing.T) {
	got := []byte(EncodePassword("aä"))
	want := []byte{'"', 0, 'a', 0, 0xe4, 0, '"', 0}
	if !bytes.Equal(got, want) {
		t.Fatalf("%x", got)
	}
}

func TestFileTime(t *testing.T) {
	if fileTime("0") != nil || fileTime("9223372036854775807") != nil || fileTime("x") != nil {
		t.Fatal("0/nie/kaputt sollen nil sein")
	}
	if ft := fileTime("116444736000000000"); ft == nil || ft.Unix() != 0 {
		t.Fatalf("Epoche: %v", ft)
	}
}

// Gegen ein echtes AD (Samba als Domänencontroller), nur wenn
// OPENEXCLUSA_TEST_AD gesetzt ist: ldaps://host, Dienstkonto, Passwort,
// Basis, Test-OU, durch | getrennt. Erwartet die Testdaten aus
// tools/testad/einrichten.sh.
func testDirectory(t *testing.T) (*Directory, string) {
	t.Helper()
	env := os.Getenv("OPENEXCLUSA_TEST_AD")
	if env == "" {
		t.Skip("OPENEXCLUSA_TEST_AD nicht gesetzt")
	}
	p := strings.Split(env, "|")
	if len(p) != 5 {
		t.Fatal("OPENEXCLUSA_TEST_AD: url|binddn|passwort|basis|test-ou")
	}
	cfg := verzeichnis.Config{URL: p[0], BindDN: p[1], BindPassword: p[2], BaseDN: p[3], CAPEM: os.Getenv("OPENEXCLUSA_TEST_AD_CA")}
	conn, err := cfg.Session(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return &Directory{Conn: conn, BaseDN: p[3], BindDN: p[1]}, p[4]
}

func findLogin(t *testing.T, d *Directory, base, login string) Account {
	t.Helper()
	list, err := d.Search([]string{base}, Filter{Text: login})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range list {
		if strings.EqualFold(a.Login, login) {
			return a
		}
	}
	t.Fatalf("%s nicht gefunden", login)
	return Account{}
}

func TestADEchtesVerzeichnis(t *testing.T) {
	d, testOU := testDirectory(t)

	ous, err := d.OUs("", 200)
	if err != nil || len(ous) < 3 {
		t.Fatalf("OUs: %d, %v", len(ous), err)
	}
	var testGUID []byte
	for _, o := range ous {
		if strings.EqualFold(o.DN, testOU) {
			testGUID, _ = ParseGUID(o.GUID)
		}
	}
	if testGUID == nil {
		t.Fatal("Test-OU nicht unter den OUs")
	}
	if o, err := d.OUByGUID(testGUID); err != nil || !strings.EqualFold(o.DN, testOU) {
		t.Fatalf("OUByGUID: %+v %v", o, err)
	}

	locked, err := d.Search([]string{testOU}, Filter{OnlyLocked: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("gesperrt: %d", len(locked))

	// Geschütztes Konto (Domänen-Admins über tokenGroups) wird nie geändert.
	adm := findLogin(t, d, testOU, "adm-test")
	g, _ := ParseGUID(adm.GUID)
	full, err := d.Account(g)
	if err != nil || !full.Protected {
		t.Fatalf("adm-test nicht geschützt: %+v %v", full, err)
	}
	if _, err := d.Apply(g, Disable, "", false); err != ErrProtected {
		t.Fatalf("geschütztes Konto: %v", err)
	}

	// Deaktivieren und Aktivieren ändern nur das Bit.
	eva := findLogin(t, d, testOU, "eva.fuchs")
	eg, _ := ParseGUID(eva.GUID)
	a, err := d.Apply(eg, Disable, "", false)
	if err != nil || !a.Disabled {
		t.Fatalf("Deaktivieren: %+v %v", a, err)
	}
	a, err = d.Apply(eg, Enable, "", false)
	if err != nil || a.Disabled {
		t.Fatalf("Aktivieren: %+v %v", a, err)
	}

	// Kennwort setzen mit Wechsel bei nächster Anmeldung.
	a, err = d.Apply(eg, Password, "Neu!Kennwort-2026-xy", true)
	if err != nil || !a.MustChange {
		t.Fatalf("Kennwort: %+v %v", a, err)
	}
	if _, err := d.Apply(eg, Password, "kurz", false); err == nil {
		t.Fatal("zu kurzes Kennwort angenommen")
	}

	// Entsperren.
	if len(locked) > 0 {
		lg, _ := ParseGUID(locked[0].GUID)
		a, err = d.Apply(lg, Unlock, "", false)
		if err != nil || a.Locked {
			t.Fatalf("Entsperren: %+v %v", a, err)
		}
	}

	// Anlegen in der Test-OU, mit Gruppe; danach wieder löschen.
	groups, err := d.Groups([]string{d.BaseDN}, 500)
	if err != nil {
		t.Fatal(err)
	}
	var grp []byte
	for _, gr := range groups {
		if gr.Name == "Laufwerk Projekte" {
			grp, _ = ParseGUID(gr.GUID)
		}
		if gr.Name == "Domain Admins" && !gr.Privileged {
			t.Error("Domain Admins nicht als privilegiert erkannt")
		}
	}
	n, err := d.Create(NewAccount{OUGUID: testGUID, GivenName: "Test", Surname: "Neuling", Login: "test.neuling",
		UPNSuffix: "bs.test", Password: "Start!Kennwort-2026", MustChange: true, Enabled: true, Groups: [][]byte{grp}})
	if err != nil {
		t.Fatalf("Anlegen: %v (%+v)", err, n)
	}
	if n.Disabled || !n.MustChange || len(n.Groups) != 1 {
		t.Errorf("neues Konto: %+v", n)
	}
	t.Cleanup(func() { d.Conn.Del(ldap.NewDelRequest(n.DN, nil)) })

	rep, err := d.CheckRights([]ReleaseInfo{{DN: testOU, Write: true}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.WriteLocked || rep.Privileged != "" {
		t.Errorf("Dienstkonto fälschlich privilegiert: %+v", rep)
	}
	for _, c := range rep.Checks {
		t.Logf("%-10s %-50s %s %s", c.State, c.Title, c.Scope, c.Detail)
		if c.State == "fehlt" {
			t.Errorf("Recht fehlt: %+v", c)
		}
	}
}
