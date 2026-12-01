// SPDX-License-Identifier: AGPL-3.0-only

package demoad

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"
	"time"

	"github.com/garrulus-it/openexclusa/internal/ad"
	"github.com/garrulus-it/openexclusa/internal/verzeichnis"
)

func verbinden(t *testing.T, v *Verzeichnis, b Beispiel) (*ad.Directory, verzeichnis.Config) {
	t.Helper()
	z, err := NeueZertifikate("dc1.beispiel.example")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair([]byte(z.Zert), []byte(z.Schluessel))
	if err != nil {
		t.Fatal(err)
	}
	cfg := verzeichnis.Config{URL: "ldaps://dc1.beispiel.example", CAPEM: z.CA, BindDN: b.Dienstkonto, BindPassword: b.Kennwort,
		BaseDN: b.Basis, NestedGroups: true, Dial: v.Dialer(cert), Timeout: 5 * time.Second}
	if err := cfg.Test(context.Background()); err != nil {
		t.Fatal(err)
	}
	conn, err := cfg.Session(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return &ad.Directory{Conn: conn, BaseDN: b.Basis, BindDN: b.Dienstkonto}, cfg
}

func TestBeispielMitADPaket(t *testing.T) {
	v, b := NeuesBeispiel("Dienst-Kennwort-2026!")
	d, cfg := verbinden(t, v, b)
	mit := v.DN("Mitarbeitende")
	grp := v.DN("Gruppen")
	vertrieb := v.DN("Vertrieb")
	technik := v.DN("Technik")

	ous, err := d.OUs("", 100)
	if err != nil || len(ous) < 8 {
		t.Fatalf("OUs: %v %d", err, len(ous))
	}
	konten, err := d.Search([]string{mit}, ad.Filter{Text: "fuchs"})
	if err != nil || len(konten) != 1 || konten[0].Login != "eva.fuchs" {
		t.Fatalf("Suche: %v %+v", err, konten)
	}
	gesperrt, _ := d.Search([]string{mit}, ad.Filter{OnlyLocked: true})
	if len(gesperrt) != 1 || gesperrt[0].Login != "mira.specht" {
		t.Fatalf("gesperrt: %+v", gesperrt)
	}
	aus, _ := d.Search([]string{mit}, ad.Filter{OnlyDisabl: true})
	if len(aus) != 2 {
		t.Fatalf("deaktiviert: %d", len(aus))
	}

	// Rechteprüfung: delegiert, nicht privilegiert, kein Schreiben an Domänen-Admins.
	rep, err := d.CheckRights([]ad.ReleaseInfo{{DN: mit, Write: true}, {DN: grp, Write: true}})
	if err != nil || rep.WriteLocked {
		t.Fatalf("Rechte: %v %+v", err, rep)
	}
	for _, c := range rep.Checks {
		if c.State != "ok" && !(c.State == "ungeprueft" && (c.Key == "kennwort" || c.Scope == grp)) {
			t.Errorf("Prüfpunkt %s %s: %s", c.Title, c.Scope, c.State)
		}
	}

	// Geschütztes Konto in der freigegebenen OU.
	adm, _ := d.Search([]string{technik}, ad.Filter{Text: "adm-kim"})
	if len(adm) != 1 {
		t.Fatal("adm-kim fehlt")
	}
	g, _ := ad.ParseGUID(adm[0].GUID)
	if a, err := d.Account(g); err != nil || !a.Protected {
		t.Fatalf("geschützt: %v %+v", err, a)
	}
	if _, err := d.Apply(g, ad.Disable, "", false); !errors.Is(err, ad.ErrProtected) {
		t.Fatalf("geschütztes Konto änderbar: %v", err)
	}

	// Anlegen, Kennwort, Gruppe, Aktivieren.
	ou, _ := d.ByGUIDDN(vertrieb)
	laufwerk, _ := d.ByGUIDDN("CN=Laufwerk Vertrieb," + grp)
	neu, err := d.Create(ad.NewAccount{OUGUID: ou, GivenName: "Nina", Surname: "Neu", Login: "nina.neu", UPNSuffix: "beispiel.example",
		Password: "Start-Kennwort-1", MustChange: true, Enabled: true, Groups: [][]byte{laufwerk}})
	if err != nil || neu.Disabled || !neu.MustChange || len(neu.Groups) != 1 {
		t.Fatalf("Anlegen: %v %+v", err, neu)
	}
	ng, _ := ad.ParseGUID(neu.GUID)
	if _, err := d.Create(ad.NewAccount{OUGUID: ou, GivenName: "Nina", Surname: "Neu2", Login: "nina.neu"}); err == nil {
		t.Fatal("doppelter Anmeldename angenommen")
	}
	if _, err := d.Apply(ng, ad.Password, "kurz", false); err == nil {
		t.Fatal("schwaches Kennwort angenommen")
	}
	if a, err := d.Apply(ng, ad.Password, "Neues-Kennwort-7", false); err != nil || a.MustChange {
		t.Fatalf("Kennwort: %v %+v", err, a)
	}
	if _, err := cfg.Authenticate(context.Background(), "nina.neu@beispiel.example", "Neues-Kennwort-7", nil); err != nil {
		t.Fatalf("Anmeldung mit neuem Kennwort: %v", err)
	}
	if a, err := d.Apply(ng, ad.Disable, "", false); err != nil || !a.Disabled {
		t.Fatalf("deaktivieren: %v", err)
	}
	if _, err := cfg.Authenticate(context.Background(), "nina.neu", "Neues-Kennwort-7", nil); err == nil {
		t.Fatal("deaktiviertes Konto meldet sich an")
	}

	// Angaben, Ablauf, Verschieben.
	if _, ch, err := d.Update(ng, map[string]string{"titel": "Innendienst", "telefon": ""}); err != nil || len(ch) != 1 {
		t.Fatalf("Angaben: %v %v", err, ch)
	}
	tag := time.Now().AddDate(0, 0, 30)
	if a, err := d.SetExpiry(ng, &tag, time.UTC); err != nil || a.Expires == nil {
		t.Fatalf("Ablauf: %v", err)
	}
	ziel, _ := d.ByGUIDDN(technik)
	if a, err := d.Move(ng, ziel); err != nil || a.OU != technik || len(a.Groups) != 1 {
		t.Fatalf("Verschieben: %v %+v", err, a)
	}
	if _, g2, err := d.Membership(ng, laufwerk, false); err != nil || g2.Name != "Laufwerk Vertrieb" {
		t.Fatalf("Gruppe entfernen: %v", err)
	}
	if taken, _ := d.LoginTaken("nina.neu"); !taken {
		t.Fatal("LoginTaken")
	}

	// Außerhalb der Delegation: Domänen-Admins und Dienstkonten-OU.
	da, _ := d.ByGUIDDN("CN=Domain Admins,CN=Users," + b.Basis)
	if _, _, err := d.Membership(ng, da, true); err == nil {
		t.Fatal("Domänen-Admins änderbar")
	}

	// Verschachtelte Gruppe und Stand speichern/laden.
	raw, err := v.Speichern()
	if err != nil {
		t.Fatal(err)
	}
	w, err := Laden(raw)
	if err != nil {
		t.Fatal(err)
	}
	if w.DN("Nina Neu") != "CN=Nina Neu,"+technik {
		t.Fatalf("geladen: %q", w.DN("Nina Neu"))
	}
	d2, _ := verbinden(t, w, b)
	if a, err := d2.Account(ng); err != nil || a.Title != "Innendienst" {
		t.Fatalf("nach Laden: %v %+v", err, a)
	}
}

func TestPersonenUndGruppenzuordnung(t *testing.T) {
	v, b := NeuesBeispiel("Dienst-Kennwort-2026!")
	_, cfg := verbinden(t, v, b)
	p, err := cfg.Personen(context.Background())
	if err != nil || len(p) < 20 {
		t.Fatalf("Personen: %v %d", err, len(p))
	}
	grp := "CN=Alle Mitarbeitenden," + v.DN("Gruppen")
	if err := v.Kennwort("eva.fuchs", "Eva-Kennwort-2026"); err != nil {
		t.Fatal(err)
	}
	u, err := cfg.Authenticate(context.Background(), "BEISPIEL\\eva.fuchs", "Eva-Kennwort-2026", []string{grp})
	if err != nil || len(u.Groups) != 1 {
		t.Fatalf("Anmeldung: %v %+v", err, u)
	}
	for i := 0; i < sperrVersuche; i++ {
		cfg.Authenticate(context.Background(), "eva.fuchs", "falsch", nil)
	}
	if _, err := cfg.Authenticate(context.Background(), "eva.fuchs", "Eva-Kennwort-2026", nil); err == nil {
		t.Fatal("nach fünf Fehlversuchen nicht gesperrt")
	}
}
