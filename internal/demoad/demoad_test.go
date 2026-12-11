// SPDX-License-Identifier: AGPL-3.0-only

package demoad

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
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

// Der Schutz von OpenExclusa gegen das Beispiel-AD: Rollengruppen (auch
// verschachtelt), Schutzliste, Dienstkonten, Replikationsrecht, „Protected
// Users“, UPN-Endungen und Mail-Domänen. Läuft ohne Domänencontroller.
func TestSchutzImBeispiel(t *testing.T) {
	v, b := NeuesBeispiel("Dienst-Kennwort-2026!")
	d, _ := verbinden(t, v, b)
	konto := func(login string) []byte {
		t.Helper()
		l, err := d.Search([]string{b.Basis}, ad.Filter{Text: login})
		if err != nil || len(l) != 1 {
			t.Fatalf("Konto %s: %v %d", login, err, len(l))
		}
		g, _ := ad.ParseGUID(l[0].GUID)
		return g
	}
	guid := func(name string) []byte {
		t.Helper()
		g, err := d.ByGUIDDN(v.DN(name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return g
	}
	geschuetzt := func(login string) (bool, string) {
		t.Helper()
		a, err := d.Account(konto(login))
		if err != nil {
			t.Fatalf("%s: %v", login, err)
		}
		return a.Protected, a.ProtectReason
	}
	// Ohne Regeln der Installation: Dienstkonto mit SPN und das Konto mit
	// Replikationsrecht sind geschützt, Mitglieder der späteren Rollengruppe
	// und von „Protected Users“ nicht.
	for login, want := range map[string]bool{"svc-zeiterfassung": true, "svc-abgleich": true, "tom.dachs": false, "hanna.lerche": false,
		"werkstatt-pc": false, "eva.fuchs": false, "adm-kim": true} {
		if got, grund := geschuetzt(login); got != want {
			t.Errorf("%s: geschützt=%v (%s), erwartet %v", login, got, grund, want)
		}
	}
	if c := d.ReplicationCheck(); c.State != "ok" {
		t.Errorf("Replikationsrecht nicht feststellbar: %+v", c)
	}
	eva, tom := konto("eva.fuchs"), konto("tom.dachs")
	rolle, unter := guid("OpenExclusa-Admins"), guid("Drucker 1. OG")
	if _, _, err := d.Permit(ad.Grant, eva, rolle); err != nil {
		t.Fatalf("ohne Zuordnung ist die Gruppe eine gewöhnliche Gruppe: %v", err)
	}

	// Die Gruppe vergibt jetzt eine Rolle; „Drucker 1. OG“ liegt verschachtelt darin.
	d.Policy.RoleGroups = []string{"cn=openexclusa-admins, " + v.DN("Gruppen")}
	if _, _, err := d.Membership(unter, rolle, true); err == nil {
		t.Fatal("eine Gruppe als Konto behandelt")
	}
	rolleDN, unterDN := v.DN("OpenExclusa-Admins"), v.DN("Drucker 1. OG")
	v.mu.Lock()
	v.finde(rolleDN).member = append(v.finde(rolleDN).member, v.finde(unterDN))
	v.mu.Unlock()
	for _, act := range []ad.Action{ad.Grant, ad.Revoke} {
		for name, g := range map[string][]byte{"Rollengruppe": rolle, "verschachtelt": unter} {
			if _, _, err := d.Permit(act, eva, g); !errors.Is(err, ad.ErrRoleGroup) {
				t.Errorf("%s (%d): %v", name, act, err)
			}
			if _, _, err := d.Permit(act, nil, g); !errors.Is(err, ad.ErrRoleGroup) {
				t.Errorf("%s ohne Konto (%d): %v", name, act, err)
			}
		}
	}
	if _, _, err := d.Membership(eva, rolle, true); !errors.Is(err, ad.ErrRoleGroup) {
		t.Errorf("Mitgliedschaft in der Rollengruppe: %v", err)
	}
	// Mitglieder, direkt (tom.dachs) und über die verschachtelte Gruppe
	// (ina.kranich hat „Drucker 1. OG“): geschützt, jede Änderung scheitert.
	for _, login := range []string{"tom.dachs", "ina.kranich"} {
		if ok, _ := geschuetzt(login); !ok {
			t.Errorf("%s: Mitglied der Rollengruppe nicht geschützt", login)
		}
	}
	if _, err := d.Apply(tom, ad.Password, "Neues-Kennwort-2026!", true); !errors.Is(err, ad.ErrProtected) {
		t.Errorf("Kennwort für ein Mitglied der Rollengruppe: %v", err)
	}
	if _, err := d.Apply(tom, ad.Unlock, "", false); !errors.Is(err, ad.ErrProtected) {
		t.Errorf("Entsperren: %v", err)
	}
	if _, _, err := d.Update(tom, map[string]string{"titel": "Chef"}); !errors.Is(err, ad.ErrProtected) {
		t.Errorf("Angaben: %v", err)
	}
	if _, err := d.Move(tom, guid("Vertrieb")); !errors.Is(err, ad.ErrProtected) {
		t.Errorf("Verschieben: %v", err)
	}
	// Anlegen mit der Rollengruppe: abgelehnt, bevor etwas entsteht.
	neu := ad.NewAccount{OUGUID: guid("Vertrieb"), GivenName: "Rita", Surname: "Rolle", Login: "rita.rolle", UPNSuffix: b.Suffix,
		Password: "Neues-Kennwort-2026!", Enabled: true, Groups: [][]byte{guid("Laufwerk Vertrieb"), rolle}}
	if _, err := d.Create(neu); !errors.Is(err, ad.ErrRoleGroup) {
		t.Errorf("Anlegen mit Rollengruppe: %v", err)
	}
	if l, _ := d.Search([]string{b.Basis}, ad.Filter{Text: "rita.rolle"}); len(l) != 0 {
		t.Error("Anlegen mit Rollengruppe hinterlässt ein Konto")
	}
	d.Policy.RoleGroups = nil
	v.mu.Lock()
	r := v.finde(rolleDN)
	r.member = r.member[:len(r.member)-1]
	v.mu.Unlock()

	// Schutzliste: Konto, OU und Gruppe.
	shield := func(entries ...ad.ShieldEntry) *ad.Directory {
		return &ad.Directory{Conn: d.Conn, BaseDN: d.BaseDN, BindDN: d.BindDN, Policy: ad.Policy{Shield: entries, MailDomains: []string{b.Suffix}}}
	}
	s := shield(ad.ShieldEntry{Kind: ad.ShieldAccount, GUID: konto("werkstatt-pc"), Name: "Terminal"},
		ad.ShieldEntry{Kind: ad.ShieldOU, GUID: guid("Werkstatt"), Name: "Werkstatt"},
		ad.ShieldEntry{Kind: ad.ShieldGroup, GUID: guid("Buchhaltung Lesen"), Name: "Buchhaltung"})
	for login, want := range map[string]bool{"werkstatt-pc": true, "nele.graf": true, "murat.demir": true, "hanna.lerche": true, "eva.fuchs": false} {
		a, err := s.Account(konto(login))
		if err != nil || a.Protected != want {
			t.Errorf("Schutzliste, %s: geschützt=%v (%s) %v, erwartet %v", login, a.Protected, a.ProtectReason, err, want)
		}
	}
	for _, act := range []ad.Action{ad.Grant, ad.Revoke} {
		if _, _, err := s.Permit(act, eva, guid("Buchhaltung Lesen")); !errors.Is(err, ad.ErrShieldGroup) {
			t.Errorf("Gruppe der Schutzliste (%d): %v", act, err)
		}
	}
	if _, err := s.Move(eva, guid("Werkstatt")); !errors.Is(err, ad.ErrShieldOU) {
		t.Errorf("Verschieben in die geschützte OU: %v", err)
	}
	neu.Groups, neu.OUGUID = nil, guid("Werkstatt")
	if _, err := s.Create(neu); !errors.Is(err, ad.ErrShieldOU) {
		t.Errorf("Anlegen in der geschützten OU: %v", err)
	}
	in, err := s.ProtectedIn(v.DN("Mitarbeitende"))
	if err != nil || in.Accounts < 8 {
		t.Errorf("Geschütztes in Mitarbeitende: %+v %v", in, err)
	}
	if l, err := s.Recognized([]string{v.DN("Mitarbeitende")}); err != nil || len(l) < 8 {
		t.Errorf("Merkmale: %v %v", l, err)
	} else {
		for _, f := range l {
			if f.State != "ok" || (f.Key == "spn" && f.Count != 1) || (f.Key == "gruppen" && f.Count != 1) {
				t.Errorf("Merkmal %+v", f)
			}
		}
	}

	// „Protected Users“: Entfernen gesperrt, Aufnehmen nicht, und das Mitglied bleibt änderbar.
	hanna, pu := konto("hanna.lerche"), guid("Protected Users")
	if _, _, err := d.Permit(ad.Revoke, hanna, pu); !errors.Is(err, ad.ErrKeepMember) {
		t.Errorf("Entfernen aus Protected Users: %v", err)
	}
	if _, _, err := d.Membership(hanna, pu, false); !errors.Is(err, ad.ErrKeepMember) {
		t.Errorf("Mitgliedschaft in Protected Users entfernen: %v", err)
	}
	if _, _, err := d.Permit(ad.Grant, eva, pu); err != nil {
		t.Errorf("Aufnehmen in Protected Users: %v", err)
	}
	if _, _, err := d.Permit(ad.Modify, hanna, nil); err != nil {
		t.Errorf("Konto in Protected Users ändern: %v", err)
	}

	// UPN-Endung und Mail-Domäne.
	if l, err := d.UPNSuffixes(v.DN("Vertrieb")); err != nil || len(l) != 1 || l[0] != b.Suffix {
		t.Errorf("UPN-Endungen: %v %v", l, err)
	}
	neu.OUGUID, neu.UPNSuffix = guid("Vertrieb"), "fremd.example"
	if _, err := s.Create(neu); !errors.Is(err, ad.ErrUPNSuffix) {
		t.Errorf("Anlegen mit fremder UPN-Endung: %v", err)
	}
	neu.UPNSuffix, neu.Mail = b.Suffix, "rita@fremd.example"
	if _, err := s.Create(neu); !errors.Is(err, ad.ErrMailDomain) {
		t.Errorf("Anlegen mit fremder Mail-Domäne: %v", err)
	}
	if _, err := d.Create(neu); !errors.Is(err, ad.ErrMailDomain) {
		t.Errorf("Anlegen mit Mail ohne eingetragene Domäne: %v", err)
	}
	if l, _ := d.Search([]string{b.Basis}, ad.Filter{Text: "rita.rolle"}); len(l) != 0 {
		t.Error("abgelehntes Anlegen hinterlässt ein Konto")
	}
	if _, _, err := s.Update(eva, map[string]string{"mail": "eva@fremd.example"}); !errors.Is(err, ad.ErrMailDomain) {
		t.Errorf("Pflege mit fremder Mail-Domäne: %v", err)
	}
	neu.Mail = "Rita.Rolle@" + strings.ToUpper(b.Suffix)
	a, err := s.Create(neu)
	if err != nil || a.Mail == "" || a.UPN != "rita.rolle@"+b.Suffix {
		t.Errorf("Anlegen mit erlaubter Endung und Domäne: %+v %v", a, err)
	}
}

// Ein Verzeichnis ohne tokenGroups: Der Schutz ergibt sich dann aus der
// Gruppenkette, für Konten wie für Gruppen.
func TestSchutzOhneTokenGroups(t *testing.T) {
	v, b := NeuesBeispiel("Dienst-Kennwort-2026!")
	d, _ := verbinden(t, v, b)
	l, err := d.Search([]string{b.Basis}, ad.Filter{Text: "eva.fuchs"})
	if err != nil || len(l) != 1 {
		t.Fatalf("eva.fuchs: %v %d", err, len(l))
	}
	eva, _ := ad.ParseGUID(l[0].GUID)
	drucker, err := d.ByGUIDDN(v.DN("Drucker 1. OG"))
	if err != nil {
		t.Fatal(err)
	}
	usersDN, evaDN, druckerDN := "CN=Users,"+b.Basis, l[0].DN, v.DN("Drucker 1. OG")
	if a, err := d.Account(eva); err != nil || a.Protected {
		t.Fatalf("vorher: %+v %v", a, err)
	}
	// Die Schema-Admins (RID 518) haben im Beispiel kein eigenes Recht an
	// der Domäne: Der Schutz kommt hier allein aus der Kennung der Gruppe.
	v.mu.Lock()
	v.OhneTokenGroups = true
	schema := v.gruppe(v.finde(usersDN), "Schema Admins", 518, "")
	schema.member = append(schema.member, v.finde(evaDN), v.finde(druckerDN))
	v.mu.Unlock()
	if a, err := d.Account(eva); err != nil || !a.Protected || a.ProtectReason != "Schema-Admins" {
		t.Errorf("Mitglied der Schema-Admins ohne tokenGroups nicht geschützt: %+v %v", a, err)
	}
	if _, _, err := d.Permit(ad.Grant, nil, drucker); !errors.Is(err, ad.ErrPrivGroup) {
		t.Errorf("Gruppe in den Schema-Admins ohne tokenGroups vergebbar: %v", err)
	}
}

// Gruppen, die nur am Namen zu erkennen sind (DnsAdmins, Exchange): selbst
// nicht vergebbar, auch wenn sie in einer gewöhnlichen OU liegen.
func TestGruppeNachNamen(t *testing.T) {
	v, b := NeuesBeispiel("Dienst-Kennwort-2026!")
	d, _ := verbinden(t, v, b)
	gruppenDN := v.DN("Gruppen")
	v.mu.Lock()
	eltern := v.finde(gruppenDN)
	v.gruppe(eltern, "DnsAdmins", 0, "")
	v.gruppe(eltern, "Organization Management", 0, "")
	v.mu.Unlock()
	for _, name := range []string{"DnsAdmins", "Organization Management"} {
		g, err := d.ByGUIDDN("CN=" + name + "," + gruppenDN)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, _, err := d.Permit(ad.Grant, nil, g); !errors.Is(err, ad.ErrPrivGroup) {
			t.Errorf("%s vergebbar: %v", name, err)
		}
	}
	g, err := d.ByGUIDDN(v.DN("Drucker 1. OG"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.Permit(ad.Grant, nil, g); err != nil {
		t.Errorf("gewöhnliche Gruppe nicht vergebbar: %v", err)
	}
}

// Gruppen anlegen: in einer delegierten OU, nie mit einem Namen, der Rechte
// trägt, nie doppelt; die neue Gruppe ist eine gewöhnliche, vergebbare Gruppe.
func TestGruppeAnlegen(t *testing.T) {
	v, b := NeuesBeispiel("Dienst-Kennwort-2026!")
	d, _ := verbinden(t, v, b)
	ou, err := d.ByGUIDDN(v.DN("Gruppen"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Domain Admins", "Domänen-Admins", "DnsAdmins", "Administrators", "OE-a,CN=x", " OE-a", "OE-a.", ""} {
		if _, err := d.CreateGroup(ou, name, "", ad.GroupSecurity); !errors.Is(err, ad.ErrGroupName) {
			t.Errorf("Name %q: %v", name, err)
		}
	}
	if _, err := d.CreateGroup(ou, "OE-Probe", "", "universal"); err == nil {
		t.Error("unbekannte Art angenommen")
	}
	g, err := d.CreateGroup(ou, "OE-Probe", "zum Testen", ad.GroupSecurity)
	if err != nil || g.GUID == "" || !strings.HasPrefix(g.DN, "CN=OE-Probe,") {
		t.Fatalf("anlegen: %+v %v", g, err)
	}
	if _, err := d.CreateGroup(ou, "oe-probe", "", ad.GroupDistribution); !errors.Is(err, ad.ErrGroupExists) {
		t.Errorf("doppelt: %v", err)
	}
	if _, err := d.CreateGroup(ou, "Drucker 1. OG", "", ad.GroupSecurity); !errors.Is(err, ad.ErrGroupExists) {
		t.Errorf("Name einer vorhandenen Gruppe: %v", err)
	}
	guid, err := d.ByGUIDDN(g.DN)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.Permit(ad.Grant, nil, guid); err != nil {
		t.Errorf("neue Gruppe nicht vergebbar: %v", err)
	}
	// Außerhalb der delegierten OUs lehnt das Verzeichnis ab.
	fremd, err := d.ByGUIDDN(v.DN("Admins"))
	if err == nil {
		if _, err := d.CreateGroup(fremd, "OE-Fremd", "", ad.GroupSecurity); err == nil {
			t.Error("Gruppe außerhalb der delegierten OUs angelegt")
		}
	}
}

// Wer hat Zugriff, und warum: Mitglieder über verschachtelte Gruppen mit
// dem Weg, und umgekehrt die Gruppen eines Kontos.
func TestMitgliederUndWege(t *testing.T) {
	v, b := NeuesBeispiel("Dienst-Kennwort-2026!")
	d, _ := verbinden(t, v, b)
	// Laufwerk Technik ← Projekt Nord ← Projekt Nord Leitung ← mira.specht; dazu ein Kreis.
	gruppenDN, technikDN, miraDN := v.DN("Gruppen"), v.DN("Laufwerk Technik"), v.DN("Mira Specht")
	v.mu.Lock()
	eltern := v.finde(gruppenDN)
	technik := v.finde(technikDN)
	nord := v.gruppe(eltern, "Projekt Nord", 0, "")
	leitung := v.gruppe(eltern, "Projekt Nord Leitung", 0, "")
	leer := v.gruppe(eltern, "Verteiler Leer", 0, "")
	leer.set("groupType", "2")
	mira := v.finde(miraDN)
	technik.member = append(technik.member, nord)
	nord.member = append(nord.member, leitung)
	leitung.member = append(leitung.member, mira, technik)
	vorher := len(technik.member) - 1
	v.mu.Unlock()
	guid, err := d.ByGUIDDN(v.DN("Laufwerk Technik"))
	if err != nil {
		t.Fatal(err)
	}
	g, members, more, err := d.GroupMembers(guid, 500)
	if err != nil || more || g.Name != "Laufwerk Technik" {
		t.Fatalf("%+v %v %v", g, more, err)
	}
	by := map[string]ad.Member{}
	for _, m := range members {
		by[m.Login] = m
	}
	if m, ok := by["mira.specht"]; !ok || m.Kind != "konto" || strings.Join(m.Via, ">") != "Projekt Nord>Projekt Nord Leitung" {
		t.Errorf("mira.specht: %+v", by["mira.specht"])
	}
	if m := by["Projekt Nord"]; m.Kind != "gruppe" || len(m.Via) != 0 {
		t.Errorf("Projekt Nord: %+v", m)
	}
	if _, ok := by["Laufwerk Technik"]; ok {
		t.Error("die Gruppe selbst als Mitglied (Kreis)")
	}
	direkt := 0
	for _, m := range members {
		if len(m.Via) == 0 && m.Kind != "gruppe" {
			direkt++
		}
	}
	if direkt != vorher {
		t.Errorf("unmittelbare Mitglieder: %d, erwartet %d", direkt, vorher)
	}
	if _, cut, more, _ := d.GroupMembers(guid, 2); len(cut) != 2 || !more {
		t.Errorf("Kürzung: %d %v", len(cut), more)
	}
	// Umgekehrt: Warum hat Mira „Laufwerk Technik“?
	mg, _ := d.ByGUIDDN(v.DN("Mira Specht"))
	paths, _, err := d.MembershipPaths(mg)
	if err != nil {
		t.Fatal(err)
	}
	var weg *ad.GroupPath
	for i := range paths {
		if paths[i].Name == "Laufwerk Technik" {
			weg = &paths[i]
		}
	}
	if weg == nil || strings.Join(weg.Via, ">") != "Projekt Nord Leitung>Projekt Nord" {
		t.Errorf("Weg zu Laufwerk Technik: %+v", weg)
	}
	seen := map[string]int{}
	for _, p := range paths {
		seen[p.Name]++
		if seen[p.Name] > 1 {
			t.Errorf("%s doppelt (Kreis)", p.Name)
		}
	}
	// Übersicht: Art und Zahl der Mitglieder.
	list, err := d.GroupOverview([]string{v.DN("Gruppen")}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	info := map[string]ad.GroupInfo{}
	for _, x := range list {
		info[x.Name] = x
	}
	if x := info["Verteiler Leer"]; x.Kind != ad.GroupDistribution || x.Members != 0 {
		t.Errorf("Verteiler Leer: %+v", x)
	}
	if x := info["Projekt Nord Leitung"]; x.Kind != ad.GroupSecurity || x.Members != 2 {
		t.Errorf("Projekt Nord Leitung: %+v", x)
	}
}

// Jede Änderung im Paket ad fragt den Schutz selbst, unmittelbar vor dem
// Schreiben: geprüft an einem Mitglied einer Gruppe mit Rechten in
// OpenExclusa, ohne dass ein Aufrufer vorher prüft.
func TestJederWegFragtDenSchutz(t *testing.T) {
	v, b := NeuesBeispiel("Dienst-Kennwort-2026!")
	d, _ := verbinden(t, v, b)
	d.Policy.RoleGroups = []string{v.DN("OpenExclusa-Admins")}
	d.Policy.MailDomains = []string{b.Suffix}
	l, err := d.Search([]string{b.Basis}, ad.Filter{Text: "tom.dachs"})
	if err != nil || len(l) != 1 {
		t.Fatalf("tom.dachs: %v %d", err, len(l))
	}
	tom, _ := ad.ParseGUID(l[0].GUID)
	vorher, err := d.Account(tom)
	if err != nil || !vorher.Protected {
		t.Fatalf("tom.dachs nicht geschützt: %+v %v", vorher, err)
	}
	gruppe, err := d.ByGUIDDN(v.DN("Drucker 1. OG"))
	if err != nil {
		t.Fatal(err)
	}
	ziel, err := d.ByGUIDDN(v.DN("Technik"))
	if err != nil {
		t.Fatal(err)
	}
	tag := time.Now().AddDate(0, 1, 0)
	wege := map[string]func() error{
		"Kennwort":       func() error { _, err := d.Apply(tom, ad.Password, "Neues-Kennwort-2026!", true); return err },
		"Deaktivieren":   func() error { _, err := d.Apply(tom, ad.Disable, "", false); return err },
		"Ablaufdatum":    func() error { _, err := d.SetExpiry(tom, &tag, nil); return err },
		"Angaben":        func() error { _, _, err := d.Update(tom, map[string]string{"titel": "Neu"}); return err },
		"Mitgliedschaft": func() error { _, _, err := d.Membership(tom, gruppe, true); return err },
		"Verschieben":    func() error { _, err := d.Move(tom, ziel); return err },
	}
	for name, weg := range wege {
		if err := weg(); !errors.Is(err, ad.ErrProtected) {
			t.Errorf("%s an einem geschützten Konto: %v", name, err)
		}
	}
	nachher, err := d.Account(tom)
	if err != nil || nachher.DN != vorher.DN || nachher.Disabled != vorher.Disabled || nachher.Title != vorher.Title ||
		len(nachher.Groups) != len(vorher.Groups) || (nachher.Expires == nil) != (vorher.Expires == nil) {
		t.Errorf("geschütztes Konto verändert: %+v → %+v (%v)", vorher, nachher, err)
	}
}

// Eine Gruppe, die in einer OU der Schutzliste liegt, wird nicht vergeben
// und nicht entfernt.
func TestGruppeInGeschuetzterOU(t *testing.T) {
	v, b := NeuesBeispiel("Dienst-Kennwort-2026!")
	d, _ := verbinden(t, v, b)
	ou, err := d.ByGUIDDN(v.DN("Gruppen"))
	if err != nil {
		t.Fatal(err)
	}
	g, err := d.ByGUIDDN(v.DN("Drucker 1. OG"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.Permit(ad.Grant, nil, g); err != nil {
		t.Fatalf("ohne Schutzliste: %v", err)
	}
	s := &ad.Directory{Conn: d.Conn, BaseDN: d.BaseDN, BindDN: d.BindDN,
		Policy: ad.Policy{Shield: []ad.ShieldEntry{{Kind: ad.ShieldOU, GUID: ou, Name: "Gruppen"}}}}
	for _, act := range []ad.Action{ad.Grant, ad.Revoke} {
		if _, _, err := s.Permit(act, nil, g); !errors.Is(err, ad.ErrShieldGroup) {
			t.Errorf("Gruppe in geschützter OU (%d): %v", act, err)
		}
	}
}
