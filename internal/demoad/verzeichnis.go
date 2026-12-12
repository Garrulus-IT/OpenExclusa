// SPDX-License-Identifier: AGPL-3.0-only

// Package demoad ist ein kleines Active Directory im Speicher für die
// Klick-Demo: Es spricht LDAP über TLS wie ein Domänencontroller, kennt aber
// nur, was OpenExclusa benutzt (Suche mit den Filtern des AD, objectGUID und
// <GUID=…>, Anlegen, Ändern, Verschieben, Kennwort über unicodePwd,
// Mitgliedschaft, tokenGroups, die „effektiven“ Rechte des Dienstkontos).
//
// Rechte sind vereinfacht: Das Dienstkonto darf unterhalb der delegierten OUs
// schreiben, sonst nur lesen. Alles darin ist erfunden; es schützt nichts und
// gehört nie in den Betrieb.
package demoad

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// UAC-Bits wie im AD.
const (
	uacDisabled   = 0x2
	uacNormal     = 0x200
	uacNoExpire   = 0x10000
	nie           = "9223372036854775807"
	maxPwdAlter   = 90 * 24 * time.Hour
	sperrVersuche = 5
)

type eintrag struct {
	guid     []byte
	eltern   *eintrag
	basis    string // nur Domänenkopf: sein DN
	rdnTyp   string
	rdnWert  string
	klassen  []string
	attr     map[string]*wert // Schlüssel klein geschrieben
	sid      []byte
	member   []*eintrag
	manager  *eintrag
	kennwort string // sha256 hex, leer: keins gesetzt
	fehl     int
}

type wert struct {
	Name string   `json:"n"`
	Vals []string `json:"v"`
}

// Verzeichnis ist das AD im Speicher.
type Verzeichnis struct {
	mu        sync.Mutex
	alle      []*eintrag
	kopf      *eintrag
	domSID    []byte
	naechste  uint32
	dienst    *eintrag
	delegiert []*eintrag
	jetzt     func() time.Time
	// Geaendert wird nach jeder schreibenden Operation aufgerufen (ohne
	// Sperre), etwa um den Stand zu speichern.
	Geaendert func()
	// OhneTokenGroups: verhält sich wie ein Verzeichnis, das tokenGroups
	// nicht ausrechnet (für Tests des Schutzes über die Gruppenkette).
	OhneTokenGroups bool
}

func (v *Verzeichnis) now() time.Time {
	if v.jetzt != nil {
		return v.jetzt()
	}
	return time.Now()
}

func fileTime(t time.Time) string {
	return strconv.FormatInt(t.UTC().UnixNano()/100+116444736000000000, 10)
}

func fromFileTime(s string) (time.Time, bool) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n == 0x7FFFFFFFFFFFFFFF {
		return time.Time{}, false
	}
	return time.Unix(0, 0).UTC().Add(time.Duration(n-116444736000000000) * 100), true
}

func genTime(t time.Time) string { return t.UTC().Format("20060102150405.0Z") }

func neueGUID() []byte {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	b[7] = b[7]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return b
}

func hashKennwort(p string) string {
	h := sha256.Sum256([]byte("openexclusa-demo|" + p))
	return hex.EncodeToString(h[:])
}

// sidMit hängt eine RID an die Domänen-SID.
func (v *Verzeichnis) sidMit(rid uint32) []byte {
	s := append([]byte{}, v.domSID...)
	s[1]++
	r := make([]byte, 4)
	binary.LittleEndian.PutUint32(r, rid)
	return append(s, r...)
}

func builtinSID(rid uint32) []byte {
	s := []byte{1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0}
	r := make([]byte, 4)
	binary.LittleEndian.PutUint32(r, rid)
	return append(s, r...)
}

func (e *eintrag) dn() string {
	if e.eltern == nil {
		return e.basis
	}
	return e.rdnTyp + "=" + ldap.EscapeDN(e.rdnWert) + "," + e.eltern.dn()
}

func (e *eintrag) hat(klasse string) bool {
	for _, k := range e.klassen {
		if strings.EqualFold(k, klasse) {
			return true
		}
	}
	return false
}

func (e *eintrag) get(name string) string {
	if w := e.attr[strings.ToLower(name)]; w != nil && len(w.Vals) > 0 {
		return w.Vals[0]
	}
	return ""
}

func (e *eintrag) set(name string, vals ...string) {
	if len(vals) == 0 {
		delete(e.attr, strings.ToLower(name))
		return
	}
	e.attr[strings.ToLower(name)] = &wert{Name: name, Vals: vals}
}

func (e *eintrag) unter(o *eintrag) bool {
	for x := e; x != nil; x = x.eltern {
		if x == o {
			return true
		}
	}
	return false
}

func (e *eintrag) uac() int64 {
	n, _ := strconv.ParseInt(e.get("userAccountControl"), 10, 64)
	return n
}

// normDN: DN zum Vergleichen (klein, ohne überflüssige Leerzeichen).
func normDN(s string) (string, bool) {
	d, err := ldap.ParseDN(s)
	if err != nil {
		return "", false
	}
	parts := make([]string, 0, len(d.RDNs))
	for _, r := range d.RDNs {
		av := make([]string, 0, len(r.Attributes))
		for _, a := range r.Attributes {
			av = append(av, strings.ToLower(a.Type)+"="+strings.ToLower(a.Value))
		}
		parts = append(parts, strings.Join(av, "+"))
	}
	return strings.Join(parts, ","), true
}

// finde löst einen DN oder <GUID=hex> auf.
func (v *Verzeichnis) finde(dn string) *eintrag {
	if strings.HasPrefix(dn, "<GUID=") && strings.HasSuffix(dn, ">") {
		raw, err := hex.DecodeString(dn[6 : len(dn)-1])
		if err != nil {
			return nil
		}
		for _, e := range v.alle {
			if bytes.Equal(e.guid, raw) {
				return e
			}
		}
		return nil
	}
	n, ok := normDN(dn)
	if !ok {
		return nil
	}
	for _, e := range v.alle {
		if m, _ := normDN(e.dn()); m == n {
			return e
		}
	}
	return nil
}

func (v *Verzeichnis) nachGUID(g []byte) *eintrag {
	for _, e := range v.alle {
		if bytes.Equal(e.guid, g) {
			return e
		}
	}
	return nil
}

// gruppenVon: Gruppen, in denen e direkt Mitglied ist.
func (v *Verzeichnis) gruppenVon(e *eintrag) []*eintrag {
	var out []*eintrag
	for _, g := range v.alle {
		for _, m := range g.member {
			if m == e {
				out = append(out, g)
				break
			}
		}
	}
	return out
}

// alleGruppen: direkte und verschachtelte Gruppen, dazu die primäre Gruppe.
func (v *Verzeichnis) alleGruppen(e *eintrag) []*eintrag {
	seen := map[*eintrag]bool{}
	var out []*eintrag
	var walk func(x *eintrag)
	walk = func(x *eintrag) {
		for _, g := range v.gruppenVon(x) {
			if !seen[g] {
				seen[g] = true
				out = append(out, g)
				walk(g)
			}
		}
	}
	walk(e)
	if pg := e.get("primaryGroupID"); pg != "" {
		rid, _ := strconv.ParseUint(pg, 10, 32)
		for _, g := range v.alle {
			if bytes.Equal(g.sid, v.sidMit(uint32(rid))) && !seen[g] {
				seen[g] = true
				out = append(out, g)
				walk(g)
			}
		}
	}
	return out
}

// darfSchreiben: nur das Dienstkonto, nur unterhalb der delegierten OUs.
func (v *Verzeichnis) darfSchreiben(gebunden, ziel *eintrag) bool {
	if gebunden == nil || gebunden != v.dienst || ziel == nil {
		return false
	}
	for _, d := range v.delegiert {
		if ziel.unter(d) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- Aufbau

func (v *Verzeichnis) neu(eltern *eintrag, rdnTyp, rdnWert string, klassen ...string) *eintrag {
	e := &eintrag{guid: neueGUID(), eltern: eltern, rdnTyp: rdnTyp, rdnWert: rdnWert, klassen: klassen, attr: map[string]*wert{}}
	t := genTime(v.now())
	e.set("whenCreated", t)
	e.set("whenChanged", t)
	v.alle = append(v.alle, e)
	return e
}

func (v *Verzeichnis) ou(eltern *eintrag, name string) *eintrag {
	e := v.neu(eltern, "OU", name, "top", "organizationalUnit")
	e.set("ou", name)
	return e
}

func (v *Verzeichnis) gruppe(eltern *eintrag, name string, rid uint32, beschreibung string) *eintrag {
	e := v.neu(eltern, "CN", name, "top", "group")
	e.set("cn", name)
	e.set("sAMAccountName", name)
	e.set("groupType", "-2147483646")
	if beschreibung != "" {
		e.set("description", beschreibung)
	}
	if rid == 0 {
		rid = v.naechste
		v.naechste++
	}
	e.sid = v.sidMit(rid)
	return e
}

// Person sind die Angaben für ein Beispielkonto.
type Person struct {
	Vorname, Nachname, Login, Titel, Abteilung, Telefon, Buero string
	Kennwort                                                   string
	Deaktiviert, Gesperrt, MussAendern, LaeuftNieAb            bool
	AblaufTage                                                 int // >0: Konto läuft in so vielen Tagen ab
	LetzteAnmeldungTage                                        int // vor so vielen Tagen, 0: nie
	KennwortAlterTage                                          int
	AngelegtVorTagen                                           int // 0: vor gut einem Jahr
}

func (v *Verzeichnis) person(eltern *eintrag, p Person, suffix string) *eintrag {
	name := strings.TrimSpace(p.Vorname + " " + p.Nachname)
	e := v.neu(eltern, "CN", name, "top", "person", "organizationalPerson", "user")
	e.set("cn", name)
	e.set("displayName", name)
	e.set("sAMAccountName", p.Login)
	e.set("userPrincipalName", p.Login+"@"+suffix)
	if p.Vorname != "" {
		e.set("givenName", p.Vorname)
	}
	if p.Nachname != "" {
		e.set("sn", p.Nachname)
	}
	if strings.Contains(p.Login, ".") {
		e.set("mail", p.Login+"@"+suffix)
	}
	for k, w := range map[string]string{"title": p.Titel, "department": p.Abteilung, "telephoneNumber": p.Telefon, "physicalDeliveryOfficeName": p.Buero} {
		if w != "" {
			e.set(k, w)
		}
	}
	uac := int64(uacNormal)
	if p.Deaktiviert {
		uac |= uacDisabled
	}
	if p.LaeuftNieAb {
		uac |= uacNoExpire
	}
	e.set("userAccountControl", strconv.FormatInt(uac, 10))
	e.set("primaryGroupID", "513")
	jetzt := v.now()
	alter := p.KennwortAlterTage
	if alter == 0 {
		alter = 20
	}
	if p.MussAendern {
		e.set("pwdLastSet", "0")
	} else {
		e.set("pwdLastSet", fileTime(jetzt.Add(-time.Duration(alter)*24*time.Hour)))
	}
	if p.Gesperrt {
		e.set("lockoutTime", fileTime(jetzt.Add(-40*time.Minute)))
	} else {
		e.set("lockoutTime", "0")
	}
	if p.AblaufTage > 0 {
		d := jetzt.AddDate(0, 0, p.AblaufTage)
		e.set("accountExpires", fileTime(time.Date(d.Year(), d.Month(), d.Day(), 0, 0, 0, 0, time.UTC)))
	} else {
		e.set("accountExpires", nie)
	}
	if p.LetzteAnmeldungTage > 0 {
		e.set("lastLogonTimestamp", fileTime(jetzt.Add(-time.Duration(p.LetzteAnmeldungTage)*24*time.Hour)))
	}
	angelegt := p.AngelegtVorTagen
	if angelegt == 0 {
		angelegt = 400 + int(v.naechste%17)*53
	}
	e.set("whenCreated", genTime(jetzt.Add(-time.Duration(angelegt)*24*time.Hour)))
	e.sid = v.sidMit(v.naechste)
	v.naechste++
	if p.Kennwort != "" {
		e.kennwort = hashKennwort(p.Kennwort)
	}
	return e
}

// Basis liefert den DN des Domänenkopfs.
func (v *Verzeichnis) Basis() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.kopf.dn()
}

// Dienstkonto liefert den DN des Dienstkontos.
func (v *Verzeichnis) Dienstkonto() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.dienst.dn()
}

// DN liefert den aktuellen DN zu einem Namen (cn oder ou), "" wenn unbekannt.
func (v *Verzeichnis) DN(name string) string {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, e := range v.alle {
		if strings.EqualFold(e.rdnWert, name) {
			return e.dn()
		}
	}
	return ""
}

// ---------------------------------------------------------------- Stand

type standEintrag struct {
	GUID     string           `json:"guid"`
	Eltern   string           `json:"eltern,omitempty"`
	Basis    string           `json:"basis,omitempty"`
	RDNTyp   string           `json:"rdn_typ,omitempty"`
	RDNWert  string           `json:"rdn_wert,omitempty"`
	Klassen  []string         `json:"klassen"`
	Attr     map[string]*wert `json:"attr"`
	SID      string           `json:"sid,omitempty"`
	Member   []string         `json:"member,omitempty"`
	Manager  string           `json:"manager,omitempty"`
	Kennwort string           `json:"kennwort,omitempty"`
	Fehl     int              `json:"fehl,omitempty"`
}

type stand struct {
	DomSID    string         `json:"dom_sid"`
	Naechste  uint32         `json:"naechste"`
	Dienst    string         `json:"dienst"`
	Delegiert []string       `json:"delegiert"`
	Eintraege []standEintrag `json:"eintraege"`
}

// Speichern liefert den Stand als JSON.
func (v *Verzeichnis) Speichern() ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	s := stand{DomSID: hex.EncodeToString(v.domSID), Naechste: v.naechste, Dienst: hex.EncodeToString(v.dienst.guid)}
	for _, d := range v.delegiert {
		s.Delegiert = append(s.Delegiert, hex.EncodeToString(d.guid))
	}
	for _, e := range v.alle {
		se := standEintrag{GUID: hex.EncodeToString(e.guid), Basis: e.basis, RDNTyp: e.rdnTyp, RDNWert: e.rdnWert, Klassen: e.klassen,
			Attr: e.attr, SID: hex.EncodeToString(e.sid), Kennwort: e.kennwort, Fehl: e.fehl}
		if e.eltern != nil {
			se.Eltern = hex.EncodeToString(e.eltern.guid)
		}
		for _, m := range e.member {
			se.Member = append(se.Member, hex.EncodeToString(m.guid))
		}
		if e.manager != nil {
			se.Manager = hex.EncodeToString(e.manager.guid)
		}
		s.Eintraege = append(s.Eintraege, se)
	}
	return json.Marshal(s)
}

// Laden stellt einen gespeicherten Stand her.
func Laden(raw []byte) (*Verzeichnis, error) {
	var s stand
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, err
	}
	v := &Verzeichnis{naechste: s.Naechste}
	var err error
	if v.domSID, err = hex.DecodeString(s.DomSID); err != nil {
		return nil, err
	}
	idx := map[string]*eintrag{}
	for _, se := range s.Eintraege {
		g, err := hex.DecodeString(se.GUID)
		if err != nil || len(g) != 16 {
			return nil, errors.New("Stand: ungültige GUID")
		}
		sid, _ := hex.DecodeString(se.SID)
		attr := se.Attr
		if attr == nil {
			attr = map[string]*wert{}
		}
		e := &eintrag{guid: g, basis: se.Basis, rdnTyp: se.RDNTyp, rdnWert: se.RDNWert, klassen: se.Klassen, attr: attr, sid: sid,
			kennwort: se.Kennwort, fehl: se.Fehl}
		idx[se.GUID] = e
		v.alle = append(v.alle, e)
	}
	for i, se := range s.Eintraege {
		e := v.alle[i]
		if se.Eltern != "" {
			if e.eltern = idx[se.Eltern]; e.eltern == nil {
				return nil, errors.New("Stand: Eltern fehlen")
			}
		} else {
			v.kopf = e
		}
		for _, m := range se.Member {
			if x := idx[m]; x != nil {
				e.member = append(e.member, x)
			}
		}
		e.manager = idx[se.Manager]
	}
	if v.dienst = idx[s.Dienst]; v.dienst == nil || v.kopf == nil {
		return nil, errors.New("Stand: unvollständig")
	}
	for _, d := range s.Delegiert {
		if x := idx[d]; x != nil {
			v.delegiert = append(v.delegiert, x)
		}
	}
	return v, nil
}

// ---------------------------------------------------------------- Beispiel

// Beispiel sind die Zugangsdaten des Beispiel-Verzeichnisses.
type Beispiel struct {
	Basis, Dienstkonto, Kennwort, Suffix, NetBIOS string
}

// NeuesBeispiel baut die erfundene Beispiel GmbH: OUs, Gruppen, gut zwei
// Dutzend Konten, ein Dienstkonto mit Rechten auf „Mitarbeitende“ und
// „Gruppen“, dazu die üblichen geschützten Konten und Gruppen.
func NeuesBeispiel(dienstKennwort string) (*Verzeichnis, Beispiel) {
	const suffix = "beispiel.example"
	v := &Verzeichnis{naechste: 1105}
	v.domSID = []byte{1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0}
	for i := 0; i < 3; i++ {
		r := make([]byte, 4)
		binary.LittleEndian.PutUint32(r, uint32(1000000000+i*123456789))
		v.domSID = append(v.domSID, r...)
	}
	// Die Domänen-SID hat vier Unterautoritäten; sidMit hängt die RID an.
	v.domSID[1] = 4
	v.kopf = v.neu(nil, "", "", "top", "domain", "domainDNS")
	v.kopf.basis = "DC=beispiel,DC=example"
	v.kopf.set("dc", "beispiel")

	users := v.neu(v.kopf, "CN", "Users", "top", "container")
	users.set("cn", "Users")
	users.set("isCriticalSystemObject", "TRUE")
	dcs := v.ou(v.kopf, "Domain Controllers")
	dcs.set("isCriticalSystemObject", "TRUE")
	da := v.gruppe(users, "Domain Admins", 512, "Designierte Administratoren der Domäne")
	da.set("isCriticalSystemObject", "TRUE")
	da.set("adminCount", "1")
	du := v.gruppe(users, "Domain Users", 513, "Alle Domänenbenutzer")
	du.set("isCriticalSystemObject", "TRUE")
	adminGrp := v.neu(users, "CN", "Administrators", "top", "group")
	adminGrp.set("cn", "Administrators")
	adminGrp.set("isCriticalSystemObject", "TRUE")
	adminGrp.sid = builtinSID(544)
	adm := v.person(users, Person{Vorname: "", Nachname: "Administrator", Login: "Administrator", LaeuftNieAb: true}, suffix)
	adm.rdnWert = "Administrator"
	adm.set("cn", "Administrator")
	adm.set("displayName")
	adm.sid = v.sidMit(500)
	adm.set("adminCount", "1")
	da.member = append(da.member, adm)
	adminGrp.member = append(adminGrp.member, da)

	firma := v.ou(v.kopf, "Beispiel GmbH")
	mit := v.ou(firma, "Mitarbeitende")
	grp := v.ou(firma, "Gruppen")
	dienstOU := v.ou(firma, "Dienstkonten")

	abt := map[string]*eintrag{}
	for _, n := range []string{"Vertrieb", "Technik", "Verwaltung", "Werkstatt", "Ausgeschieden"} {
		abt[n] = v.ou(mit, n)
	}
	g := map[string]*eintrag{}
	for _, x := range []struct{ name, besch string }{
		{"Alle Mitarbeitenden", "Verteiler und Intranet"},
		{"Laufwerk Vertrieb", "Netzlaufwerk V:"},
		{"Laufwerk Technik", "Netzlaufwerk T:"},
		{"Laufwerk Verwaltung", "Netzlaufwerk W:"},
		{"Laufwerk Werkstatt", "Netzlaufwerk P:"},
		{"Drucker Erdgeschoss", ""},
		{"Drucker 1. OG", ""},
		{"VPN", "Zugang von unterwegs"},
		{"CRM Benutzer", "Kundenverwaltung"},
		{"Buchhaltung Lesen", "Finanzbuchhaltung, nur lesen"},
		{"Postfach info", "Zugriff auf info@beispiel.example"},
		{"Postfach buchhaltung", "Zugriff auf buchhaltung@beispiel.example"},
	} {
		g[x.name] = v.gruppe(grp, x.name, 0, x.besch)
	}
	g["Alle Mitarbeitenden"].member = nil
	// Ein Verteiler mit Mail-Adresse (Etappe Helpdesk, A10).
	g["Verteiler Vertrieb"] = v.gruppe(grp, "Verteiler Vertrieb", 0, "Rundmail an den Vertrieb")
	g["Verteiler Vertrieb"].set("groupType", "2")
	g["Verteiler Vertrieb"].set("mail", "vertrieb@beispiel.example")

	dienst := v.person(dienstOU, Person{Vorname: "", Nachname: "svc-openexclusa", Login: "svc-openexclusa", LaeuftNieAb: true,
		Kennwort: dienstKennwort, Titel: "Dienstkonto OpenExclusa"}, suffix)
	dienst.set("description", "Dienstkonto für OpenExclusa, delegierte Rechte auf Mitarbeitende und Gruppen")
	v.dienst = dienst
	v.delegiert = []*eintrag{mit, grp}

	leute := []struct {
		ou string
		p  Person
		gr []string
	}{
		{"Vertrieb", Person{Vorname: "Eva", Nachname: "Fuchs", Login: "eva.fuchs", Titel: "Leitung Vertrieb", Abteilung: "Vertrieb", Telefon: "+49 30 1234-210", Buero: "EG 0.12", LetzteAnmeldungTage: 1}, []string{"Laufwerk Vertrieb", "CRM Benutzer", "VPN", "Postfach info", "Drucker Erdgeschoss", "Verteiler Vertrieb"}},
		{"Vertrieb", Person{Vorname: "Jonas", Nachname: "Wolf", Login: "jonas.wolf", Titel: "Außendienst", Abteilung: "Vertrieb", Telefon: "+49 30 1234-214", LetzteAnmeldungTage: 2}, []string{"Laufwerk Vertrieb", "CRM Benutzer", "VPN", "Drucker Erdgeschoss", "Verteiler Vertrieb"}},
		{"Vertrieb", Person{Vorname: "Mira", Nachname: "Specht", Login: "mira.specht", Titel: "Innendienst", Abteilung: "Vertrieb", Telefon: "+49 30 1234-215", Gesperrt: true, LetzteAnmeldungTage: 1}, []string{"Laufwerk Vertrieb", "CRM Benutzer", "Postfach info", "Drucker Erdgeschoss"}},
		{"Vertrieb", Person{Vorname: "Paul", Nachname: "Reh", Login: "paul.reh", Titel: "Werkstudent", Abteilung: "Vertrieb", AblaufTage: 12, LetzteAnmeldungTage: 4}, []string{"Laufwerk Vertrieb", "CRM Benutzer"}},
		{"Vertrieb", Person{Vorname: "Selin", Nachname: "Kaya", Login: "selin.kaya", Titel: "Innendienst", Abteilung: "Vertrieb", MussAendern: true, AngelegtVorTagen: 9}, []string{"Laufwerk Vertrieb", "CRM Benutzer"}},
		{"Technik", Person{Vorname: "Ina", Nachname: "Kranich", Login: "ina.kranich", Titel: "Leitung Technik", Abteilung: "Technik", Telefon: "+49 30 1234-310", Buero: "1.04", LetzteAnmeldungTage: 1}, []string{"Laufwerk Technik", "VPN", "Drucker 1. OG"}},
		{"Technik", Person{Vorname: "Tom", Nachname: "Dachs", Login: "tom.dachs", Titel: "Systembetreuung", Abteilung: "Technik", Telefon: "+49 30 1234-312", LetzteAnmeldungTage: 1, KennwortAlterTage: 85}, []string{"Laufwerk Technik", "VPN", "Drucker 1. OG"}},
		{"Technik", Person{Vorname: "Lea", Nachname: "Amsel", Login: "lea.amsel", Titel: "Entwicklung", Abteilung: "Technik", LetzteAnmeldungTage: 3}, []string{"Laufwerk Technik", "Drucker 1. OG"}},
		{"Technik", Person{Vorname: "Ole", Nachname: "Brandt", Login: "ole.brandt", Titel: "Entwicklung", Abteilung: "Technik", LetzteAnmeldungTage: 6}, []string{"Laufwerk Technik", "VPN"}},
		{"Technik", Person{Vorname: "Kim", Nachname: "Adler", Login: "adm-kim", Titel: "Domänen-Admin (Zweitkonto)", Abteilung: "Technik", LaeuftNieAb: true, LetzteAnmeldungTage: 9}, nil},
		{"Verwaltung", Person{Vorname: "Hanna", Nachname: "Lerche", Login: "hanna.lerche", Titel: "Geschäftsführung", Abteilung: "Verwaltung", Telefon: "+49 30 1234-100", Buero: "2.01", LetzteAnmeldungTage: 1}, []string{"Laufwerk Verwaltung", "Buchhaltung Lesen", "VPN", "Drucker 1. OG"}},
		{"Verwaltung", Person{Vorname: "Murat", Nachname: "Demir", Login: "murat.demir", Titel: "Buchhaltung", Abteilung: "Verwaltung", Telefon: "+49 30 1234-120", LetzteAnmeldungTage: 2}, []string{"Laufwerk Verwaltung", "Buchhaltung Lesen", "Postfach buchhaltung", "Drucker 1. OG"}},
		{"Verwaltung", Person{Vorname: "Greta", Nachname: "Falk", Login: "greta.falk", Titel: "Personal", Abteilung: "Verwaltung", Telefon: "+49 30 1234-130", LetzteAnmeldungTage: 1}, []string{"Laufwerk Verwaltung", "Drucker 1. OG"}},
		{"Verwaltung", Person{Vorname: "Ben", Nachname: "Huber", Login: "ben.huber", Titel: "Empfang", Abteilung: "Verwaltung", LetzteAnmeldungTage: 1}, []string{"Laufwerk Verwaltung", "Postfach info", "Drucker Erdgeschoss"}},
		{"Werkstatt", Person{Vorname: "Anton", Nachname: "Berger", Login: "anton.berger", Titel: "Meister", Abteilung: "Werkstatt", Telefon: "+49 30 1234-400", LetzteAnmeldungTage: 2}, []string{"Laufwerk Werkstatt", "Drucker Erdgeschoss"}},
		{"Werkstatt", Person{Vorname: "Nele", Nachname: "Graf", Login: "nele.graf", Titel: "Fertigung", Abteilung: "Werkstatt", LetzteAnmeldungTage: 5}, []string{"Laufwerk Werkstatt"}},
		{"Werkstatt", Person{Vorname: "Yusuf", Nachname: "Aksoy", Login: "yusuf.aksoy", Titel: "Auszubildender", Abteilung: "Werkstatt", AblaufTage: 200, LetzteAnmeldungTage: 3}, []string{"Laufwerk Werkstatt"}},
		{"Werkstatt", Person{Vorname: "Werkstatt", Nachname: "Terminal", Login: "werkstatt-pc", Titel: "Sammelkonto Terminal", Abteilung: "Werkstatt", LaeuftNieAb: true, LetzteAnmeldungTage: 1}, nil},
		{"Ausgeschieden", Person{Vorname: "Lukas", Nachname: "Hahn", Login: "lukas.hahn", Titel: "Außendienst", Abteilung: "Vertrieb", Deaktiviert: true, LetzteAnmeldungTage: 64}, nil},
		{"Ausgeschieden", Person{Vorname: "Clara", Nachname: "Moos", Login: "clara.moos", Titel: "Entwicklung", Abteilung: "Technik", Deaktiviert: true, LetzteAnmeldungTage: 140}, nil},
	}
	for _, l := range leute {
		p := l.p
		if p.Kennwort == "" {
			p.Kennwort = "Beispiel-Kennwort-2026"
		}
		e := v.person(abt[l.ou], p, suffix)
		if l.ou != "Ausgeschieden" && !strings.HasPrefix(p.Login, "adm-") && p.Login != "werkstatt-pc" {
			g["Alle Mitarbeitenden"].member = append(g["Alle Mitarbeitenden"].member, e)
		}
		for _, n := range l.gr {
			g[n].member = append(g[n].member, e)
		}
		if p.Login == "adm-kim" {
			da.member = append(da.member, e)
			e.set("adminCount", "1")
		}
	}
	// Vorgesetzte
	chef := map[string]string{"jonas.wolf": "eva.fuchs", "mira.specht": "eva.fuchs", "paul.reh": "eva.fuchs", "selin.kaya": "eva.fuchs",
		"tom.dachs": "ina.kranich", "lea.amsel": "ina.kranich", "ole.brandt": "ina.kranich", "murat.demir": "hanna.lerche",
		"greta.falk": "hanna.lerche", "ben.huber": "hanna.lerche", "eva.fuchs": "hanna.lerche", "ina.kranich": "hanna.lerche",
		"anton.berger": "hanna.lerche", "nele.graf": "anton.berger", "yusuf.aksoy": "anton.berger"}
	login := map[string]*eintrag{}
	for _, e := range v.alle {
		if l := e.get("sAMAccountName"); l != "" {
			login[l] = e
		}
	}
	for k, c := range chef {
		login[k].manager = login[c]
	}
	// Für den Schutz von OpenExclusa: eine Gruppe, die in OpenExclusa eine
	// Rolle vergibt (die Zuordnung trägt die Demo ein), mit einem Mitglied,
	// das sich dort nie angemeldet hat; ein Dienstkonto mit SPN mitten unter
	// den Mitarbeitenden; ein Konto in „Protected Users“; ein Konto für den
	// Abgleich mit einem anderen Verzeichnis, das die Kennwörter der Domäne
	// abrufen darf.
	rolle := v.gruppe(grp, "OpenExclusa-Admins", 0, "Admins von OpenExclusa")
	rolle.member = append(rolle.member, login["tom.dachs"])
	zeit := v.person(abt["Technik"], Person{Nachname: "svc-zeiterfassung", Login: "svc-zeiterfassung", LaeuftNieAb: true,
		Kennwort: "Beispiel-Kennwort-2026", Titel: "Dienstkonto Zeiterfassung", Abteilung: "Technik", LetzteAnmeldungTage: 1}, suffix)
	zeit.set("servicePrincipalName", "HTTP/zeit.beispiel.example")
	zeit.set("description", "Dienst der Zeiterfassung (läuft auf dem Anwendungsserver)")
	pu := v.gruppe(users, "Protected Users", 525, "Konten mit zusätzlichem Schutz bei der Anmeldung")
	pu.set("isCriticalSystemObject", "TRUE")
	pu.member = append(pu.member, login["hanna.lerche"])
	abgleich := v.person(dienstOU, Person{Nachname: "svc-abgleich", Login: "svc-abgleich", LaeuftNieAb: true,
		Kennwort: "Beispiel-Kennwort-2026", Titel: "Abgleich mit dem Cloud-Verzeichnis"}, suffix)
	abgleich.set("oe-replikation", "1")
	return v, Beispiel{Basis: v.kopf.dn(), Dienstkonto: dienst.dn(), Kennwort: dienstKennwort, Suffix: suffix, NetBIOS: "BEISPIEL"}
}

// Kennwort setzt ein Kennwort ohne Prüfung (für den Bau der Demo).
func (v *Verzeichnis) Kennwort(login, kennwort string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, e := range v.alle {
		if strings.EqualFold(e.get("sAMAccountName"), login) {
			e.kennwort = hashKennwort(kennwort)
			return nil
		}
	}
	return fmt.Errorf("unbekannt: %s", login)
}
