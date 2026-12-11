// SPDX-License-Identifier: AGPL-3.0-only

package ad

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"sort"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// Schutz: Eine Stelle entscheidet, ob OpenExclusa ein Konto ändern und eine
// Gruppe vergeben oder entfernen darf. Jede Funktion dieses Pakets, die im
// Verzeichnis schreibt, ruft unmittelbar davor Permit auf; Permit liest Konto
// und Gruppe frisch. Der Server fragt dieselbe Funktion, wenn er vorab
// Auskunft braucht (Auswahl, Katalog, Anzeige). Ob ein Objekt in einer
// freigegebenen OU liegt, bleibt Sache des Aufrufers.

// Fehler des Schutzes, die der Server in Meldungen übersetzt.
var (
	ErrRoleGroup = errors.New("Gruppen, die Rechte in OpenExclusa vergeben, ändert OpenExclusa nicht")
	ErrPrivGroup = errors.New("Privilegierte Gruppen ändert OpenExclusa nicht")
	// Schutzliste der Installation (Verwaltung › Active Directory › Schutz).
	ErrShieldGroup = errors.New("Die Gruppe steht auf der Schutzliste: OpenExclusa vergibt und entfernt sie nicht")
	// Gruppen, deren Mitgliedschaft das Konto schützt (Protected Users).
	ErrKeepMember = errors.New("Aus dieser Gruppe entfernt OpenExclusa niemanden: Die Mitgliedschaft schützt das Konto")
	ErrShieldOU   = errors.New("Die Organisationseinheit steht auf der Schutzliste: OpenExclusa legt dort nichts an und verschiebt nichts dorthin")
)

// Policy ist, was die Installation über den Schutz weiß und das Verzeichnis
// nicht: Der Server füllt sie aus der Datenbank, bevor er eine Verbindung
// benutzt.
type Policy struct {
	// RoleGroups: DNs der Gruppen, die in OpenExclusa eine Rolle vergeben
	// (Verwaltung › Verzeichnisse, Zuordnung Gruppe → Rolle). Sie und alles,
	// was verschachtelt in ihnen liegt, werden nie vergeben und nie entfernt;
	// ihre Mitglieder sind geschützt, auch ohne je angemeldet gewesen zu sein.
	RoleGroups []string
	// Rights: Konten von Personen mit Rechten in OpenExclusa, als
	// „guid:<hex>“ (objectGUID) oder „mail:<adresse>“ (klein geschrieben).
	Rights map[string]bool
	// Shield: Schutzliste der Anbindung samt der geerbten Einträge. Ein Konto
	// ist geschützt, wenn es selbst eingetragen ist, in einer eingetragenen
	// OU liegt oder – auch verschachtelt – Mitglied einer eingetragenen
	// Gruppe ist. Eingetragene Gruppen, Gruppen in ihnen und Gruppen in
	// eingetragenen OUs werden nicht vergeben und nicht entfernt.
	Shield []ShieldEntry
	// MailDomains: Domänen, aus denen OpenExclusa Mail-Adressen an Konten
	// schreibt (siehe adressen.go). Leer: keine.
	MailDomains []string
}

// ShieldEntry ist ein Eintrag der Schutzliste. Er hängt an der objectGUID:
// Umbenennen und Verschieben ändern nichts am Schutz.
type ShieldEntry struct {
	Kind string // gruppe, konto oder ou
	GUID []byte
	Name string
}

// Arten der Einträge.
const (
	ShieldGroup   = "gruppe"
	ShieldAccount = "konto"
	ShieldOU      = "ou"
)

// shieldState: die Schutzliste, für diese Verbindung aufgelöst (OUs mit
// ihrem heutigen DN).
type shieldState struct {
	accounts map[string]string // objectGUID (hex) → Name des Eintrags
	groups   map[string]string
	ous      []shieldOU
}

type shieldOU struct{ dn, name string }

// shield löst die Schutzliste einmal je Verbindung auf. Eine eingetragene OU,
// die es nicht mehr gibt, schützt nichts mehr; jeder andere Fehler bleibt
// einer.
func (d *Directory) shield() (*shieldState, error) {
	if d.shieldCache != nil {
		return d.shieldCache, nil
	}
	st := &shieldState{accounts: map[string]string{}, groups: map[string]string{}}
	for _, x := range d.Policy.Shield {
		switch x.Kind {
		case ShieldAccount:
			st.accounts[hex.EncodeToString(x.GUID)] = x.Name
		case ShieldGroup:
			st.groups[hex.EncodeToString(x.GUID)] = x.Name
		case ShieldOU:
			e, err := d.ByGUID(x.GUID, []string{"objectGUID"})
			if errors.Is(err, ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			st.ous = append(st.ous, shieldOU{dn: e.DN, name: x.Name})
		}
	}
	d.shieldCache = st
	return st, nil
}

// inShieldOU: Name des Eintrags, wenn dn in einer eingetragenen OU liegt
// (Vergleich je Bestandteil des DN, nicht als Text).
func (st *shieldState) inShieldOU(dn string) (string, bool) {
	for _, o := range st.ous {
		if IsUnder(dn, o.dn) {
			return o.name, true
		}
	}
	return "", false
}

// ShieldedOU: Liegt dn in einer OU der Schutzliste? Dann legt OpenExclusa
// dort nichts an und verschiebt nichts dorthin.
func (d *Directory) ShieldedOU(dn string) (bool, error) {
	st, err := d.shield()
	if err != nil {
		return false, err
	}
	_, in := st.inShieldOU(dn)
	return in, nil
}

// ridProtectedUsers: „Protected Users“ (S-1-5-21-<Domäne>-525).
const ridProtectedUsers = 525

// Action ist, was geschehen soll.
type Action int

// Die Arten von Änderungen.
const (
	Modify Action = iota + 1 // Konto ändern: Angaben, Kennwort, Zustand, Ablauf, Verschieben
	Grant                    // Konto in eine Gruppe aufnehmen
	Revoke                   // Konto aus einer Gruppe nehmen
)

// sameDN vergleicht zwei DNs wie das Verzeichnis (ohne Groß- und
// Kleinschreibung, mit normalisierten Leerzeichen).
func sameDN(a, b string) bool {
	x, err1 := ldap.ParseDN(a)
	y, err2 := ldap.ParseDN(b)
	if err1 != nil || err2 != nil {
		return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
	}
	return x.EqualFold(y)
}

// IsRoleGroupDN: Gibt die Gruppe in OpenExclusa eine Rolle?
func (d *Directory) IsRoleGroupDN(dn string) bool { return d.isRoleGroupDN(dn) }

func (d *Directory) isRoleGroupDN(dn string) bool {
	for _, r := range d.Policy.RoleGroups {
		if sameDN(dn, r) {
			return true
		}
	}
	return false
}

var chainAttrs = []string{"objectGUID", "objectSid", "sAMAccountName"}

// escapeBinary schreibt Bytes so, wie ein LDAP-Filter sie verlangt (\xx).
func escapeBinary(b []byte) string {
	var sb strings.Builder
	for _, x := range b {
		sb.WriteString("\\")
		sb.WriteString(hex.EncodeToString([]byte{x}))
	}
	return sb.String()
}

// memberships liefert alle Gruppen, in denen das Konto Mitglied ist: direkt,
// verschachtelt und über seine primäre Gruppe (die im Attribut member nicht
// vorkommt).
func (d *Directory) memberships(e *ldap.Entry) ([]*ldap.Entry, error) {
	out, err := d.chain(e.DN)
	if err != nil {
		return nil, err
	}
	sid := e.GetRawAttributeValue("objectSid")
	rid, perr := strconv.ParseUint(e.GetAttributeValue("primaryGroupID"), 10, 32)
	if perr != nil || len(sid) < 12 {
		return out, nil
	}
	psid := append([]byte{}, sid...)
	binary.LittleEndian.PutUint32(psid[len(psid)-4:], uint32(rid))
	res, err := d.Conn.Search(ldap.NewSearchRequest(d.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 20, false,
		"(&(objectClass=group)(objectSid="+escapeBinary(psid)+"))", chainAttrs, nil))
	if err != nil {
		return nil, err
	}
	for _, p := range res.Entries {
		out = append(out, p)
		more, err := d.chain(p.DN)
		if err != nil {
			return nil, err
		}
		out = append(out, more...)
	}
	return out, nil
}

// chain liefert alle Gruppen, die das Objekt – auch verschachtelt – enthalten
// (LDAP_MATCHING_RULE_IN_CHAIN). Ein Fehler bleibt ein Fehler: Wer nicht
// weiß, worin ein Objekt Mitglied ist, darf es nicht für ungeschützt halten.
func (d *Directory) chain(dn string) ([]*ldap.Entry, error) {
	res, err := d.Conn.SearchWithPaging(ldap.NewSearchRequest(d.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 20, false,
		"(&(objectClass=group)(member:1.2.840.113556.1.4.1941:="+ldap.EscapeFilter(dn)+"))", chainAttrs, nil), 500)
	if err != nil {
		return nil, err
	}
	return res.Entries, nil
}

// privilegedSID: Name der privilegierten Gruppe zu einer SID, sonst leer.
func privilegedSID(sid []byte) string {
	rid, ok := sidRID(sid)
	if !ok {
		return ""
	}
	if name, bad := privilegedRIDs[rid]; bad && (rid < 544 || sidIsBuiltin(sid)) {
		return name
	}
	return ""
}

// protect ergänzt den Schutz eines frisch gelesenen Kontos um alles, was eine
// Abfrage braucht: Mitgliedschaften (auch verschachtelt, auch über die
// primäre Gruppe) in privilegierten Gruppen, in Gruppen mit Rechten in
// OpenExclusa und in Gruppen der Schutzliste. Der billige Teil steht in
// toAccount und quick.
func (d *Directory) protect(a *Account, e *ldap.Entry, guid []byte) error {
	if a.Protected {
		return nil
	}
	te, err := d.ByGUID(guid, []string{"tokenGroups"})
	if err != nil {
		return err
	}
	token := te.GetRawAttributeValues("tokenGroups")
	for _, sid := range token {
		if name := privilegedSID(sid); name != "" {
			a.Protected, a.ProtectReason = true, name
			return nil
		}
	}
	st, err := d.shield()
	if err != nil {
		return err
	}
	groups, err := d.memberships(e)
	if err != nil {
		return err
	}
	// Replikationsrecht an der Domäne: selbst oder über eine Gruppe.
	sids := append([][]byte{e.GetRawAttributeValue("objectSid")}, token...)
	for _, g := range groups {
		sids = append(sids, g.GetRawAttributeValue("objectSid"))
	}
	if d.replicationHolder(sids...) {
		a.Protected, a.ProtectReason = true, "Replikationsrecht an der Domäne"
		return nil
	}
	for _, g := range groups {
		// Über die primäre Gruppe oder ein Verzeichnis ohne tokenGroups.
		if name := privilegedSID(g.GetRawAttributeValue("objectSid")); name != "" {
			a.Protected, a.ProtectReason = true, name
			return nil
		}
		if name := privilegedName(g); name != "" {
			a.Protected, a.ProtectReason = true, name
			return nil
		}
		if d.isRoleGroupDN(g.DN) {
			a.Protected, a.ProtectReason = true, "Mitglied einer Gruppe mit Rechten in OpenExclusa"
			return nil
		}
		if name, ok := st.groups[hex.EncodeToString(g.GetRawAttributeValue("objectGUID"))]; ok {
			a.Protected, a.ProtectReason = true, "Schutzliste: "+name
			return nil
		}
	}
	return nil
}

// quick: Schutz, der sich aus dem gelesenen Eintrag ergibt, ohne das
// Verzeichnis je Konto noch einmal zu fragen (für Listen; Account prüft
// vollständig): Dienstkonto, Person mit Rechten in OpenExclusa, Eintrag der
// Schutzliste als Konto oder über die OU.
func (d *Directory) quick(a *Account) error {
	if a.Protected {
		return nil
	}
	if strings.EqualFold(a.DN, d.BindDN) {
		a.Protected, a.ProtectReason = true, "Dienstkonto von OpenExclusa"
		return nil
	}
	raw, err := ParseGUID(a.GUID)
	if err == nil && d.Policy.Rights["guid:"+hex.EncodeToString(raw)] ||
		a.UPN != "" && d.Policy.Rights["mail:"+strings.ToLower(a.UPN)] || a.Mail != "" && d.Policy.Rights["mail:"+strings.ToLower(a.Mail)] {
		a.Protected, a.ProtectReason = true, "Person mit Rechten in OpenExclusa"
		return nil
	}
	st, err := d.shield()
	if err != nil {
		return err
	}
	if name, ok := st.accounts[hex.EncodeToString(raw)]; ok && raw != nil {
		a.Protected, a.ProtectReason = true, "Schutzliste: "+name
	} else if name, ok := st.inShieldOU(a.DN); ok {
		a.Protected, a.ProtectReason = true, "Schutzliste: "+name
	}
	return nil
}

var groupAttrs = []string{"objectGUID", "cn", "objectSid", "adminCount", "tokenGroups", "sAMAccountName"}

// groupVerdict: Darf die Gruppe vergeben (grant) oder entfernt werden?
func (d *Directory) groupVerdict(e *ldap.Entry, grant bool) error {
	sid := e.GetRawAttributeValue("objectSid")
	if rid, ok := sidRID(sid); ok {
		if _, bad := privilegedRIDs[rid]; bad {
			return ErrPrivGroup
		}
	}
	// Nicht jedes Verzeichnis rechnet tokenGroups für Gruppen aus (Samba
	// nicht): deshalb zusätzlich die Gruppen, die diese Gruppe – auch
	// verschachtelt – enthalten.
	parents, err := d.chain(e.DN)
	if err != nil {
		return err
	}
	st, err := d.shield()
	if err != nil {
		return err
	}
	if d.isRoleGroupDN(e.DN) {
		return ErrRoleGroup
	}
	if _, ok := st.groups[hex.EncodeToString(e.GetRawAttributeValue("objectGUID"))]; ok {
		return ErrShieldGroup
	}
	if _, ok := st.inShieldOU(e.DN); ok {
		return ErrShieldGroup
	}
	for _, p := range parents {
		if d.isRoleGroupDN(p.DN) {
			return ErrRoleGroup
		}
		if _, ok := st.groups[hex.EncodeToString(p.GetRawAttributeValue("objectGUID"))]; ok {
			return ErrShieldGroup
		}
	}
	if !grant {
		// Entfernen ist nicht von selbst harmlos: Wer ein Konto aus
		// „Protected Users“ nimmt, nimmt ihm einen Schutz. (Die
		// Mitgliedschaft allein macht das Konto für OpenExclusa aber nicht
		// zu einem geschützten Konto.)
		if rid, ok := sidRID(sid); ok && rid == ridProtectedUsers && !sidIsBuiltin(sid) {
			return ErrKeepMember
		}
		// Entfernen aus einer Gruppe, die nur verschachtelt privilegiert ist,
		// bleibt möglich: So lässt sich ein Fehlgriff zurücknehmen.
		return nil
	}
	if privilegedName(e) != "" {
		return ErrPrivGroup
	}
	sids := append([][]byte{sid}, e.GetRawAttributeValues("tokenGroups")...)
	for _, p := range parents {
		if privilegedName(p) != "" {
			return ErrPrivGroup
		}
		sids = append(sids, p.GetRawAttributeValue("objectSid"))
	}
	for _, s := range sids {
		if privilegedSID(s) != "" {
			return ErrPrivGroup
		}
	}
	if d.replicationHolder(sids...) {
		return ErrPrivGroup
	}
	if e.GetAttributeValue("adminCount") == "1" {
		return ErrPrivGroup
	}
	return nil
}

// Permit entscheidet über eine Änderung, mit frisch gelesenen Daten:
//   - account gesetzt: Das Konto muss ein Benutzerkonto und darf nicht
//     geschützt sein (ErrProtected, der Grund steht im Konto).
//   - Grant, Revoke: Die Gruppe darf vergeben bzw. entfernt werden
//     (ErrPrivGroup, ErrRoleGroup, ErrShieldGroup, ErrKeepMember). Ohne account prüft Permit nur die Gruppe
//     (Auswahl, Katalog, Vorlagen).
//
// Zurück kommen das Konto und die Gruppe, wie sie jetzt im Verzeichnis stehen.
func (d *Directory) Permit(act Action, account, group []byte) (Account, Group, error) {
	var a Account
	var g Group
	if account != nil {
		var err error
		if a, err = d.Account(account); err != nil {
			return a, g, err
		}
		if a.Protected {
			return a, g, ErrProtected
		}
	}
	switch act {
	case Modify:
		if account == nil {
			return a, g, errors.New("Konto fehlt")
		}
	case Grant, Revoke:
		e, err := d.searchOne(guidDN(group), ldap.ScopeBaseObject, "(objectClass=group)", groupAttrs)
		if err != nil {
			return a, g, err
		}
		g = Group{GUID: GUIDString(e.GetRawAttributeValue("objectGUID")), DN: e.DN, Name: e.GetAttributeValue("cn")}
		if err := d.groupVerdict(e, act == Grant); err != nil {
			g.Privileged = true
			return a, g, err
		}
	default:
		return a, g, errors.New("unbekannte Änderung")
	}
	return a, g, nil
}

// Denied: Der Fehler stammt aus einer Schutzregel (nicht aus dem Verzeichnis
// oder dem Netz).
func Denied(err error) bool {
	return errors.Is(err, ErrProtected) || errors.Is(err, ErrPrivGroup) || errors.Is(err, ErrRoleGroup) ||
		errors.Is(err, ErrShieldGroup) || errors.Is(err, ErrShieldOU) || errors.Is(err, ErrKeepMember)
}

// Object ist ein Objekt des Verzeichnisses, das auf die Schutzliste kann.
type Object struct {
	GUID string `json:"id"`
	DN   string `json:"dn"`
	Name string `json:"name"`
	Kind string `json:"art"` // gruppe, konto oder ou
}

var objectAttrs = []string{"objectGUID", "objectClass", "cn", "ou", "sAMAccountName", "displayName"}

func toObject(e *ldap.Entry) (Object, bool) {
	o := Object{GUID: GUIDString(e.GetRawAttributeValue("objectGUID")), DN: e.DN}
	is := func(c string) bool {
		for _, v := range e.GetAttributeValues("objectClass") {
			if strings.EqualFold(v, c) {
				return true
			}
		}
		return false
	}
	switch {
	case is("group"):
		o.Kind, o.Name = ShieldGroup, e.GetAttributeValue("cn")
	case is("computer"):
		return o, false
	case is("user"):
		o.Kind, o.Name = ShieldAccount, e.GetAttributeValue("displayName")
		if login := e.GetAttributeValue("sAMAccountName"); o.Name == "" {
			o.Name = login
		} else if login != "" {
			o.Name += " (" + login + ")"
		}
	case is("organizationalUnit"):
		o.Kind, o.Name = ShieldOU, e.GetAttributeValue("ou")
	case is("container"):
		o.Kind, o.Name = ShieldOU, e.GetAttributeValue("cn")
	default:
		return o, false
	}
	if o.Name == "" {
		o.Name = e.GetAttributeValue("cn")
	}
	return o, o.GUID != "" && o.Name != ""
}

// Object liest ein Objekt für die Schutzliste über seine objectGUID.
func (d *Directory) Object(guid []byte) (Object, error) {
	e, err := d.ByGUID(guid, objectAttrs)
	if err != nil {
		return Object{}, err
	}
	o, ok := toObject(e)
	if !ok {
		return Object{}, ErrNotFound
	}
	return o, nil
}

// Objects sucht Gruppen, Konten, OUs und Container in der ganzen Anbindung
// (für die Schutzliste; nur für Admins), höchstens limit.
func (d *Directory) Objects(text string, limit int) ([]Object, error) {
	q := ldap.EscapeFilter(strings.TrimSpace(text))
	if q == "" {
		return nil, nil
	}
	res, err := d.Conn.SearchWithPaging(ldap.NewSearchRequest(d.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 4*limit, 30, false,
		"(&(|(objectClass=group)(&(objectCategory=person)(objectClass=user))(objectClass=organizationalUnit)"+
			// Container nur, wenn sie Konten halten können wie CN=Users: nicht
			// die Ablage der Gruppenrichtlinien und nicht, was das Verzeichnis
			// selbst nur in der erweiterten Ansicht zeigt (CN=System …).
			"(&(objectClass=container)(!(objectClass=groupPolicyContainer))(!(showInAdvancedViewOnly=TRUE))))"+
			"(|(cn=*"+q+"*)(ou=*"+q+"*)(sAMAccountName=*"+q+"*)(displayName=*"+q+"*)))", objectAttrs, nil), 200)
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return nil, err
	}
	out := []Object{}
	if res == nil {
		return out, nil
	}
	for _, e := range res.Entries {
		if o, ok := toObject(e); ok {
			out = append(out, o)
		}
	}
	// Was mit dem Suchtext beginnt, zuerst; sonst nach Namen.
	low := strings.ToLower(strings.TrimSpace(text))
	sort.SliceStable(out, func(i, j int) bool {
		a, b := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		if pa, pb := strings.HasPrefix(a, low), strings.HasPrefix(b, low); pa != pb {
			return pa
		}
		return a < b
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}
