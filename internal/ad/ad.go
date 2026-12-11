// SPDX-License-Identifier: AGPL-3.0-only

// Package ad liest und ändert Konten im Active Directory über eine bestehende
// LDAPS-Verbindung des Dienstkontos. Es ändert nur einzelne Attribute (nie
// ganze Objekte), liest den Zielzustand vor jeder Änderung frisch und kennt
// geschützte Konten, die es nie anfasst. Ob ein Konto in einer freigegebenen
// OU liegt, entscheidet der Aufrufer mit InScope.
package ad

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/go-ldap/ldap/v3"
)

// Fehler, die der Server in Meldungen übersetzt.
var (
	ErrNotFound  = errors.New("Konto nicht gefunden")
	ErrProtected = errors.New("Geschütztes Konto: Änderungen über OpenExclusa sind gesperrt")
	ErrOutside   = errors.New("Das Konto liegt in keiner freigegebenen Organisationseinheit")
	ErrReadOnly  = errors.New("Die Organisationseinheit ist nur zum Lesen freigegeben")
)

// UAC-Bits (userAccountControl).
const (
	uacDisabled         = 0x2
	uacNormalAccount    = 0x200
	uacDontExpirePasswd = 0x10000
)

// Konten mit diesen RIDs am Ende ihrer SID oder in diesen Gruppen gelten als
// geschützt: Administrator, krbtgt, Domänen-, Schema-, Organisations-Admins,
// Administratoren, Konten-, Server-, Druck-, Sicherungs-Operatoren,
// Richtlinien-Ersteller, Schlüssel-Admins, Domänencontroller,
// Hyper-V-Administratoren (eingebaut, S-1-5-32-578). Weitere Merkmale stehen
// in merkmale.go.
var privilegedRIDs = map[uint32]string{
	500: "Administrator", 502: "krbtgt", 512: "Domänen-Admins", 516: "Domänencontroller", 518: "Schema-Admins",
	519: "Organisations-Admins", 520: "Richtlinien-Ersteller", 521: "Schreibgeschützte Domänencontroller",
	526: "Schlüssel-Admins", 527: "Organisations-Schlüssel-Admins",
	544: "Administratoren", 548: "Konten-Operatoren", 549: "Server-Operatoren", 550: "Druck-Operatoren",
	551: "Sicherungs-Operatoren", 578: "Hyper-V-Administratoren",
}

// Account ist ein Benutzerkonto, wie die Oberfläche es zeigt.
type Account struct {
	GUID          string     `json:"id"`
	DN            string     `json:"dn"`
	OU            string     `json:"ou"`
	Login         string     `json:"anmeldename"`
	UPN           string     `json:"upn,omitempty"`
	Name          string     `json:"name"`
	GivenName     string     `json:"vorname,omitempty"`
	Surname       string     `json:"nachname,omitempty"`
	Mail          string     `json:"mail,omitempty"`
	Title         string     `json:"titel,omitempty"`
	Department    string     `json:"abteilung,omitempty"`
	Phone         string     `json:"telefon,omitempty"`
	Description   string     `json:"beschreibung,omitempty"`
	Office        string     `json:"buero,omitempty"`
	Mobile        string     `json:"mobil,omitempty"`
	EmployeeID    string     `json:"personalnummer,omitempty"`
	PwdExpires    *time.Time `json:"kennwort_laeuft_ab,omitempty"`
	Manager       string     `json:"vorgesetzt,omitempty"`
	Disabled      bool       `json:"deaktiviert"`
	Locked        bool       `json:"gesperrt"`
	LockedAt      *time.Time `json:"gesperrt_seit,omitempty"`
	PwdLastSet    *time.Time `json:"kennwort_gesetzt,omitempty"`
	MustChange    bool       `json:"kennwort_aendern"`
	PwdNeverExp   bool       `json:"kennwort_laeuft_nie_ab"`
	LastLogon     *time.Time `json:"letzte_anmeldung,omitempty"`
	Expires       *time.Time `json:"laeuft_ab,omitempty"`
	Created       *time.Time `json:"angelegt,omitempty"`
	Groups        []string   `json:"gruppen,omitempty"`
	Protected     bool       `json:"geschuetzt"`
	ProtectReason string     `json:"schutzgrund,omitempty"`
}

// OU ist eine Organisationseinheit oder ein Container.
type OU struct {
	GUID string `json:"id"`
	DN   string `json:"dn"`
	Name string `json:"name"`
	Kind string `json:"art"` // ou oder container
	// Special: Standard-Orte, für die beim Freigeben besondere Regeln gelten:
	// „users“ (CN=Users) und „builtin“ (CN=Builtin) nur mit Bestätigung zum
	// Ändern, „dc“ (Domain Controllers) nie.
	Special string `json:"besonders,omitempty"`
}

// Besondere Orte.
const (
	SpecialUsers   = "users"
	SpecialBuiltin = "builtin"
	SpecialDC      = "dc"
)

var ouAttrs = []string{"objectGUID", "ou", "cn", "objectClass", "isCriticalSystemObject"}

// ouFilter: was als Ort für Konten in Frage kommt.
const ouFilter = "(|(objectClass=organizationalUnit)(objectClass=container)(objectClass=builtinDomain))"

var accountAttrs = []string{"objectGUID", "distinguishedName", "sAMAccountName", "userPrincipalName", "displayName", "cn",
	"givenName", "sn", "mail", "title", "department", "telephoneNumber", "description", "manager", "userAccountControl",
	"lockoutTime", "pwdLastSet", "lastLogonTimestamp", "accountExpires", "whenCreated", "memberOf", "adminCount", "objectSid", "objectClass",
	"physicalDeliveryOfficeName", "mobile", "msDS-UserPasswordExpiryTimeComputed", "employeeID", "primaryGroupID",
	"servicePrincipalName", "msDS-AllowedToDelegateTo"}

// GUIDString formatiert die 16 Bytes der objectGUID wie im AD
// (erste drei Gruppen little-endian).
func GUIDString(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	return fmt.Sprintf("%08x-%04x-%04x-%x-%x", binary.LittleEndian.Uint32(b[0:4]), binary.LittleEndian.Uint16(b[4:6]),
		binary.LittleEndian.Uint16(b[6:8]), b[8:10], b[10:16])
}

// ParseGUID ist die Umkehrung von GUIDString.
func ParseGUID(s string) ([]byte, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	parts := strings.Split(s, "-")
	if len(parts) != 5 || len(parts[0]) != 8 || len(parts[1]) != 4 || len(parts[2]) != 4 || len(parts[3]) != 4 || len(parts[4]) != 12 {
		return nil, errors.New("ungültige Kennung")
	}
	raw, err := hex.DecodeString(strings.Join(parts, ""))
	if err != nil || len(raw) != 16 {
		return nil, errors.New("ungültige Kennung")
	}
	b := make([]byte, 16)
	binary.LittleEndian.PutUint32(b[0:4], binary.BigEndian.Uint32(raw[0:4]))
	binary.LittleEndian.PutUint16(b[4:6], binary.BigEndian.Uint16(raw[4:6]))
	binary.LittleEndian.PutUint16(b[6:8], binary.BigEndian.Uint16(raw[6:8]))
	copy(b[8:], raw[8:])
	return b, nil
}

// guidDN ist der DN-Ersatz <GUID=…>, mit dem das AD ein Objekt unabhängig von
// Name und Ort findet.
func guidDN(b []byte) string { return "<GUID=" + hex.EncodeToString(b) + ">" }

// fileTime wandelt Windows-Zeit (100 ns seit 1601) um; 0 und „nie“ ergeben nil.
func fileTime(v string) *time.Time {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 || n == 0x7FFFFFFFFFFFFFFF {
		return nil
	}
	t := time.Unix(0, 0).UTC().Add(time.Duration(n-116444736000000000) * 100)
	return &t
}

func generalizedTime(v string) *time.Time {
	t, err := time.Parse("20060102150405.0Z0700", v)
	if err != nil {
		if t, err = time.Parse("20060102150405Z0700", v); err != nil {
			return nil
		}
	}
	t = t.UTC()
	return &t
}

// parent liefert den DN des übergeordneten Objekts.
func parent(dn string) string {
	p, err := ldap.ParseDN(dn)
	if err != nil || len(p.RDNs) < 2 {
		return ""
	}
	return dnString(&ldap.DN{RDNs: p.RDNs[1:]})
}

func dnString(d *ldap.DN) string {
	parts := make([]string, 0, len(d.RDNs))
	for _, r := range d.RDNs {
		av := make([]string, 0, len(r.Attributes))
		for _, a := range r.Attributes {
			av = append(av, a.Type+"="+ldap.EscapeDN(a.Value))
		}
		parts = append(parts, strings.Join(av, "+"))
	}
	return strings.Join(parts, ",")
}

// IsUnder: dn liegt in base oder darunter (Vergleich wie das AD, ohne Groß- und
// Kleinschreibung, mit normalisierten Leerzeichen).
func IsUnder(dn, base string) bool {
	d, err1 := ldap.ParseDN(dn)
	b, err2 := ldap.ParseDN(base)
	if err1 != nil || err2 != nil || len(b.RDNs) == 0 {
		return false
	}
	return b.AncestorOfFold(d) || d.EqualFold(b)
}

func toAccount(e *ldap.Entry) Account {
	a := Account{
		GUID:        GUIDString(e.GetRawAttributeValue("objectGUID")),
		DN:          e.DN,
		OU:          parent(e.DN),
		Login:       e.GetAttributeValue("sAMAccountName"),
		UPN:         e.GetAttributeValue("userPrincipalName"),
		Name:        e.GetAttributeValue("displayName"),
		GivenName:   e.GetAttributeValue("givenName"),
		Surname:     e.GetAttributeValue("sn"),
		Mail:        e.GetAttributeValue("mail"),
		Title:       e.GetAttributeValue("title"),
		Department:  e.GetAttributeValue("department"),
		Phone:       e.GetAttributeValue("telephoneNumber"),
		Description: e.GetAttributeValue("description"),
		Office:      e.GetAttributeValue("physicalDeliveryOfficeName"),
		Mobile:      e.GetAttributeValue("mobile"),
		EmployeeID:  e.GetAttributeValue("employeeID"),
		PwdExpires:  fileTime(e.GetAttributeValue("msDS-UserPasswordExpiryTimeComputed")),
		Manager:     e.GetAttributeValue("manager"),
		Groups:      e.GetAttributeValues("memberOf"),
		LockedAt:    fileTime(e.GetAttributeValue("lockoutTime")),
		LastLogon:   fileTime(e.GetAttributeValue("lastLogonTimestamp")),
		Expires:     fileTime(e.GetAttributeValue("accountExpires")),
		Created:     generalizedTime(e.GetAttributeValue("whenCreated")),
	}
	if a.Name == "" {
		a.Name = e.GetAttributeValue("cn")
	}
	uac, _ := strconv.ParseInt(e.GetAttributeValue("userAccountControl"), 10, 64)
	a.Disabled = uac&uacDisabled != 0
	a.PwdNeverExp = uac&uacDontExpirePasswd != 0
	if a.PwdNeverExp {
		a.PwdExpires = nil
	}
	a.Locked = a.LockedAt != nil
	if v := e.GetAttributeValue("pwdLastSet"); v == "0" {
		a.MustChange = true
		a.PwdExpires = nil
	} else {
		a.PwdLastSet = fileTime(v)
	}
	if e.GetAttributeValue("adminCount") == "1" {
		a.Protected, a.ProtectReason = true, "adminCount"
	}
	if rid, ok := sidRID(e.GetRawAttributeValue("objectSid")); ok {
		if name, bad := privilegedRIDs[rid]; bad {
			a.Protected, a.ProtectReason = true, name
		}
	}
	// Dienstkonten und Konten mit Delegierung: Wer ihr Kennwort setzt, handelt
	// danach mit den Rechten des Dienstes oder im Namen anderer.
	if !a.Protected {
		switch {
		case len(e.GetAttributeValues("servicePrincipalName")) > 0:
			a.Protected, a.ProtectReason = true, "Dienstkonto (servicePrincipalName gesetzt)"
		case uac&(uacTrustedForDelegation|uacTrustedToAuthForDelegation) != 0, len(e.GetAttributeValues("msDS-AllowedToDelegateTo")) > 0:
			a.Protected, a.ProtectReason = true, "Konto mit Delegierung"
		}
	}
	return a
}

// sidRID liest die letzte Unterautorität einer binären SID.
func sidRID(sid []byte) (uint32, bool) {
	if len(sid) < 12 {
		return 0, false
	}
	n := int(sid[1])
	if len(sid) != 8+4*n || n == 0 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(sid[len(sid)-4:]), true
}

// sidIsBuiltin: S-1-5-32-… (lokale Gruppen der Domäne wie Administratoren).
func sidIsBuiltin(sid []byte) bool {
	return len(sid) == 16 && sid[1] == 2 && binary.BigEndian.Uint16(sid[2:4]) == 0 &&
		binary.BigEndian.Uint32(sid[4:8]) == 5 && binary.LittleEndian.Uint32(sid[8:12]) == 32
}

// Directory bündelt eine angemeldete Verbindung des Dienstkontos.
type Directory struct {
	Conn   *ldap.Conn
	BaseDN string
	BindDN string
	// Policy: Schutzregeln der Installation (siehe schutz.go).
	Policy Policy

	shieldCache *shieldState
	replCache   *replState
}

func (d *Directory) searchOne(base string, scope int, filter string, attrs []string) (*ldap.Entry, error) {
	res, err := d.Conn.Search(ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, 2, 20, false, filter, attrs, nil))
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if len(res.Entries) != 1 {
		return nil, ErrNotFound
	}
	return res.Entries[0], nil
}

// ByGUID liest ein Objekt frisch über seine objectGUID.
func (d *Directory) ByGUID(guid []byte, attrs []string) (*ldap.Entry, error) {
	return d.searchOne(guidDN(guid), ldap.ScopeBaseObject, "(objectClass=*)", attrs)
}

// OUByGUID liefert den aktuellen DN einer OU (für Freigaben).
func (d *Directory) OUByGUID(guid []byte) (OU, error) {
	e, err := d.searchOne(guidDN(guid), ldap.ScopeBaseObject, ouFilter, ouAttrs)
	if err != nil {
		return OU{}, err
	}
	return toOU(e), nil
}

func toOU(e *ldap.Entry) OU {
	o := OU{GUID: GUIDString(e.GetRawAttributeValue("objectGUID")), DN: e.DN, Name: e.GetAttributeValue("ou"), Kind: "ou"}
	if o.Name == "" {
		o.Name, o.Kind = e.GetAttributeValue("cn"), "container"
	}
	critical := strings.EqualFold(e.GetAttributeValue("isCriticalSystemObject"), "TRUE")
	switch {
	case hasClassStrict(e, "builtinDomain"):
		o.Special = SpecialBuiltin
	case critical && hasClassStrict(e, "organizationalUnit"):
		// Die einzige OU, die das Verzeichnis selbst als kritisch führt.
		o.Special = SpecialDC
	case critical && o.Kind == "container" && strings.EqualFold(o.Name, "Users"):
		o.Special = SpecialUsers
	}
	return o
}

// OUs liest die Organisationseinheiten unter base (ohne „Domain Controllers“)
// und die Standard-Orte CN=Users und CN=Builtin, nicht die Systemcontainer;
// für die Auswahl der Freigaben und den Baum, höchstens limit.
func (d *Directory) OUs(base string, limit int) ([]OU, error) {
	if base == "" {
		base = d.BaseDN
	}
	res, err := d.Conn.SearchWithPaging(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, limit, 60, false,
		"(|(&(objectClass=organizationalUnit)(!(isCriticalSystemObject=TRUE)))(&(objectClass=container)(cn=Users)(isCriticalSystemObject=TRUE))(objectClass=builtinDomain))",
		ouAttrs, nil), 500)
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return nil, err
	}
	out := make([]OU, 0, len(res.Entries))
	for _, e := range res.Entries {
		out = append(out, toOU(e))
	}
	return out, nil
}

// Filter für die Kontensuche.
type Filter struct {
	Text        string // Teil von Name, Anmeldename, Adresse
	OnlyLocked  bool
	OnlyDisabl  bool
	Limit       int
	WithDetails bool
}

// Search sucht Benutzerkonten in den angegebenen OUs (DNs).
func (d *Directory) Search(bases []string, f Filter) ([]Account, error) {
	filter := "(&(objectCategory=person)(objectClass=user)"
	if t := strings.TrimSpace(f.Text); t != "" {
		q := ldap.EscapeFilter(t)
		filter += "(|(sAMAccountName=*" + q + "*)(displayName=*" + q + "*)(userPrincipalName=*" + q + "*)(mail=*" + q + "*)(sn=" + q + "*)(givenName=" + q + "*))"
	}
	if f.OnlyLocked {
		filter += "(lockoutTime>=1)"
	}
	if f.OnlyDisabl {
		filter += "(userAccountControl:1.2.840.113556.1.4.803:=2)"
	}
	filter += ")"
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	seen := map[string]bool{}
	var out []Account
	for _, b := range bases {
		res, err := d.Conn.SearchWithPaging(ldap.NewSearchRequest(b, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, limit, 60, false,
			filter, accountAttrs, nil), 200)
		if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
				continue
			}
			return nil, err
		}
		for _, e := range res.Entries {
			a := toAccount(e)
			if err := d.quick(&a); err != nil {
				return nil, err
			}
			if seen[a.GUID] {
				continue
			}
			seen[a.GUID] = true
			if !f.WithDetails {
				a.Groups = nil
			}
			out = append(out, a)
			if len(out) >= limit {
				return out, nil
			}
		}
	}
	return out, nil
}

// Account liest ein Konto frisch und prüft den Schutz vollständig
// (adminCount, eigene SID, Dienstkonto selbst, Person mit Rechten in
// OpenExclusa, Mitgliedschaft – auch verschachtelt – in privilegierten Gruppen
// und in Gruppen, die Rechte in OpenExclusa vergeben).
func (d *Directory) Account(guid []byte) (Account, error) {
	e, err := d.ByGUID(guid, accountAttrs)
	if err != nil {
		return Account{}, err
	}
	if !hasClass(e, "user") || hasClass(e, "computer") {
		return Account{}, ErrNotFound
	}
	a := toAccount(e)
	if err := d.quick(&a); err != nil {
		return Account{}, err
	}
	if err := d.protect(&a, e, guid); err != nil {
		return Account{}, err
	}
	return a, nil
}

func hasClass(e *ldap.Entry, c string) bool {
	for _, v := range e.GetAttributeValues("objectClass") {
		if strings.EqualFold(v, c) {
			return true
		}
	}
	// objectClass wurde nicht gelesen: über objectSid/sAMAccountName genügt es.
	return len(e.GetAttributeValues("objectClass")) == 0
}

// privilegedMembership: Name der ersten privilegierten Gruppe, in der das
// Objekt (auch über verschachtelte Gruppen) Mitglied ist.
func (d *Directory) privilegedMembership(guid []byte) (string, error) {
	e, err := d.ByGUID(guid, []string{"tokenGroups"})
	if err != nil {
		return "", err
	}
	for _, sid := range e.GetRawAttributeValues("tokenGroups") {
		if name := privilegedSID(sid); name != "" {
			return name, nil
		}
	}
	return "", nil
}

// Change ist eine Änderung an einem Konto.
type Change string

// Die Änderungen, die OpenExclusa kennt.
const (
	Unlock   Change = "entsperren"
	Disable  Change = "deaktivieren"
	Enable   Change = "aktivieren"
	Password Change = "kennwort"
)

// Apply führt eine Änderung aus. Der Aufrufer hat Freigabe und Rolle geprüft;
// Apply fragt unmittelbar vor dem Schreiben den Schutz (Permit) und ändert nur
// das eine Attribut (bei UAC nur das Bit 0x2).
func (d *Directory) Apply(guid []byte, c Change, password string, mustChange bool) (Account, error) {
	a, _, err := d.Permit(Modify, guid, nil)
	if err != nil {
		return a, err
	}
	dn := guidDN(guid)
	switch c {
	case Unlock:
		m := ldap.NewModifyRequest(dn, nil)
		m.Replace("lockoutTime", []string{"0"})
		err = d.Conn.Modify(m)
	case Disable, Enable:
		e, err2 := d.ByGUID(guid, []string{"userAccountControl"})
		if err2 != nil {
			return a, err2
		}
		uac, perr := strconv.ParseInt(e.GetAttributeValue("userAccountControl"), 10, 64)
		if perr != nil {
			return a, errors.New("userAccountControl nicht lesbar")
		}
		nu := uac &^ uacDisabled
		if c == Disable {
			nu = uac | uacDisabled
		}
		if nu == uac {
			return a, nil
		}
		m := ldap.NewModifyRequest(dn, nil)
		m.Delete("userAccountControl", []string{strconv.FormatInt(uac, 10)})
		m.Add("userAccountControl", []string{strconv.FormatInt(nu, 10)})
		err = d.Conn.Modify(m)
	case Password:
		m := ldap.NewModifyRequest(dn, nil)
		m.Replace("unicodePwd", []string{EncodePassword(password)})
		if err = d.Conn.Modify(m); err == nil && mustChange {
			m2 := ldap.NewModifyRequest(dn, nil)
			m2.Replace("pwdLastSet", []string{"0"})
			err = d.Conn.Modify(m2)
		}
	default:
		return a, errors.New("unbekannte Änderung")
	}
	if err != nil {
		return a, explain(err)
	}
	return d.Account(guid)
}

// EncodePassword: unicodePwd ist das Passwort in Anführungszeichen als UTF-16LE.
func EncodePassword(p string) string {
	u := utf16.Encode([]rune("\"" + p + "\""))
	b := make([]byte, 2*len(u))
	for i, r := range u {
		binary.LittleEndian.PutUint16(b[2*i:], r)
	}
	return string(b)
}

// explain macht aus LDAP-Fehlern verständliche Meldungen.
func explain(err error) error {
	switch {
	case ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights):
		return errors.New("Dem Dienstkonto fehlt das Recht für diese Änderung (siehe Rechteprüfung)")
	case ldap.IsErrorWithCode(err, ldap.LDAPResultConstraintViolation), ldap.IsErrorWithCode(err, ldap.LDAPResultUnwillingToPerform):
		return errors.New("Das Verzeichnis lehnt den Wert ab (Kennwortrichtlinie: Länge, Komplexität oder Verlauf?)")
	case ldap.IsErrorWithCode(err, ldap.LDAPResultEntryAlreadyExists):
		return errors.New("Ein Objekt mit diesem Namen gibt es dort schon")
	case ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject):
		return ErrNotFound
	}
	return err
}

// NewAccount sind die Angaben für ein neues Konto.
type NewAccount struct {
	OUGUID      []byte
	GivenName   string
	Surname     string
	Login       string // sAMAccountName
	UPNSuffix   string // ohne @
	Mail        string
	Title       string
	Department  string
	Phone       string
	Description string
	Password    string
	MustChange  bool
	Enabled     bool
	Groups      [][]byte // objectGUIDs der Gruppen
}

// Create legt ein Konto in der OU an, setzt das Kennwort und aktiviert es
// auf Wunsch. Schlägt ein Schritt nach dem Anlegen fehl, bleibt das Konto
// deaktiviert stehen und der Fehler nennt das.
func (d *Directory) Create(n NewAccount) (Account, error) {
	ou, err := d.OUByGUID(n.OUGUID)
	if err != nil {
		return Account{}, err
	}
	name := strings.TrimSpace(n.GivenName + " " + n.Surname)
	if name == "" || !validLogin(n.Login) {
		return Account{}, errors.New("Vorname, Nachname und ein gültiger Anmeldename sind nötig")
	}
	if in, err := d.ShieldedOU(ou.DN); err != nil {
		return Account{}, err
	} else if in {
		return Account{}, ErrShieldOU
	}
	if err := d.checkUPNSuffix(n.UPNSuffix, ou.DN); err != nil {
		return Account{}, err
	}
	if err := d.checkMail(n.Mail); err != nil {
		return Account{}, err
	}
	// Gruppen prüfen, bevor etwas entsteht: Eine Gruppe, die nicht vergeben
	// werden darf, soll kein halb angelegtes Konto hinterlassen.
	for _, g := range n.Groups {
		if _, _, err := d.Permit(Grant, nil, g); err != nil {
			return Account{}, err
		}
	}
	dn := "CN=" + ldap.EscapeDN(name) + "," + ou.DN
	req := ldap.NewAddRequest(dn, nil)
	req.Attribute("objectClass", []string{"top", "person", "organizationalPerson", "user"})
	req.Attribute("sAMAccountName", []string{n.Login})
	req.Attribute("displayName", []string{name})
	req.Attribute("userAccountControl", []string{strconv.Itoa(uacNormalAccount | uacDisabled)})
	set := func(attr, v string) {
		if v = strings.TrimSpace(v); v != "" {
			req.Attribute(attr, []string{v})
		}
	}
	set("givenName", n.GivenName)
	set("sn", n.Surname)
	set("mail", n.Mail)
	set("title", n.Title)
	set("department", n.Department)
	set("telephoneNumber", n.Phone)
	set("description", n.Description)
	if n.UPNSuffix != "" {
		req.Attribute("userPrincipalName", []string{n.Login + "@" + n.UPNSuffix})
	}
	if err := d.Conn.Add(req); err != nil {
		return Account{}, explain(err)
	}
	e, err := d.searchOne(dn, ldap.ScopeBaseObject, "(objectClass=user)", []string{"objectGUID"})
	if err != nil {
		return Account{}, fmt.Errorf("angelegt, aber nicht wiederzufinden: %w", err)
	}
	guid := e.GetRawAttributeValue("objectGUID")
	fail := func(step string, err error) (Account, error) {
		a, _ := d.Account(guid)
		return a, fmt.Errorf("Konto angelegt, aber deaktiviert gelassen (%s: %v)", step, explain(err))
	}
	// Ab hier ist das Konto ein Konto wie jedes andere: vor jedem Schreiben
	// fragt Create den Schutz (ein gleichnamiges Objekt, eine Vererbung oder
	// eine Regel der Installation kann es schon jetzt schützen).
	if n.Password != "" {
		if _, _, err := d.Permit(Modify, guid, nil); err != nil {
			return fail("Kennwort", err)
		}
		m := ldap.NewModifyRequest(guidDN(guid), nil)
		m.Replace("unicodePwd", []string{EncodePassword(n.Password)})
		if err := d.Conn.Modify(m); err != nil {
			return fail("Kennwort", err)
		}
		if n.MustChange {
			m := ldap.NewModifyRequest(guidDN(guid), nil)
			m.Replace("pwdLastSet", []string{"0"})
			if err := d.Conn.Modify(m); err != nil {
				return fail("Kennwortwechsel", err)
			}
		}
	}
	for _, g := range n.Groups {
		_, ge, err := d.Permit(Grant, guid, g)
		if err != nil {
			return fail("Gruppe", err)
		}
		m := ldap.NewModifyRequest(guidDN(g), nil)
		m.Add("member", []string{dn})
		if err := d.Conn.Modify(m); err != nil {
			return fail("Gruppe "+ge.DN, err)
		}
	}
	if n.Enabled && n.Password != "" {
		if _, err := d.Apply(guid, Enable, "", false); err != nil {
			return fail("Aktivieren", err)
		}
	}
	return d.Account(guid)
}

func validLogin(s string) bool {
	if len(s) < 1 || len(s) > 20 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// Group ist eine Gruppe zur Auswahl beim Anlegen. Privileged heißt: wird
// nicht vergeben (privilegiert im Verzeichnis oder durch eine Schutzregel).
type Group struct {
	GUID       string `json:"id"`
	DN         string `json:"dn"`
	Name       string `json:"name"`
	Privileged bool   `json:"privilegiert"`
}

// Groups listet Gruppen unter den angegebenen DNs.
func (d *Directory) Groups(bases []string, limit int) ([]Group, error) {
	var out []Group
	for _, b := range bases {
		res, err := d.Conn.SearchWithPaging(ldap.NewSearchRequest(b, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, limit, 60, false,
			"(objectClass=group)", groupAttrs, nil), 200)
		if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
				continue
			}
			return nil, err
		}
		for _, e := range res.Entries {
			g := Group{GUID: GUIDString(e.GetRawAttributeValue("objectGUID")), DN: e.DN, Name: e.GetAttributeValue("cn")}
			if rid, ok := sidRID(e.GetRawAttributeValue("objectSid")); ok {
				_, g.Privileged = privilegedRIDs[rid]
			}
			if e.GetAttributeValue("adminCount") == "1" || d.isRoleGroupDN(e.DN) {
				g.Privileged = true
			}
			// Verschachtelt in einer Gruppe, die nicht vergeben wird: je Gruppe
			// eine Abfrage, deshalb nur bei überschaubaren Listen; beim
			// Vergeben wird immer geprüft. Im Zweifel nicht anbieten.
			if !g.Privileged && len(res.Entries) <= 300 {
				g.Privileged = d.groupVerdict(e, true) != nil
			}
			out = append(out, g)
		}
	}
	return out, nil
}
