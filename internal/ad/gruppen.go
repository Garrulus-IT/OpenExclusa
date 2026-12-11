// SPDX-License-Identifier: AGPL-3.0-only

package ad

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"
)

// Gruppen im Verzeichnis anlegen. Löschen kann OpenExclusa Gruppen nicht.

// Arten neuer Gruppen (globale Gruppen).
const (
	GroupSecurity     = "sicherheit"
	GroupDistribution = "verteiler"
)

// ErrGroupName: Der Name ist für eine neue Gruppe nicht zulässig.
var ErrGroupName = errors.New("Der Name ist für eine neue Gruppe nicht zulässig: 1 bis 64 Zeichen, Buchstaben, Ziffern, Leerzeichen, Punkt, Bindestrich und Unterstrich, und kein Name, der im Verzeichnis eine besondere Bedeutung hat")

// ErrGroupExists: Eine Gruppe mit diesem Namen gibt es schon.
var ErrGroupExists = errors.New("Eine Gruppe oder ein Konto mit diesem Namen gibt es im Verzeichnis schon")

// reservedGroupNames: Namen eingebauter Gruppen und Konten (klein). Eine neue
// Gruppe darf keinem davon gleichen, auch wenn es das Original in dieser
// Domäne (noch) nicht gibt.
var reservedGroupNames = map[string]bool{
	"administrators": true, "administratoren": true, "domain admins": true, "domänen-admins": true, "enterprise admins": true,
	"organisations-admins": true, "schema admins": true, "schema-admins": true, "account operators": true, "konten-operatoren": true,
	"server operators": true, "server-operatoren": true, "backup operators": true, "sicherungs-operatoren": true,
	"print operators": true, "druck-operatoren": true, "domain controllers": true, "domänencontroller": true,
	"read-only domain controllers": true, "group policy creator owners": true, "richtlinien-ersteller-besitzer": true,
	"key admins": true, "enterprise key admins": true, "protected users": true, "cert publishers": true, "zertifikatherausgeber": true,
	"hyper-v administrators": true, "hyper-v-administratoren": true, "remote desktop users": true, "remotedesktopbenutzer": true,
	"domain users": true, "domänen-benutzer": true, "domain guests": true, "domain computers": true, "administrator": true,
	"krbtgt": true, "guest": true, "gast": true, "everyone": true, "jeder": true, "authenticated users": true,
}

// ValidGroupName prüft den Namen einer neuen Gruppe (zugleich cn und
// sAMAccountName).
func ValidGroupName(name string) bool {
	if name != strings.TrimSpace(name) || name == "" || utf8.RuneCountInString(name) > 64 || strings.HasSuffix(name, ".") {
		return false
	}
	for _, r := range name {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == ' ' || r == '.' || r == '-' || r == '_' ||
			strings.ContainsRune("äöüÄÖÜß", r)
		if !ok {
			return false
		}
	}
	low := strings.ToLower(name)
	return !reservedGroupNames[low] && privilegedNames[low] == ""
}

// CreateGroup legt in der OU eine leere globale Gruppe an. Ob die OU
// freigegeben ist und die Person das darf, prüft der Aufrufer; hier: Name,
// Schutzliste, kein gleichnamiges Objekt in der Anbindung.
func (d *Directory) CreateGroup(ouGUID []byte, name, description, kind string) (Group, error) {
	if !ValidGroupName(name) {
		return Group{}, ErrGroupName
	}
	gtype := "-2147483646" // global, Sicherheitsgruppe
	switch kind {
	case GroupSecurity:
	case GroupDistribution:
		gtype = "2"
	default:
		return Group{}, errors.New("Unbekannte Art der Gruppe")
	}
	description = strings.TrimSpace(description)
	if utf8.RuneCountInString(description) > 200 || strings.ContainsFunc(description, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return Group{}, errors.New("Ungültiger Wert für die Beschreibung")
	}
	ou, err := d.OUByGUID(ouGUID)
	if err != nil {
		return Group{}, err
	}
	if ou.Special != "" {
		return Group{}, ErrOutside
	}
	if in, err := d.ShieldedOU(ou.DN); err != nil {
		return Group{}, err
	} else if in {
		return Group{}, ErrShieldOU
	}
	// Der Anmeldename ist in der Domäne eindeutig; ein gleicher cn irgendwo
	// in der Anbindung wäre für Menschen nicht zu unterscheiden.
	q := ldap.EscapeFilter(name)
	res, err := d.Conn.Search(ldap.NewSearchRequest(d.domainHead(), ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, 20, false,
		"(|(sAMAccountName="+q+")(&(objectClass=group)(cn="+q+")))", []string{"cn"}, nil))
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return Group{}, explain(err)
	}
	if res != nil && len(res.Entries) > 0 {
		return Group{}, ErrGroupExists
	}
	dn := "CN=" + ldap.EscapeDN(name) + "," + ou.DN
	req := ldap.NewAddRequest(dn, nil)
	req.Attribute("objectClass", []string{"top", "group"})
	req.Attribute("sAMAccountName", []string{name})
	req.Attribute("groupType", []string{gtype})
	if description != "" {
		req.Attribute("description", []string{description})
	}
	if err := d.Conn.Add(req); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultEntryAlreadyExists) {
			return Group{}, ErrGroupExists
		}
		return Group{}, explain(err)
	}
	e, err := d.searchOne(dn, ldap.ScopeBaseObject, "(objectClass=group)", []string{"objectGUID", "cn"})
	if err != nil {
		return Group{}, fmt.Errorf("angelegt, aber nicht wiederzufinden: %w", err)
	}
	return Group{GUID: GUIDString(e.GetRawAttributeValue("objectGUID")), DN: e.DN, Name: e.GetAttributeValue("cn")}, nil
}

// GroupByGUID liest eine Gruppe über ihre objectGUID.
func (d *Directory) GroupByGUID(guid []byte) (Group, error) {
	e, err := d.searchOne(guidDN(guid), ldap.ScopeBaseObject, "(objectClass=group)", groupAttrs)
	if err != nil {
		return Group{}, err
	}
	return Group{GUID: GUIDString(e.GetRawAttributeValue("objectGUID")), DN: e.DN, Name: e.GetAttributeValue("cn")}, nil
}
