// SPDX-License-Identifier: AGPL-3.0-only

package ad

import (
	"encoding/hex"
	"errors"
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
}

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

func (d *Directory) isRoleGroupDN(dn string) bool {
	for _, r := range d.Policy.RoleGroups {
		if sameDN(dn, r) {
			return true
		}
	}
	return false
}

var chainAttrs = []string{"objectGUID", "objectSid", "sAMAccountName"}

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
// Abfrage braucht: Mitgliedschaften (auch verschachtelt) und die Angaben der
// Installation. Der billige Teil steht in toAccount und quick.
func (d *Directory) protect(a *Account, guid []byte) error {
	if a.Protected {
		return nil
	}
	if name, err := d.privilegedMembership(guid); err != nil {
		return err
	} else if name != "" {
		a.Protected, a.ProtectReason = true, name
		return nil
	}
	if len(d.Policy.RoleGroups) == 0 {
		return nil
	}
	groups, err := d.chain(a.DN)
	if err != nil {
		return err
	}
	for _, g := range groups {
		if d.isRoleGroupDN(g.DN) {
			a.Protected, a.ProtectReason = true, "Mitglied einer Gruppe mit Rechten in OpenExclusa"
			return nil
		}
	}
	return nil
}

// quick: Schutz, der sich ohne weitere Abfrage aus dem gelesenen Eintrag
// ergibt (für Listen; Account prüft vollständig).
func (d *Directory) quick(a *Account) {
	if a.Protected {
		return
	}
	if strings.EqualFold(a.DN, d.BindDN) {
		a.Protected, a.ProtectReason = true, "Dienstkonto von OpenExclusa"
		return
	}
	if len(d.Policy.Rights) == 0 {
		return
	}
	raw, err := ParseGUID(a.GUID)
	if err == nil && d.Policy.Rights["guid:"+hex.EncodeToString(raw)] ||
		a.UPN != "" && d.Policy.Rights["mail:"+strings.ToLower(a.UPN)] || a.Mail != "" && d.Policy.Rights["mail:"+strings.ToLower(a.Mail)] {
		a.Protected, a.ProtectReason = true, "Person mit Rechten in OpenExclusa"
	}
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
	if d.isRoleGroupDN(e.DN) {
		return ErrRoleGroup
	}
	for _, p := range parents {
		if d.isRoleGroupDN(p.DN) {
			return ErrRoleGroup
		}
	}
	if !grant {
		// Entfernen aus einer Gruppe, die nur verschachtelt privilegiert ist,
		// bleibt möglich: So lässt sich ein Fehlgriff zurücknehmen.
		return nil
	}
	sids := e.GetRawAttributeValues("tokenGroups")
	for _, p := range parents {
		sids = append(sids, p.GetRawAttributeValue("objectSid"))
	}
	for _, s := range sids {
		if privilegedSID(s) != "" {
			return ErrPrivGroup
		}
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
//     (ErrPrivGroup, ErrRoleGroup). Ohne account prüft Permit nur die Gruppe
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
	return errors.Is(err, ErrProtected) || errors.Is(err, ErrPrivGroup) || errors.Is(err, ErrRoleGroup)
}
