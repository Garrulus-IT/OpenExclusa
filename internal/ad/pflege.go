// SPDX-License-Identifier: AGPL-3.0-only

package ad

import (
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// Pflege eines bestehenden Kontos: Angaben, Ablaufdatum, Gruppen. Wie bei
// Apply wird das Konto vorher frisch gelesen und der Schutz geprüft.

// Editable sind die Angaben, die OpenExclusa an einem Konto ändern darf,
// mit dem Namen in der API und dem Attribut im AD.
var Editable = map[string]string{
	"titel":        "title",
	"abteilung":    "department",
	"telefon":      "telephoneNumber",
	"mobil":        "mobile",
	"mail":         "mail",
	"buero":        "physicalDeliveryOfficeName",
	"beschreibung": "description",
}

// checked fragt den Schutz für eine Änderung am Konto.
func (d *Directory) checked(guid []byte) (Account, error) {
	a, _, err := d.Permit(Modify, guid, nil)
	return a, err
}

// Update setzt Angaben (leerer Wert löscht das Attribut). Nur Schlüssel aus
// Editable; Werte ohne Steuerzeichen, höchstens 256 Zeichen.
func (d *Directory) Update(guid []byte, values map[string]string) (Account, map[string][2]string, error) {
	a, err := d.checked(guid)
	if err != nil {
		return a, nil, err
	}
	cur := map[string]string{"titel": a.Title, "abteilung": a.Department, "telefon": a.Phone, "mobil": a.Mobile, "mail": a.Mail,
		"buero": a.Office, "beschreibung": a.Description}
	m := ldap.NewModifyRequest(guidDN(guid), nil)
	changes := map[string][2]string{}
	for k, v := range values {
		attr, ok := Editable[k]
		if !ok {
			return a, nil, errors.New("Unbekanntes Feld: " + k)
		}
		v = strings.TrimSpace(v)
		if len(v) > 256 || strings.ContainsAny(v, "\x00\r\n") {
			return a, nil, errors.New("Ungültiger Wert für " + k)
		}
		if v == cur[k] {
			continue
		}
		if k == "mail" {
			if err := d.checkMail(v); err != nil {
				return a, nil, err
			}
		}
		changes[k] = [2]string{cur[k], v}
		if v == "" {
			m.Replace(attr, []string{})
		} else {
			m.Replace(attr, []string{v})
		}
	}
	if len(changes) == 0 {
		return a, changes, nil
	}
	if err := d.Conn.Modify(m); err != nil {
		return a, nil, explain(err)
	}
	a, err = d.Account(guid)
	return a, changes, err
}

// SetExpiry setzt das Ablaufdatum des Kontos (Ende des Tages in der
// angegebenen Zone); nil heißt „läuft nie ab“.
func (d *Directory) SetExpiry(guid []byte, day *time.Time, loc *time.Location) (Account, error) {
	val := "0"
	if day != nil {
		if loc == nil {
			loc = time.Local
		}
		end := time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, loc).AddDate(0, 0, 1)
		val = strconv.FormatInt(end.UTC().UnixNano()/100+116444736000000000, 10)
	}
	if _, err := d.checked(guid); err != nil {
		return Account{}, err
	}
	m := ldap.NewModifyRequest(guidDN(guid), nil)
	m.Replace("accountExpires", []string{val})
	if err := d.Conn.Modify(m); err != nil {
		return Account{}, explain(err)
	}
	return d.Account(guid)
}

// Membership fügt das Konto einer Gruppe hinzu oder entfernt es. Ob das Konto
// geändert und die Gruppe vergeben oder entfernt werden darf, entscheidet
// Permit unmittelbar davor.
func (d *Directory) Membership(user, group []byte, add bool) (Account, Group, error) {
	act := Revoke
	if add {
		act = Grant
	}
	a, g, err := d.Permit(act, user, group)
	if err != nil {
		return a, g, err
	}
	member := false
	for _, x := range a.Groups {
		if sameDN(x, g.DN) {
			member = true
		}
	}
	if member == add {
		return a, g, nil
	}
	m := ldap.NewModifyRequest(guidDN(group), nil)
	if add {
		m.Add("member", []string{a.DN})
	} else {
		m.Delete("member", []string{a.DN})
	}
	if err := d.Conn.Modify(m); err != nil {
		return a, g, explain(err)
	}
	a, err = d.Account(user)
	return a, g, err
}

// ByGUIDDN liefert die objectGUID zu einem DN.
func (d *Directory) ByGUIDDN(dn string) ([]byte, error) {
	e, err := d.searchOne(dn, ldap.ScopeBaseObject, "(objectClass=*)", []string{"objectGUID"})
	if err != nil {
		return nil, err
	}
	return e.GetRawAttributeValue("objectGUID"), nil
}

// Move verschiebt ein Konto in eine andere OU (ModifyDN mit neuem
// übergeordneten Objekt, der RDN bleibt). Konto und Ziel werden frisch über
// die objectGUID gelesen; geschützte Konten werden nie verschoben. Ob Quelle
// und Ziel freigegeben sind, prüft der Aufrufer vorher an den frischen DNs.
func (d *Directory) Move(user, targetOU []byte) (Account, error) {
	a, err := d.checked(user)
	if err != nil {
		return a, err
	}
	ou, err := d.OUByGUID(targetOU)
	if err != nil {
		return a, err
	}
	if in, err := d.ShieldedOU(ou.DN); err != nil {
		return a, err
	} else if in {
		return a, ErrShieldOU
	}
	// Die UPN-Endung des Kontos muss auch am neuen Ort gelten (eine Endung
	// kann nur für die bisherige OU eingetragen sein).
	if err := d.checkUPNSuffix(upnSuffix(a.UPN), ou.DN); err != nil {
		return a, err
	}
	parent := a.DN
	if i := rdnEnd(a.DN); i > 0 {
		parent = a.DN[i+1:]
	}
	if strings.EqualFold(parent, ou.DN) {
		return a, nil
	}
	rdn := a.DN[:rdnEnd(a.DN)]
	if err := d.Conn.ModifyDN(ldap.NewModifyDNRequest(a.DN, rdn, true, ou.DN)); err != nil {
		return a, explain(err)
	}
	return d.Account(user)
}

// rdnEnd: Position des ersten unmaskierten Kommas (Ende des RDN).
func rdnEnd(dn string) int {
	for i := 0; i < len(dn); i++ {
		switch dn[i] {
		case '\\':
			i++
		case ',':
			return i
		}
	}
	return -1
}

// LoginTaken: Gibt es den Anmeldenamen (sAMAccountName) in der Domäne
// schon? Gesucht wird ab der Basis, auch außerhalb der Freigaben.
func (d *Directory) LoginTaken(login string) (bool, error) {
	res, err := d.Conn.Search(ldap.NewSearchRequest(d.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 15, false,
		"(sAMAccountName="+ldap.EscapeFilter(login)+")", []string{"objectGUID"}, nil))
	if err != nil {
		return false, explain(err)
	}
	return len(res.Entries) > 0, nil
}
