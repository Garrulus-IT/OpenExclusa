// SPDX-License-Identifier: AGPL-3.0-only

package demoad

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// Ergebniscodes wie im LDAP.
const (
	rcOK            = 0
	rcSizeLimit     = 4
	rcNoSuchAttr    = 16
	rcConstraint    = 19
	rcAttrExists    = 20
	rcNoSuchObject  = 32
	rcInvalidCred   = 49
	rcAccess        = 50
	rcUnwilling     = 53
	rcNotAllowedRDN = 67
	rcExists        = 68
	rcOther         = 80
)

type ldapFehler struct {
	code int
	text string
}

func (e *ldapFehler) Error() string { return e.text }

func fehler(code int, text string) error { return &ldapFehler{code, text} }

// Dialer liefert eine Wählfunktion, die statt einer Netzverbindung eine
// TLS-Verbindung zu diesem Verzeichnis im Speicher öffnet.
func (v *Verzeichnis) Dialer(cert tls.Certificate) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		a, b := net.Pipe()
		srv := tls.Server(b, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		go v.Bediene(srv)
		return a, nil
	}
}

// Bediene beantwortet LDAP-Anfragen auf conn, bis sie geschlossen wird.
func (v *Verzeichnis) Bediene(conn net.Conn) {
	defer conn.Close()
	var gebunden *eintrag
	for {
		p, err := ber.ReadPacket(conn)
		if err != nil {
			return
		}
		if len(p.Children) < 2 {
			return
		}
		id, _ := p.Children[0].Value.(int64)
		op := p.Children[1]
		var antworten []*ber.Packet
		switch op.Tag {
		case 0: // Bind
			code, text := v.bind(op, &gebunden)
			antworten = append(antworten, ergebnis(id, 1, code, text))
		case 2: // Unbind
			return
		case 3: // Search
			antworten = v.suche(id, op, gebunden)
		case 6:
			antworten = append(antworten, ergebnisAus(id, 7, v.schreibe(func() error { return v.aendere(op, gebunden) })))
		case 8:
			antworten = append(antworten, ergebnisAus(id, 9, v.schreibe(func() error { return v.lege(op, gebunden) })))
		case 10:
			antworten = append(antworten, ergebnisAus(id, 11, v.schreibe(func() error { return v.loesche(op, gebunden) })))
		case 12:
			antworten = append(antworten, ergebnisAus(id, 13, v.schreibe(func() error { return v.verschiebe(op, gebunden) })))
		case 16: // Abandon
			continue
		case 23: // Extended
			antworten = append(antworten, ergebnis(id, 24, 2, "nicht unterstützt"))
		default:
			antworten = append(antworten, ergebnis(id, int(op.Tag)+1, 2, "nicht unterstützt"))
		}
		for _, a := range antworten {
			if _, err := conn.Write(a.Bytes()); err != nil {
				return
			}
		}
	}
}

func (v *Verzeichnis) schreibe(f func() error) error {
	v.mu.Lock()
	err := f()
	v.mu.Unlock()
	if err == nil && v.Geaendert != nil {
		v.Geaendert()
	}
	return err
}

func nachricht(id int64) *ber.Packet {
	p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAPMessage")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "id"))
	return p
}

func ergebnis(id int64, app int, code int, text string) *ber.Packet {
	p := nachricht(id)
	r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(app), nil, "Antwort")
	r.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(code), "code"))
	r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "dn"))
	r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, text, "text"))
	p.AppendChild(r)
	return p
}

func ergebnisAus(id int64, app int, err error) *ber.Packet {
	if err == nil {
		return ergebnis(id, app, rcOK, "")
	}
	var lf *ldapFehler
	if errors.As(err, &lf) {
		return ergebnis(id, app, lf.code, lf.text)
	}
	return ergebnis(id, app, rcOther, err.Error())
}

func text(p *ber.Packet) string {
	if p == nil {
		return ""
	}
	if s, ok := p.Value.(string); ok {
		return s
	}
	return p.Data.String()
}

func roh(p *ber.Packet) []byte {
	if p == nil {
		return nil
	}
	return p.Data.Bytes()
}

// ---------------------------------------------------------------- Bind

func (v *Verzeichnis) bind(op *ber.Packet, gebunden **eintrag) (int, string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	*gebunden = nil
	if len(op.Children) < 3 {
		return rcOther, "Bind unvollständig"
	}
	name, pw := text(op.Children[1]), string(roh(op.Children[2]))
	if op.Children[2].Tag != 0 {
		return 7, "nur einfache Anmeldung"
	}
	if name == "" && pw == "" {
		return rcOK, ""
	}
	e := v.finde(name)
	if e == nil {
		// Auch name@suffix wie das AD.
		for _, x := range v.alle {
			if strings.EqualFold(x.get("userPrincipalName"), name) {
				e = x
			}
		}
	}
	const ungueltig = "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 52e, v4563"
	if e == nil || !e.hat("user") || e.kennwort == "" {
		return rcInvalidCred, ungueltig
	}
	if t, ok := fromFileTime(e.get("lockoutTime")); ok && v.now().Sub(t) < 30*time.Minute {
		return rcInvalidCred, strings.Replace(ungueltig, "data 52e", "data 775", 1)
	}
	if hashKennwort(pw) != e.kennwort {
		e.fehl++
		if e.fehl >= sperrVersuche {
			e.set("lockoutTime", fileTime(v.now()))
			e.fehl = 0
		}
		return rcInvalidCred, ungueltig
	}
	if e.uac()&uacDisabled != 0 {
		return rcInvalidCred, strings.Replace(ungueltig, "data 52e", "data 533", 1)
	}
	if t, ok := fromFileTime(e.get("accountExpires")); ok && v.now().After(t) {
		return rcInvalidCred, strings.Replace(ungueltig, "data 52e", "data 701", 1)
	}
	if e.get("pwdLastSet") == "0" && e != v.dienst {
		return rcInvalidCred, strings.Replace(ungueltig, "data 52e", "data 773", 1)
	}
	e.fehl = 0
	e.set("lastLogonTimestamp", fileTime(v.now()))
	*gebunden = e
	return rcOK, ""
}

// ---------------------------------------------------------------- Werte

var beschreibbarKonto = []string{"lockoutTime", "userAccountControl", "pwdLastSet", "accountExpires", "description", "title", "department",
	"telephoneNumber", "mobile", "mail", "physicalDeliveryOfficeName", "manager", "displayName", "givenName", "sn", "userPrincipalName",
	"unicodePwd", "name", "cn"}

var beschreibbarGruppe = []string{"member", "description"}

func enthaelt(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

func dnWertig(name string) bool {
	switch strings.ToLower(name) {
	case "member", "memberof", "manager", "distinguishedname", "objectcategory":
		return true
	}
	return false
}

func binaer(name string) bool {
	switch strings.ToLower(name) {
	case "objectguid", "objectsid", "tokengroups", "ntsecuritydescriptor":
		return true
	}
	return false
}

// werte liefert die Werte eines Attributs, auch der berechneten.
func (v *Verzeichnis) werte(e *eintrag, name string, gebunden *eintrag) (string, []string) {
	switch strings.ToLower(name) {
	case "distinguishedname":
		return "distinguishedName", []string{e.dn()}
	case "objectguid":
		return "objectGUID", []string{string(e.guid)}
	case "objectsid":
		if e.sid == nil {
			return "objectSid", nil
		}
		return "objectSid", []string{string(e.sid)}
	case "objectclass":
		return "objectClass", e.klassen
	case "name":
		if e.eltern == nil {
			return "name", []string{e.get("dc")}
		}
		return "name", []string{e.rdnWert}
	case "objectcategory":
		k := "Person"
		switch {
		case e.hat("group"):
			k = "Group"
		case e.hat("organizationalUnit"):
			k = "Organizational-Unit"
		case e.hat("container"):
			k = "Container"
		case e.hat("domain"):
			k = "Domain-DNS"
		}
		return "objectCategory", []string{"CN=" + k + ",CN=Schema,CN=Configuration," + v.kopf.dn()}
	case "member":
		out := make([]string, 0, len(e.member))
		for _, m := range e.member {
			out = append(out, m.dn())
		}
		return "member", out
	case "memberof":
		var out []string
		for _, g := range v.gruppenVon(e) {
			out = append(out, g.dn())
		}
		return "memberOf", out
	case "manager":
		if e.manager == nil {
			return "manager", nil
		}
		return "manager", []string{e.manager.dn()}
	case "tokengroups":
		var out []string
		if v.OhneTokenGroups {
			return "tokenGroups", nil
		}
		for _, g := range v.alleGruppen(e) {
			if g.sid != nil {
				out = append(out, string(g.sid))
			}
		}
		return "tokenGroups", out
	case "msds-userpasswordexpirytimecomputed":
		if !e.hat("user") {
			return "msDS-UserPasswordExpiryTimeComputed", nil
		}
		if e.uac()&uacNoExpire != 0 {
			return "msDS-UserPasswordExpiryTimeComputed", []string{nie}
		}
		t, ok := fromFileTime(e.get("pwdLastSet"))
		if !ok {
			return "msDS-UserPasswordExpiryTimeComputed", []string{"0"}
		}
		return "msDS-UserPasswordExpiryTimeComputed", []string{fileTime(t.Add(maxPwdAlter))}
	case "allowedattributeseffective":
		if !v.darfSchreiben(gebunden, e) {
			return "allowedAttributesEffective", nil
		}
		if e.hat("group") {
			return "allowedAttributesEffective", beschreibbarGruppe
		}
		if e.hat("user") {
			return "allowedAttributesEffective", beschreibbarKonto
		}
		return "allowedAttributesEffective", []string{"description"}
	case "allowedchildclasseseffective":
		if !v.darfSchreiben(gebunden, e) || !(e.hat("organizationalUnit") || e.hat("container")) {
			return "allowedChildClassesEffective", nil
		}
		return "allowedChildClassesEffective", []string{"user", "group", "organizationalUnit"}
	case "unicodepwd":
		return "unicodePwd", nil
	case "ntsecuritydescriptor":
		if e != v.kopf {
			return "nTSecurityDescriptor", nil
		}
		return "nTSecurityDescriptor", []string{v.zugriffsliste()}
	case "oe-replikation":
		// Merker des Beispiel-AD, kein Attribut zum Lesen.
		return name, nil
	}
	if w := e.attr[strings.ToLower(name)]; w != nil {
		return w.Name, w.Vals
	}
	return name, nil
}

var standardAttr = []string{"objectClass", "cn", "ou", "dc", "name", "distinguishedName", "objectGUID", "objectSid", "sAMAccountName",
	"userPrincipalName", "displayName", "givenName", "sn", "mail", "title", "department", "telephoneNumber", "mobile",
	"physicalDeliveryOfficeName", "description", "manager", "memberOf", "member", "userAccountControl", "lockoutTime", "pwdLastSet",
	"lastLogonTimestamp", "accountExpires", "whenCreated", "whenChanged", "adminCount", "primaryGroupID", "isCriticalSystemObject",
	"groupType", "objectCategory"}

// ---------------------------------------------------------------- Suche

func (v *Verzeichnis) suche(id int64, op *ber.Packet, gebunden *eintrag) []*ber.Packet {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(op.Children) < 8 {
		return []*ber.Packet{ergebnis(id, 5, rcOther, "Suche unvollständig")}
	}
	basis := text(op.Children[0])
	scope, _ := op.Children[1].Value.(int64)
	limit, _ := op.Children[3].Value.(int64)
	filter := op.Children[6]
	var attrs []string
	for _, a := range op.Children[7].Children {
		attrs = append(attrs, text(a))
	}
	var b *eintrag
	if basis == "" && scope == 0 {
		// RootDSE
		p := nachricht(id)
		r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 4, nil, "Eintrag")
		r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "dn"))
		al := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Attribute")
		al.AppendChild(attribut("defaultNamingContext", []string{v.kopf.dn()}))
		al.AppendChild(attribut("configurationNamingContext", []string{v.konfiguration()}))
		al.AppendChild(attribut("dnsHostName", []string{"dc1.beispiel.example"}))
		r.AppendChild(al)
		p.AppendChild(r)
		return []*ber.Packet{p, ergebnis(id, 5, rcOK, "")}
	}
	if out, ok := v.rechteSuche(id, basis); ok {
		return out
	}
	if b = v.finde(basis); b == nil {
		return []*ber.Packet{ergebnis(id, 5, rcNoSuchObject, "0000208D: NameErr: DSID-03100241, problem 2001 (NO_OBJECT)")}
	}
	var out []*ber.Packet
	treffer := 0
	for _, e := range v.alle {
		switch scope {
		case 0:
			if e != b {
				continue
			}
		case 1:
			if e.eltern != b {
				continue
			}
		default:
			if !e.unter(b) {
				continue
			}
		}
		ok, err := v.passt(e, filter, gebunden)
		if err != nil {
			return []*ber.Packet{ergebnis(id, 5, rcOther, err.Error())}
		}
		if !ok {
			continue
		}
		if limit > 0 && int64(treffer) >= limit {
			return append(out, ergebnis(id, 5, rcSizeLimit, ""))
		}
		treffer++
		out = append(out, v.eintragPaket(id, e, attrs, gebunden))
	}
	return append(out, ergebnis(id, 5, rcOK, ""))
}

func attribut(name string, vals []string) *ber.Packet {
	a := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Attribut")
	a.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, "typ"))
	set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "Werte")
	for _, w := range vals {
		set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, w, "wert"))
	}
	a.AppendChild(set)
	return a
}

func (v *Verzeichnis) eintragPaket(id int64, e *eintrag, attrs []string, gebunden *eintrag) *ber.Packet {
	p := nachricht(id)
	r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 4, nil, "Eintrag")
	r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, e.dn(), "dn"))
	al := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Attribute")
	liste := attrs
	alle := len(attrs) == 0
	for _, a := range attrs {
		if a == "*" {
			alle = true
		}
	}
	if alle {
		liste = append(append([]string{}, standardAttr...), attrs...)
	}
	seen := map[string]bool{}
	for _, a := range liste {
		k := strings.ToLower(a)
		if a == "*" || a == "1.1" || k == "dn" || seen[k] {
			continue
		}
		seen[k] = true
		name, vals := v.werte(e, a, gebunden)
		if len(vals) == 0 {
			continue
		}
		al.AppendChild(attribut(name, vals))
	}
	r.AppendChild(al)
	p.AppendChild(r)
	return p
}

// ---------------------------------------------------------------- Filter

func (v *Verzeichnis) passt(e *eintrag, f *ber.Packet, gebunden *eintrag) (bool, error) {
	switch f.Tag {
	case 0: // and
		for _, c := range f.Children {
			ok, err := v.passt(e, c, gebunden)
			if err != nil || !ok {
				return false, err
			}
		}
		return true, nil
	case 1: // or
		for _, c := range f.Children {
			ok, err := v.passt(e, c, gebunden)
			if err != nil {
				return false, err
			}
			if ok {
				return true, nil
			}
		}
		return false, nil
	case 2: // not
		if len(f.Children) != 1 {
			return false, errors.New("Filter: not")
		}
		ok, err := v.passt(e, f.Children[0], gebunden)
		return !ok, err
	case 3, 5, 6, 8: // gleich, >=, <=, ungefähr
		if len(f.Children) != 2 {
			return false, errors.New("Filter: Vergleich")
		}
		name, soll := text(f.Children[0]), roh(f.Children[1])
		_, vals := v.werte(e, name, gebunden)
		if strings.EqualFold(name, "objectClass") && f.Tag == 3 {
			return e.hat(string(soll)), nil
		}
		for _, w := range vals {
			if vergleiche(e, name, w, soll, f.Tag) {
				return true, nil
			}
		}
		return false, nil
	case 4: // Teilstrings
		if len(f.Children) != 2 {
			return false, errors.New("Filter: Teilstrings")
		}
		_, vals := v.werte(e, text(f.Children[0]), gebunden)
		for _, w := range vals {
			if teilstrings(strings.ToLower(w), f.Children[1]) {
				return true, nil
			}
		}
		return false, nil
	case 7: // vorhanden
		name := f.Data.String()
		if strings.EqualFold(name, "objectClass") {
			return true, nil
		}
		_, vals := v.werte(e, name, gebunden)
		return len(vals) > 0, nil
	case 9: // erweitert
		var regel, name string
		var soll []byte
		for _, c := range f.Children {
			switch c.Tag {
			case 1:
				regel = text(c)
			case 2:
				name = text(c)
			case 3:
				soll = roh(c)
			}
		}
		switch regel {
		case "1.2.840.113556.1.4.803", "1.2.840.113556.1.4.804":
			n, err := strconv.ParseInt(string(soll), 10, 64)
			if err != nil {
				return false, nil
			}
			_, vals := v.werte(e, name, gebunden)
			for _, w := range vals {
				x, _ := strconv.ParseInt(w, 10, 64)
				if regel == "1.2.840.113556.1.4.803" && x&n == n || regel == "1.2.840.113556.1.4.804" && x&n != 0 {
					return true, nil
				}
			}
			return false, nil
		case "1.2.840.113556.1.4.1941":
			ziel := v.finde(string(soll))
			if ziel == nil {
				return false, nil
			}
			switch strings.ToLower(name) {
			case "memberof":
				for _, g := range v.alleGruppen(e) {
					if g == ziel {
						return true, nil
					}
				}
			case "member":
				for _, g := range v.alleGruppen(ziel) {
					if g == e {
						return true, nil
					}
				}
			}
			return false, nil
		}
		return false, nil
	}
	return false, errors.New("Filter: unbekannt")
}

func vergleiche(e *eintrag, name, ist string, soll []byte, tag ber.Tag) bool {
	switch {
	case binaer(name):
		return tag == 3 && ist == string(soll)
	case dnWertig(name):
		if strings.EqualFold(name, "objectCategory") && !strings.Contains(string(soll), "=") {
			k := strings.ToLower(string(soll))
			switch k {
			case "person":
				return e.hat("person")
			case "group":
				return e.hat("group")
			case "organizationalunit":
				return e.hat("organizationalUnit")
			}
		}
		a, ok1 := normDN(ist)
		b, ok2 := normDN(string(soll))
		return ok1 && ok2 && a == b
	}
	if tag == 5 || tag == 6 {
		x, err1 := strconv.ParseInt(ist, 10, 64)
		y, err2 := strconv.ParseInt(string(soll), 10, 64)
		c := strings.Compare(strings.ToLower(ist), strings.ToLower(string(soll)))
		if err1 == nil && err2 == nil {
			c = 0
			if x < y {
				c = -1
			} else if x > y {
				c = 1
			}
		}
		if tag == 5 {
			return c >= 0
		}
		return c <= 0
	}
	return strings.EqualFold(ist, string(soll))
}

func teilstrings(w string, s *ber.Packet) bool {
	pos := 0
	for i, c := range s.Children {
		t := strings.ToLower(string(roh(c)))
		switch c.Tag {
		case 0:
			if !strings.HasPrefix(w, t) {
				return false
			}
			pos = len(t)
		case 1:
			j := strings.Index(w[pos:], t)
			if j < 0 {
				return false
			}
			pos += j + len(t)
		case 2:
			if !strings.HasSuffix(w[pos:], t) || i != len(s.Children)-1 {
				return false
			}
		}
	}
	return true
}

// ---------------------------------------------------------------- Schreiben

func dekodiereKennwort(raw []byte) (string, bool) {
	if len(raw)%2 != 0 {
		return "", false
	}
	u := make([]uint16, len(raw)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(raw[2*i:])
	}
	s := string(utf16.Decode(u))
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return "", false
	}
	return s[1 : len(s)-1], true
}

// kennwortOK: Richtlinie wie die Vorgabe des AD (Länge 8, drei von vier
// Zeichenarten, nicht der Anmeldename).
func kennwortOK(p, login string) bool {
	if len([]rune(p)) < 8 || (login != "" && strings.Contains(strings.ToLower(p), strings.ToLower(login))) {
		return false
	}
	var k, g, z, s int
	for _, r := range p {
		switch {
		case r >= 'a' && r <= 'z':
			k = 1
		case r >= 'A' && r <= 'Z':
			g = 1
		case r >= '0' && r <= '9':
			z = 1
		default:
			s = 1
		}
	}
	return k+g+z+s >= 3
}

func (v *Verzeichnis) geaendert(e *eintrag) { e.set("whenChanged", genTime(v.now())) }

func (v *Verzeichnis) aendere(op *ber.Packet, gebunden *eintrag) error {
	if len(op.Children) < 2 {
		return fehler(rcOther, "Änderung unvollständig")
	}
	e := v.finde(text(op.Children[0]))
	if e == nil {
		return fehler(rcNoSuchObject, "0000208D: NameErr: problem 2001 (NO_OBJECT)")
	}
	if !v.darfSchreiben(gebunden, e) {
		return fehler(rcAccess, "00002098: SecErr: DSID-03150F94, problem 4003 (INSUFF_ACCESS_RIGHTS)")
	}
	erlaubt := beschreibbarKonto
	if e.hat("group") {
		erlaubt = beschreibbarGruppe
	} else if !e.hat("user") {
		erlaubt = []string{"description"}
	}
	// Erst alles prüfen, dann anwenden (atomar wie im AD).
	type schritt struct {
		art  int64
		name string
		vals [][]byte
	}
	var schritte []schritt
	for _, c := range op.Children[1].Children {
		if len(c.Children) < 2 || len(c.Children[1].Children) < 2 {
			return fehler(rcOther, "Änderung unvollständig")
		}
		art, _ := c.Children[0].Value.(int64)
		name := text(c.Children[1].Children[0])
		if !enthaelt(erlaubt, name) {
			return fehler(rcAccess, "00002098: SecErr: problem 4003 (INSUFF_ACCESS_RIGHTS) "+name)
		}
		var vals [][]byte
		for _, w := range c.Children[1].Children[1].Children {
			vals = append(vals, roh(w))
		}
		schritte = append(schritte, schritt{art, name, vals})
	}
	kopie := *e
	kopie.attr = map[string]*wert{}
	for k, w := range e.attr {
		kopie.attr[k] = &wert{Name: w.Name, Vals: append([]string{}, w.Vals...)}
	}
	kopie.member = append([]*eintrag{}, e.member...)
	n := &kopie
	for _, s := range schritte {
		if err := v.anwenden(n, s.art, s.name, s.vals); err != nil {
			return err
		}
	}
	// Aktivieren ohne Kennwort lehnt das AD ab.
	if n.uac()&uacDisabled == 0 && e.uac()&uacDisabled != 0 && n.kennwort == "" {
		return fehler(rcUnwilling, "0000052D: SvcErr: DSID-031A124C, problem 5003 (WILL_NOT_PERFORM)")
	}
	*e = *n
	v.geaendert(e)
	return nil
}

func (v *Verzeichnis) anwenden(e *eintrag, art int64, name string, vals [][]byte) error {
	k := strings.ToLower(name)
	switch k {
	case "unicodepwd":
		if art != 2 || len(vals) != 1 {
			return fehler(rcUnwilling, "unicodePwd nur ersetzen")
		}
		p, ok := dekodiereKennwort(vals[0])
		if !ok || !kennwortOK(p, e.get("sAMAccountName")) {
			return fehler(rcConstraint, "0000052D: Constraint violation - check_password_restrictions: the password does not meet the complexity criteria!")
		}
		e.kennwort = hashKennwort(p)
		e.set("pwdLastSet", fileTime(v.now()))
		e.set("lockoutTime", "0")
		e.fehl = 0
		return nil
	case "member":
		ziele := make([]*eintrag, 0, len(vals))
		for _, w := range vals {
			m := v.finde(string(w))
			if m == nil {
				return fehler(rcNoSuchObject, "Mitglied nicht gefunden")
			}
			ziele = append(ziele, m)
		}
		idx := func(m *eintrag) int {
			for i, x := range e.member {
				if x == m {
					return i
				}
			}
			return -1
		}
		switch art {
		case 0:
			for _, m := range ziele {
				if idx(m) >= 0 {
					return fehler(rcAttrExists, "00000562: UpdErr: DSID-031A1262, problem 6005 (ENTRY_EXISTS)")
				}
				e.member = append(e.member, m)
			}
		case 1:
			if len(ziele) == 0 {
				e.member = nil
			}
			for _, m := range ziele {
				i := idx(m)
				if i < 0 {
					return fehler(rcUnwilling, "00000561: SvcErr: DSID-031A1262, problem 5003 (WILL_NOT_PERFORM)")
				}
				e.member = append(e.member[:i], e.member[i+1:]...)
			}
		case 2:
			e.member = ziele
		}
		return nil
	case "manager":
		if art == 1 || len(vals) == 0 {
			e.manager = nil
			return nil
		}
		m := v.finde(string(vals[0]))
		if m == nil {
			return fehler(rcNoSuchObject, "Vorgesetzte Person nicht gefunden")
		}
		e.manager = m
		return nil
	case "pwdlastset":
		if len(vals) != 1 || (string(vals[0]) != "0" && string(vals[0]) != "-1") {
			return fehler(rcUnwilling, "pwdLastSet nur 0 oder -1")
		}
		if string(vals[0]) == "-1" {
			e.set("pwdLastSet", fileTime(v.now()))
		} else {
			e.set("pwdLastSet", "0")
		}
		return nil
	case "lockouttime":
		if len(vals) != 1 || string(vals[0]) != "0" {
			return fehler(rcUnwilling, "lockoutTime nur 0")
		}
		e.set("lockoutTime", "0")
		e.fehl = 0
		return nil
	case "useraccountcontrol":
		cur := e.get("userAccountControl")
		switch art {
		case 1:
			for _, w := range vals {
				if string(w) != cur {
					return fehler(rcNoSuchAttr, "00002083: AtrErr: problem 1001 (NO_ATTRIBUTE_OR_VAL)")
				}
			}
			e.set("userAccountControl")
		default:
			if len(vals) != 1 {
				return fehler(rcConstraint, "userAccountControl: ein Wert")
			}
			if _, err := strconv.ParseInt(string(vals[0]), 10, 64); err != nil {
				return fehler(rcConstraint, "userAccountControl: Zahl")
			}
			if art == 0 && e.get("userAccountControl") != "" {
				return fehler(rcAttrExists, "userAccountControl hat schon einen Wert")
			}
			e.set("userAccountControl", string(vals[0]))
		}
		return nil
	case "name", "cn":
		return fehler(rcNotAllowedRDN, "Name nur über ModifyDN")
	}
	w := e.attr[k]
	var cur []string
	if w != nil {
		cur = w.Vals
	}
	switch art {
	case 0:
		for _, x := range vals {
			if enthaelt(cur, string(x)) {
				return fehler(rcAttrExists, "Wert gibt es schon")
			}
			cur = append(cur, string(x))
		}
	case 1:
		if len(vals) == 0 {
			cur = nil
		}
		for _, x := range vals {
			i := -1
			for j, y := range cur {
				if strings.EqualFold(y, string(x)) {
					i = j
				}
			}
			if i < 0 {
				return fehler(rcNoSuchAttr, "Wert nicht vorhanden")
			}
			cur = append(cur[:i], cur[i+1:]...)
		}
	case 2:
		cur = nil
		for _, x := range vals {
			cur = append(cur, string(x))
		}
	}
	for _, x := range cur {
		if len(x) > 1024 || bytes.ContainsAny([]byte(x), "\x00") {
			return fehler(rcConstraint, "Wert zu lang")
		}
	}
	e.set(name, cur...)
	return nil
}

func (v *Verzeichnis) lege(op *ber.Packet, gebunden *eintrag) error {
	if len(op.Children) < 2 {
		return fehler(rcOther, "Anlegen unvollständig")
	}
	dn := text(op.Children[0])
	d, err := ldap.ParseDN(dn)
	if err != nil || len(d.RDNs) < 2 || len(d.RDNs[0].Attributes) != 1 {
		return fehler(34, "ungültiger DN")
	}
	if v.finde(dn) != nil {
		return fehler(rcExists, "00000524: UpdErr: DSID-031A11E2, problem 6005 (ENTRY_EXISTS)")
	}
	eltern := v.finde(dnString(&ldap.DN{RDNs: d.RDNs[1:]}))
	if eltern == nil {
		return fehler(rcNoSuchObject, "übergeordnetes Objekt fehlt")
	}
	if !v.darfSchreiben(gebunden, eltern) {
		return fehler(rcAccess, "00002098: SecErr: problem 4003 (INSUFF_ACCESS_RIGHTS)")
	}
	attrs := map[string][]string{}
	namen := map[string]string{}
	for _, a := range op.Children[1].Children {
		if len(a.Children) < 2 {
			continue
		}
		n := text(a.Children[0])
		for _, w := range a.Children[1].Children {
			attrs[strings.ToLower(n)] = append(attrs[strings.ToLower(n)], string(roh(w)))
		}
		namen[strings.ToLower(n)] = n
	}
	klassen := attrs["objectclass"]
	if enthaelt(klassen, "group") {
		return v.legeGruppe(eltern, d.RDNs[0].Attributes[0].Value, attrs)
	}
	if !enthaelt(klassen, "user") || enthaelt(klassen, "computer") {
		return fehler(rcUnwilling, "Demo: nur Benutzerkonten und Gruppen")
	}
	login := ""
	if l := attrs["samaccountname"]; len(l) == 1 {
		login = l[0]
	}
	if login == "" {
		return fehler(rcConstraint, "sAMAccountName fehlt")
	}
	for _, x := range v.alle {
		if strings.EqualFold(x.get("sAMAccountName"), login) {
			return fehler(rcExists, "00000524: UpdErr: problem 6005 (ENTRY_EXISTS) sAMAccountName")
		}
		if upn := attrs["userprincipalname"]; len(upn) == 1 && strings.EqualFold(x.get("userPrincipalName"), upn[0]) {
			return fehler(rcConstraint, "userPrincipalName gibt es schon")
		}
	}
	e := v.neu(eltern, strings.ToUpper(d.RDNs[0].Attributes[0].Type), d.RDNs[0].Attributes[0].Value, "top", "person", "organizationalPerson", "user")
	for k, vals := range attrs {
		switch k {
		case "objectclass", "unicodepwd", "objectguid", "objectsid", "member", "memberof", "distinguishedname", "name":
			continue
		case "manager":
			if m := v.finde(vals[0]); m != nil {
				e.manager = m
			}
			continue
		}
		e.set(namen[k], vals...)
	}
	e.set("cn", e.rdnWert)
	if e.get("userAccountControl") == "" {
		e.set("userAccountControl", strconv.Itoa(uacNormal|uacDisabled))
	}
	e.set("primaryGroupID", "513")
	e.set("pwdLastSet", "0")
	e.set("accountExpires", nie)
	e.set("lockoutTime", "0")
	e.sid = v.sidMit(v.naechste)
	v.naechste++
	if e.uac()&uacDisabled == 0 {
		e.set("userAccountControl", strconv.FormatInt(e.uac()|uacDisabled, 10))
	}
	return nil
}

// legeGruppe: eine leere Gruppe; der Anmeldename ist wie im AD eindeutig.
func (v *Verzeichnis) legeGruppe(eltern *eintrag, cn string, attrs map[string][]string) error {
	login := cn
	if l := attrs["samaccountname"]; len(l) == 1 {
		login = l[0]
	}
	for _, x := range v.alle {
		if strings.EqualFold(x.get("sAMAccountName"), login) {
			return fehler(rcExists, "00000524: UpdErr: problem 6005 (ENTRY_EXISTS) sAMAccountName")
		}
	}
	text := ""
	if b := attrs["description"]; len(b) == 1 {
		text = b[0]
	}
	e := v.gruppe(eltern, cn, 0, text)
	e.set("sAMAccountName", login)
	if t := attrs["grouptype"]; len(t) == 1 {
		e.set("groupType", t[0])
	}
	e.set("whenCreated", genTime(v.now()))
	v.geaendert(e)
	return nil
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

func (v *Verzeichnis) loesche(op *ber.Packet, gebunden *eintrag) error {
	e := v.finde(op.Data.String())
	if e == nil {
		return fehler(rcNoSuchObject, "nicht gefunden")
	}
	if !v.darfSchreiben(gebunden, e) || !e.hat("user") {
		return fehler(rcAccess, "00002098: SecErr: problem 4003 (INSUFF_ACCESS_RIGHTS)")
	}
	for _, x := range v.alle {
		if x.eltern == e {
			return fehler(66, "hat untergeordnete Objekte")
		}
	}
	for i, x := range v.alle {
		if x == e {
			v.alle = append(v.alle[:i], v.alle[i+1:]...)
			break
		}
	}
	for _, g := range v.alle {
		for i := 0; i < len(g.member); i++ {
			if g.member[i] == e {
				g.member = append(g.member[:i], g.member[i+1:]...)
				i--
			}
		}
		if g.manager == e {
			g.manager = nil
		}
	}
	return nil
}

func (v *Verzeichnis) verschiebe(op *ber.Packet, gebunden *eintrag) error {
	if len(op.Children) < 3 {
		return fehler(rcOther, "ModifyDN unvollständig")
	}
	e := v.finde(text(op.Children[0]))
	if e == nil {
		return fehler(rcNoSuchObject, "nicht gefunden")
	}
	rdn, err := ldap.ParseDN(text(op.Children[1]))
	if err != nil || len(rdn.RDNs) != 1 || len(rdn.RDNs[0].Attributes) != 1 {
		return fehler(34, "ungültiger RDN")
	}
	ziel := e.eltern
	if len(op.Children) > 3 {
		if ziel = v.finde(string(roh(op.Children[3]))); ziel == nil {
			return fehler(rcNoSuchObject, "Ziel nicht gefunden")
		}
	}
	if !e.hat("user") || !v.darfSchreiben(gebunden, e) || !v.darfSchreiben(gebunden, ziel) {
		return fehler(rcAccess, "00002098: SecErr: problem 4003 (INSUFF_ACCESS_RIGHTS)")
	}
	if ziel.unter(e) {
		return fehler(rcUnwilling, "Ziel liegt unter dem Objekt")
	}
	neuWert := rdn.RDNs[0].Attributes[0].Value
	for _, x := range v.alle {
		if x != e && x.eltern == ziel && strings.EqualFold(x.rdnWert, neuWert) {
			return fehler(rcExists, "00000524: UpdErr: problem 6005 (ENTRY_EXISTS)")
		}
	}
	e.eltern = ziel
	e.rdnWert = neuWert
	e.set("cn", neuWert)
	v.geaendert(e)
	return nil
}
