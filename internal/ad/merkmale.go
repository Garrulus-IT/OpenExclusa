// SPDX-License-Identifier: AGPL-3.0-only

package ad

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// Merkmale, an denen OpenExclusa ein Konto von selbst als geschützt erkennt,
// über die Standardgruppen hinaus: Dienstkonten (servicePrincipalName),
// Delegierung, weitere Gruppen mit weitreichenden Rechten (nach Name, weil
// sie keine feste RID haben) und das Replikationsrecht an der Domäne.

// UAC-Bits der Delegierung.
const (
	uacTrustedForDelegation       = 0x80000
	uacTrustedToAuthForDelegation = 0x1000000
)

// privilegedNames: Gruppen ohne feste RID, nach sAMAccountName (klein
// geschrieben): DnsAdmins und die Gruppen von Exchange, über die sich Rechte
// in der Domäne erreichen lassen.
var privilegedNames = map[string]string{
	"dnsadmins":                    "DnsAdmins",
	"organization management":      "Organization Management (Exchange)",
	"exchange trusted subsystem":   "Exchange Trusted Subsystem",
	"exchange windows permissions": "Exchange Windows Permissions",
}

// privilegedName: Name der Gruppe, wenn sie nach ihrem sAMAccountName als
// privilegiert gilt.
func privilegedName(e *ldap.Entry) string {
	return privilegedNames[strings.ToLower(strings.TrimSpace(e.GetAttributeValue("sAMAccountName")))]
}

// replicationRight: Name des erweiterten Rechts, mit dem sich die Kennwörter
// der Domäne abrufen lassen. Seine GUID liest OpenExclusa zur Laufzeit aus
// den Extended Rights des Verzeichnisses.
const replicationRight = "DS-Replication-Get-Changes-All"

// domainHead: der Kopf der Domäne, in der die Basis der Anbindung liegt (die
// DC-Bestandteile des Basis-DN).
func (d *Directory) domainHead() string {
	p, err := ldap.ParseDN(d.BaseDN)
	if err != nil {
		return d.BaseDN
	}
	for i, r := range p.RDNs {
		if len(r.Attributes) > 0 && strings.EqualFold(r.Attributes[0].Type, "DC") {
			return dnString(&ldap.DN{RDNs: p.RDNs[i:]})
		}
	}
	return d.BaseDN
}

// replState: wer an der Domäne das Replikationsrecht hat (SIDs), oder warum
// sich das nicht feststellen ließ.
type replState struct {
	sids map[string]bool // binäre SID als Zeichenkette
	err  error
}

// replicators liest einmal je Verbindung die Zugriffsliste des Domänenkopfs
// und sammelt alle, denen das Replikationsrecht dort erteilt ist: mit einem
// Eintrag für genau dieses Recht, für alle erweiterten Rechte oder mit
// Vollzugriff. Ist die Liste nicht lesbar, steht der Grund in err; die
// Rechteprüfung zeigt das, und alle anderen Merkmale gelten weiter.
func (d *Directory) replicators() *replState {
	if d.replCache != nil {
		return d.replCache
	}
	st := &replState{sids: map[string]bool{}}
	d.replCache = st
	root, err := d.Conn.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 20, false, "(objectClass=*)",
		[]string{"configurationNamingContext"}, nil))
	if err != nil || len(root.Entries) != 1 || root.Entries[0].GetAttributeValue("configurationNamingContext") == "" {
		st.err = errors.New("Konfiguration des Verzeichnisses nicht lesbar")
		return st
	}
	right, err := d.searchOne("CN=Extended-Rights,"+root.Entries[0].GetAttributeValue("configurationNamingContext"), ldap.ScopeSingleLevel,
		"(&(objectClass=controlAccessRight)(cn="+replicationRight+"))", []string{"rightsGuid"})
	if err != nil {
		st.err = errors.New("Erweitertes Recht " + replicationRight + " im Verzeichnis nicht gefunden")
		return st
	}
	guid, err := ParseGUID(right.GetAttributeValue("rightsGuid"))
	if err != nil {
		st.err = errors.New("Erweitertes Recht " + replicationRight + " im Verzeichnis nicht gefunden")
		return st
	}
	// Nur die DACL anfordern: Die ganze Sicherheitsbeschreibung (mit SACL)
	// bekommt ein Konto ohne besondere Rechte nicht.
	res, err := d.Conn.Search(ldap.NewSearchRequest(d.domainHead(), ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 20, false, "(objectClass=*)",
		[]string{"nTSecurityDescriptor"}, []ldap.Control{&ldap.ControlMicrosoftSDFlags{Criticality: true, ControlValue: 4}}))
	if err != nil || len(res.Entries) != 1 || len(res.Entries[0].GetRawAttributeValue("nTSecurityDescriptor")) == 0 {
		st.err = errors.New("Zugriffsliste des Domänenkopfs nicht lesbar")
		return st
	}
	sids, err := controlAccessTrustees(res.Entries[0].GetRawAttributeValue("nTSecurityDescriptor"), guid)
	if err != nil {
		st.err = err
		return st
	}
	for _, s := range sids {
		st.sids[string(s)] = true
	}
	return st
}

// Zugriffsmasken und Arten der Einträge einer Zugriffsliste ([MS-DTYP] 2.4.4).
const (
	aceAllowed       = 0x00
	aceAllowedObject = 0x05
	aceInheritOnly   = 0x08
	maskControl      = 0x00000100 // erweiterte Rechte
	maskGenericAll   = 0x10000000
	aceObjectType    = 0x1
	aceInheritedType = 0x2
)

// controlAccessTrustees liest aus einer Sicherheitsbeschreibung (selbst-
// relativ, binär) die SIDs, denen das erweiterte Recht right am Objekt selbst
// erteilt ist. Verweigernde Einträge bleiben unbeachtet: Im Zweifel gilt ein
// Konto als berechtigt und damit als geschützt.
func controlAccessTrustees(sd, right []byte) ([][]byte, error) {
	bad := errors.New("Zugriffsliste des Domänenkopfs nicht lesbar")
	if len(sd) < 20 {
		return nil, bad
	}
	off := int(binary.LittleEndian.Uint32(sd[16:20]))
	if off == 0 {
		// Keine DACL: Das Verzeichnis hat sie nicht herausgegeben.
		return nil, bad
	}
	if off+8 > len(sd) {
		return nil, bad
	}
	size := int(binary.LittleEndian.Uint16(sd[off+2 : off+4]))
	count := int(binary.LittleEndian.Uint16(sd[off+4 : off+6]))
	if size < 8 || off+size > len(sd) {
		return nil, bad
	}
	acl := sd[off : off+size]
	var out [][]byte
	p := 8
	for i := 0; i < count; i++ {
		if p+4 > len(acl) {
			return nil, bad
		}
		typ, flags := acl[p], acl[p+1]
		n := int(binary.LittleEndian.Uint16(acl[p+2 : p+4]))
		if n < 8 || p+n > len(acl) {
			return nil, bad
		}
		ace := acl[p : p+n]
		p += n
		if flags&aceInheritOnly != 0 || (typ != aceAllowed && typ != aceAllowedObject) {
			continue
		}
		mask := binary.LittleEndian.Uint32(ace[4:8])
		if mask&(maskControl|maskGenericAll) == 0 {
			continue
		}
		rest := ace[8:]
		if typ == aceAllowedObject {
			if len(rest) < 4 {
				return nil, bad
			}
			of := binary.LittleEndian.Uint32(rest[:4])
			rest = rest[4:]
			if of&aceObjectType != 0 {
				if len(rest) < 16 {
					return nil, bad
				}
				// Ein Eintrag für ein anderes Recht oder Attribut zählt nicht.
				if hex.EncodeToString(rest[:16]) != hex.EncodeToString(right) {
					continue
				}
				rest = rest[16:]
			}
			if of&aceInheritedType != 0 {
				if len(rest) < 16 {
					return nil, bad
				}
				rest = rest[16:]
			}
		}
		if len(rest) < 8 || len(rest) < 8+4*int(rest[1]) {
			return nil, bad
		}
		out = append(out, append([]byte{}, rest[:8+4*int(rest[1])]...))
	}
	return out, nil
}

// replicationHolder: Hat eine der SIDs das Replikationsrecht an der Domäne?
func (d *Directory) replicationHolder(sids ...[]byte) bool {
	st := d.replicators()
	for _, s := range sids {
		if len(s) > 0 && st.sids[string(s)] {
			return true
		}
	}
	return false
}

// ReplicationCheck: Prüfpunkt für die Rechteprüfung. Lässt sich das
// Replikationsrecht nicht feststellen, steht das dort als Hinweis.
func (d *Directory) ReplicationCheck() Check {
	st := d.replicators()
	c := Check{Key: "schutz_replikation", Title: "Replikationsrecht an der Domäne erkennbar", Scope: d.domainHead(), State: "ok"}
	if st.err != nil {
		c.State = "ungeprueft"
		c.Detail = st.err.Error() + ". Konten, die das Replikationsrecht nur über einen eigenen Eintrag haben (zum Beispiel für den Abgleich mit einem Cloud-Verzeichnis), erkennt OpenExclusa deshalb nicht von selbst: bitte in die Schutzliste eintragen. Alle anderen Merkmale gelten weiter."
	}
	return c
}

// Feature ist ein Merkmal, an dem OpenExclusa geschützte Konten von selbst
// erkennt, mit der Zahl der Konten in den freigegebenen OUs, auf die es
// zutrifft. Count -1: nicht feststellbar.
type Feature struct {
	Key   string `json:"schluessel"`
	Count int    `json:"treffer"`
	More  bool   `json:"mehr"` // mindestens so viele, die Zählung wurde begrenzt
	State string `json:"zustand"`
	Note  string `json:"hinweis,omitempty"`
}

const featureLimit = 1000

// collect sammelt die Benutzerkonten unter bases, auf die der Filter
// zutrifft (als objectGUID); more heißt: Die Suche wurde begrenzt.
func (d *Directory) collect(bases []string, filter string, seen map[string]bool) (bool, error) {
	more := false
	for _, b := range bases {
		res, err := d.Conn.SearchWithPaging(ldap.NewSearchRequest(b, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, featureLimit, 60, false,
			"(&(objectCategory=person)(objectClass=user)"+filter+")", []string{"objectGUID"}, nil), 500)
		if err != nil {
			if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
				continue
			}
			if !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) || res == nil {
				return false, err
			}
			more = true
		}
		for _, e := range res.Entries {
			seen[string(e.GetRawAttributeValue("objectGUID"))] = true
		}
	}
	return more, nil
}

// count zählt Benutzerkonten unter bases, auf die der Filter zutrifft.
func (d *Directory) count(bases []string, filter string) (int, bool, error) {
	seen := map[string]bool{}
	more, err := d.collect(bases, filter, seen)
	return len(seen), more, err
}

// memberFilter: Mitglieder (auch verschachtelt) der Gruppen und Konten, deren
// primäre Gruppe eine davon ist.
func memberFilter(groups []*ldap.Entry) string {
	if len(groups) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("(|")
	for _, g := range groups {
		sb.WriteString("(memberOf:1.2.840.113556.1.4.1941:=" + ldap.EscapeFilter(g.DN) + ")")
		if sid := g.GetRawAttributeValue("objectSid"); !sidIsBuiltin(sid) {
			if rid, ok := sidRID(sid); ok {
				sb.WriteString("(primaryGroupID=" + strconv.FormatUint(uint64(rid), 10) + ")")
			}
		}
	}
	sb.WriteString(")")
	return sb.String()
}

// featureFilter ist ein Merkmal mit dem Filter, der seine Konten findet
// (leer: trifft auf kein Konto zu).
type featureFilter struct {
	key, filter string
	err         error // Merkmal nicht feststellbar
}

// featureFilters baut für jedes Merkmal den Filter.
func (d *Directory) featureFilters() ([]featureFilter, error) {
	head := d.domainHead()
	// Gruppen der Domäne mit fester RID oder bekanntem Namen.
	var named strings.Builder
	for n := range privilegedNames {
		named.WriteString("(sAMAccountName=" + ldap.EscapeFilter(n) + ")")
	}
	res, err := d.Conn.SearchWithPaging(ldap.NewSearchRequest(head, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 30, false,
		"(&(objectClass=group)(|(isCriticalSystemObject=TRUE)"+named.String()+"))", chainAttrs, nil), 500)
	if err != nil {
		return nil, err
	}
	var byRID, byName []*ldap.Entry
	for _, g := range res.Entries {
		if privilegedSID(g.GetRawAttributeValue("objectSid")) != "" {
			byRID = append(byRID, g)
		} else if privilegedName(g) != "" {
			byName = append(byName, g)
		}
	}
	out := []featureFilter{
		{key: "admincount", filter: "(adminCount=1)"},
		{key: "gruppen", filter: memberFilter(byRID)},
		{key: "gruppen_name", filter: memberFilter(byName)},
		{key: "spn", filter: "(servicePrincipalName=*)"},
		{key: "delegierung", filter: "(|(userAccountControl:1.2.840.113556.1.4.803:=" + strconv.Itoa(uacTrustedForDelegation) + ")" +
			"(userAccountControl:1.2.840.113556.1.4.803:=" + strconv.Itoa(uacTrustedToAuthForDelegation) + ")(msDS-AllowedToDelegateTo=*))"},
	}
	// Replikationsrecht: die Berechtigten auflösen (Gruppe oder Konto).
	st := d.replicators()
	if st.err != nil {
		out = append(out, featureFilter{key: "replikation", err: st.err})
	} else {
		var groups []*ldap.Entry
		var direct strings.Builder
		for sid := range st.sids {
			r, err := d.Conn.Search(ldap.NewSearchRequest(head, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 20, false,
				"(objectSid="+escapeBinary([]byte(sid))+")", []string{"objectClass", "objectSid"}, nil))
			if err != nil {
				return nil, err
			}
			for _, e := range r.Entries {
				if hasClassStrict(e, "group") {
					groups = append(groups, e)
				} else {
					direct.WriteString("(objectSid=" + escapeBinary([]byte(sid)) + ")")
				}
			}
		}
		filter := memberFilter(groups)
		if direct.Len() > 0 {
			filter = "(|" + direct.String() + filter + ")"
		}
		out = append(out, featureFilter{key: "replikation", filter: filter})
	}
	// Gruppen mit Rechten in OpenExclusa: über den DN aus der Zuordnung.
	var roles []*ldap.Entry
	for _, dn := range d.Policy.RoleGroups {
		if e, err := d.searchOne(dn, ldap.ScopeBaseObject, "(objectClass=group)", chainAttrs); err == nil {
			roles = append(roles, e)
		}
	}
	out = append(out, featureFilter{key: "rollengruppen", filter: memberFilter(roles)})
	// Personen mit Rechten in OpenExclusa (angemeldet über das Verzeichnis)
	// und das Dienstkonto selbst.
	var rights strings.Builder
	rights.WriteString("(distinguishedName=" + ldap.EscapeFilter(d.BindDN) + ")")
	for k := range d.Policy.Rights {
		if raw, err := hex.DecodeString(strings.TrimPrefix(k, "guid:")); err == nil && strings.HasPrefix(k, "guid:") && len(raw) == 16 {
			rights.WriteString("(objectGUID=" + escapeBinary(raw) + ")")
		} else if strings.HasPrefix(k, "mail:") {
			m := ldap.EscapeFilter(strings.TrimPrefix(k, "mail:"))
			rights.WriteString("(userPrincipalName=" + m + ")(mail=" + m + ")")
		}
	}
	out = append(out, featureFilter{key: "rechte", filter: "(|" + rights.String() + ")"})
	return out, nil
}

// Recognized zählt je Merkmal die Konten in bases (den freigegebenen OUs).
func (d *Directory) Recognized(bases []string) ([]Feature, error) {
	filters, err := d.featureFilters()
	if err != nil {
		return nil, err
	}
	var out []Feature
	for _, ff := range filters {
		f := Feature{Key: ff.key, State: "ok"}
		switch {
		case ff.err != nil:
			f.Count, f.State, f.Note = -1, "ungeprueft", ff.err.Error()
		case ff.filter != "" && len(bases) > 0:
			if f.Count, f.More, err = d.count(bases, ff.filter); err != nil {
				return nil, err
			}
		}
		out = append(out, f)
	}
	return out, nil
}

// Inside sagt, was in einer OU liegt und OpenExclusa nicht anfasst.
type Inside struct {
	Accounts int  `json:"konten"`  // geschützte Konten
	Groups   int  `json:"gruppen"` // Gruppen, die nicht vergeben werden
	More     bool `json:"mehr"`    // mindestens so viele, die Zählung wurde begrenzt
}

// groupCheckLimit: so viele Gruppen prüft ProtectedIn einzeln (je Gruppe eine
// Abfrage).
const groupCheckLimit = 200

// ProtectedIn zählt die geschützten Konten und die nicht vergebbaren Gruppen
// unter base: nach den Merkmalen und nach der Schutzliste.
func (d *Directory) ProtectedIn(base string) (Inside, error) {
	var in Inside
	filters, err := d.featureFilters()
	if err != nil {
		return in, err
	}
	st, err := d.shield()
	if err != nil {
		return in, err
	}
	var or strings.Builder
	for _, ff := range filters {
		or.WriteString(ff.filter)
	}
	for g := range st.accounts {
		if raw, err := hex.DecodeString(g); err == nil {
			or.WriteString("(objectGUID=" + escapeBinary(raw) + ")")
		}
	}
	var shieldGroups []*ldap.Entry
	for g := range st.groups {
		raw, _ := hex.DecodeString(g)
		if e, err := d.searchOne(guidDN(raw), ldap.ScopeBaseObject, "(objectClass=group)", chainAttrs); err == nil {
			shieldGroups = append(shieldGroups, e)
		}
	}
	or.WriteString(memberFilter(shieldGroups))
	seen := map[string]bool{}
	if in.More, err = d.collect([]string{base}, "(|"+or.String()+")", seen); err != nil {
		return in, err
	}
	// Eingetragene OUs: alle Konten darin.
	for _, o := range st.ous {
		var more bool
		switch {
		case IsUnder(base, o.dn):
			more, err = d.collect([]string{base}, "", seen)
		case IsUnder(o.dn, base):
			more, err = d.collect([]string{o.dn}, "", seen)
		}
		if err != nil {
			return in, err
		}
		in.More = in.More || more
	}
	in.Accounts = len(seen)
	res, err := d.Conn.SearchWithPaging(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, groupCheckLimit, 60, false,
		"(objectClass=group)", groupAttrs, nil), 200)
	if err != nil {
		if !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) || res == nil {
			return in, err
		}
		in.More = true
	}
	for _, g := range res.Entries {
		if d.groupVerdict(g, true) != nil {
			in.Groups++
		}
	}
	return in, nil
}

// hasClassStrict: wie hasClass, aber ohne die Annahme „nicht gelesen heißt ja“.
func hasClassStrict(e *ldap.Entry, c string) bool {
	for _, v := range e.GetAttributeValues("objectClass") {
		if strings.EqualFold(v, c) {
			return true
		}
	}
	return false
}
