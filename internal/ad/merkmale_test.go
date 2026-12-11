// SPDX-License-Identifier: AGPL-3.0-only

package ad

import (
	"encoding/binary"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// testSD baut eine Sicherheitsbeschreibung mit den angegebenen Einträgen.
type testACE struct {
	typ, flags byte
	mask       uint32
	object     []byte // nil: ohne Objekttyp
	inherited  bool   // zusätzlich ein geerbter Objekttyp
	sid        []byte
}

func testSD(aces ...testACE) []byte {
	var body []byte
	for _, a := range aces {
		b := make([]byte, 4)
		binary.LittleEndian.PutUint32(b, a.mask)
		if a.typ == aceAllowedObject || a.typ == 6 {
			var of uint32
			if a.object != nil {
				of |= aceObjectType
			}
			if a.inherited {
				of |= aceInheritedType
			}
			f := make([]byte, 4)
			binary.LittleEndian.PutUint32(f, of)
			b = append(b, f...)
			b = append(b, a.object...)
			if a.inherited {
				b = append(b, make([]byte, 16)...)
			}
		}
		b = append(b, a.sid...)
		h := []byte{a.typ, a.flags, 0, 0}
		binary.LittleEndian.PutUint16(h[2:], uint16(4+len(b)))
		body = append(append(body, h...), b...)
	}
	acl := []byte{4, 0, 0, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint16(acl[2:], uint16(8+len(body)))
	binary.LittleEndian.PutUint16(acl[4:], uint16(len(aces)))
	sd := make([]byte, 20)
	sd[0] = 1
	binary.LittleEndian.PutUint16(sd[2:], 0x8004)
	binary.LittleEndian.PutUint32(sd[16:], 20)
	return append(append(sd, acl...), body...)
}

func testSID(rid uint32) []byte {
	s := []byte{1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(s[24:], rid)
	return s
}

// Wer das Replikationsrecht am Domänenkopf hat, ergibt sich aus der
// Zugriffsliste: ein Eintrag für genau dieses Recht, für alle erweiterten
// Rechte oder Vollzugriff; nicht ein Eintrag für ein anderes Recht, nicht nur
// geerbt, nicht verweigernd, nicht ohne das Bit für erweiterte Rechte.
func TestReplikationsrechtAusZugriffsliste(t *testing.T) {
	right, _ := ParseGUID("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2")
	other, _ := ParseGUID("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2")
	sd := testSD(
		testACE{typ: aceAllowedObject, mask: maskControl, object: right, sid: testSID(1101)},                        // genau das Recht
		testACE{typ: aceAllowedObject, mask: maskControl, object: other, sid: testSID(1102)},                        // anderes Recht
		testACE{typ: aceAllowedObject, mask: maskControl, sid: testSID(1103)},                                       // alle erweiterten Rechte
		testACE{typ: aceAllowed, mask: 0xF01FF, sid: testSID(1104)},                                                 // Vollzugriff
		testACE{typ: aceAllowed, mask: 0x20094, sid: testSID(1105)},                                                 // nur lesen
		testACE{typ: aceAllowedObject, flags: aceInheritOnly, mask: maskControl, object: right, sid: testSID(1106)}, // gilt nur für Kinder
		testACE{typ: 6, mask: maskControl, object: right, sid: testSID(1107)},                                       // verweigert
		testACE{typ: aceAllowed, mask: maskGenericAll, sid: testSID(1108)},                                          // GENERIC_ALL
		testACE{typ: aceAllowedObject, mask: maskControl, object: right, inherited: true, sid: testSID(1109)},       // mit geerbtem Objekttyp
		testACE{typ: aceAllowedObject, mask: 0x20, object: right, sid: testSID(1110)},                               // Schreibrecht auf ein Attribut mit dieser Kennung
	)
	got, err := controlAccessTrustees(sd, right)
	if err != nil {
		t.Fatal(err)
	}
	have := map[uint32]bool{}
	for _, s := range got {
		rid, _ := sidRID(s)
		have[rid] = true
	}
	for rid, want := range map[uint32]bool{1101: true, 1102: false, 1103: true, 1104: true, 1105: false, 1106: false, 1107: false, 1108: true,
		1109: true, 1110: false} {
		if have[rid] != want {
			t.Errorf("RID %d: berechtigt=%v, erwartet %v", rid, have[rid], want)
		}
	}
	// Abgeschnitten, ohne DACL, zu kurz: ein Fehler, nie eine leere Liste.
	noDACL := append([]byte{}, sd[:20]...)
	binary.LittleEndian.PutUint32(noDACL[16:], 0)
	for name, bad := range map[string][]byte{"abgeschnitten": sd[:len(sd)-5], "ohne DACL": noDACL, "zu kurz": sd[:10], "leer": nil} {
		if got, err := controlAccessTrustees(bad, right); err == nil {
			t.Errorf("%s: kein Fehler (%d Berechtigte)", name, len(got))
		}
	}
}

// Ist die Zugriffsliste nicht lesbar, sagt die Rechteprüfung das; das
// Merkmal gilt dann als ungeprüft, nicht als „niemand“.
func TestReplikationsrechtNichtLesbar(t *testing.T) {
	d := &Directory{BaseDN: "OU=Firma,DC=firma,DC=example", replCache: &replState{sids: map[string]bool{}, err: ErrNotFound}}
	c := d.ReplicationCheck()
	if c.State != "ungeprueft" || c.Detail == "" || c.Scope != "DC=firma,DC=example" {
		t.Errorf("Prüfpunkt: %+v", c)
	}
	d.replCache = &replState{sids: map[string]bool{string(testSID(1101)): true}}
	if c := d.ReplicationCheck(); c.State != "ok" {
		t.Errorf("Prüfpunkt lesbar: %+v", c)
	}
	if !d.replicationHolder(nil, testSID(1101)) || d.replicationHolder(testSID(1102)) {
		t.Error("Berechtigte falsch erkannt")
	}
}

// Dienstkonten und Konten mit Delegierung erkennt schon der gelesene Eintrag.
func TestMerkmaleAmEintrag(t *testing.T) {
	entry := func(attrs map[string][]string) *ldap.Entry {
		return ldap.NewEntry("CN=x,OU=Firma,DC=firma,DC=example", attrs)
	}
	for name, c := range map[string]struct {
		attrs map[string][]string
		want  bool
	}{
		"gewöhnlich":                {map[string][]string{"userAccountControl": {"512"}}, false},
		"deaktiviert":               {map[string][]string{"userAccountControl": {"514"}}, false},
		"SPN":                       {map[string][]string{"userAccountControl": {"512"}, "servicePrincipalName": {"HTTP/web.firma.example"}}, true},
		"Delegierung an alle":       {map[string][]string{"userAccountControl": {"524800"}}, true},
		"Delegierung mit Protokoll": {map[string][]string{"userAccountControl": {"16777728"}}, true},
		"Delegierung an Dienste":    {map[string][]string{"userAccountControl": {"512"}, "msDS-AllowedToDelegateTo": {"HTTP/web.firma.example"}}, true},
		"nicht delegierbar":         {map[string][]string{"userAccountControl": {"1049088"}}, false},
	} {
		if a := toAccount(entry(c.attrs)); a.Protected != c.want {
			t.Errorf("%s: geschützt=%v (%s), erwartet %v", name, a.Protected, a.ProtectReason, c.want)
		}
	}
	for name, want := range map[string]bool{"DnsAdmins": true, "dnsadmins": true, " Exchange Trusted Subsystem": true, "Organization Management": true,
		"Exchange Windows Permissions": true, "DnsUpdateProxy": false, "Recipient Management": false, "": false} {
		if got := privilegedName(entry(map[string][]string{"sAMAccountName": {name}})) != ""; got != want {
			t.Errorf("Gruppe %q: privilegiert=%v, erwartet %v", name, got, want)
		}
	}
	// Hyper-V-Administratoren nur als eingebaute Gruppe (S-1-5-32-578).
	if privilegedSID([]byte{1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x42, 2, 0, 0}) == "" {
		t.Error("S-1-5-32-578 nicht erkannt")
	}
	if privilegedSID(testSID(578)) != "" {
		t.Error("RID 578 in der Domäne als eingebaute Gruppe gewertet")
	}
	// Protected Users (525) schützt ein Konto nicht.
	if privilegedSID(testSID(525)) != "" {
		t.Error("Protected Users gilt als privilegiert")
	}
}
