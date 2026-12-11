// SPDX-License-Identifier: AGPL-3.0-only

package demoad

import (
	"encoding/binary"
	"encoding/hex"
	"strings"

	ber "github.com/go-asn1-ber/asn1-ber"
)

// Was das Beispiel-AD für den Schutz von OpenExclusa nachbildet: den
// Namenskontext der Konfiguration, das erweiterte Recht zum Abrufen der
// Kennwörter (DS-Replication-Get-Changes-All) und die Zugriffsliste des
// Domänenkopfs. Wer das Recht hat, steht am Konto oder an der Gruppe im
// Merker „oe-replikation“ (kein Attribut eines echten AD).

// replikationsRecht: Kennung des Rechts wie in jedem AD.
const replikationsRecht = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"

func (v *Verzeichnis) konfiguration() string { return "CN=Configuration," + v.kopf.dn() }

// rechteSuche beantwortet die Suche im Container der erweiterten Rechte.
func (v *Verzeichnis) rechteSuche(id int64, basis string) ([]*ber.Packet, bool) {
	if !strings.EqualFold(basis, "CN=Extended-Rights,"+v.konfiguration()) {
		return nil, false
	}
	p := nachricht(id)
	r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 4, nil, "Eintrag")
	r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "CN=DS-Replication-Get-Changes-All,"+basis, "dn"))
	al := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Attribute")
	al.AppendChild(attribut("cn", []string{"DS-Replication-Get-Changes-All"}))
	al.AppendChild(attribut("rightsGuid", []string{replikationsRecht}))
	r.AppendChild(al)
	p.AppendChild(r)
	return []*ber.Packet{p, ergebnis(id, 5, rcOK, "")}, true
}

// guidBinaer: Kennung in der Schreibweise des AD (die ersten drei Gruppen
// mit dem niederwertigen Byte zuerst).
func guidBinaer(s string) []byte {
	raw, _ := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	b := make([]byte, 16)
	binary.LittleEndian.PutUint32(b[0:4], binary.BigEndian.Uint32(raw[0:4]))
	binary.LittleEndian.PutUint16(b[4:6], binary.BigEndian.Uint16(raw[4:6]))
	binary.LittleEndian.PutUint16(b[6:8], binary.BigEndian.Uint16(raw[6:8]))
	copy(b[8:], raw[8:])
	return b
}

// zugriffsliste baut die Sicherheitsbeschreibung des Domänenkopfs (nur DACL):
// Vollzugriff für die Administratoren, das Replikationsrecht für die
// Domänencontroller und für jeden Eintrag mit dem Merker.
func (v *Verzeichnis) zugriffsliste() string {
	var aces []byte
	n := 0
	ace := func(typ byte, body []byte) {
		h := []byte{typ, 0, 0, 0}
		binary.LittleEndian.PutUint16(h[2:], uint16(4+len(body)))
		aces = append(append(aces, h...), body...)
		n++
	}
	maske := func(m uint32) []byte { b := make([]byte, 4); binary.LittleEndian.PutUint32(b, m); return b }
	ace(0, append(maske(0xF01FF), builtinSID(544)...))
	recht := func(sid []byte) {
		body := append(maske(0x100), 1, 0, 0, 0)
		body = append(body, guidBinaer(replikationsRecht)...)
		ace(5, append(body, sid...))
	}
	recht(v.sidMit(516))
	for _, e := range v.alle {
		if e.sid != nil && e.get("oe-replikation") == "1" {
			recht(e.sid)
		}
	}
	acl := []byte{4, 0, 0, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint16(acl[2:], uint16(8+len(aces)))
	binary.LittleEndian.PutUint16(acl[4:], uint16(n))
	sd := make([]byte, 20)
	sd[0] = 1
	binary.LittleEndian.PutUint16(sd[2:], 0x8004)
	binary.LittleEndian.PutUint32(sd[16:], 20)
	return string(append(append(sd, acl...), aces...))
}
