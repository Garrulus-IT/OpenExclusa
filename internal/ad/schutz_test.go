// SPDX-License-Identifier: AGPL-3.0-only

package ad

import "testing"

// Rollengruppen werden wie im Verzeichnis verglichen: Schreibweise und
// Leerzeichen des eingetragenen DN dürfen den Schutz nicht aushebeln.
func TestRollengruppeVergleich(t *testing.T) {
	d := &Directory{Policy: Policy{RoleGroups: []string{"CN=Exclusa-Admins, OU=Gruppen,DC=firma,DC=example"}}}
	for dn, want := range map[string]bool{
		"cn=exclusa-admins,ou=gruppen,dc=firma,dc=example":   true,
		"CN=Exclusa-Admins,OU=Gruppen,DC=firma,DC=example":   true,
		"CN=Exclusa-Leser,OU=Gruppen,DC=firma,DC=example":    false,
		"CN=Exclusa-Admins,OU=Andere,DC=firma,DC=example":    false,
		"CN=Exclusa-Admins\\,OU=Gruppen,DC=firma,DC=example": false,
	} {
		if got := d.isRoleGroupDN(dn); got != want {
			t.Errorf("%s: %v, erwartet %v", dn, got, want)
		}
	}
}

// Was eine Schutzregel ablehnt, erkennt der Server an Denied (und nur das).
func TestDenied(t *testing.T) {
	for _, err := range []error{ErrProtected, ErrPrivGroup, ErrRoleGroup, ErrShieldGroup, ErrShieldOU, ErrKeepMember} {
		if !Denied(err) {
			t.Errorf("%v nicht als Ablehnung erkannt", err)
		}
	}
	if Denied(ErrNotFound) || Denied(ErrOutside) || Denied(nil) {
		t.Error("anderer Fehler als Ablehnung des Schutzes gewertet")
	}
}
