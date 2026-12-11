// SPDX-License-Identifier: AGPL-3.0-only

package ad

import (
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// Rechteprüfung des Dienstkontos: Was braucht es, was hat es, was hat es zu
// viel? Grundlage sind die Angaben, die das AD selbst für das angemeldete
// Konto ausrechnet (tokenGroups, allowedAttributesEffective,
// allowedChildClassesEffective). Was sich so nicht feststellen lässt (das
// erweiterte Recht „Kennwort zurücksetzen“), steht als „ungeprüft“ im Bericht.

// Check ist ein Prüfpunkt.
type Check struct {
	Key    string `json:"schluessel"`
	Title  string `json:"titel"`
	Scope  string `json:"bereich"`
	State  string `json:"zustand"` // ok, fehlt, zuviel, ungeprueft
	Detail string `json:"hinweis,omitempty"`
}

// Report ist das Ergebnis.
type Report struct {
	Account     string  `json:"dienstkonto"`
	Privileged  string  `json:"privilegiert,omitempty"`
	Checks      []Check `json:"punkte"`
	WriteLocked bool    `json:"schreiben_gesperrt"`
}

// ReleaseInfo ist eine freigegebene OU für die Prüfung.
type ReleaseInfo struct {
	DN    string
	Write bool
}

// CheckRights prüft das Dienstkonto gegen die Freigaben.
func (d *Directory) CheckRights(releases []ReleaseInfo) (Report, error) {
	r := Report{Account: d.BindDN}
	self, err := d.searchOne(d.BindDN, ldap.ScopeBaseObject, "(objectClass=*)", []string{"objectGUID", "adminCount", "objectSid"})
	if err != nil {
		return r, err
	}
	guid := self.GetRawAttributeValue("objectGUID")
	priv, err := d.privilegedMembership(guid)
	if err != nil {
		return r, err
	}
	if rid, ok := sidRID(self.GetRawAttributeValue("objectSid")); ok {
		if name, bad := privilegedRIDs[rid]; bad {
			priv = name
		}
	}
	if priv != "" {
		r.Privileged = priv
		r.WriteLocked = true
		r.Checks = append(r.Checks, Check{Key: "privilegiert", Title: "Keine privilegierte Gruppe", Scope: "Domäne", State: "zuviel",
			Detail: "Das Dienstkonto ist Mitglied von „" + priv + "“. Wer OpenExclusa übernimmt, hätte damit die Domäne. Ändern ist gesperrt, bis das Konto nur noch delegierte Rechte hat."})
	} else {
		r.Checks = append(r.Checks, Check{Key: "privilegiert", Title: "Keine privilegierte Gruppe", Scope: "Domäne", State: "ok"})
	}
	if self.GetAttributeValue("adminCount") == "1" {
		r.Checks = append(r.Checks, Check{Key: "admincount", Title: "Nicht durch AdminSDHolder geschützt", Scope: "Domäne", State: "zuviel",
			Detail: "adminCount=1: Das Konto war oder ist in einer geschützten Gruppe. Bitte prüfen und auf 0 setzen, wenn es nicht mehr nötig ist."})
	}
	// Zu viel: Darf das Konto Gruppenmitgliedschaften der Domänen-Admins ändern?
	if da, err := d.wellKnownGroup(512); err == nil && da != "" {
		if attrs, err := d.effective(da, "allowedAttributesEffective"); err == nil && has(attrs, "member") {
			r.WriteLocked = true
			r.Checks = append(r.Checks, Check{Key: "domaenen_admins", Title: "Darf Domänen-Admins nicht ändern", Scope: da, State: "zuviel",
				Detail: "Das Dienstkonto darf die Mitglieder der Domänen-Admins ändern."})
		} else {
			r.Checks = append(r.Checks, Check{Key: "domaenen_admins", Title: "Darf Domänen-Admins nicht ändern", Scope: da, State: "ok"})
		}
	}
	// Zu viel: Rechte auf dem Domänenkopf (z. B. GPO-Verknüpfung, Ändern der Domäne).
	if attrs, err := d.effective(d.BaseDN, "allowedAttributesEffective"); err == nil {
		bad := []string{}
		for _, a := range []string{"gPLink", "nTSecurityDescriptor", "msDS-Behavior-Version"} {
			if has(attrs, a) {
				bad = append(bad, a)
			}
		}
		if len(bad) > 0 {
			r.Checks = append(r.Checks, Check{Key: "domaene", Title: "Keine Rechte am Domänenkopf", Scope: d.BaseDN, State: "zuviel",
				Detail: "Darf ändern: " + strings.Join(bad, ", ")})
		} else {
			r.Checks = append(r.Checks, Check{Key: "domaene", Title: "Keine Rechte am Domänenkopf", Scope: d.BaseDN, State: "ok"})
		}
	}
	// Schutz: Lässt sich feststellen, wer das Replikationsrecht hat?
	r.Checks = append(r.Checks, d.ReplicationCheck())
	for _, rel := range releases {
		if !rel.Write {
			if _, err := d.searchOne(rel.DN, ldap.ScopeBaseObject, "(objectClass=*)", []string{"objectGUID"}); err != nil {
				r.Checks = append(r.Checks, Check{Key: "lesen", Title: "Lesen", Scope: rel.DN, State: "fehlt", Detail: err.Error()})
			} else {
				r.Checks = append(r.Checks, Check{Key: "lesen", Title: "Lesen", Scope: rel.DN, State: "ok"})
			}
			continue
		}
		classes, err := d.effective(rel.DN, "allowedChildClassesEffective")
		state := "fehlt"
		if err == nil && has(classes, "user") {
			state = "ok"
		}
		r.Checks = append(r.Checks, Check{Key: "anlegen", Title: "Benutzer anlegen", Scope: rel.DN, State: state})
		// Gruppen anlegen ist eine Zugabe: Fehlt das Recht, fehlt nichts
		// für die Kontenverwaltung.
		if err == nil && has(classes, "group") {
			r.Checks = append(r.Checks, Check{Key: "gruppe_anlegen", Title: "Gruppen anlegen", Scope: rel.DN, State: "ok"})
		} else {
			r.Checks = append(r.Checks, Check{Key: "gruppe_anlegen", Title: "Gruppen anlegen", Scope: rel.DN, State: "ungeprueft",
				Detail: "Nur nötig, wenn Admins in dieser OU Gruppen anlegen sollen (rechte-delegieren.ps1, Modus GruppenAnlegen)"})
		}
		sample, err := d.Conn.Search(ldap.NewSearchRequest(rel.DN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, 20, false,
			"(&(objectCategory=person)(objectClass=user))", []string{"allowedAttributesEffective"}, nil))
		// Mehr als ein Konto in der OU: Das AD meldet „Größengrenze
		// überschritten“ und liefert trotzdem das erste.
		if err != nil && ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) && sample != nil {
			err = nil
		}
		if err != nil || len(sample.Entries) == 0 {
			for _, k := range []string{"Entsperren (lockoutTime)", "Aktivieren und Deaktivieren (userAccountControl)", "Kennwortwechsel erzwingen (pwdLastSet)",
				"Ablaufdatum und Austritt (accountExpires)", "Angaben pflegen (description, title, department …)"} {
				r.Checks = append(r.Checks, Check{Key: "konto", Title: k, Scope: rel.DN, State: "ungeprueft",
					Detail: "Kein Konto in der OU, an dem sich die Rechte ablesen lassen."})
			}
		} else {
			attrs := sample.Entries[0].GetAttributeValues("allowedAttributesEffective")
			for _, k := range []struct{ attr, title string }{{"lockoutTime", "Entsperren (lockoutTime)"},
				{"userAccountControl", "Aktivieren und Deaktivieren (userAccountControl)"}, {"pwdLastSet", "Kennwortwechsel erzwingen (pwdLastSet)"},
				{"accountExpires", "Ablaufdatum und Austritt (accountExpires)"}, {"description", "Angaben pflegen (description, title, department …)"}} {
				st := "fehlt"
				if has(attrs, k.attr) {
					st = "ok"
				}
				r.Checks = append(r.Checks, Check{Key: "konto", Title: k.title, Scope: rel.DN, State: st})
			}
			extra := []string{}
			for _, a := range []string{"nTSecurityDescriptor", "servicePrincipalName", "msDS-AllowedToDelegateTo", "userCertificate", "altSecurityIdentities"} {
				if has(attrs, a) {
					extra = append(extra, a)
				}
			}
			if len(extra) > 0 {
				r.Checks = append(r.Checks, Check{Key: "konto_zuviel", Title: "Keine heiklen Attribute", Scope: rel.DN, State: "zuviel",
					Detail: "Darf ändern: " + strings.Join(extra, ", ") + ". OpenExclusa braucht das nicht; Vollzugriff auf die OU ist mehr als nötig."})
			} else {
				r.Checks = append(r.Checks, Check{Key: "konto_zuviel", Title: "Keine heiklen Attribute", Scope: rel.DN, State: "ok"})
			}
		}
		r.Checks = append(r.Checks, Check{Key: "kennwort", Title: "Kennwort zurücksetzen (erweitertes Recht)", Scope: rel.DN, State: "ungeprueft",
			Detail: "Das AD meldet dieses Recht nicht als Attribut. Es zeigt sich beim ersten Zurücksetzen; fehlt es, nennt OpenExclusa das."})
	}
	return r, nil
}

func has(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

func (d *Directory) effective(dn, attr string) ([]string, error) {
	e, err := d.searchOne(dn, ldap.ScopeBaseObject, "(objectClass=*)", []string{attr})
	if err != nil {
		return nil, err
	}
	return e.GetAttributeValues(attr), nil
}

// wellKnownGroup findet die Gruppe mit der RID in der Domäne.
func (d *Directory) wellKnownGroup(rid uint32) (string, error) {
	res, err := d.Conn.Search(ldap.NewSearchRequest(d.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 50, 20, false,
		"(&(objectClass=group)(isCriticalSystemObject=TRUE))", []string{"objectSid"}, nil))
	if err != nil {
		return "", err
	}
	for _, e := range res.Entries {
		if r, ok := sidRID(e.GetRawAttributeValue("objectSid")); ok && r == rid && !sidIsBuiltin(e.GetRawAttributeValue("objectSid")) {
			return e.DN, nil
		}
	}
	return "", nil
}
