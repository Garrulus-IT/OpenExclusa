// SPDX-License-Identifier: AGPL-3.0-only

package ad

import (
	"sort"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// „Wer hat Zugriff?“ und „Warum hat die Person das?“: Mitglieder einer
// Gruppe samt verschachtelter Gruppen und umgekehrt die Gruppen eines Kontos
// mit dem Weg dorthin. Nur lesend. Nicht enthalten ist die primäre Gruppe
// eines Kontos (meist „Domänen-Benutzer“); das Verzeichnis führt sie nicht
// als Mitgliedschaft.

// Member ist ein Mitglied einer Gruppe.
type Member struct {
	GUID     string `json:"id"`
	DN       string `json:"dn"`
	Name     string `json:"name"`
	Login    string `json:"anmeldename,omitempty"`
	Kind     string `json:"art"` // konto, gruppe, rechner, sonst
	Disabled bool   `json:"deaktiviert,omitempty"`
	// Via: die Gruppen von der gefragten Gruppe bis zu der, in der das Objekt
	// unmittelbar Mitglied ist (leer: unmittelbares Mitglied).
	Via []string `json:"ueber"`
	// ViaDN: derselbe Weg als DNs, für die Prüfung der Freigaben im Server.
	ViaDN []string `json:"-"`
}

// GroupInfo beschreibt eine Gruppe für die Übersicht.
type GroupInfo struct {
	Group
	Description string `json:"beschreibung,omitempty"`
	Kind        string `json:"art"`        // sicherheit, verteiler
	Members     int    `json:"mitglieder"` // unmittelbare Mitglieder
	MembersMore bool   `json:"mitglieder_mehr,omitempty"`
	Mail        string `json:"mail,omitempty"`
	// RoleGroup: Die Gruppe gibt in OpenExclusa eine Rolle.
	RoleGroup bool `json:"mit_rolle,omitempty"`
}

var memberAttrs = []string{"objectGUID", "objectClass", "cn", "sAMAccountName", "userAccountControl", "displayName"}

const (
	maxNestedGroups = 60
	maxPathGroups   = 200
)

func memberKind(e *ldap.Entry) string {
	cls := map[string]bool{}
	for _, c := range e.GetAttributeValues("objectClass") {
		cls[strings.ToLower(c)] = true
	}
	switch {
	case cls["group"]:
		return "gruppe"
	case cls["computer"]:
		return "rechner"
	case cls["user"]:
		return "konto"
	}
	return "sonst"
}

// GroupMembers liefert die Mitglieder der Gruppe, auch die über
// verschachtelte Gruppen, je mit dem kürzesten Weg. more: Die Liste ist
// gekürzt (limit erreicht oder zu viele verschachtelte Gruppen).
func (d *Directory) GroupMembers(group []byte, limit int) (Group, []Member, bool, error) {
	root, err := d.GroupByGUID(group)
	if err != nil {
		return Group{}, nil, false, err
	}
	type step struct {
		dn    string
		via   []string
		viaDN []string
	}
	queue := []step{{dn: root.DN}}
	seen := map[string]bool{strings.ToLower(root.DN): true}
	var out []Member
	more := false
	for n := 0; len(queue) > 0; n++ {
		if n >= maxNestedGroups {
			more = true
			break
		}
		cur := queue[0]
		queue = queue[1:]
		res, err := d.Conn.SearchWithPaging(ldap.NewSearchRequest(d.domainHead(), ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, limit+1, 60, false,
			"(memberOf="+ldap.EscapeFilter(cur.dn)+")", memberAttrs, nil), 500)
		if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			return root, nil, false, explain(err)
		}
		if err != nil {
			more = true
		}
		if res == nil {
			continue
		}
		for _, e := range res.Entries {
			key := strings.ToLower(e.DN)
			if seen[key] {
				continue
			}
			seen[key] = true
			m := Member{GUID: GUIDString(e.GetRawAttributeValue("objectGUID")), DN: e.DN, Name: e.GetAttributeValue("displayName"),
				Login: e.GetAttributeValue("sAMAccountName"), Kind: memberKind(e), Via: append([]string{}, cur.via...),
				ViaDN: append([]string{}, cur.viaDN...)}
			if m.Name == "" {
				m.Name = e.GetAttributeValue("cn")
			}
			if uac, err := strconv.Atoi(e.GetAttributeValue("userAccountControl")); err == nil && m.Kind != "gruppe" {
				m.Disabled = uac&uacDisabled != 0
			}
			if len(out) >= limit {
				more = true
				break
			}
			out = append(out, m)
			if m.Kind == "gruppe" {
				queue = append(queue, step{dn: e.DN, via: append(append([]string{}, cur.via...), e.GetAttributeValue("cn")),
					viaDN: append(append([]string{}, cur.viaDN...), e.DN)})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].Kind == "gruppe") != (out[j].Kind == "gruppe") {
			return out[i].Kind == "gruppe"
		}
		if len(out[i].Via) != len(out[j].Via) {
			return len(out[i].Via) < len(out[j].Via)
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return root, out, more, nil
}

// GroupPath ist eine Gruppe, in der ein Konto wirksam Mitglied ist.
type GroupPath struct {
	Group
	// Via: die Gruppen vom Konto bis vor diese Gruppe (leer: unmittelbar).
	Via []string `json:"ueber"`
	// ViaDN: derselbe Weg als DNs.
	ViaDN []string `json:"-"`
}

// MembershipPaths liefert alle Gruppen, in denen das Objekt unmittelbar oder
// über verschachtelte Gruppen Mitglied ist, je mit dem kürzesten Weg.
func (d *Directory) MembershipPaths(object []byte) ([]GroupPath, bool, error) {
	e, err := d.ByGUID(object, []string{"objectGUID"})
	if err != nil {
		return nil, false, err
	}
	type step struct {
		dn    string
		via   []string
		viaDN []string
	}
	queue := []step{{dn: e.DN}}
	seen := map[string]bool{}
	var out []GroupPath
	more := false
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		res, err := d.Conn.SearchWithPaging(ldap.NewSearchRequest(d.domainHead(), ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 60, false,
			"(&(objectClass=group)(member="+ldap.EscapeFilter(cur.dn)+"))", groupAttrs, nil), 500)
		if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			return nil, false, explain(err)
		}
		if res == nil {
			continue
		}
		for _, g := range res.Entries {
			key := strings.ToLower(g.DN)
			if seen[key] {
				continue
			}
			if len(out) >= maxPathGroups {
				more = true
				break
			}
			seen[key] = true
			p := GroupPath{Group: Group{GUID: GUIDString(g.GetRawAttributeValue("objectGUID")), DN: g.DN, Name: g.GetAttributeValue("cn")},
				Via: append([]string{}, cur.via...), ViaDN: append([]string{}, cur.viaDN...)}
			if rid, ok := sidRID(g.GetRawAttributeValue("objectSid")); ok {
				_, p.Privileged = privilegedRIDs[rid]
			}
			if g.GetAttributeValue("adminCount") == "1" || d.isRoleGroupDN(g.DN) {
				p.Privileged = true
			}
			out = append(out, p)
			queue = append(queue, step{dn: g.DN, via: append(append([]string{}, cur.via...), p.Name),
				viaDN: append(append([]string{}, cur.viaDN...), g.DN)})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if len(out[i].Via) != len(out[j].Via) {
			return len(out[i].Via) < len(out[j].Via)
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, more, nil
}

// GroupOverview listet die Gruppen unter den angegebenen DNs mit Art,
// Beschreibung und der Zahl unmittelbarer Mitglieder.
func (d *Directory) GroupOverview(bases []string, limit int) ([]GroupInfo, error) {
	attrs := append(append([]string{}, groupAttrs...), "description", "groupType", "member", "mail")
	var out []GroupInfo
	seen := map[string]bool{}
	for _, b := range bases {
		res, err := d.Conn.SearchWithPaging(ldap.NewSearchRequest(b, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, limit, 60, false,
			"(objectClass=group)", attrs, nil), 200)
		if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
				continue
			}
			return nil, explain(err)
		}
		if res == nil {
			continue
		}
		for _, e := range res.Entries {
			if seen[strings.ToLower(e.DN)] {
				continue
			}
			seen[strings.ToLower(e.DN)] = true
			g := GroupInfo{Group: Group{GUID: GUIDString(e.GetRawAttributeValue("objectGUID")), DN: e.DN, Name: e.GetAttributeValue("cn")},
				Description: e.GetAttributeValue("description"), Kind: GroupSecurity, Mail: e.GetAttributeValue("mail")}
			if t, err := strconv.ParseInt(e.GetAttributeValue("groupType"), 10, 64); err == nil && t&0x80000000 == 0 {
				g.Kind = GroupDistribution
			}
			g.Members = len(e.GetAttributeValues("member"))
			// Große Gruppen liefert das AD in Abschnitten („member;range=0-1499“).
			for _, a := range e.Attributes {
				if strings.HasPrefix(strings.ToLower(a.Name), "member;range=") {
					g.Members, g.MembersMore = len(a.Values), true
				}
			}
			if rid, ok := sidRID(e.GetRawAttributeValue("objectSid")); ok {
				_, g.Privileged = privilegedRIDs[rid]
			}
			g.RoleGroup = d.isRoleGroupDN(e.DN)
			if e.GetAttributeValue("adminCount") == "1" || g.RoleGroup {
				g.Privileged = true
			}
			if !g.Privileged && len(res.Entries) <= 300 {
				g.Privileged = d.groupVerdict(e, true) != nil
			}
			out = append(out, g)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}

// AllAccounts liest alle Benutzerkonten unter den angegebenen DNs, mit ihren
// unmittelbaren Gruppen und dem schnellen Schutz (wie Search), höchstens max.
// more: Es gibt mehr Konten.
func (d *Directory) AllAccounts(bases []string, max int) ([]Account, bool, error) {
	seen := map[string]bool{}
	var out []Account
	for _, b := range bases {
		res, err := d.Conn.SearchWithPaging(ldap.NewSearchRequest(b, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, max+1, 120, false,
			"(&(objectCategory=person)(objectClass=user))", accountAttrs, nil), 500)
		if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
				continue
			}
			return nil, false, explain(err)
		}
		if res == nil {
			continue
		}
		for _, e := range res.Entries {
			a := toAccount(e)
			if seen[a.GUID] {
				continue
			}
			if len(out) >= max {
				return out, true, nil
			}
			if err := d.quick(&a); err != nil {
				return nil, false, err
			}
			seen[a.GUID] = true
			out = append(out, a)
		}
	}
	return out, false, nil
}
