// SPDX-License-Identifier: AGPL-3.0-only

package ad

import (
	"errors"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// Anmeldename (UPN) und Mail-Adresse eines Kontos: Andere Programme ordnen
// Konten darüber zu. OpenExclusa schreibt deshalb nur UPN-Endungen, die das
// Verzeichnis selbst kennt, und nur Mail-Adressen aus den Domänen, die für
// die Anbindung eingetragen sind.

// Fehler, die der Server in Meldungen übersetzt.
var (
	ErrUPNSuffix  = errors.New("Diese UPN-Endung kennt das Verzeichnis nicht: Erlaubt sind der Name der Domäne und die Endungen, die im Verzeichnis für die Gesamtstruktur oder für die Organisationseinheit eingetragen sind")
	ErrMailDomain = errors.New("Die Domäne dieser Mail-Adresse ist für die Anbindung nicht eingetragen (Verwaltung › Active Directory › Mail-Domänen)")
)

// domainName: DNS-Name der Domäne aus den DC-Bestandteilen des DN.
func domainName(dn string) string {
	p, err := ldap.ParseDN(dn)
	if err != nil {
		return ""
	}
	var parts []string
	for _, r := range p.RDNs {
		if len(r.Attributes) > 0 && strings.EqualFold(r.Attributes[0].Type, "DC") {
			parts = append(parts, strings.ToLower(r.Attributes[0].Value))
		}
	}
	return strings.Join(parts, ".")
}

// UPNSuffixes liefert die erlaubten UPN-Endungen für Konten in der OU: den
// DNS-Namen der Domäne, die Endungen der Gesamtstruktur (uPNSuffixes an
// CN=Partitions der Konfiguration) und die der OU selbst. Ohne ouDN nur die
// ersten beiden. Ist die Konfiguration nicht lesbar, bleibt es beim Namen der
// Domäne und den Endungen der OU.
func (d *Directory) UPNSuffixes(ouDN string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		v = strings.ToLower(strings.TrimSpace(v))
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	add(domainName(d.domainHead()))
	root, err := d.Conn.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 20, false, "(objectClass=*)",
		[]string{"configurationNamingContext"}, nil))
	if err == nil && len(root.Entries) == 1 {
		if cfg := root.Entries[0].GetAttributeValue("configurationNamingContext"); cfg != "" {
			if e, err := d.searchOne("CN=Partitions,"+cfg, ldap.ScopeBaseObject, "(objectClass=*)", []string{"uPNSuffixes"}); err == nil {
				for _, v := range e.GetAttributeValues("uPNSuffixes") {
					add(v)
				}
			}
		}
	}
	if ouDN != "" {
		e, err := d.searchOne(ouDN, ldap.ScopeBaseObject, "(objectClass=*)", []string{"uPNSuffixes"})
		if err != nil {
			return nil, err
		}
		for _, v := range e.GetAttributeValues("uPNSuffixes") {
			add(v)
		}
	}
	return out, nil
}

// checkUPNSuffix: Ist die Endung für Konten in der OU erlaubt? Leer heißt:
// kein UPN, das ist erlaubt.
func (d *Directory) checkUPNSuffix(suffix, ouDN string) error {
	suffix = strings.ToLower(strings.TrimSpace(suffix))
	if suffix == "" {
		return nil
	}
	allowed, err := d.UPNSuffixes(ouDN)
	if err != nil {
		return err
	}
	for _, a := range allowed {
		if a == suffix {
			return nil
		}
	}
	return ErrUPNSuffix
}

// CheckUPNSuffix prüft eine Endung für die OU (für Vorlagen).
func (d *Directory) CheckUPNSuffix(suffix, ouDN string) error { return d.checkUPNSuffix(suffix, ouDN) }

// upnSuffix: der Teil nach dem letzten @.
func upnSuffix(upn string) string {
	if i := strings.LastIndex(upn, "@"); i >= 0 {
		return upn[i+1:]
	}
	return ""
}

// checkMail: Die Domäne der Adresse muss für die Anbindung eingetragen sein.
// Eine leere Adresse (Attribut löschen) ist erlaubt.
func (d *Directory) checkMail(addr string) error {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil
	}
	i := strings.LastIndex(addr, "@")
	if i <= 0 || i == len(addr)-1 {
		return ErrMailDomain
	}
	dom := strings.ToLower(addr[i+1:])
	for _, a := range d.Policy.MailDomains {
		if strings.ToLower(strings.TrimSpace(a)) == dom {
			return nil
		}
	}
	return ErrMailDomain
}
