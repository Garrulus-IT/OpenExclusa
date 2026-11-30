// SPDX-License-Identifier: AGPL-3.0-only

package verzeichnis

// Personen für die Ausgabe von Geräten: Empfänger ohne Konto. Gelesen werden
// nur Name, Kennung (objectGUID), Mail, Abteilung, Büro und „gesperrt“.
// Einträge ohne objectGUID werden übergangen: Der Schlüssel ist die
// unveränderliche Kennung, nicht der Anmeldename.

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"
)

// Person ist ein Eintrag aus dem Verzeichnis, schon begrenzt und gesäubert.
type Person struct {
	ID        string // objectGUID als 32 Hexziffern
	Name      string
	Mail      string
	Abteilung string
	Buero     string
	Gesperrt  bool
}

// MaxPersonen begrenzt einen Abgleich (fremde Eingabe).
const MaxPersonen = 50000

var personAttrs = []string{"objectGUID", "displayName", "cn", "mail", "department", "departmentNumber", "physicalDeliveryOfficeName", "userAccountControl"}

// Personen liest alle Benutzer unterhalb der Basis, seitenweise.
func (c Config) Personen(ctx context.Context) ([]Person, error) {
	conn, err := c.serviceBind(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	req := ldap.NewSearchRequest(c.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, MaxPersonen+1, 120, false,
		"(&(objectClass=user)(objectGUID=*))", personAttrs, nil)
	res, err := conn.SearchWithPaging(req, 500)
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return nil, fmt.Errorf("Suche: %w", err)
	}
	if res == nil {
		return nil, errors.New("Suche ohne Ergebnis")
	}
	if len(res.Entries) > MaxPersonen {
		return nil, fmt.Errorf("mehr als %d Einträge; Basis enger fassen", MaxPersonen)
	}
	out := make([]Person, 0, len(res.Entries))
	seen := map[string]bool{}
	for _, e := range res.Entries {
		p, ok := PersonAus(e.GetRawAttributeValue("objectGUID"), e.GetAttributeValue("displayName"), e.GetAttributeValue("cn"),
			e.GetAttributeValue("mail"), first(e.GetAttributeValue("department"), e.GetAttributeValue("departmentNumber")),
			e.GetAttributeValue("physicalDeliveryOfficeName"), e.GetAttributeValue("userAccountControl"))
		if !ok || seen[p.ID] {
			continue
		}
		seen[p.ID] = true
		out = append(out, p)
	}
	return out, nil
}

func first(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// PersonAus baut eine Person aus den Werten eines Eintrags. Alles ist fremde
// Eingabe: Steuerzeichen raus, Länge begrenzen, Mail nur mit genau einem @.
func PersonAus(guid []byte, displayName, cn, mail, abteilung, buero, uac string) (Person, bool) {
	if len(guid) != 16 {
		return Person{}, false
	}
	p := Person{ID: hex.EncodeToString(guid)}
	p.Name = Saeubern(displayName, 200)
	if p.Name == "" {
		p.Name = Saeubern(cn, 200)
	}
	if p.Name == "" {
		return Person{}, false
	}
	if m := Saeubern(mail, 254); strings.Count(m, "@") == 1 && !strings.ContainsAny(m, " \t") && !strings.HasPrefix(m, "@") && !strings.HasSuffix(m, "@") {
		p.Mail = m
	}
	p.Abteilung = Saeubern(abteilung, 200)
	p.Buero = Saeubern(buero, 200)
	if n, err := strconv.Atoi(strings.TrimSpace(uac)); err == nil && n&2 != 0 {
		p.Gesperrt = true
	}
	return p, true
}

// Saeubern: gültiges UTF-8, ohne Steuer- und Formatzeichen, Leerraum
// zusammengefasst, höchstens max Zeichen.
func Saeubern(s string, max int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "")
	}
	var b strings.Builder
	space := false
	for _, r := range s {
		switch {
		case unicode.IsSpace(r):
			space = b.Len() > 0
			continue
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteRune(r)
	}
	out := b.String()
	if utf8.RuneCountInString(out) > max {
		out = strings.TrimSpace(string([]rune(out)[:max]))
	}
	return out
}
