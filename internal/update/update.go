// SPDX-License-Identifier: AGPL-3.0-only

// Package update prüft heruntergeladene Pakete, bevor der Betreiber sie
// installiert: Die Datei SHA256SUMS muss mit einem vertrauten Ed25519-Schlüssel
// signiert sein (SHA256SUMS.sig), das Paket muss darin mit seiner Prüfsumme
// stehen, und die Version muss neuer sein als die laufende.
//
// Vertraute Schlüssel stehen in schluessel.pub (eingebaut). Die Datei ist leer,
// bis Garrulus IT den echten Schlüssel offline erzeugt hat (docs/betrieb.md); bis dahin
// lehnt `openexclusa paket-pruefen` jedes Paket ab, außer mit einem
// ausdrücklich angegebenen Schlüssel (-schluessel, für Proben).
package update

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

//go:embed schluessel.pub
var eingebaut []byte

// Kopf der Signaturdatei.
const kopf = "openexclusa-signatur 2"

// Kontext steht vor SHA256SUMS, bevor signiert wird. Garrulus IT nutzt
// denselben Schlüssel für mehrere Produkte; mit dem Kontext gilt eine
// Signatur nur für OpenExclusa und nie für die SHA256SUMS eines anderen
// Produkts.
const Kontext = "openexclusa-sha256sums v1\n"

// Nachricht ist das, was tatsächlich signiert wird.
func Nachricht(sums []byte) []byte {
	return append([]byte(Kontext), sums...)
}

// Schluessel ist ein vertrauter öffentlicher Schlüssel.
type Schluessel struct {
	ID  string // erste 16 Hex-Zeichen von SHA-256 des Schlüssels
	Key ed25519.PublicKey
}

// KennungVon liefert die Kennung eines öffentlichen Schlüssels.
func KennungVon(k ed25519.PublicKey) string {
	h := sha256.Sum256(k)
	return hex.EncodeToString(h[:8])
}

// LiesSchluessel liest Zeilen „ed25519:<base64>  # Kommentar“; leere Zeilen
// und Kommentare werden übergangen.
func LiesSchluessel(b []byte) ([]Schluessel, error) {
	var out []Schluessel
	sc := bufio.NewScanner(bytes.NewReader(b))
	for n := 1; sc.Scan(); n++ {
		l := strings.TrimSpace(sc.Text())
		if i := strings.Index(l, "#"); i >= 0 {
			l = strings.TrimSpace(l[:i])
		}
		if l == "" {
			continue
		}
		roh, ok := strings.CutPrefix(l, "ed25519:")
		if !ok {
			return nil, fmt.Errorf("Zeile %d: kein ed25519-Schlüssel", n)
		}
		k, err := base64.StdEncoding.DecodeString(roh)
		if err != nil || len(k) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("Zeile %d: Schlüssel nicht lesbar", n)
		}
		out = append(out, Schluessel{ID: KennungVon(k), Key: ed25519.PublicKey(k)})
	}
	return out, sc.Err()
}

// Eingebaut liefert die mit dem Programm ausgelieferten vertrauten Schlüssel.
func Eingebaut() ([]Schluessel, error) { return LiesSchluessel(eingebaut) }

// Signiere erzeugt den Inhalt von SHA256SUMS.sig.
func Signiere(sums []byte, priv ed25519.PrivateKey) []byte {
	pub := priv.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(priv, Nachricht(sums))
	return []byte(kopf + "\nschluessel " + KennungVon(pub) + "\nsignatur " + base64.StdEncoding.EncodeToString(sig) + "\n")
}

// Fehler der Prüfung.
var (
	ErrKeinSchluessel = errors.New("kein vertrauter Schlüssel eingerichtet")
	ErrSignatur       = errors.New("Signatur passt zu keinem vertrauten Schlüssel")
	ErrNichtGelistet  = errors.New("Paket steht nicht in SHA256SUMS")
	ErrPruefsumme     = errors.New("Prüfsumme des Pakets stimmt nicht")
	ErrAlt            = errors.New("Paket ist nicht neuer als die laufende Version")
)

// PruefeSignatur prüft SHA256SUMS gegen die Signaturdatei. Rückgabe: Kennung
// des Schlüssels, der passt.
func PruefeSignatur(sums, sigDatei []byte, vertraut []Schluessel) (string, error) {
	if len(vertraut) == 0 {
		return "", ErrKeinSchluessel
	}
	zeilen := strings.Split(strings.TrimSpace(string(sigDatei)), "\n")
	if len(zeilen) != 3 || zeilen[0] != kopf || !strings.HasPrefix(zeilen[1], "schluessel ") || !strings.HasPrefix(zeilen[2], "signatur ") {
		return "", errors.New("Signaturdatei hat nicht das erwartete Format")
	}
	id := strings.TrimPrefix(zeilen[1], "schluessel ")
	sig, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(zeilen[2], "signatur "))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return "", errors.New("Signatur nicht lesbar")
	}
	for _, k := range vertraut {
		if k.ID == id && ed25519.Verify(k.Key, Nachricht(sums), sig) {
			return k.ID, nil
		}
	}
	return "", ErrSignatur
}

// PruefePaket: Datei steht mit dieser Prüfsumme in SHA256SUMS.
func PruefePaket(sums []byte, name string, inhalt []byte) error {
	h := sha256.Sum256(inhalt)
	soll := ""
	for _, l := range strings.Split(string(sums), "\n") {
		f := strings.Fields(l)
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			soll = f[0]
		}
	}
	if soll == "" {
		return ErrNichtGelistet
	}
	if soll != hex.EncodeToString(h[:]) {
		return ErrPruefsumme
	}
	return nil
}

var paketRE = regexp.MustCompile(`^openexclusa_([0-9]+)\.([0-9]+)\.([0-9]+)_[a-z0-9]+\.deb$`)

// VersionAusName liest die Version aus openexclusa_X.Y.Z_arch.deb.
func VersionAusName(name string) ([3]int, error) {
	m := paketRE.FindStringSubmatch(name)
	if m == nil {
		return [3]int{}, errors.New("Name des Pakets nicht im Format openexclusa_X.Y.Z_arch.deb")
	}
	var v [3]int
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	return v, nil
}

// Neuer: ist a neuer als die Version b (X.Y.Z, Zusätze nach „-“ zählen nicht)?
func Neuer(a [3]int, b string) bool {
	b, _, _ = strings.Cut(b, "-")
	t := strings.Split(b, ".")
	var v [3]int
	for i := 0; i < 3 && i < len(t); i++ {
		v[i], _ = strconv.Atoi(t[i])
	}
	for i := range a {
		if a[i] != v[i] {
			return a[i] > v[i]
		}
	}
	return false
}
