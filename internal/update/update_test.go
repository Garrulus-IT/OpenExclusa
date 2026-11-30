// SPDX-License-Identifier: AGPL-3.0-only

package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestSignaturUndPaket(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	fremdPub, fremdPriv, _ := ed25519.GenerateKey(rand.Reader)
	_ = fremdPub
	paket := []byte("paket-inhalt")
	h := sha256.Sum256(paket)
	sums := []byte(hex.EncodeToString(h[:]) + "  openexclusa_0.8.0_amd64.deb\n")
	vertraut, err := LiesSchluessel([]byte("# Kommentar\ned25519:" + base64.StdEncoding.EncodeToString(pub) + "  # Probe\n"))
	if err != nil || len(vertraut) != 1 {
		t.Fatal(vertraut, err)
	}
	sig := Signiere(sums, priv)
	if id, err := PruefeSignatur(sums, sig, vertraut); err != nil || id != KennungVon(pub) {
		t.Fatalf("gültige Signatur: %q %v", id, err)
	}
	if _, err := PruefeSignatur(sums, sig, nil); !errors.Is(err, ErrKeinSchluessel) {
		t.Errorf("ohne Schlüssel: %v", err)
	}
	if _, err := PruefeSignatur(append([]byte("x"), sums...), sig, vertraut); !errors.Is(err, ErrSignatur) {
		t.Errorf("geänderte Liste: %v", err)
	}
	if _, err := PruefeSignatur(sums, Signiere(sums, fremdPriv), vertraut); !errors.Is(err, ErrSignatur) {
		t.Errorf("fremder Schlüssel: %v", err)
	}
	// Fremder Schlüssel, aber Kennung des vertrauten vorgetäuscht.
	gefaelscht := strings.Replace(string(Signiere(sums, fremdPriv)), KennungVon(fremdPub), KennungVon(pub), 1)
	if _, err := PruefeSignatur(sums, []byte(gefaelscht), vertraut); !errors.Is(err, ErrSignatur) {
		t.Errorf("vorgetäuschte Kennung: %v", err)
	}
	if _, err := PruefeSignatur(sums, []byte("unsinn"), vertraut); err == nil {
		t.Error("kaputte Signaturdatei angenommen")
	}
	if err := PruefePaket(sums, "openexclusa_0.8.0_amd64.deb", paket); err != nil {
		t.Error(err)
	}
	if err := PruefePaket(sums, "openexclusa_0.8.0_amd64.deb", []byte("anders")); !errors.Is(err, ErrPruefsumme) {
		t.Errorf("anderer Inhalt: %v", err)
	}
	if err := PruefePaket(sums, "openexclusa_0.9.0_amd64.deb", paket); !errors.Is(err, ErrNichtGelistet) {
		t.Errorf("nicht gelistet: %v", err)
	}
	v, err := VersionAusName("openexclusa_0.8.0_amd64.deb")
	if err != nil || !Neuer(v, "0.7.0") || Neuer(v, "0.8.0") || Neuer(v, "1.0.0") || !Neuer(v, "0.7.9-dev") {
		t.Errorf("Versionen: %v %v", v, err)
	}
	if _, err := VersionAusName("../openexclusa_0.8.0_amd64.deb"); err == nil {
		t.Error("Pfad im Namen angenommen")
	}
}

func TestEingebautLeerOderGueltig(t *testing.T) {
	if _, err := Eingebaut(); err != nil {
		t.Fatal(err)
	}
}
