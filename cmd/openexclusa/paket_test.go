// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/garrulus-it/openexclusa/internal/update"
	"github.com/garrulus-it/openexclusa/internal/version"
)

// TestPaketPruefen: echtes Paket mit gültiger Signatur wird angenommen;
// verändertes Paket, fremder Schlüssel, fehlende Signatur und alte Version
// werden abgelehnt.
func TestPaketPruefen(t *testing.T) {
	alt := version.Version
	version.Version = "0.9.0"
	t.Cleanup(func() { version.Version = alt })
	pub, priv, _ := ed25519.GenerateKey(nil)
	_, fremd, _ := ed25519.GenerateKey(nil)
	dir := t.TempDir()
	vertraut := filepath.Join(dir, "vertraut.pub")
	os.WriteFile(vertraut, []byte("ed25519:"+base64.StdEncoding.EncodeToString(pub)+"  # Probe\n"), 0o644)

	legen := func(name string, inhalt []byte, key ed25519.PrivateKey) string {
		d := t.TempDir()
		h := sha256.Sum256(inhalt)
		sums := []byte(hex.EncodeToString(h[:]) + "  " + name + "\n")
		os.WriteFile(filepath.Join(d, name), inhalt, 0o644)
		os.WriteFile(filepath.Join(d, "SHA256SUMS"), sums, 0o644)
		if key != nil {
			os.WriteFile(filepath.Join(d, "SHA256SUMS.sig"), update.Signiere(sums, key), 0o644)
		}
		return filepath.Join(d, name)
	}
	lauf := func(p string) (string, error) {
		var out bytes.Buffer
		err := cmdPackageCheck([]string{"-paket", p, "-schluessel", vertraut}, &out)
		return out.String(), err
	}

	gut := legen("openexclusa_99.0.0_amd64.deb", []byte("paket"), priv)
	if out, err := lauf(gut); err != nil || !strings.Contains(out, "ok:") {
		t.Fatalf("gültiges Paket: %q, %v", out, err)
	}
	os.WriteFile(gut, []byte("verändert"), 0o644)
	if _, err := lauf(gut); err == nil {
		t.Fatal("verändertes Paket angenommen")
	}
	if _, err := lauf(legen("openexclusa_99.0.0_amd64.deb", []byte("paket"), fremd)); err == nil {
		t.Fatal("fremder Schlüssel angenommen")
	}
	if _, err := lauf(legen("openexclusa_99.0.0_amd64.deb", []byte("paket"), nil)); err == nil {
		t.Fatal("fehlende Signatur angenommen")
	}
	if _, err := lauf(legen("openexclusa_0.0.1_amd64.deb", []byte("paket"), priv)); !errors.Is(err, update.ErrAlt) {
		t.Fatalf("alte Version: %v", err)
	}
	// Ohne -schluessel gelten die eingebauten Schlüssel; die Probe-Signatur
	// ist dort nicht vertraut.
	if err := cmdPackageCheck([]string{"-paket", legen("openexclusa_99.0.0_amd64.deb", []byte("paket"), priv)}, &bytes.Buffer{}); err == nil {
		t.Fatal("Probe-Schlüssel ohne -schluessel angenommen")
	}
}
