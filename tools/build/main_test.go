// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/garrulus-it/openexclusa/internal/update"
)

func TestParseTargets(t *testing.T) {
	all, err := parseTargets("alle")
	if err != nil || len(all) != len(targets) {
		t.Fatalf("alle: %v, %v", all, err)
	}
	one, err := parseTargets("linux/arm64, linux/arm64")
	if err != nil || len(one) != 1 || one[0].arch != "arm64" {
		t.Fatalf("Liste: %v, %v", one, err)
	}
	for _, bad := range []string{"", "plan9/amd64", "windows/amd64"} {
		if _, err := parseTargets(bad); err == nil {
			t.Errorf("parseTargets(%q) sollte fehlschlagen", bad)
		}
	}
}

func TestOutputName(t *testing.T) {
	cases := map[target]string{
		{"windows", "amd64", ""}: "openexclusa_windows_amd64.exe",
		{"linux", "arm", "7"}:    "openexclusa_linux_armv7",
		{"linux", "arm64", ""}:   "openexclusa_linux_arm64",
	}
	for tg, want := range cases {
		if got := outputName("openexclusa", tg); got != want {
			t.Errorf("outputName(%v) = %q, erwartet %q", tg, got, want)
		}
	}
}

func TestSafeValue(t *testing.T) {
	for _, ok := range []string{"0.1.0", "dev", "1.2.3-rc.1", "abc123def456-dirty"} {
		if !safeValue.MatchString(ok) {
			t.Errorf("%q sollte erlaubt sein", ok)
		}
	}
	for _, bad := range []string{"", "1.0 -X evil=1", "a;b", "-flag", strings.Repeat("a", 70)} {
		if safeValue.MatchString(bad) {
			t.Errorf("%q sollte abgelehnt werden", bad)
		}
	}
}

func TestLdflagsEnthaeltVersion(t *testing.T) {
	f := ldflags("0.1.0", "abc")
	if !strings.Contains(f, "version.Version=0.1.0") || !strings.Contains(f, "version.Commit=abc") {
		t.Errorf("ldflags = %q", f)
	}
}

func TestReadVersionFile(t *testing.T) {
	dir := t.TempDir()
	p := dir + "/VERSION"
	if err := os.WriteFile(p, []byte(" 0.16.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if v, err := readVersionFile(p); err != nil || v != "0.16.0" {
		t.Fatalf("readVersionFile = %q, %v", v, err)
	}
	for _, bad := range []string{"", "0.16.0 -X evil", "$(id)", "0.1\n0.2"} {
		if err := os.WriteFile(p, []byte(bad), 0o644); err != nil {
			t.Fatal(err)
		}
		if v, err := readVersionFile(p); err == nil {
			t.Errorf("readVersionFile(%q) = %q, erwartet Fehler", bad, v)
		}
	}
	if _, err := readVersionFile(dir + "/fehlt"); err == nil {
		t.Error("fehlende Datei: erwartet Fehler")
	}
}

func TestVersionDateiImRepository(t *testing.T) {
	v, err := readVersionFile("../../VERSION")
	if err != nil {
		t.Fatal(err)
	}
	if v == "dev" {
		t.Error("VERSION darf nicht dev sein")
	}
}

func TestDebReproduzierbar(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bin"), []byte("#!binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	mt := time.Unix(1763769600, 0).UTC()
	read := func() []byte {
		name, err := buildDeb(dir, "bin", "amd64", "0.21.0-dev", mt)
		if err != nil {
			t.Fatal(err)
		}
		if name != "openexclusa_0.21.0~dev_amd64.deb" {
			t.Fatalf("Name %s", name)
		}
		b, _ := os.ReadFile(filepath.Join(dir, name))
		return b
	}
	a, b := read(), read()
	if !bytes.Equal(a, b) {
		t.Fatal("zwei Läufe, verschiedene Pakete")
	}
	if !bytes.HasPrefix(a, []byte("!<arch>\ndebian-binary   ")) {
		t.Fatal("kein ar-Archiv mit debian-binary zuerst")
	}
	if p, err := exec.LookPath("dpkg-deb"); err == nil {
		out, err := exec.Command(p, "--info", filepath.Join(dir, "openexclusa_0.21.0~dev_amd64.deb")).CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte("Package: openexclusa")) {
			t.Fatalf("dpkg-deb: %v\n%s", err, out)
		}
	}
}

// /etc/openexclusa gehört root: Dem Dienstkonto gehört dort nur der
// Schlüssel. Gehörte ihm der Ordner, könnte es eigentuemer.env ersetzen, die
// root nach Anleitung in die Shell lädt (Review Etappe 16).
func TestPostinstOrdnerRechte(t *testing.T) {
	var etc, lib bool
	for _, line := range strings.Split(debPostinst, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "install -d ") {
			continue
		}
		if strings.Contains(line, "/etc/openexclusa") {
			etc = true
			if !strings.Contains(line, "-o root ") || !strings.Contains(line, "-g svc_openexclusa ") || !strings.Contains(line, "-m 0750 ") {
				t.Errorf("/etc/openexclusa: %s", line)
			}
		}
		if strings.Contains(line, "/var/lib/openexclusa") {
			lib = true
			if strings.Contains(line, "/etc/") || !strings.Contains(line, "-o svc_openexclusa ") {
				t.Errorf("/var/lib/openexclusa: %s", line)
			}
		}
	}
	if !etc || !lib {
		t.Errorf("Ordner fehlen im postinst (etc %v, lib %v)", etc, lib)
	}
}

func TestSignChecksums(t *testing.T) {
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "schluessel.pem")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	sums := []byte("abc  openexclusa_0.9.0_amd64.deb\n")
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), sums, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := signChecksums(dir, keyFile); err != nil {
		t.Fatal(err)
	}
	sig, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS.sig"))
	if err != nil {
		t.Fatal(err)
	}
	id, err := update.PruefeSignatur(sums, sig, []update.Schluessel{{ID: update.KennungVon(pub), Key: pub}})
	if err != nil || id != update.KennungVon(pub) {
		t.Fatalf("Signatur: %q, %v", id, err)
	}
	// Kein PEM, falsche Art: abgelehnt, keine Signaturdatei.
	bad := filepath.Join(t.TempDir(), "kaputt.pem")
	os.WriteFile(bad, []byte("kein schluessel"), 0o600)
	dir2 := t.TempDir()
	os.WriteFile(filepath.Join(dir2, "SHA256SUMS"), sums, 0o644)
	if err := signChecksums(dir2, bad); err == nil {
		t.Fatal("kaputter Schlüssel angenommen")
	}
	if _, err := os.Stat(filepath.Join(dir2, "SHA256SUMS.sig")); err == nil {
		t.Fatal("Signatur trotz Fehler geschrieben")
	}
}

func init() { docsDir = "../../docs" }
