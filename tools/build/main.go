// SPDX-License-Identifier: AGPL-3.0-only

// Bauwerkzeug für OpenExclusa: baut das Programm für alle Zielplattformen,
// das Debian-Paket und schreibt Prüfsummen. Aufruf aus dem Wurzelordner:
//
//	go run ./tools/build                     # alle Ziele (Standard)
//	go run ./tools/build -ziele linux/amd64  # einzelne Ziele, kommagetrennt
//	go run ./tools/build -version 0.1.0      # Versionsnummer setzen (sonst aus VERSION)
//	go run ./tools/build -ohne-web           # Oberfläche nicht neu bauen
//
// Für jede Zielplattform entsteht ein Debian-Paket
// openexclusa_<version>_<arch>.deb (siehe deb.go), dazu bei jedem Lauf die
// Stückliste openexclusa-<version>.cdx.json (CycloneDX, tools/sbom).
//
// Vor dem Go-Programm wird die Web-Oberfläche gebaut (npm ci, npm run build)
// und landet in internal/webui/dist, von wo das Programm sie einbettet.
//
// Das Programm ist statisch (CGO_ENABLED=0) und reproduzierbar gebaut:
// -trimpath, ohne Build-ID, ohne VCS-Stempel.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/garrulus-it/openexclusa/internal/update"
	"github.com/garrulus-it/openexclusa/tools/sbom"
)

// target ist eine Zielplattform. arm ist nur für GOARCH=arm gesetzt (GOARM).
type target struct {
	os, arch, arm string
}

func (t target) String() string {
	if t.arm != "" {
		return t.os + "/" + t.arch + "v" + t.arm
	}
	return t.os + "/" + t.arch
}

// OpenExclusa läuft nur auf Linux-Servern.
var targets = []target{{"linux", "amd64", ""}, {"linux", "arm64", ""}}

const modulePath = "github.com/garrulus-it/openexclusa"

// Nur harmlose Zeichen, damit nichts Fremdes in die ldflags gelangt.
var safeValue = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$`)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "build:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	ziele := fs.String("ziele", "alle", `"alle" oder kommagetrennte Liste wie "linux/amd64"`)
	ver := fs.String("version", "", "Versionsnummer, z. B. 0.1.0 (Standard: Inhalt der Datei VERSION)")
	out := fs.String("out", "dist", "Ausgabeordner")
	noWeb := fs.Bool("ohne-web", false, "Web-Oberfläche nicht bauen (vorhandenen Stand einbetten)")
	sigKey := fs.String("signatur-schluessel", "", "privater Ed25519-Schlüssel für SHA256SUMS.sig (PEM PKCS#8 oder Base64/Hex, 32 oder 64 Byte); leer: nicht signieren")
	showKey := fs.Bool("schluessel-zeigen", false, "nichts bauen, nur Kennung und öffentliche Zeile des -signatur-schluessel zeigen")
	foreignKey := fs.Bool("fremder-schluessel", false, "auch mit einem Schlüssel signieren, der nicht in internal/update/schluessel.pub steht (nur für Proben)")
	onlyCompose := fs.Bool("compose", false, "nur deploy/docker/compose.yaml aus Vorlage und Skripten neu schreiben")
	onlySign := fs.String("nur-signieren", "", "nichts bauen, nur <ordner>/SHA256SUMS signieren (Offline-Paket, deploy/offline); braucht -signatur-schluessel")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *showKey {
		if *sigKey == "" {
			return errors.New("-schluessel-zeigen braucht -signatur-schluessel")
		}
		return showSigningKey(os.Stdout, *sigKey)
	}
	if *onlySign != "" {
		if *sigKey == "" {
			return errors.New("-nur-signieren braucht -signatur-schluessel")
		}
		return signChecksums(*onlySign, *sigKey, *foreignKey)
	}
	if *sigKey != "" {
		// Vor dem langen Bau prüfen, ob der Schlüssel taugt.
		if _, err := loadSigningKey(*sigKey, *foreignKey); err != nil {
			return err
		}
	}
	if *ver == "" {
		v, err := readVersionFile("VERSION")
		if err != nil {
			return err
		}
		*ver = v
	}
	if !safeValue.MatchString(*ver) {
		return fmt.Errorf("ungültige Version %q", *ver)
	}
	if *onlyCompose {
		return writeCompose(*ver)
	}
	tg, err := parseTargets(*ziele)
	if err != nil {
		return err
	}
	commit := gitCommit()
	mtime := commitTime()
	if !*noWeb {
		if err := buildWeb(); err != nil {
			return fmt.Errorf("Web-Oberfläche: %w", err)
		}
	}

	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	var built []string
	for _, t := range tg {
		name, err := build(*out, "openexclusa", "openexclusa", t, *ver, commit)
		if err != nil {
			return err
		}
		built = append(built, name)
		deb, err := buildDeb(*out, name, t.arch, *ver, mtime)
		if err != nil {
			return fmt.Errorf("Debian-Paket für %s: %w", t, err)
		}
		built = append(built, deb)
		img, err := buildOCI(*out, name, t.arch, *ver, mtime)
		if err != nil {
			return fmt.Errorf("Container-Abbild für %s: %w", t, err)
		}
		built = append(built, img)
	}
	sb, err := writeSBOM(*out, built, *ver, commit, mtime)
	if err != nil {
		return err
	}
	built = append(built, sb)
	if err := writeChecksums(*out, built); err != nil {
		return err
	}
	if *sigKey != "" {
		return signChecksums(*out, *sigKey, *foreignKey)
	}
	return nil
}

// signChecksums schreibt SHA256SUMS.sig (Ed25519 über Kontext und
// SHA256SUMS, siehe update.Nachricht). Der Schlüssel liegt nie im
// Repository; Garrulus IT hält ihn offline.
func signChecksums(out, keyFile string, foreign bool) error {
	priv, err := loadSigningKey(keyFile, foreign)
	if err != nil {
		return err
	}
	sums, err := os.ReadFile(filepath.Join(out, "SHA256SUMS"))
	if err != nil {
		return err
	}
	fmt.Printf("Signatur: %s (Schlüssel %s)\n", filepath.Join(out, "SHA256SUMS.sig"), update.KennungVon(priv.Public().(ed25519.PublicKey)))
	return os.WriteFile(filepath.Join(out, "SHA256SUMS.sig"), update.Signiere(sums, priv), 0o644)
}

// showSigningKey nennt Kennung und öffentliche Zeile, ohne etwas zu
// signieren, und ob der Schlüssel in schluessel.pub steht.
func showSigningKey(w io.Writer, keyFile string) error {
	priv, err := loadSigningKey(keyFile, true)
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	fmt.Fprintf(w, "Kennung: %s\nZeile:   ed25519:%s\n", update.KennungVon(pub), base64.StdEncoding.EncodeToString(pub))
	if trusted(pub) {
		fmt.Fprintln(w, "Steht in internal/update/schluessel.pub: ja")
	} else {
		fmt.Fprintln(w, "Steht in internal/update/schluessel.pub: NEIN")
	}
	return nil
}

func trusted(pub ed25519.PublicKey) bool {
	keys, err := update.Eingebaut()
	if err != nil {
		return false
	}
	for _, k := range keys {
		if k.Key.Equal(pub) {
			return true
		}
	}
	return false
}

// loadSigningKey liest den privaten Schlüssel: PEM (PKCS#8) oder eine Zeile
// Base64 bzw. Hex mit 32 Byte (Seed) oder 64 Byte (Seed und öffentlicher
// Teil, wie crypto/ed25519); ein Vorsatz „ed25519:“ ist erlaubt. Ohne foreign
// muss der Schlüssel in schluessel.pub stehen, damit nie mit einem falschen
// Schlüssel signiert wird.
func loadSigningKey(keyFile string, foreign bool) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, err
	}
	priv, err := parseSigningKey(data)
	if err != nil {
		return nil, fmt.Errorf("Signaturschlüssel: %w", err)
	}
	if !foreign && !trusted(priv.Public().(ed25519.PublicKey)) {
		return nil, fmt.Errorf("Signaturschlüssel %s steht nicht in internal/update/schluessel.pub; falscher Schlüssel?", update.KennungVon(priv.Public().(ed25519.PublicKey)))
	}
	return priv, nil
}

func parseSigningKey(data []byte) (ed25519.PrivateKey, error) {
	if blk, _ := pem.Decode(data); blk != nil {
		if blk.Type != "PRIVATE KEY" {
			return nil, fmt.Errorf("PEM-Block %q, erwartet PRIVATE KEY (PKCS#8)", blk.Type)
		}
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		priv, ok := k.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("kein Ed25519-Schlüssel")
		}
		return priv, nil
	}
	txt := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(string(data), "\ufeff"), "ed25519:"))
	if strings.ContainsAny(txt, "\r\n") {
		return nil, errors.New("weder PEM noch eine einzelne Zeile Base64/Hex")
	}
	var raw []byte
	if b, err := hex.DecodeString(txt); err == nil && (len(b) == ed25519.SeedSize || len(b) == ed25519.PrivateKeySize) {
		raw = b
	} else if b, err := base64.StdEncoding.DecodeString(txt); err == nil {
		raw = b
	} else if b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(txt, "=")); err == nil {
		raw = b
	} else {
		return nil, errors.New("weder PEM noch Base64/Hex")
	}
	switch len(raw) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	case ed25519.PrivateKeySize:
		priv := ed25519.NewKeyFromSeed(raw[:ed25519.SeedSize])
		if !priv.Public().(ed25519.PublicKey).Equal(ed25519.PublicKey(raw[ed25519.SeedSize:])) {
			return nil, errors.New("öffentlicher Teil passt nicht zum privaten")
		}
		return priv, nil
	default:
		return nil, fmt.Errorf("%d Byte, erwartet 32 oder 64", len(raw))
	}
}

// writeSBOM schreibt die Stückliste (CycloneDX, tools/sbom) neben
// SHA256SUMS. Sie nennt die Go-Module aus go.mod (mit Kennzeichen, welche
// in den gebauten Binaries stecken), die npm-Pakete und die Schriften der
// Oberfläche.
func writeSBOM(out string, built []string, ver, commit string, mtime time.Time) (string, error) {
	goMod, err := os.ReadFile("go.mod")
	if err != nil {
		return "", err
	}
	goSum, err := os.ReadFile("go.sum")
	if err != nil {
		return "", err
	}
	lock, err := os.ReadFile("web/package-lock.json")
	if err != nil {
		return "", err
	}
	fonts, err := sbom.LoadFonts(os.DirFS("web/src/schriften"))
	if err != nil {
		return "", err
	}
	var bins []string
	for _, n := range built {
		if !isPackage(n) {
			bins = append(bins, filepath.Join(out, n))
		}
	}
	data, err := sbom.Generate(sbom.Input{
		Version: ver, Commit: commit, Time: mtime,
		GoMod: goMod, GoSum: goSum, Lock: lock, Binaries: bins, Fonts: fonts,
	})
	if err != nil {
		return "", err
	}
	name := sbomName(ver)
	fmt.Printf("Stückliste: %s\n", filepath.Join(out, name))
	return name, os.WriteFile(filepath.Join(out, name), data, 0o644)
}

func sbomName(ver string) string { return "openexclusa-" + ver + ".cdx.json" }

func parseTargets(spec string) ([]target, error) {
	if spec == "alle" {
		return slices.Clone(targets), nil
	}
	var res []target
	for _, s := range strings.Split(spec, ",") {
		s = strings.TrimSpace(s)
		i := slices.IndexFunc(targets, func(t target) bool { return t.String() == s })
		if i < 0 {
			return nil, fmt.Errorf("unbekanntes Ziel %q", s)
		}
		if !slices.Contains(res, targets[i]) {
			res = append(res, targets[i])
		}
	}
	if len(res) == 0 {
		return nil, errors.New("keine Ziele angegeben")
	}
	return res, nil
}

// readVersionFile liest die Versionsnummer aus der Datei VERSION im
// Wurzelordner. Eine Zeile, Leerraum drumherum zählt nicht.
func readVersionFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("Versionsdatei: %w (aus dem Repository-Wurzelordner starten oder -version angeben)", err)
	}
	v := strings.TrimSpace(string(b))
	if !safeValue.MatchString(v) {
		return "", fmt.Errorf("ungültige Version %q in %s", v, path)
	}
	return v, nil
}

func ldflags(ver, commit string) string {
	return strings.Join([]string{
		"-s", "-w", "-buildid=",
		"-X", modulePath + "/internal/version.Version=" + ver,
		"-X", modulePath + "/internal/version.Commit=" + commit,
	}, " ")
}

func outputName(prog string, t target) string {
	arch := t.arch
	if t.arm != "" {
		arch += "v" + t.arm
	}
	name := fmt.Sprintf("%s_%s_%s", prog, t.os, arch)
	if t.os == "windows" {
		name += ".exe"
	}
	return name
}

func build(out, pkg, prog string, t target, ver, commit string) (string, error) {
	return buildWith(out, pkg, prog, t, ver, commit, "")
}

func buildWith(out, pkg, prog string, t target, ver, commit, extra string) (string, error) {
	name := outputName(prog, t)
	lf := ldflags(ver, commit)
	if extra != "" {
		lf = extra + " " + lf
	}
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false",
		"-ldflags", lf,
		"-o", filepath.Join(out, name), "./cmd/"+pkg)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+t.os, "GOARCH="+t.arch, "GOARM="+t.arm)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	fmt.Printf("baue %-40s (%s)\n", name, t)
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s für %s: %w", prog, t, err)
	}
	return name, nil
}

func gitCommit() string {
	outp, err := exec.Command("git", "rev-parse", "--short=12", "HEAD").Output()
	if err != nil {
		return "unknown"
	}
	c := strings.TrimSpace(string(outp))
	if st, err := exec.Command("git", "status", "--porcelain").Output(); err == nil && len(st) > 0 {
		c += "-dirty"
	}
	if !safeValue.MatchString(c) {
		return "unknown"
	}
	return c
}

func writeChecksums(out string, names []string) error {
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		f, err := os.Open(filepath.Join(out, n))
		if err != nil {
			return err
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		f.Close()
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s  %s\n", hex.EncodeToString(h.Sum(nil)), n)
	}
	fmt.Printf("Prüfsummen: %s\n", filepath.Join(out, "SHA256SUMS"))
	return os.WriteFile(filepath.Join(out, "SHA256SUMS"), []byte(b.String()), 0o644)
}

// buildWeb baut die SPA. Installationsskripte von Paketen bleiben aus
// (web/.npmrc: ignore-scripts), die Versionen kommen aus package-lock.json.
func buildWeb() error {
	const distDir = "internal/webui/dist"
	entries, err := os.ReadDir(distDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Name() != "LIESMICH.txt" {
			if err := os.RemoveAll(filepath.Join(distDir, e.Name())); err != nil {
				return err
			}
		}
	}
	steps := [][]string{{"npm", "ci", "--no-audit"}, {"npm", "run", "build"}}
	for _, st := range steps {
		cmd := exec.Command(st[0], st[1:]...)
		cmd.Dir = "web"
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		fmt.Printf("web: %s\n", strings.Join(st, " "))
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("%s: %w", strings.Join(st, " "), err)
		}
	}
	return nil
}

// isPackage: Pakete und Installer (keine Go-Binaries für die Stückliste).
func isPackage(name string) bool {
	for _, ext := range []string{".deb", ".oci.tar"} {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	return false
}
