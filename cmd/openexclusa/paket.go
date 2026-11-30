// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/garrulus-it/openexclusa/internal/update"
	"github.com/garrulus-it/openexclusa/internal/version"
)

// cmdPackageCheck prüft ein heruntergeladenes Paket vor dem Installieren:
// Signatur über SHA256SUMS mit einem vertrauten Schlüssel, Prüfsumme des
// Pakets, Version neuer als die installierte. Ändert nichts.
func cmdPackageCheck(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("paket-pruefen", flag.ContinueOnError)
	paket := fs.String("paket", "", "Pfad zum Paket openexclusa_X.Y.Z_<arch>.deb; SHA256SUMS und SHA256SUMS.sig liegen daneben")
	schluessel := fs.String("schluessel", "", "Datei mit vertrauten öffentlichen Schlüsseln statt der eingebauten (nur für Proben)")
	gleich := fs.Bool("gleiche-version", false, "auch dieselbe Version annehmen (Neuinstallation)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *paket == "" {
		return errors.New("-paket fehlt")
	}
	vertraut, err := update.Eingebaut()
	if err != nil {
		return err
	}
	if *schluessel != "" {
		b, err := os.ReadFile(*schluessel)
		if err != nil {
			return err
		}
		if vertraut, err = update.LiesSchluessel(b); err != nil {
			return err
		}
		fmt.Fprintln(out, "Hinweis: vertraute Schlüssel aus", *schluessel, "statt der eingebauten")
	}
	ordner, name := filepath.Dir(*paket), filepath.Base(*paket)
	v, err := update.VersionAusName(name)
	if err != nil {
		return err
	}
	sums, err := os.ReadFile(filepath.Join(ordner, "SHA256SUMS"))
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(filepath.Join(ordner, "SHA256SUMS.sig"))
	if err != nil {
		return fmt.Errorf("Signatur fehlt: %w", err)
	}
	id, err := update.PruefeSignatur(sums, sig, vertraut)
	if err != nil {
		return err
	}
	inhalt, err := os.ReadFile(*paket)
	if err != nil {
		return err
	}
	if err := update.PruefePaket(sums, name, inhalt); err != nil {
		return err
	}
	neu := fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2])
	if !update.Neuer(v, version.Version) && !(*gleich && neu == version.Version) {
		return fmt.Errorf("%w (Paket %s, installiert %s)", update.ErrAlt, neu, version.Version)
	}
	fmt.Fprintf(out, "ok: %s ist von Schlüssel %s signiert, Prüfsumme stimmt, Version %s (installiert %s).\n", name, id, neu, version.Version)
	return nil
}
