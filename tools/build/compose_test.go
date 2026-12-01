// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestComposeAktuell: deploy/docker/compose.yaml passt zu Vorlage, Skripten
// und VERSION (sonst: go run ./tools/build -compose).
func TestComposeAktuell(t *testing.T) {
	ver, err := readVersionFile("../../VERSION")
	if err != nil {
		t.Fatal(err)
	}
	soll, err := composeDatei("../..", ver)
	if err != nil {
		t.Fatal(err)
	}
	ist, err := os.ReadFile("../../" + composeZiel)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(soll, ist) {
		t.Fatalf("%s ist nicht aktuell: go run ./tools/build -compose", composeZiel)
	}
	for _, muss := range []string{"image: localhost/openexclusa:" + ver, "image: postgres:17.", "read_only: true",
		"cap_drop: [ALL]", "no-new-privileges:true"} {
		if !strings.Contains(string(ist), muss) {
			t.Errorf("compose.yaml ohne %q", muss)
		}
	}
	for _, nie := range []string{"latest", "PASSWORD:", "PASSWORT", "5432:"} {
		if strings.Contains(string(ist), nie) {
			t.Errorf("compose.yaml enthält %q", nie)
		}
	}
}

// TestComposeSkripte: Die Skripte des Datenbank-Containers sind gültiges sh.
func TestComposeSkripte(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("kein sh")
	}
	for _, f := range []string{"start.sh", "sicherung.sh", "zurueckspielen.sh", "rollen.sh"} {
		if out, err := exec.Command(sh, "-n", "../../deploy/docker/db/"+f).CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", f, err, out)
		}
	}
}
