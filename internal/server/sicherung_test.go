// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/garrulus-it/openexclusa/internal/auth"
)

// Sicherung im Betrieb mit Docker: nur Betreiber, Plan nur mit Code,
// „Jetzt sichern“ legt höchstens einen offenen Auftrag an, Audit.
func TestSicherungImContainer(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	b, secret := operatorClient(t, f)
	t.Cleanup(func() {
		f.srv.cfg.Container = false
		f.exec(ctx, `DELETE FROM openexclusa.container_sicherung_lauf`)
		f.exec(ctx, `UPDATE openexclusa.container_sicherung SET aktiv = true, uhrzeit = '02:30', aufbewahrung = 14,
			schluessel_mitsichern = true, lebenszeichen = NULL`)
	})
	if code, body := b.get("/api/v1/einstellungen/sicherung"); code != http.StatusOK || !strings.Contains(body, `"container":false`) {
		t.Fatalf("ohne Docker: %d %s", code, body)
	}
	if code, _ := b.do(http.MethodPost, "/api/v1/einstellungen/sicherung/jetzt", map[string]any{}); code != http.StatusBadRequest {
		t.Fatalf("Jetzt sichern ohne Docker: %d", code)
	}
	f.srv.cfg.Container = true
	if code, _ := f.login("A").get("/api/v1/einstellungen/sicherung"); code != http.StatusNotFound {
		t.Fatalf("Admin ohne Betreiber liest Sicherung: %d", code)
	}
	f.exec(ctx, `UPDATE openexclusa.container_sicherung SET lebenszeichen = now(), ziel = 'Volume sicherung', frei_bytes = 1073741824`)
	code, body := b.get("/api/v1/einstellungen/sicherung")
	if code != http.StatusOK || !strings.Contains(body, `"schleife_aktiv":true`) || !strings.Contains(body, `"uhrzeit":"02:30"`) {
		t.Fatalf("lesen: %d %s", code, body)
	}
	ok := map[string]any{"aktiv": true, "uhrzeit": "23:15", "aufbewahrung": 7, "schluessel_mitsichern": false}
	if code, _ := b.do(http.MethodPut, "/api/v1/einstellungen/sicherung", ok); code != http.StatusForbidden {
		t.Fatalf("ohne Code: %d", code)
	}
	for _, bad := range []map[string]any{
		{"uhrzeit": "24:00", "aufbewahrung": 7},
		{"uhrzeit": "2:30", "aufbewahrung": 7},
		{"uhrzeit": "02:30'; DROP TABLE x; --", "aufbewahrung": 7},
		{"uhrzeit": "02:30", "aufbewahrung": 0},
		{"uhrzeit": "02:30", "aufbewahrung": 366},
	} {
		bad["code"] = "123456"
		if code, _ := b.do(http.MethodPut, "/api/v1/einstellungen/sicherung", bad); code != http.StatusBadRequest {
			t.Errorf("%v angenommen: %d", bad, code)
		}
	}
	f.owner.Exec(ctx, `UPDATE openexclusa.users SET totp_last_step = NULL WHERE id = $1`, f.users["B"])
	ok["code"] = auth.TOTPCode(secret, auth.TOTPStep(time.Now())+1)
	if code, body := b.do(http.MethodPut, "/api/v1/einstellungen/sicherung", ok); code != http.StatusOK {
		t.Fatalf("speichern: %d %s", code, body)
	}
	var uhr string
	var n int
	var mit bool
	f.owner.QueryRow(ctx, `SELECT to_char(uhrzeit, 'HH24:MI'), aufbewahrung, schluessel_mitsichern FROM openexclusa.container_sicherung`).Scan(&uhr, &n, &mit)
	if uhr != "23:15" || n != 7 || mit {
		t.Fatalf("gespeichert: %s %d %v", uhr, n, mit)
	}
	f.expectAudit(t, "installation.sicherung", "23:15", "")

	// Jetzt sichern: ein Auftrag; ein zweiter Klick liefert denselben.
	var ids []string
	for range 2 {
		code, body := b.do(http.MethodPost, "/api/v1/einstellungen/sicherung/jetzt", map[string]any{})
		if code != http.StatusAccepted {
			t.Fatalf("jetzt: %d %s", code, body)
		}
		ids = append(ids, body)
	}
	if ids[0] != ids[1] {
		t.Fatalf("zwei offene Aufträge: %v", ids)
	}
	var offen int
	f.owner.QueryRow(ctx, `SELECT count(*) FROM openexclusa.container_sicherung_lauf WHERE status = 'offen' AND art = 'hand'`).Scan(&offen)
	if offen != 1 {
		t.Fatalf("offene Aufträge: %d", offen)
	}
	f.expectAudit(t, "installation.sicherung_angefordert", "lauf", "")

	// Die Rollen von OpenExclusa sehen die Tabellen nur über die Funktionen.
	if _, err := f.srv.svc.Exec(ctx, `UPDATE openexclusa.container_sicherung_lauf SET status = 'fertig'`); err == nil {
		t.Fatal("Dienst-Rolle ändert Läufe direkt")
	}
	// Ohne Lebenszeichen gilt die Schleife als ausgefallen.
	f.exec(ctx, `UPDATE openexclusa.container_sicherung SET lebenszeichen = now() - interval '10 minutes'`)
	if _, body := b.get("/api/v1/einstellungen/sicherung"); !strings.Contains(body, `"schleife_aktiv":false`) {
		t.Fatalf("altes Lebenszeichen: %s", body)
	}
}
