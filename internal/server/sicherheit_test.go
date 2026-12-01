// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSchreibDrossel(t *testing.T) {
	g := newWriteGate()
	now := time.Now()
	for i := 0; i < 3; i++ {
		if !g.allow("u", 3, 5, now) {
			t.Fatalf("%d. Aktion gedrosselt", i+1)
		}
	}
	if g.allow("u", 3, 5, now) {
		t.Fatal("4. Aktion in der Minute erlaubt")
	}
	if !g.allow("v", 3, 5, now) {
		t.Fatal("andere Person gedrosselt")
	}
	later := now.Add(2 * time.Minute)
	if !g.allow("u", 3, 5, later) {
		t.Fatal("5. Aktion der Stunde gedrosselt")
	}
	if g.allow("u", 3, 5, later) {
		t.Fatal("Stundengrenze (5) nicht gezählt: gedrosselte Versuche zählen mit")
	}
	if !g.allow("u", 3, 5, now.Add(61*time.Minute)) {
		t.Fatal("nach einer Stunde weiter gedrosselt")
	}
}

func TestAuditAnker(t *testing.T) {
	f := shared(t)
	b, _ := operatorClient(t, f)
	for _, who := range []string{"A", "H"} {
		if code, _ := f.login(who).do(http.MethodPost, "/api/v1/audit/anker", nil); code != http.StatusNotFound {
			t.Fatalf("%s setzt Anker: %d", who, code)
		}
	}
	code, body := b.do(http.MethodPost, "/api/v1/audit/anker", nil)
	if code != http.StatusOK || !strings.Contains(body, `"pruefsumme"`) || !strings.Contains(body, `"signatur"`) {
		t.Fatalf("Anker: %d %s", code, body)
	}
	f.expectAudit(t, "audit.anker", "", "")
	if code, res := b.doRaw(http.MethodPost, "/api/v1/audit/anker/pruefen", []byte(body)); code != http.StatusOK ||
		!strings.Contains(res, `"ergebnis":"ok"`) || !strings.Contains(res, `"signatur_gueltig":true`) {
		t.Fatalf("Prüfen: %d %s", code, res)
	}
	var a map[string]any
	json.Unmarshal([]byte(body), &a)
	if seq, h, err := VerifyAnchorFile([]byte(body)); err != nil || seq < 1 || len(h) != 32 {
		t.Fatalf("Datei: %v", err)
	}
	// Verändert ohne neue Prüfsumme: abgelehnt.
	a["nummer"] = a["nummer"].(float64) - 1
	raw, _ := json.Marshal(a)
	if code, _ := b.doRaw(http.MethodPost, "/api/v1/audit/anker/pruefen", raw); code != http.StatusBadRequest {
		t.Fatalf("veränderte Datei: %d", code)
	}
	// Mit passender Prüfsumme, aber falschem Hash: abweichend, Signatur falsch.
	a["nummer"] = a["nummer"].(float64) + 1
	a["hash"] = strings.Repeat("00", 32)
	fake := auditAnchor{Schema: 1, Produkt: "OpenExclusa", Nummer: int64(a["nummer"].(float64)), Hash: a["hash"].(string), Zeit: a["zeit"].(string),
		Eintraege: int64(a["eintraege"].(float64))}
	fake.Pruefsumme = sha256hex(fake.payload())
	fake.Signatur = strings.Repeat("ab", 32)
	raw, _ = json.Marshal(fake)
	if code, res := b.doRaw(http.MethodPost, "/api/v1/audit/anker/pruefen", raw); code != http.StatusOK ||
		!strings.Contains(res, `"ergebnis":"abweichend"`) || !strings.Contains(res, `"signatur_gueltig":false`) {
		t.Fatalf("falscher Hash: %d %s", code, res)
	}
}

// Gegen das Test-AD: Vier-Augen für ausgewählte Aktionen, Drosselung,
// Konten ohne Antrag.
func TestSicherheitAD(t *testing.T) {
	env := os.Getenv("OPENEXCLUSA_TEST_AD")
	if env == "" {
		t.Skip("OPENEXCLUSA_TEST_AD nicht gesetzt")
	}
	f := shared(t)
	ctx := context.Background()
	base, ous, _ := setupTestAD(t, f, env)
	tenant := f.tenants["IT"]
	admin, verw := f.login("A"), f.login("V")
	t.Cleanup(func() {
		f.exec(ctx, `DELETE FROM openexclusa.ad_sicherheit WHERE tenant_id = $1`, tenant)
		f.exec(ctx, `DELETE FROM openexclusa.ad_bestaetigungen WHERE tenant_id = $1`, tenant)
		f.srv.writes = newWriteGate()
	})
	f.srv.writes = newWriteGate()
	if code, _ := verw.do(http.MethodPut, base+"/sicherheit", map[string]any{"vier_augen": []string{}, "drossel_minute": 5, "drossel_stunde": 50}); code != http.StatusNotFound {
		t.Fatalf("Verwalter ändert Sicherheit: %d", code)
	}
	if code, _ := admin.do(http.MethodPut, base+"/sicherheit", map[string]any{"vier_augen": []string{"loeschen"}, "drossel_minute": 5, "drossel_stunde": 50}); code != http.StatusBadRequest {
		t.Fatalf("unbekannte Aktion: %d", code)
	}
	if code, b := admin.do(http.MethodPut, base+"/sicherheit", map[string]any{"vier_augen": []string{"deaktivieren", "kennwort", "anlegen"},
		"drossel_minute": 20, "drossel_stunde": 200}); code != http.StatusNoContent {
		t.Fatalf("Sicherheit: %d %s", code, b)
	}
	f.expectAudit(t, "ad.sicherheit.geaendert", "deaktivieren", "")
	// Labor erbt die Einstellung von IT.
	if code, b := f.login("U").get("/api/v1/ad/" + f.tenants["Labor"] + "/sicherheit"); code != http.StatusOK && code != http.StatusNotFound {
		t.Fatalf("Labor: %d %s", code, b)
	}

	// Ein Untermandant kann die Vorgabe von oben nicht lockern: Vier-Augen
	// gilt vereinigt, die Drosselung mit den kleineren Grenzen.
	labor := f.tenants["Labor"]
	f.exec(ctx, `INSERT INTO openexclusa.ad_sicherheit (tenant_id, vier_augen, drossel_minute, drossel_stunde) VALUES ($1, '{wechsel}', 1000, 10000)`, labor)
	t.Cleanup(func() { f.exec(ctx, `DELETE FROM openexclusa.ad_sicherheit WHERE tenant_id = $1`, labor) })
	if code, b := admin.get("/api/v1/ad/" + labor + "/sicherheit"); code != http.StatusOK || !strings.Contains(b, `"deaktivieren"`) ||
		!strings.Contains(b, `"wechsel"`) || !strings.Contains(b, `"drossel_minute":20,`) || !strings.Contains(b, `"vorgabe":{`) {
		t.Fatalf("Labor lockert die Vorgabe: %d %s", code, b)
	}

	_, body := verw.get(base + "/konten?q=eva.fuchs")
	var l struct{ Konten []struct{ ID string } }
	json.Unmarshal([]byte(body), &l)
	eva := l.Konten[0].ID

	// Deaktivieren wartet auf eine zweite Person.
	code, body := verw.do(http.MethodPost, base+"/konten/"+eva+"/deaktivieren", map[string]any{"grund": "Vier Augen"})
	var wait struct{ Bestaetigung string }
	json.Unmarshal([]byte(body), &wait)
	if code != http.StatusAccepted || wait.Bestaetigung == "" {
		t.Fatalf("Deaktivieren mit vier Augen: %d %s", code, body)
	}
	if _, b := verw.get(base + "/konten/" + eva); !strings.Contains(b, `"deaktiviert":false`) {
		t.Fatal("ohne Bestätigung deaktiviert")
	}
	if code, _ := verw.do(http.MethodPost, base+"/bestaetigungen/"+wait.Bestaetigung+"/ausfuehren", nil); code != http.StatusForbidden {
		t.Fatalf("eigene Anfrage bestätigt: %d", code)
	}
	if code, _ := f.login("L").do(http.MethodPost, base+"/bestaetigungen/"+wait.Bestaetigung+"/ausfuehren", nil); code != http.StatusNotFound {
		t.Fatalf("Leser bestätigt: %d", code)
	}
	if code, _ := f.login("G").do(http.MethodPost, "/api/v1/ad/"+f.tenants["Werkstatt"]+"/bestaetigungen/"+wait.Bestaetigung+"/ausfuehren", nil); code != http.StatusNotFound {
		t.Fatalf("fremder Mandant bestätigt: %d", code)
	}
	code, body = admin.do(http.MethodPost, base+"/bestaetigungen/"+wait.Bestaetigung+"/ausfuehren", nil)
	if code != http.StatusOK || !strings.Contains(body, `"deaktiviert":true`) {
		t.Fatalf("Bestätigen: %d %s", code, body)
	}
	if code, _ := admin.do(http.MethodPost, base+"/bestaetigungen/"+wait.Bestaetigung+"/ausfuehren", nil); code != http.StatusConflict {
		t.Fatalf("zweimal ausgeführt: %d", code)
	}
	f.expectAudit(t, "ad.konto.deaktiviert", "eva.fuchs", wait.Bestaetigung)
	f.expectAudit(t, "ad.vier_augen.ausgefuehrt", wait.Bestaetigung, "")
	if code, _ := verw.do(http.MethodPost, base+"/konten/"+eva+"/aktivieren", map[string]any{}); code != http.StatusOK {
		t.Fatalf("Aktivieren ohne vier Augen: %d", code)
	}

	// Kennwort: das Kennwort der Anfrage wird nicht gespeichert; die zweite
	// Person bekommt ein neues, einmal angezeigt.
	code, body = verw.do(http.MethodPost, base+"/konten/"+eva+"/kennwort", map[string]any{"kennwort": "Geheim!Nicht-Speichern-1", "wechseln": true})
	json.Unmarshal([]byte(body), &wait)
	if code != http.StatusAccepted {
		t.Fatalf("Kennwort mit vier Augen: %d %s", code, body)
	}
	var stored string
	f.owner.QueryRow(ctx, `SELECT daten::text FROM openexclusa.ad_bestaetigungen WHERE id = $1`, wait.Bestaetigung).Scan(&stored)
	if strings.Contains(stored, "Geheim") || strings.Contains(stored, "kennwort\"") {
		t.Fatalf("Kennwort gespeichert: %s", stored)
	}
	code, body = admin.do(http.MethodPost, base+"/bestaetigungen/"+wait.Bestaetigung+"/ausfuehren", nil)
	if code != http.StatusOK || !strings.Contains(body, `"kennwort":"`) || strings.Contains(body, "Geheim") {
		t.Fatalf("Kennwort bestätigt: %d %s", code, body)
	}

	// Anlegen: abgelehnt, nichts angelegt.
	code, body = verw.do(http.MethodPost, base+"/konten", map[string]any{"ou_id": ous["OU=Test,"], "vorname": "Vier", "nachname": "Augen",
		"anmeldename": "vier.augen", "upn_suffix": "bs.test", "aktiv": true})
	json.Unmarshal([]byte(body), &wait)
	if code != http.StatusAccepted {
		t.Fatalf("Anlegen mit vier Augen: %d %s", code, body)
	}
	// Die zweite Person sieht, was sie freigibt: Felder, die OU als DN.
	if code, b := admin.get(base + "/bestaetigungen"); code != http.StatusOK || !strings.Contains(b, "vier.augen") ||
		!strings.Contains(b, `"feld":"ou_id"`) || !strings.Contains(b, `"wert":"OU=Test,`) {
		t.Fatalf("Liste: %d %s", code, b)
	}
	if code, _ := admin.do(http.MethodPost, base+"/bestaetigungen/"+wait.Bestaetigung+"/ablehnen", nil); code != http.StatusNoContent {
		t.Fatalf("ablehnen: %d", code)
	}
	if _, b := verw.get(base + "/konten?q=vier.augen"); strings.Contains(b, "vier.augen") {
		t.Fatal("abgelehntes Konto angelegt")
	}

	// Verfallen nach sieben Tagen: 410, und der Status bleibt „abgelaufen“.
	code, body = verw.do(http.MethodPost, base+"/konten", map[string]any{"ou_id": ous["OU=Test,"], "vorname": "Alt", "nachname": "Anfrage",
		"anmeldename": "alt.anfrage", "upn_suffix": "bs.test"})
	json.Unmarshal([]byte(body), &wait)
	f.exec(ctx, `UPDATE openexclusa.ad_bestaetigungen SET beantragt_am = now() - interval '8 days' WHERE id = $1`, wait.Bestaetigung)
	if code, _ := admin.do(http.MethodPost, base+"/bestaetigungen/"+wait.Bestaetigung+"/ausfuehren", nil); code != http.StatusGone {
		t.Fatalf("verfallene Anfrage: %d", code)
	}
	var st string
	f.owner.QueryRow(ctx, `SELECT status FROM openexclusa.ad_bestaetigungen WHERE id = $1`, wait.Bestaetigung).Scan(&st)
	if st != "abgelaufen" {
		t.Fatalf("Status nach Verfall: %q", st)
	}
	f.expectAudit(t, "ad.vier_augen.abgelaufen", wait.Bestaetigung, "")
	// Hängengeblieben („läuft“ seit über einer Stunde): Aufräumen setzt „fehler“.
	f.exec(ctx, `UPDATE openexclusa.ad_bestaetigungen SET status = 'laeuft', entschieden_am = now() - interval '2 hours' WHERE id = $1`, wait.Bestaetigung)
	f.exec(ctx, `SELECT openexclusa.ad_bestaetigungen_aufraeumen()`)
	f.owner.QueryRow(ctx, `SELECT status FROM openexclusa.ad_bestaetigungen WHERE id = $1`, wait.Bestaetigung).Scan(&st)
	if st != "fehler" {
		t.Fatalf("Status nach Aufräumen: %q", st)
	}

	// Drosselung: höchstens 3 je Minute.
	admin.do(http.MethodPut, base+"/sicherheit", map[string]any{"vier_augen": []string{}, "drossel_minute": 3, "drossel_stunde": 50})
	f.srv.writes = newWriteGate()
	last := 0
	for i := 0; i < 4; i++ {
		last, _ = verw.do(http.MethodPost, base+"/konten/"+eva+"/entsperren", map[string]any{})
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("vierte Änderung in der Minute: %d", last)
	}
	f.expectAudit(t, "ad.drosselung", "entsperren", "")

	// Konten ohne Antrag: die Testkonten sind frisch angelegt und ohne Antrag,
	// auch das geschützte (gerade das soll auffallen).
	if code, b := verw.get(base + "/ohne-antrag?tage=30"); code != http.StatusOK || !strings.Contains(b, "eva.fuchs") || !strings.Contains(b, "adm-test") {
		t.Fatalf("ohne Antrag: %d %s", code, b)
	}
	if code, _ := verw.get(base + "/ohne-antrag?tage=x"); code != http.StatusBadRequest {
		t.Fatalf("ungültige Tage: %d", code)
	}
}
