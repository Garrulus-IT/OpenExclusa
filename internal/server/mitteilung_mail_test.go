// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"encoding/json"
	"mime/quotedprintable"
	"net/http"
	"strings"
	"testing"

	"github.com/garrulus-it/openexclusa/internal/ad"
)

// klartext: Klartext einer Mail (quoted-printable dekodiert).
func klartext(raw string) string {
	b := new(strings.Builder)
	r := quotedprintable.NewReader(strings.NewReader(raw))
	buf := make([]byte, 4096)
	for {
		n, err := r.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return b.String()
}

func TestMailMitteilung(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	stub := newSMTPStub(t)
	f.exec(ctx, `DELETE FROM openexclusa.mail_outbox`)
	configureMail(t, f, stub)
	f.aufraeumenMitteilungen(t, "IT")
	t.Cleanup(func() { f.exec(ctx, `DELETE FROM openexclusa.tenant_mail`) })
	f.person(t, "P", "IT", "personal")
	f.person(t, "C15", "IT", "antrag")
	f.person(t, "C151", "IT", "antrag")
	f.leitung(t, "IT", dnVertrieb, "C15", "2020-01-01", "")
	f.leitung(t, "IT", dnAbt, "C151", "2020-01-01", "")
	var mailC15, mailC151 string
	f.owner.QueryRow(ctx, `SELECT email FROM openexclusa.users WHERE id = $1`, f.users["C15"]).Scan(&mailC15)
	f.owner.QueryRow(ctx, `SELECT email FROM openexclusa.users WHERE id = $1`, f.users["C151"]).Scan(&mailC151)
	admin := f.login("A")
	if code, body := admin.do(http.MethodPut, "/api/v1/mail/mandant/"+f.tenants["IT"], map[string]any{"postfach": "it-service@example.com",
		"bei_antrag": true, "bei_entscheidung": true, "bei_zugang": true}); code != http.StatusNoContent {
		t.Fatalf("Postfach: %d %s", code, body)
	}
	pa, verw, abt := f.login("P"), f.login("V"), f.login("C151")
	code, body := pa.do(http.MethodPost, "/api/v1/mitteilungen/"+f.tenants["IT"], map[string]any{"daten": map[string]any{"vorname": "Ella",
		"nachname": "Elster", "beginn": tag(30), "personalnummer": "SECRET-77"}, "einheit_id": ad.GUIDString(guidFor(dnAbt))})
	if code != http.StatusCreated {
		t.Fatalf("Mitteilung: %d %s", code, body)
	}
	var m struct {
		Antrag string `json:"antrag_id"`
	}
	json.Unmarshal([]byte(body), &m)
	// send: Postausgang senden und neue Mails je Empfänger (Klartext) holen.
	send := func() map[string][]string {
		t.Helper()
		if err := f.srv.SendMails(ctx); err != nil {
			t.Fatal(err)
		}
		out := map[string][]string{}
		for _, m := range stub.take() {
			for _, a := range m.to {
				out[a] = append(out[a], klartext(m.data))
			}
		}
		return out
	}
	box := send()
	if len(box[mailC151]) != 1 {
		t.Fatalf("Mail an Leitung: %v", box)
	}
	text := box[mailC151][0]
	for _, want := range []string{"Ella Elster", "/antraege/" + m.Antrag + "?mandant=" + f.tenants["IT"], "Vertrieb › Innendienst", "„Anträge“"} {
		if !strings.Contains(text, want) {
			t.Errorf("Mail an Leitung ohne %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "SECRET-77") {
		t.Error("Personalnummer in der Mail")
	}
	if len(box[mailC15]) != 0 {
		t.Error("Bereichsleitung bekommt Mail, obwohl die Abteilung zuständig ist")
	}

	// Einreichen → IT-Postfach; Rückfrage → Leitung; Annahme → Leitung.
	base := "/api/v1/antraege/" + f.tenants["IT"] + "/" + m.Antrag
	if code, body := abt.do(http.MethodPost, base+"/einreichen", map[string]any{"sonderwuensche": []map[string]string{{"text": "Laufwerk Bau",
		"begruendung": "arbeitet im Projekt mit"}}}); code != http.StatusOK {
		t.Fatalf("einreichen: %d %s", code, body)
	}
	if box = send(); len(box["it-service@example.com"]) != 1 {
		t.Fatal("keine Mail ans IT-Postfach")
	}
	if code, body := verw.do(http.MethodPost, base+"/rueckfrage", map[string]any{"text": "Welches Laufwerk genau?"}); code != http.StatusOK {
		t.Fatalf("Rückfrage: %d %s", code, body)
	}
	if box = send(); len(box[mailC151]) != 1 || !strings.Contains(box[mailC151][0], "Welches Laufwerk genau?") {
		t.Fatalf("Rückfrage an Leitung: %v", box)
	}
	abt.do(http.MethodPost, base+"/einreichen", map[string]any{"sonderwuensche": []map[string]string{{"text": "Laufwerk P: Bau",
		"begruendung": "arbeitet im Projekt mit"}}, "text": "Laufwerk P:"})
	_, body = verw.get(base + "/verlauf")
	var h struct{ Positionen []positionOut }
	json.Unmarshal([]byte(body), &h)
	if code, body := verw.do(http.MethodPost, base+"/annehmen", map[string]any{"positionen": []map[string]any{{"id": h.Positionen[0].ID,
		"entscheidung": "gestrichen", "notiz": "gibt es nicht mehr"}}}); code != http.StatusOK {
		t.Fatalf("annehmen: %d %s", code, body)
	}
	box = send()
	if got := box[mailC151]; len(got) != 1 || !strings.Contains(got[len(got)-1], "gibt es nicht mehr") {
		t.Fatalf("Annahme an Leitung: %v", box)
	}

	// Zweite Mitteilung ohne Einheit: Mail „zu klären“ ans IT-Postfach.
	pa.do(http.MethodPost, "/api/v1/mitteilungen/"+f.tenants["IT"], map[string]any{"daten": map[string]any{"vorname": "Udo",
		"nachname": "Unklar", "beginn": tag(30)}})
	if got := send()["it-service@example.com"]; len(got) != 1 || !strings.Contains(got[0], "Einheit unbekannt") {
		t.Fatalf("Mail zu klären: %v", got)
	}

	// Frist: Erinnerung an die Leitung, dann Weitergabe an den Bereich.
	code, body = pa.do(http.MethodPost, "/api/v1/mitteilungen/"+f.tenants["IT"], map[string]any{"daten": map[string]any{"vorname": "Fritz",
		"nachname": "Frist", "beginn": tag(40)}, "einheit_id": ad.GUIDString(guidFor(dnAbt))})
	json.Unmarshal([]byte(body), &m)
	send()
	f.exec(ctx, `UPDATE openexclusa.ad_antraege SET faellig_am = current_date - 1 WHERE id = $1`, m.Antrag)
	if err := f.srv.RunNoticeDeadlines(ctx); err != nil {
		t.Fatal(err)
	}
	if got := send()[mailC151]; len(got) != 1 || !strings.Contains(got[0], "Erinnerung") {
		t.Fatalf("Erinnerung: %v", got)
	}
	f.exec(ctx, `UPDATE openexclusa.ad_antraege SET erinnerungen = 2, erinnert_am = now() - interval '5 days' WHERE id = $1`, m.Antrag)
	if err := f.srv.RunNoticeDeadlines(ctx); err != nil {
		t.Fatal(err)
	}
	box = send()
	if got := box[mailC15]; len(got) != 1 || !strings.Contains(got[0], "Weitergegeben") {
		t.Fatalf("Weitergabe an den Bereich: %v", box)
	}
	if len(box["it-service@example.com"]) != 1 {
		t.Fatalf("Weitergabe ohne Kopie ans IT-Postfach: %v", box)
	}

	// Schalter aus: keine Mails an Leitungen mehr.
	admin.do(http.MethodPut, "/api/v1/mail/mandant/"+f.tenants["IT"], map[string]any{"postfach": "it-service@example.com",
		"bei_antrag": true, "bei_entscheidung": true, "bei_zugang": true, "bei_mitteilung": false})
	pa.do(http.MethodPost, "/api/v1/mitteilungen/"+f.tenants["IT"], map[string]any{"daten": map[string]any{"vorname": "Stella",
		"nachname": "Still", "beginn": tag(50)}, "einheit_id": ad.GUIDString(guidFor(dnAbt))})
	if got := send()[mailC151]; len(got) != 0 {
		t.Fatal("Mail trotz abgeschaltetem Schalter")
	}
}
