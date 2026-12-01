// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/garrulus-it/openexclusa/internal/auth"
)

// smtpStub: kleiner SMTP-Server mit STARTTLS für die Tests; merkt sich
// Empfänger und Inhalt jeder Mail.
type smtpStub struct {
	mu    sync.Mutex
	mails []stubMail
	ln    net.Listener
	cert  tls.Certificate
	caPEM string
	fail  bool
}

type stubMail struct {
	to   []string
	data string
}

func newSMTPStub(t *testing.T) *smtpStub {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &smtpStub{ln: ln, cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k},
		caPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return s
}

func (s *smtpStub) port() int { return s.ln.Addr().(*net.TCPAddr).Port }

func (s *smtpStub) serve(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(c)
	w := func(line string) { c.Write([]byte(line + "\r\n")) }
	w("220 localhost ESMTP")
	var cur stubMail
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "EHLO"):
			w("250-localhost")
			w("250-STARTTLS")
			w("250 AUTH PLAIN")
		case cmd == "STARTTLS":
			w("220 los")
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{s.cert}})
			if tc.Handshake() != nil {
				return
			}
			c = tc
			r = bufio.NewReader(c)
		case strings.HasPrefix(cmd, "AUTH"):
			w("235 ok")
		case strings.HasPrefix(cmd, "MAIL FROM"):
			if s.fail {
				w("451 später")
				continue
			}
			cur = stubMail{}
			w("250 ok")
		case strings.HasPrefix(cmd, "RCPT TO"):
			cur.to = append(cur.to, strings.Trim(strings.TrimSpace(line)[8:], "<> \r\n"))
			w("250 ok")
		case cmd == "DATA":
			w("354 los")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			cur.data = b.String()
			s.mu.Lock()
			s.mails = append(s.mails, cur)
			s.mu.Unlock()
			w("250 angenommen")
		case cmd == "QUIT":
			w("221 tschüss")
			return
		default:
			w("250 ok")
		}
	}
}

func (s *smtpStub) take() []stubMail {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.mails
	s.mails = nil
	return m
}

func (s *smtpStub) to(addr string) []stubMail {
	var out []stubMail
	for _, m := range s.take() {
		for _, a := range m.to {
			if a == addr {
				out = append(out, m)
			}
		}
	}
	return out
}

// configureMail richtet den Versand über die API ein (Betreiber mit Code).
func configureMail(t *testing.T, f *fixture, stub *smtpStub) *client {
	t.Helper()
	f.srv.mailDialOverride = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, "127.0.0.1:"+strconv.Itoa(stub.port()))
	}
	b, secret := operatorClient(t, f)
	ctx := context.Background()
	f.owner.Exec(ctx, `UPDATE openexclusa.users SET totp_last_step = 0 WHERE id = $1`, f.users["B"])
	pw := "smtp-geheim"
	code, body := b.do(http.MethodPut, "/api/v1/mail", map[string]any{"server": "localhost", "port": stub.port(), "sicherheit": "starttls",
		"benutzer": "konto", "kennwort": pw, "absender": "it@example.com", "absender_name": "IT-Service", "ca_pem": stub.caPEM,
		"code": auth.TOTPCode(secret, auth.TOTPStep(time.Now()))})
	if code != http.StatusNoContent {
		t.Fatalf("Mail einrichten: %d %s", code, body)
	}
	t.Cleanup(func() {
		f.owner.Exec(context.Background(), `UPDATE openexclusa.mail_settings SET host = '', sender = '', password_enc = NULL, ca_pem = ''`)
		f.owner.Exec(context.Background(), `DELETE FROM openexclusa.mail_outbox`)
		f.srv.mailDialOverride = nil
	})
	var enc []byte
	f.owner.QueryRow(ctx, `SELECT password_enc FROM openexclusa.mail_settings`).Scan(&enc)
	if len(enc) == 0 || strings.Contains(string(enc), pw) {
		t.Fatal("Kennwort nicht versiegelt gespeichert")
	}
	f.expectAudit(t, "mail.einstellungen", "localhost", "")
	if code, body := b.get("/api/v1/mail"); code != http.StatusOK || strings.Contains(body, pw) || !strings.Contains(body, `"kennwort_gesetzt":true`) {
		t.Fatalf("Mail lesen: %d %s", code, body)
	}
	return b
}

func TestMailEinstellungenNurBetreiber(t *testing.T) {
	f := shared(t)
	for _, who := range []string{"H", "A", "V"} {
		c := f.login(who)
		if code, _ := c.get("/api/v1/mail"); code != http.StatusNotFound {
			t.Errorf("%s liest Mail-Einstellungen: %d", who, code)
		}
		if code, _ := c.do(http.MethodPut, "/api/v1/mail", map[string]any{"server": "x.example", "port": 25, "sicherheit": "tls", "code": "123456"}); code < 400 {
			t.Errorf("%s ändert Mail-Einstellungen: %d", who, code)
		}
		if code, _ := c.do(http.MethodPost, "/api/v1/mail/test", map[string]any{}); code != http.StatusNotFound {
			t.Errorf("%s sendet Testmail: %d", who, code)
		}
	}
}

func TestMailAntraegeUndZugang(t *testing.T) {
	f := shared(t)
	ctx := context.Background()
	stub := newSMTPStub(t)
	// Mails aus früheren Tests (ohne eingerichteten Versand) verwerfen.
	f.exec(ctx, `DELETE FROM openexclusa.mail_outbox`)
	b := configureMail(t, f, stub)
	tenant := f.tenants["IT"]

	// Testmail sofort an den Betreiber.
	if code, body := b.do(http.MethodPost, "/api/v1/mail/test", map[string]any{}); code != http.StatusOK {
		t.Fatalf("Testmail: %d %s", code, body)
	}
	if m := stub.to("b@example.com"); len(m) != 1 || !strings.Contains(m[0].data, "From: IT-Service <it@example.com>") {
		t.Fatalf("Testmail nicht angekommen: %+v", m)
	}

	if err := f.exec(ctx, `INSERT INTO openexclusa.role_assignments (user_id, tenant_id, role) VALUES ($1, $2, 'antrag')`, f.users["L"], f.tenants["Labor"]); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.exec(ctx, `DELETE FROM openexclusa.role_assignments WHERE user_id = $1 AND role = 'antrag'`, f.users["L"])
		f.exec(ctx, `DELETE FROM openexclusa.ad_antraege WHERE tenant_id = $1`, f.tenants["Labor"])
		f.exec(ctx, `DELETE FROM openexclusa.tenant_mail`)
		f.exec(ctx, `DELETE FROM openexclusa.mail_templates`)
	})
	chef := f.login("L")
	labor := f.tenants["Labor"]
	code, body := chef.do(http.MethodPost, "/api/v1/antraege/"+labor, map[string]any{"art": "eintritt",
		"daten": map[string]any{"vorname": "Nina", "nachname": "Neu", "beginn": "2027-01-04"}})
	if code != http.StatusCreated {
		t.Fatalf("Antrag: %d %s", code, body)
	}
	if err := f.srv.SendMails(ctx); err != nil {
		t.Fatal(err)
	}
	// Admins aus Labor (U), IT (A, V) und Haupt (H); nicht Werkstatt (G).
	got := map[string]string{}
	for _, m := range stub.take() {
		got[m.to[0]] = m.data
	}
	for _, who := range []string{"u", "a", "v", "h"} {
		if !strings.Contains(got[who+"@example.com"], "Nina Neu") {
			t.Errorf("keine Mail an %s: %v", who, got)
		}
	}
	if _, ok := got["g@example.com"]; ok {
		t.Error("Mail an fremden Mandanten")
	}
	if strings.Contains(got["a@example.com"], "Kennwort:") {
		t.Error("Mail enthält ein Kennwort")
	}

	// Sammelpostfach und eigene Vorlage (nur Admin).
	if code, _ := f.login("V").do(http.MethodPut, "/api/v1/mail/mandant/"+tenant, map[string]any{"postfach": "team@example.com", "bei_antrag": true}); code != http.StatusNotFound {
		t.Fatalf("Verwalter ändert Mail-Einstellungen: %d", code)
	}
	adm := f.login("A")
	if code, body := adm.do(http.MethodPut, "/api/v1/mail/mandant/"+tenant, map[string]any{"postfach": "team@example.com",
		"bei_antrag": true, "bei_entscheidung": true, "bei_zugang": true}); code != http.StatusNoContent {
		t.Fatalf("Postfach: %d %s", code, body)
	}
	if code, _ := adm.do(http.MethodPut, "/api/v1/mail/mandant/"+tenant, map[string]any{"postfach": "a@b@c"}); code != http.StatusBadRequest {
		t.Fatalf("ungültiges Postfach: %d", code)
	}
	if code, _ := adm.do(http.MethodPut, "/api/v1/mail/mandant/"+tenant+"/vorlagen/antrag.neu/de", map[string]any{"betreff": "Neu {kennwort}", "text": "x"}); code != http.StatusBadRequest {
		t.Fatalf("unbekannter Platzhalter angenommen: %d", code)
	}
	if code, body := adm.do(http.MethodPut, "/api/v1/mail/mandant/"+tenant+"/vorlagen/antrag.neu/de", map[string]any{"betreff": "Hausantrag {nummer}",
		"text": "Bitte ansehen: {name}\n{link}"}); code != http.StatusNoContent {
		t.Fatalf("Vorlage: %d %s", code, body)
	}
	f.expectAudit(t, "mail.vorlage.geaendert", "antrag.neu", "Hausantrag")
	if code, body := f.login("U").get("/api/v1/mail/mandant/" + f.tenants["Labor"]); code != http.StatusOK || !strings.Contains(body, "Hausantrag") ||
		!strings.Contains(body, `"eigene":false`) || !strings.Contains(body, `"darf_aendern":true`) {
		t.Fatalf("geerbte Vorlage lesen: %d %s", code, body)
	}
	if code, body := f.login("V").get("/api/v1/mail/mandant/" + tenant); code != http.StatusOK || !strings.Contains(body, `"darf_aendern":false`) {
		t.Fatalf("Verwalter liest: %d %s", code, body)
	}
	if code, body := f.login("G").get("/api/v1/mail/mandant/" + tenant); code != http.StatusNotFound {
		t.Fatalf("fremder Admin liest Vorlagen: %d %s", code, body)
	}
	// Labor erbt die Vorlage von IT; Sammelpostfach gilt nur für IT.
	chef.do(http.MethodPost, "/api/v1/antraege/"+labor, map[string]any{"art": "aenderung", "daten": map[string]any{"name": "Max Muster", "text": "Telefon"}})
	if err := f.srv.SendMails(ctx); err != nil {
		t.Fatal(err)
	}
	m := stub.to("u@example.com")
	if len(m) != 1 || !strings.Contains(m[0].data, "Hausantrag") || !strings.Contains(m[0].data, "Max Muster") {
		t.Fatalf("geerbte Vorlage: %+v", m)
	}

	// Entscheidung: Mail an den Antragsteller.
	var rid string
	f.owner.QueryRow(ctx, `SELECT id::text FROM openexclusa.ad_antraege WHERE tenant_id = $1 AND art = 'eintritt'`, labor).Scan(&rid)
	if code, body := f.login("U").do(http.MethodPost, "/api/v1/antraege/"+labor+"/"+rid+"/entscheiden",
		map[string]any{"status": "abgelehnt", "antwort": "Stelle nicht besetzt"}); code != http.StatusOK {
		t.Fatalf("ablehnen: %d %s", code, body)
	}
	if err := f.srv.SendMails(ctx); err != nil {
		t.Fatal(err)
	}
	if m := stub.to("l@example.com"); len(m) != 1 || !strings.Contains(m[0].data, "Stelle nicht besetzt") || !strings.Contains(m[0].data, "abgelehnt") {
		t.Fatalf("Mail an Antragsteller: %+v", m)
	}

	// Postausgang: Text nach dem Senden geleert, Admin sieht Zustand.
	var leftover int
	f.owner.QueryRow(ctx, `SELECT count(*) FROM openexclusa.mail_outbox WHERE status = 'gesendet' AND body <> ''`).Scan(&leftover)
	if leftover != 0 {
		t.Fatalf("%d gesendete Mails mit Text", leftover)
	}
	if code, body := f.login("U").get("/api/v1/mail/mandant/" + labor + "/ausgang"); code != http.StatusOK || !strings.Contains(body, `"zustand":"gesendet"`) {
		t.Fatalf("Ausgang: %d %s", code, body)
	}
	if code, _ := f.login("G").get("/api/v1/mail/mandant/" + labor + "/ausgang"); code != http.StatusNotFound {
		t.Fatalf("fremder Admin sieht Ausgang: %d", code)
	}

	// Fehler beim Senden: wartet und wird wiederholt, nicht verloren.
	stub.fail = true
	f.srv.queueMail(ctx, labor, "konto.zugang", "neu@example.com", "en", map[string]string{"name": "Nina Neu", "anmeldename": "nina.neu"})
	f.srv.SendMails(ctx)
	var status string
	var attempts int
	f.owner.QueryRow(ctx, `SELECT status, attempts FROM openexclusa.mail_outbox WHERE recipient = 'neu@example.com'`).Scan(&status, &attempts)
	if status != "wartet" || attempts != 1 {
		t.Fatalf("nach Fehler: %s %d", status, attempts)
	}
	stub.fail = false
	f.owner.Exec(ctx, `UPDATE openexclusa.mail_outbox SET next_at = now() WHERE recipient = 'neu@example.com'`)
	f.srv.SendMails(ctx)
	if m := stub.to("neu@example.com"); len(m) != 1 || !strings.Contains(m[0].data, "User name: nina.neu") || !strings.Contains(m[0].data, "never by mail") {
		t.Fatalf("Zugang nach Wiederholung: %+v", m)
	}
}

func TestRenderMail(t *testing.T) {
	got := renderMail("A {x} {y} {", map[string]string{"x": "1\r\nBcc: z@example.com"}, true)
	if got != "A 1 Bcc: z@example.com {y} {" {
		t.Fatalf("%q", got)
	}
	if checkTemplate("konto.zugang", "{kennwort}") == nil || checkTemplate("konto.zugang", "{anmeldename} {link}") != nil {
		t.Fatal("Platzhalter falsch geprüft")
	}
}
