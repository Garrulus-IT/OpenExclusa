// SPDX-License-Identifier: AGPL-3.0-only

package mail

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// zertifikat für localhost, nur für den Test.
func zertifikat(t *testing.T) (tls.Certificate, *x509.CertPool) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, pool
}

// gegenstelle: kleiner SMTP-Server; starttls bietet STARTTLS an, sonst
// spricht er von Anfang an TLS (implizit) oder gar nicht (ohne).
type gegenstelle struct {
	mu    sync.Mutex
	daten string
	auth  string
	rcpt  []string
	ln    net.Listener
	cert  tls.Certificate
	modus string
}

func (g *gegenstelle) laufe(t *testing.T) {
	c, err := g.ln.Accept()
	if err != nil {
		return
	}
	defer c.Close()
	if g.modus == "tls" {
		c = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{g.cert}})
	}
	r := bufio.NewReader(c)
	w := func(s string) { c.Write([]byte(s + "\r\n")) }
	w("220 localhost bereit")
	for {
		z, err := r.ReadString('\n')
		if err != nil {
			return
		}
		z = strings.TrimRight(z, "\r\n")
		up := strings.ToUpper(z)
		switch {
		case strings.HasPrefix(up, "EHLO"):
			if g.modus == "starttls" {
				w("250-localhost")
				w("250-STARTTLS")
			} else {
				w("250-localhost")
			}
			w("250 AUTH PLAIN")
		case up == "STARTTLS":
			w("220 los")
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{g.cert}})
			if err := tc.Handshake(); err != nil {
				return
			}
			c = tc
			r = bufio.NewReader(c)
			g.modus = "nach-starttls"
		case strings.HasPrefix(up, "AUTH PLAIN"):
			b, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(z[len("AUTH PLAIN"):]))
			g.mu.Lock()
			g.auth = string(b)
			g.mu.Unlock()
			w("235 ok")
		case strings.HasPrefix(up, "MAIL FROM"):
			w("250 ok")
		case strings.HasPrefix(up, "RCPT TO"):
			g.mu.Lock()
			g.rcpt = append(g.rcpt, z)
			g.mu.Unlock()
			w("250 ok")
		case up == "DATA":
			w("354 los")
			var d strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil || l == ".\r\n" {
					break
				}
				d.WriteString(l)
			}
			g.mu.Lock()
			g.daten = d.String()
			g.mu.Unlock()
			w("250 angenommen")
		case up == "QUIT":
			w("221 tschüss")
			return
		default:
			w("500 ?")
		}
	}
}

func starte(t *testing.T, modus string) (*gegenstelle, Einstellungen) {
	cert, pool := zertifikat(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	g := &gegenstelle{ln: ln, cert: cert, modus: modus}
	go g.laufe(t)
	port := ln.Addr().(*net.TCPAddr).Port
	sicher := "starttls"
	if modus == "tls" {
		sicher = "tls"
	}
	return g, Einstellungen{Host: "localhost", Port: port, Sicher: sicher, Benutzer: "konto", Passwort: "geheim-probe",
		Absender: "info@example.com", Wurzeln: pool}
}

func waehle(ctx context.Context, network, addr string) (net.Conn, error) {
	_, port, _ := net.SplitHostPort(addr)
	var d net.Dialer
	return d.DialContext(ctx, network, "127.0.0.1:"+port)
}

func TestSendeTLSundSTARTTLS(t *testing.T) {
	for _, modus := range []string{"tls", "starttls"} {
		g, e := starte(t, modus)
		n := Nachricht{An: []string{"redaktion@example.com"}, Betreff: "3 neue Rückmeldungen", Text: "Hallo\n.\nEnde"}
		if err := Sende(context.Background(), e, waehle, n, "probe-1"); err != nil {
			t.Fatalf("%s: %v", modus, err)
		}
		g.mu.Lock()
		if !strings.Contains(g.daten, "Subject: =?utf-8?q?3_neue_R=C3=BCckmeldungen?=") || !strings.Contains(g.daten, "\r\n..\r\n") ||
			!strings.Contains(g.auth, "geheim-probe") || len(g.rcpt) != 1 {
			t.Errorf("%s: %q %q", modus, g.daten, g.rcpt)
		}
		g.mu.Unlock()
	}
}

func TestOhneVerschluesselungNicht(t *testing.T) {
	_, e := starte(t, "ohne")
	err := Sende(context.Background(), e, waehle, Nachricht{An: []string{"a@example.com"}, Betreff: "x", Text: "y"}, "p")
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("ohne STARTTLS gesendet: %v", err)
	}
}

func TestFalschesZertifikat(t *testing.T) {
	_, e := starte(t, "tls")
	e.Wurzeln = x509.NewCertPool()
	if err := Sende(context.Background(), e, waehle, Nachricht{An: []string{"a@example.com"}, Betreff: "x", Text: "y"}, "p"); err == nil {
		t.Fatal("Zertifikat ohne Vertrauen angenommen")
	}
}

func TestKopfzeilenNichtEinschleusen(t *testing.T) {
	for _, n := range []Nachricht{
		{An: []string{"a@example.com\r\nBcc: b@example.com"}, Betreff: "x", Text: "y"},
		{An: []string{"a@example.com"}, Betreff: "x\r\nBcc: b@example.com", Text: "y"},
		{An: []string{"Name <a@example.com>"}, Betreff: "x", Text: "y"},
		{An: nil, Betreff: "x", Text: "y"},
	} {
		if _, err := Baue("info@example.com", "", n, time.Now(), "p"); err == nil {
			t.Errorf("angenommen: %+v", n)
		}
	}
}

func FuzzBaue(f *testing.F) {
	f.Add("a@example.com", "Betreff", "Text")
	f.Fuzz(func(t *testing.T, an, betreff, text string) {
		b, err := Baue("info@example.com", "Name", Nachricht{An: []string{an}, Betreff: betreff, Text: text}, time.Unix(0, 0), "p")
		if err != nil {
			return
		}
		kopf := string(b[:strings.Index(string(b), "\r\n\r\n")])
		if strings.Count(kopf, "\r\nTo:") != 1 || strings.Contains(strings.ToLower(kopf), "\nbcc:") {
			t.Fatalf("Kopf eingeschleust: %q", kopf)
		}
	})
}

func TestHTMLFassung(t *testing.T) {
	b, err := Baue("info@example.com", "IT", Nachricht{An: []string{"a@example.com"}, Betreff: "x", Text: "Hallo\nZeile",
		HTML: "<p>" + strings.Repeat("ä", 2000) + "</p>"}, time.Unix(0, 0), "abc123")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "multipart/alternative") || !strings.Contains(s, "text/html") || !strings.Contains(s, "--oe-abc123-teil--") {
		t.Fatal(s)
	}
	for _, z := range strings.Split(s, "\r\n") {
		if len(z) > 998 {
			t.Fatalf("Zeile mit %d Zeichen", len(z))
		}
	}
}
