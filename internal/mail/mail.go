// SPDX-License-Identifier: AGPL-3.0-only

// Package mail verschickt kurze Hinweise per SMTP, nach der Familienregel für
// ausgehende Verbindungen: eigene Wählfunktion (der Aufrufer gibt die
// Netzfreigabe mit), kein Proxy aus der Umgebung, nur verschlüsselt (TLS oder
// STARTTLS mit Prüfung des Zertifikats), Zeit- und Größengrenzen. Nachrichten
// sind reiner Text ohne Anhänge; Kopfzeilen werden gegen Einschleusen
// geprüft.
package mail

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// Einstellungen des Servers.
type Einstellungen struct {
	Host     string
	Port     int
	Sicher   string // "tls" (Port 465) oder "starttls" (Port 587)
	Benutzer string
	Passwort string
	Absender string
	// Name erscheint vor der Absenderadresse („OpenExclusa <…>“).
	Name string
	// Wurzeln: eigene Zertifikate (nur für Tests); nil heißt die des Systems.
	Wurzeln *x509.CertPool
}

// Nachricht in reinem Text.
type Nachricht struct {
	An      []string
	Betreff string
	Text    string
	// HTML: optionale zweite Fassung (multipart/alternative). Der Aufrufer
	// maskiert selbst; hier wird nur kodiert.
	HTML string
}

// Grenzen.
const (
	MaxEmpfaenger = 5
	MaxText       = 16 << 10
	Zeitgrenze    = 30 * time.Second
)

// Waehler baut die Verbindung, z. B. über die Netzfreigabe.
type Waehler func(ctx context.Context, network, address string) (net.Conn, error)

var (
	ErrNichtEingerichtet = errors.New("Mailversand ist nicht eingerichtet")
	ErrUngueltig         = errors.New("ungültige Angabe für die Mail")
)

func adresse(s string) (string, error) {
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s || strings.ContainsAny(s, "\r\n<> ") || len(s) > 254 {
		return "", fmt.Errorf("%w: Adresse %q", ErrUngueltig, s)
	}
	return a.Address, nil
}

// GueltigeAdresse: eine einzelne, schlichte Adresse ohne Namen und Zusätze.
func GueltigeAdresse(s string) bool {
	_, err := adresse(s)
	return err == nil
}

// Baue erzeugt die Nachricht nach RFC 5322: UTF-8, 8bit, Zeilen kürzer als
// 998 Zeichen. Punkte am Zeilenanfang verdoppelt smtp.Data selbst.
func Baue(absender, name string, n Nachricht, jetzt time.Time, id string) ([]byte, error) {
	if len(n.An) == 0 || len(n.An) > MaxEmpfaenger {
		return nil, fmt.Errorf("%w: 1 bis %d Empfänger", ErrUngueltig, MaxEmpfaenger)
	}
	if strings.ContainsAny(n.Betreff, "\r\n") || len(n.Betreff) > 200 || len(n.Text) > MaxText {
		return nil, fmt.Errorf("%w: Betreff oder Text", ErrUngueltig)
	}
	von, err := adresse(absender)
	if err != nil {
		return nil, err
	}
	var an []string
	for _, x := range n.An {
		a, err := adresse(x)
		if err != nil {
			return nil, err
		}
		an = append(an, a)
	}
	var b bytes.Buffer
	if name = strings.TrimSpace(name); name != "" {
		if len(name) > 100 || strings.ContainsAny(name, "\r\n\x00") {
			return nil, fmt.Errorf("%w: Absendername", ErrUngueltig)
		}
		b.WriteString("From: " + mime.QEncoding.Encode("utf-8", name) + " <" + von + ">\r\n")
	} else {
		b.WriteString("From: " + von + "\r\n")
	}
	b.WriteString("To: " + strings.Join(an, ", ") + "\r\n")
	b.WriteString("Subject: " + mime.QEncoding.Encode("utf-8", n.Betreff) + "\r\n")
	b.WriteString("Date: " + jetzt.Format(time.RFC1123Z) + "\r\n")
	b.WriteString("Message-ID: <" + id + "@" + von[strings.LastIndex(von, "@")+1:] + ">\r\n")
	if n.HTML == "" {
		b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n")
		b.WriteString("Auto-Submitted: auto-generated\r\n\r\n")
		for _, z := range strings.Split(strings.ReplaceAll(n.Text, "\r\n", "\n"), "\n") {
			if len(z) > 900 {
				z = z[:900]
			}
			b.WriteString(z + "\r\n")
		}
		return b.Bytes(), nil
	}
	if len(n.HTML) > 4*MaxText {
		return nil, fmt.Errorf("%w: HTML", ErrUngueltig)
	}
	grenze := "oe-" + strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' || r >= 'a' && r <= 'z' {
			return r
		}
		return -1
	}, id) + "-teil"
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=\"" + grenze + "\"\r\n")
	b.WriteString("Auto-Submitted: auto-generated\r\n\r\n")
	teil := func(typ, inhalt string) error {
		b.WriteString("--" + grenze + "\r\nContent-Type: " + typ + "; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
		w := quotedprintable.NewWriter(&b)
		if _, err := w.Write([]byte(strings.ReplaceAll(strings.ReplaceAll(inhalt, "\r\n", "\n"), "\n", "\r\n"))); err != nil {
			return err
		}
		if err := w.Close(); err != nil {
			return err
		}
		b.WriteString("\r\n")
		return nil
	}
	if err := teil("text/plain", n.Text); err != nil {
		return nil, err
	}
	if err := teil("text/html", n.HTML); err != nil {
		return nil, err
	}
	b.WriteString("--" + grenze + "--\r\n")
	return b.Bytes(), nil
}

// Wurzeln liest eigene CA-Zertifikate (PEM); leer heißt: die des Systems.
func Wurzeln(pem string) (*x509.CertPool, error) {
	if strings.TrimSpace(pem) == "" {
		return nil, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(pem)) {
		return nil, errors.New("CA-Zertifikat ist kein gültiges PEM")
	}
	return pool, nil
}

// Sende verschickt eine Nachricht.
func Sende(ctx context.Context, e Einstellungen, waehle Waehler, n Nachricht, id string) error {
	if e.Host == "" || e.Absender == "" {
		return ErrNichtEingerichtet
	}
	daten, err := Baue(e.Absender, e.Name, n, time.Now(), id)
	if err != nil {
		return err
	}
	ctx, stop := context.WithTimeout(ctx, Zeitgrenze)
	defer stop()
	addr := net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	roh, err := waehle(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	frist, _ := ctx.Deadline()
	roh.SetDeadline(frist)
	cfg := &tls.Config{ServerName: e.Host, MinVersion: tls.VersionTLS12, RootCAs: e.Wurzeln}
	var conn net.Conn = roh
	if e.Sicher == "tls" {
		tc := tls.Client(roh, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			roh.Close()
			return fmt.Errorf("TLS: %w", err)
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, e.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if e.Sicher != "tls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("der Server bietet kein STARTTLS an; unverschlüsselt wird nicht gesendet")
		}
		if err := c.StartTLS(cfg); err != nil {
			return fmt.Errorf("STARTTLS: %w", err)
		}
	}
	if e.Benutzer != "" {
		if err := c.Auth(smtp.PlainAuth("", e.Benutzer, e.Passwort, e.Host)); err != nil {
			return fmt.Errorf("Anmeldung am Mailserver: %w", err)
		}
	}
	if err := c.Mail(e.Absender); err != nil {
		return err
	}
	for _, a := range n.An {
		if err := c.Rcpt(a); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(daten); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}
