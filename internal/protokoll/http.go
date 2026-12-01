// SPDX-License-Identifier: AGPL-3.0-only

package protokoll

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Waehler baut Verbindungen auf (über die Netzfreigabe des Betreibers).
type Waehler func(ctx context.Context, network, addr string) (net.Conn, error)

// Ziel: Adresse, Schlüssel und optional eigene CA einer Gegenstelle.
type Ziel struct {
	URL        string
	Schluessel string
	CAPEM      string
	Waehler    Waehler
}

func (z Ziel) client() (*http.Client, error) {
	u, err := url.Parse(z.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("Adresse bitte als https://…")
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(z.CAPEM) != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(z.CAPEM)) {
			return nil, errors.New("Das Zertifikat der eigenen CA ist kein gültiges PEM.")
		}
		tc.RootCAs = pool
	}
	tr := &http.Transport{TLSClientConfig: tc, ForceAttemptHTTP2: true, MaxIdleConns: 2, IdleConnTimeout: 30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 30 * time.Second}
	if z.Waehler != nil {
		tr.DialContext = z.Waehler
	}
	return &http.Client{Transport: tr, Timeout: 60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

func (z Ziel) basis() string { return strings.TrimRight(z.URL, "/") }

// anfrage schickt eine Anfrage und liest höchstens 256 KiB Antwort.
func (z Ziel) anfrage(ctx context.Context, c *http.Client, method, pfad, typ string, body []byte, kopf map[string]string) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, z.basis()+pfad, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	if body == nil {
		req.Body = nil
	}
	if typ != "" {
		req.Header.Set("Content-Type", typ)
	}
	req.Header.Set("Authorization", "Bearer "+z.Schluessel)
	req.Header.Set("User-Agent", "OpenExclusa")
	for k, v := range kopf {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, nil, verbindungsFehler(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	return resp, raw, nil
}

func verbindungsFehler(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var ce *tls.CertificateVerificationError
	if errors.As(err, &ce) {
		return errors.New("Zertifikat der Gegenstelle nicht vertrauenswürdig (eigene CA eintragen?): " + kurz(ce.Error()))
	}
	return errors.New("keine Verbindung: " + kurz(err.Error()))
}

func statusFehler(resp *http.Response, raw []byte) error {
	msg := ""
	var j map[string]any
	if json.Unmarshal(raw, &j) == nil {
		for _, k := range []string{"fehler", "reason", "message", "error", "title"} {
			if s, ok := j[k].(string); ok && s != "" {
				msg = s
				break
			}
		}
	}
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return fmt.Errorf("API-Schlüssel abgelehnt (401)%s", mitText(msg))
	case http.StatusForbidden:
		return fmt.Errorf("keine Berechtigung (403)%s", mitText(msg))
	case http.StatusNotFound:
		return fmt.Errorf("nicht gefunden (404): Adresse oder Repository-ID prüfen%s", mitText(msg))
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fmt.Errorf("Umleitung (%d) wird nicht verfolgt: Adresse prüfen", resp.StatusCode)
	}
	return fmt.Errorf("Antwort %d%s", resp.StatusCode, mitText(msg))
}

func mitText(s string) string {
	if s == "" {
		return ""
	}
	return ": " + kurz(s)
}

func kurz(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 {
			return ' '
		}
		return r
	}, s)
	if len([]rune(s)) > 300 {
		return string([]rune(s)[:300]) + "…"
	}
	return s
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
