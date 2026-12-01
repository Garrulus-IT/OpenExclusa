// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/garrulus-it/openexclusa/internal/auth"
	"github.com/garrulus-it/openexclusa/internal/pki"
)

// HTTPS der Oberfläche durch OpenExclusa selbst (ohne Reverse Proxy).
// Zertifikat und Schlüssel liegen in openexclusa.https_material; die
// privaten Schlüssel sind mit einem vom Hauptschlüssel abgeleiteten Schlüssel
// verschlüsselt. Laden und Erneuern laufen über die Dienst-Rolle, Änderungen
// durch einen Betreiber über die Sitzungsrolle (https_put, install_set_address).

func httpsKey(master []byte) []byte {
	return deriveKey(deriveKey(master, "openexclusa secretbox v1"), "openexclusa https v1")
}

var (
	httpsLeafAAD = []byte("openexclusa https v1\x00server")
	httpsCAAAD   = []byte("openexclusa https v1\x00ca")
)

// WurzelPfad: Hier liefert der Server die eigene Wurzel aus (öffentlich).
const WurzelPfad = "/openexclusa-wurzel.crt"

// httpsRow ist der Inhalt von https_get().
type httpsRow struct {
	kind      string
	certPEM   string
	keyEnc    []byte
	caCertPEM *string
	caKeyEnc  []byte
	names     []string
	updated   time.Time
}

func readHTTPS(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (*httpsRow, error) {
	var r httpsRow
	err := q.QueryRow(ctx, `SELECT kind, cert_pem, key_enc, ca_cert_pem, ca_key_enc, names, updated_at FROM openexclusa.https_get()`).
		Scan(&r.kind, &r.certPEM, &r.keyEnc, &r.caCertPEM, &r.caKeyEnc, &r.names, &r.updated)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &r, err
}

// sealedMaterial: Zertifikate und verschlüsselte Schlüssel zum Speichern.
type sealedMaterial struct {
	kind    string
	cert    string
	key     []byte
	caCert  *string
	caKey   []byte
	names   []string
	leaf    *pki.Material
	caCertX *pki.CA
}

func sealMaterial(master []byte, kind string, m pki.Material, ca *pki.CA, names []string) (*sealedMaterial, error) {
	k := httpsKey(master)
	key, err := auth.Seal(k, m.KeyDER, httpsLeafAAD)
	if err != nil {
		return nil, err
	}
	out := &sealedMaterial{kind: kind, cert: string(m.CertPEM), key: key, names: names, leaf: &m, caCertX: ca}
	if ca != nil {
		der, err := ca.KeyDER()
		if err != nil {
			return nil, err
		}
		if out.caKey, err = auth.Seal(k, der, httpsCAAAD); err != nil {
			return nil, err
		}
		p := string(ca.CertPEM())
		out.caCert = &p
	}
	return out, nil
}

// newOwnCA: neue eigene Wurzel mit Serverzertifikat für names.
func newOwnCA(master []byte, names []string, now time.Time) (*sealedMaterial, error) {
	ca, err := pki.NewHTTPSCA(names, now)
	if err != nil {
		return nil, err
	}
	m, err := ca.HTTPSLeaf(names, now)
	if err != nil {
		return nil, err
	}
	return sealMaterial(master, "eigene-ca", m, ca, names)
}

// HTTPS hält das wirksame Zertifikat der Oberfläche und tauscht es ohne
// Neustart aus (GetCertificate).
type HTTPS struct {
	pool   *pgxpool.Pool // Dienst-Rolle
	master []byte
	now    func() time.Time

	mu   sync.RWMutex
	cert *tls.Certificate
	row  *httpsRow
	ca   *pki.CA // nur bei eigener Wurzel
}

// LoadHTTPS liest das Zertifikat aus der Datenbank (Verbindung der
// Dienst-Rolle). Fehlt es, ist das ein Fehler (die Einrichtung legt es an).
func LoadHTTPS(ctx context.Context, svc *pgxpool.Pool, master []byte) (*HTTPS, error) {
	h := &HTTPS{pool: svc, master: master, now: time.Now}
	if err := h.Reload(ctx); err != nil {
		return nil, err
	}
	return h, nil
}

// Reload liest das Zertifikat neu (nach Einrichtung, Verwaltung, Erneuerung).
func (h *HTTPS) Reload(ctx context.Context) error {
	row, err := readHTTPS(ctx, h.pool)
	if err != nil {
		return err
	}
	if row == nil {
		return errors.New("kein HTTPS-Zertifikat in der Datenbank (Einrichtung nicht abgeschlossen?)")
	}
	k := httpsKey(h.master)
	keyDER, err := auth.Open(k, row.keyEnc, httpsLeafAAD)
	if err != nil {
		return errors.New("HTTPS-Schlüssel nicht lesbar (falscher Hauptschlüssel?)")
	}
	c, err := pki.Material{CertPEM: []byte(row.certPEM), KeyDER: keyDER}.TLS()
	if err != nil {
		return fmt.Errorf("HTTPS-Zertifikat: %w", err)
	}
	var ca *pki.CA
	if row.kind == "eigene-ca" && row.caCertPEM != nil {
		caDER, err := auth.Open(k, row.caKeyEnc, httpsCAAAD)
		if err != nil {
			return errors.New("Schlüssel der HTTPS-Wurzel nicht lesbar")
		}
		if ca, err = pki.LoadCA([]byte(*row.caCertPEM), caDER); err != nil {
			return err
		}
	}
	h.mu.Lock()
	h.cert, h.row, h.ca = &c, row, ca
	h.mu.Unlock()
	return nil
}

// TLSConfig für den HTTPS-Port der Oberfläche.
func (h *HTTPS) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			h.mu.RLock()
			defer h.mu.RUnlock()
			return h.cert, nil
		},
	}
}

// Names: die Namen und Adressen im Zertifikat.
func (h *HTTPS) Names() []string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return append([]string(nil), h.row.names...)
}

// Fingerprint: SHA-256 des wirksamen Serverzertifikats (wie der Browser ihn zeigt).
func (h *HTTPS) Fingerprint() string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return pki.SHA256Hex(h.cert.Leaf)
}

// info für Verwaltung und Einrichtung.
func (h *HTTPS) info() map[string]any {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := map[string]any{"art": h.row.kind, "namen": h.row.names, "gueltig_bis": h.cert.Leaf.NotAfter,
		"fingerabdruck": pki.SHA256Hex(h.cert.Leaf), "aussteller": h.cert.Leaf.Issuer.CommonName}
	if h.ca != nil {
		out["ca_fingerabdruck"] = pki.SHA256Hex(h.ca.Cert)
		out["ca_gueltig_bis"] = h.ca.Cert.NotAfter
	}
	return out
}

// caPEM: die Wurzel zum Installieren auf PC und Handy (nur eigene Wurzel).
func (h *HTTPS) caPEM() []byte {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.ca == nil {
		return nil
	}
	return h.ca.CertPEM()
}

// RenewIfDue stellt bei eigener Wurzel ein neues Serverzertifikat aus, wenn
// das alte in weniger als 30 Tagen abläuft. true = erneuert.
func (h *HTTPS) RenewIfDue(ctx context.Context) (bool, error) {
	h.mu.RLock()
	ca, row, leaf := h.ca, h.row, h.cert.Leaf
	h.mu.RUnlock()
	if ca == nil || leaf.NotAfter.Sub(h.now()) > pki.HTTPSRenewBefore {
		return false, nil
	}
	m, err := ca.HTTPSLeaf(row.names, h.now())
	if err != nil {
		return false, err
	}
	sm, err := sealMaterial(h.master, "eigene-ca", m, nil, row.names)
	if err != nil {
		return false, err
	}
	var ok bool
	if err := h.pool.QueryRow(ctx, `SELECT openexclusa.https_renew($1, $2, $3)`, row.certPEM, sm.cert, sm.key).Scan(&ok); err != nil {
		return false, err
	}
	return ok, h.Reload(ctx)
}

// RunRenewal prüft alle 6 Stunden, ob das Serverzertifikat zu erneuern ist,
// und lädt dabei auch Änderungen aus der Verwaltung neu.
func (h *HTTPS) RunRenewal(ctx context.Context) {
	t := time.NewTicker(6 * time.Hour)
	defer t.Stop()
	for {
		if ok, err := h.RenewIfDue(ctx); err != nil {
			slog.Warn("HTTPS: Erneuerung fehlgeschlagen", "fehler", err)
		} else if ok {
			slog.Info("HTTPS: Serverzertifikat erneuert")
		} else if err := h.Reload(ctx); err != nil {
			slog.Warn("HTTPS: nicht neu geladen", "fehler", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// EnsureSetupCert legt für die Einrichtung ein vorläufiges, selbstsigniertes
// Zertifikat an, wenn noch keines gespeichert ist (Dienst-Rolle). names:
// Adressen dieses Rechners (HostNames).
func EnsureSetupCert(ctx context.Context, svc *pgxpool.Pool, master []byte, names []string) error {
	row, err := readHTTPS(ctx, svc)
	if err != nil || row != nil {
		return err
	}
	m, err := pki.SelfSigned(names, time.Now())
	if err != nil {
		return err
	}
	sm, err := sealMaterial(master, "einrichtung", m, nil, names)
	if err != nil {
		return err
	}
	_, err = svc.Exec(ctx, `SELECT openexclusa.https_setup_init($1, $2, $3)`, sm.cert, sm.key, names)
	return err
}

// Install: Adresse und Namen aus der Einrichtung (leer: Betrieb hinter
// einem Reverse Proxy mit OPENEXCLUSA_BASIS_URL).
type Install struct {
	BaseURL *string
	Names   []string
}

// ReadInstall liest Adresse und Namen (Dienst-Rolle).
func ReadInstall(ctx context.Context, svc *pgxpool.Pool) (Install, error) {
	var in Install
	err := svc.QueryRow(ctx, `SELECT base_url, names FROM openexclusa.runtime_install()`).Scan(&in.BaseURL, &in.Names)
	return in, err
}

// SetupOpen: Ist die Einrichtung noch offen? (Dienst-Rolle)
func SetupOpen(ctx context.Context, svc *pgxpool.Pool) (bool, error) {
	var open bool
	err := svc.QueryRow(ctx, `SELECT openexclusa.setup_open()`).Scan(&open)
	return open, err
}

// HostNames: Hostname und Adressen dieses Rechners ohne Loopback, für das
// vorläufige Zertifikat und als Vorschlag in der Einrichtung.
func HostNames() []string {
	var out []string
	if h, err := os.Hostname(); err == nil && pki.ValidName(h) == nil {
		out = append(out, strings.ToLower(h))
	}
	for _, p := range hostPrefixes() {
		out = append(out, p.Addr().String())
	}
	if len(out) == 0 {
		out = []string{"localhost"}
	}
	if len(out) > pki.MaxNames {
		out = out[:pki.MaxNames]
	}
	return out
}

// interfaceAddrs ist in Tests austauschbar. Unter Linux fragt Go die Adressen
// per Netlink ab; der Dienst braucht dafür AF_NETLINK (openexclusa.service).
var interfaceAddrs = net.InterfaceAddrs

// hostPrefixes: Adressen der Netzwerkkarten mit Präfix (ohne Loopback,
// Link-Local und Multicast). Nie nil.
func hostPrefixes() []netip.Prefix {
	out := []netip.Prefix{}
	addrs, err := interfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
			continue
		}
		// Öffentliche IPv6-Adressen (nicht ULA) vergibt meist der Provider
		// per Präfix, und das wechselt. Im Zertifikat stünden dann bald fremde
		// Adressen. Wer sie braucht, trägt sie selbst ein.
		if ip.Is6() && !ip.IsPrivate() {
			continue
		}
		bits, _ := n.Mask.Size()
		out = append(out, netip.PrefixFrom(ip, bits))
	}
	return out
}

// HostForURL setzt IPv6-Adressen in eckige Klammern.
func HostForURL(n string) string {
	if a, err := netip.ParseAddr(n); err == nil && a.Is6() {
		return "[" + n + "]"
	}
	return n
}

// OriginsFor: erlaubte Ursprünge für alle Namen der Installation.
func OriginsFor(names []string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, HTTPSURL(n))
	}
	return out
}

// PortAussen: Port, unter dem der Browser OpenExclusa erreicht, wenn er
// nicht 443 ist (Docker: Port des Docker-Hosts aus compose.yaml). 0 oder
// 443: ohne Port in der Adresse. Setzt nur `openexclusa container`.
var PortAussen int

// HTTPSURL: Adresse für einen Namen, mit PortAussen.
func HTTPSURL(name string) string {
	u := "https://" + HostForURL(name)
	if PortAussen > 0 && PortAussen != 443 {
		u += ":" + strconv.Itoa(PortAussen)
	}
	return u
}

func httpsInfoOf(m *sealedMaterial) map[string]any {
	out := map[string]any{"art": m.kind, "namen": m.names, "fingerabdruck": pki.SHA256Hex(m.leaf.Leaf),
		"gueltig_bis": m.leaf.Leaf.NotAfter, "aussteller": m.leaf.Leaf.Issuer.CommonName}
	if m.caCertX != nil {
		out["ca_fingerabdruck"] = pki.SHA256Hex(m.caCertX.Cert)
		out["wurzel_pem"] = string(m.caCertX.CertPEM())
	}
	return out
}

// --- Verwaltung → Installation --------------------------------------------------

func (s *Server) handleHTTPSGet(w http.ResponseWriter, r *http.Request) {
	s.handle(w, r, "installation", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if err := requireOperator(ctx, tx); err != nil {
			return 0, nil, err
		}
		if s.cfg.HTTPS == nil {
			return http.StatusOK, map[string]any{"aktiv": false, "adresse": s.cfg.BaseURL.String()}, nil
		}
		out := s.cfg.HTTPS.info()
		out["aktiv"] = true
		out["adresse"] = s.cfg.BaseURL.String()
		return http.StatusOK, out, nil
	})
}

type httpsIn struct {
	Art        string `json:"art"` // "erneuern", "eigene-ca", "hochgeladen"
	Zertifikat string `json:"zertifikat"`
	Schluessel string `json:"schluessel"`
	Code       string `json:"code"`
}

// handleHTTPSPut: neues Serverzertifikat (erneuern), neue eigene Wurzel oder
// eigenes Zertifikat hochladen. Neue Wurzel und Hochladen nur mit frischem
// Code aus der App: Ein fremdes Zertifikat würde Mitlesen erlauben.
func (s *Server) handleHTTPSPut(w http.ResponseWriter, r *http.Request) {
	var in httpsIn
	if !readJSONMax(w, r, &in, 128<<10) {
		return
	}
	fail := func(err error) { writeDBError(w, "installation", err) }
	if err := s.withUser(r.Context(), sessionFrom(r.Context()).UserID, func(tx pgx.Tx) error {
		return requireOperator(r.Context(), tx)
	}); err != nil {
		fail(err)
		return
	}
	h := s.cfg.HTTPS
	if h == nil {
		fail(&apiError{http.StatusConflict, "Die Oberfläche läuft hinter einem Reverse Proxy; das Zertifikat gehört dort hin."})
		return
	}
	h.mu.RLock()
	names, ca := h.row.names, h.ca
	h.mu.RUnlock()
	now := s.now()
	var sm *sealedMaterial
	var err error
	switch in.Art {
	case "erneuern":
		if ca == nil {
			fail(badRequest("Erneuern geht nur mit der eigenen Wurzel."))
			return
		}
		m, err := ca.HTTPSLeaf(names, now)
		if err != nil {
			fail(err)
			return
		}
		if sm, err = sealMaterial(s.key, "eigene-ca", m, ca, names); err != nil {
			fail(err)
			return
		}
	case "eigene-ca":
		if err := s.confirmCode(r, in.Code); err != nil {
			fail(err)
			return
		}
		if sm, err = newOwnCA(s.key, names, now); err != nil {
			fail(err)
			return
		}
	case "hochgeladen":
		m, perr := pki.ParseUploaded([]byte(in.Zertifikat), []byte(in.Schluessel), names, now)
		if perr != nil {
			fail(badRequest(perr.Error() + "."))
			return
		}
		if err := s.confirmCode(r, in.Code); err != nil {
			fail(err)
			return
		}
		if sm, err = sealMaterial(s.key, "hochgeladen", m, nil, names); err != nil {
			fail(err)
			return
		}
	default:
		fail(badRequest("Art: erneuern, eigene-ca oder hochgeladen."))
		return
	}
	s.handle(w, r, "installation", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if _, err := tx.Exec(ctx, `SELECT openexclusa.https_put($1, $2, $3, $4, $5, $6)`,
			sm.kind, sm.cert, sm.key, sm.caCert, sm.caKey, sm.names); err != nil {
			return 0, nil, err
		}
		return http.StatusOK, httpsInfoOf(sm), nil
	})
	if err := h.Reload(context.WithoutCancel(r.Context())); err != nil {
		slog.Warn("HTTPS: nach dem Speichern nicht neu geladen", "fehler", err)
	}
}

// handleAddressPut ändert Adresse und Namen. Mit eigener Wurzel gibt es eine
// neue Wurzel für die neuen Namen; mit eigenem Zertifikat muss eines für die
// neuen Namen mitkommen. Danach startet der Server neu (Adresse und erlaubte
// Ursprünge gelten ab dem Start).
func (s *Server) handleAddressPut(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Adressen   []string `json:"adressen"`
		Zertifikat string   `json:"zertifikat"`
		Schluessel string   `json:"schluessel"`
		Code       string   `json:"code"`
	}
	if !readJSONMax(w, r, &in, 128<<10) {
		return
	}
	fail := func(err error) { writeDBError(w, "installation", err) }
	if err := s.withUser(r.Context(), sessionFrom(r.Context()).UserID, func(tx pgx.Tx) error {
		return requireOperator(r.Context(), tx)
	}); err != nil {
		fail(err)
		return
	}
	h := s.cfg.HTTPS
	if h == nil {
		fail(&apiError{http.StatusConflict, "Die Adresse kommt aus den Startoptionen (OPENEXCLUSA_BASIS_URL); hier lässt sie sich nicht ändern."})
		return
	}
	names, err := pki.NormalizeNames(in.Adressen)
	if err != nil {
		fail(badRequest("Adresse: " + err.Error() + "."))
		return
	}
	h.mu.RLock()
	kind := h.row.kind
	h.mu.RUnlock()
	now := s.now()
	var sm *sealedMaterial
	if kind == "hochgeladen" || in.Zertifikat != "" {
		m, perr := pki.ParseUploaded([]byte(in.Zertifikat), []byte(in.Schluessel), names, now)
		if perr != nil {
			fail(badRequest("Zertifikat für die neue Adresse: " + perr.Error() + "."))
			return
		}
		if sm, err = sealMaterial(s.key, "hochgeladen", m, nil, names); err != nil {
			fail(err)
			return
		}
	} else if sm, err = newOwnCA(s.key, names, now); err != nil {
		fail(err)
		return
	}
	if err := s.confirmCode(r, in.Code); err != nil {
		fail(err)
		return
	}
	base := HTTPSURL(names[0])
	restart := s.cfg.Restart != nil
	if !s.handle(w, r, "installation", func(ctx context.Context, tx pgx.Tx) (int, any, error) {
		if _, err := tx.Exec(ctx, `SELECT openexclusa.install_set_address($1, $2, $3, $4, $5, $6, $7)`,
			base, names, sm.kind, sm.cert, sm.key, sm.caCert, sm.caKey); err != nil {
			return 0, nil, err
		}
		return http.StatusOK, map[string]any{"adresse": base, "neustart": restart, "https": httpsInfoOf(sm)}, nil
	}) {
		return
	}
	if err := h.Reload(context.WithoutCancel(r.Context())); err != nil {
		slog.Warn("HTTPS: nach dem Speichern nicht neu geladen", "fehler", err)
	}
	if restart {
		slog.Info("Adresse geändert, der Server startet neu", "adresse", base)
		time.AfterFunc(time.Second, s.cfg.Restart)
	}
}

// handleWurzel liefert die eigene Wurzel (öffentlich, damit Handys sie vor
// der Anmeldung laden können; sie ist kein Geheimnis).
func (s *Server) handleWurzel(w http.ResponseWriter, r *http.Request) {
	var p []byte
	if s.cfg.HTTPS != nil {
		p = s.cfg.HTTPS.caPEM()
	}
	if p == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="openexclusa-wurzel.crt"`)
	w.Header().Set("Cache-Control", "no-cache")
	w.Write(p)
}
