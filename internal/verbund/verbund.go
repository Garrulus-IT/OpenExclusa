// SPDX-License-Identifier: AGPL-3.0-only

// Package verbund ist der Vertrag, über den sich zwei Programme verbinden, ohne
// dass jemand eine Adresse oder einen Schlüssel abtippt (docs/verbund.md).
//
// Diese Datei, ihr Test und testdata/vektoren.json sind in allen Repositories,
// die den Vertrag sprechen, Zeichen für Zeichen gleich. Sie nutzt nur die
// Standardbibliothek und kennt weder Datenbank noch Produkte.
//
//	Antragsteller                         Anbieter
//	NewRequest  ── Antrag (offen) ──▶     ParseRequest, Vorschlag
//	                                      Mensch bestätigt mit Code
//	Request.Open ◀── Antwort (Geheimnis   Request.Seal
//	                 verschlüsselt) ──
package verbund

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// Version des Vertrags.
	Version = 1
	// TTL: so lange gilt ein Antrag samt Antwort.
	TTL = 24 * time.Hour
	// MaxSize: größer ist kein Antrag, keine Antwort und keine Karte.
	MaxSize = 64 << 10

	typeRequest = "antrag"
	typeAnswer  = "antwort"
	typeCard    = "karte"
	skew        = 5 * time.Minute
	maxRoot     = 16 << 10
	maxData     = 8 << 10 // Zeichen je Angabe; eine Wurzel als base64 passt hinein
)

// Fehler, die ein Programm unterscheiden muss.
var (
	ErrFormat  = errors.New("Die Datei ist kein lesbarer Verbund-Antrag und keine Antwort darauf")
	ErrVersion = errors.New("Das andere Programm spricht eine andere Fassung des Vertrags; bitte beide aktualisieren")
	ErrExpired = errors.New("Der Antrag ist abgelaufen; bitte einen neuen stellen")
	ErrFuture  = errors.New("Der Antrag kommt aus der Zukunft; bitte die Uhren beider Server prüfen")
	ErrMatch   = errors.New("Die Antwort gehört nicht zu diesem Antrag oder wurde verändert")
)

// Party beschreibt ein Programm: wer es ist, wo es zu erreichen ist und welcher
// Wurzel man dort trauen soll (leer: den Wurzeln des Systems).
type Party struct {
	Product string `json:"produkt"`
	Name    string `json:"name"`
	URL     string `json:"adresse"`
	Root    string `json:"wurzel,omitempty"`
}

// Card nennt ein Programm, ohne etwas zu verlangen.
type Card struct {
	Contract int    `json:"vertrag"`
	Type     string `json:"typ"`
	Party
}

// Request ist ein Antrag. Er enthält nichts Geheimes.
type Request struct {
	Contract int       `json:"vertrag"`
	Type     string    `json:"typ"`
	ID       string    `json:"id"`
	Kind     string    `json:"art"`
	From     Party     `json:"von"`
	To       string    `json:"an"` // Produkt, das antworten soll
	Key      string    `json:"schluessel"`
	Created  time.Time `json:"erstellt"`
	Expires  time.Time `json:"ablauf"`

	raw []byte // genau die Bytes, über die der Hash läuft
}

// Answer ist die Antwort. Das Geheimnis darin liest nur der Antragsteller.
type Answer struct {
	Contract int    `json:"vertrag"`
	Type     string `json:"typ"`
	ID       string `json:"id"`
	Kind     string `json:"art"`
	From     Party  `json:"von"`
	Request  string `json:"antrag"` // SHA-256 des Antrags, wie ihn der Anbieter gelesen hat
	Key      string `json:"schluessel"`
	Nonce    string `json:"nonce"`
	Box      string `json:"chiffrat"`
}

// Secret ist der verschlüsselte Teil der Antwort.
type Secret struct {
	Value  string            `json:"geheimnis"` // Schlüssel oder Webhook-Geheimnis; leer bei reinen Verweisen
	Tenant string            `json:"mandant,omitempty"`
	Data   map[string]string `json:"angaben,omitempty"`
}

var (
	idRE      = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
	productRE = regexp.MustCompile(`^[a-z][a-z0-9]{2,39}$`)
	kindRE    = regexp.MustCompile(`^[a-z][a-z0-9-]{2,39}$`)
	tenantRE  = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	dataRE    = regexp.MustCompile(`^[a-z][a-z_]{0,29}$`)
)

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func unb64(s string, n int) ([]byte, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || (n > 0 && len(b) != n) {
		return nil, ErrFormat
	}
	return b, nil
}

func cleanText(s string, limit int) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= limit &&
		!strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) })
}

// Check prüft die Angaben eines Programms.
func (p Party) Check() error {
	u, err := url.Parse(p.URL)
	if !productRE.MatchString(p.Product) || p.Name == "" || strings.TrimSpace(p.Name) != p.Name || !cleanText(p.Name, 100) ||
		err != nil || len(p.URL) > 300 || !cleanText(p.URL, 300) || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || strings.Contains(p.URL, "#") || strings.HasSuffix(p.URL, "/") || strings.ToLower(u.Host) != u.Host {
		return ErrFormat
	}
	if p.Root == "" {
		return nil
	}
	b, rest := pem.Decode([]byte(p.Root))
	if len(p.Root) > maxRoot || b == nil || b.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) > 0 {
		return ErrFormat
	}
	if c, err := x509.ParseCertificate(b.Bytes); err != nil || !c.IsCA {
		return ErrFormat
	}
	return nil
}

func decode(b []byte, v any) error {
	if len(b) > MaxSize || !utf8.Valid(b) {
		return ErrFormat
	}
	// Erst die Fassung lesen: Eine neuere darf Felder haben, die hier fehlen.
	var head struct {
		Contract *int `json:"vertrag"`
	}
	if json.Unmarshal(b, &head) != nil || head.Contract == nil {
		return ErrFormat
	}
	if *head.Contract != Version {
		return ErrVersion
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return ErrFormat
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrFormat
	}
	return nil
}

func encode(v any) []byte {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		panic(err) // nur Texte und Zeiten
	}
	return append(b, '\n')
}

// TypeOf sagt, was in einer Datei steht: "antrag", "antwort", "karte" oder "".
func TypeOf(b []byte) string {
	var h struct {
		Type string `json:"typ"`
	}
	if len(b) > MaxSize || json.Unmarshal(b, &h) != nil {
		return ""
	}
	switch h.Type {
	case typeRequest, typeAnswer, typeCard:
		return h.Type
	}
	return ""
}

// --- Karte ----------------------------------------------------------------------

// NewCard schreibt die Karte eines Programms.
func NewCard(p Party) ([]byte, error) {
	if err := p.Check(); err != nil {
		return nil, err
	}
	return encode(Card{Version, typeCard, p}), nil
}

// ParseCard liest eine Karte.
func ParseCard(b []byte) (*Card, error) {
	var c Card
	if err := decode(b, &c); err != nil {
		return nil, err
	}
	if c.Type != typeCard {
		return nil, ErrFormat
	}
	return &c, c.Party.Check()
}

// --- Antrag ---------------------------------------------------------------------

// NewRequest erzeugt einen Antrag. Der private Schlüssel gilt nur für ihn; der
// Antragsteller verwahrt ihn verschlüsselt und löscht ihn, sobald die
// Verbindung steht oder der Antrag endet.
func NewRequest(kind, to string, from Party, now time.Time) (r *Request, private []byte, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, nil, err
	}
	now = now.UTC().Truncate(time.Second)
	b := encode(Request{Contract: Version, Type: typeRequest, ID: base64.RawURLEncoding.EncodeToString(id), Kind: kind, From: from, To: to,
		Key: b64(k.PublicKey().Bytes()), Created: now, Expires: now.Add(TTL)})
	if r, err = ParseRequest(b, now); err != nil {
		return nil, nil, err
	}
	return r, k.Bytes(), nil
}

// ParseRequest liest und prüft einen Antrag.
func ParseRequest(b []byte, now time.Time) (*Request, error) {
	r, err := parseRequest(b)
	if err != nil {
		return nil, err
	}
	if r.Created.After(now.Add(skew)) {
		return nil, ErrFuture
	}
	if !now.Before(r.Expires) {
		return nil, ErrExpired
	}
	return r, nil
}

func parseRequest(b []byte) (*Request, error) {
	var r Request
	if err := decode(b, &r); err != nil {
		return nil, err
	}
	if r.Type != typeRequest || !idRE.MatchString(r.ID) || !kindRE.MatchString(r.Kind) || !productRE.MatchString(r.To) {
		return nil, ErrFormat
	}
	if err := r.From.Check(); err != nil {
		return nil, err
	}
	if _, err := r.public(); err != nil {
		return nil, err
	}
	if d := r.Expires.Sub(r.Created); d <= 0 || d > TTL {
		return nil, ErrFormat
	}
	r.raw = bytes.Clone(b)
	return &r, nil
}

func (r *Request) public() (*ecdh.PublicKey, error) {
	b, err := unb64(r.Key, 32)
	if err != nil {
		return nil, err
	}
	k, err := ecdh.X25519().NewPublicKey(b)
	if err != nil {
		return nil, ErrFormat
	}
	return k, nil
}

// Bytes liefert den Antrag, wie er verschickt oder gelesen wurde.
func (r *Request) Bytes() []byte { return bytes.Clone(r.raw) }

func (r *Request) hash() string {
	h := sha256.Sum256(r.raw)
	return hex.EncodeToString(h[:])
}

// Mark ist das Kennzeichen eines Antrags zum Vergleichen: Beide Programme
// zeigen dasselbe, wenn unterwegs nichts verändert wurde.
func (r *Request) Mark() string {
	h := strings.ToUpper(r.hash()[:20])
	return h[:4] + "-" + h[4:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20]
}

// --- Antwort --------------------------------------------------------------------

// field hängt b mit seiner Länge an, damit sich Felder nicht verschieben lassen.
func field(dst []byte, b string) []byte {
	return append(binary.BigEndian.AppendUint32(dst, uint32(len(b))), b...)
}

// bind: alles, was offen in der Antwort steht, ist an das Chiffrat gebunden.
func (a *Answer) bind() []byte {
	out := []byte("garrulus-verbund antwort v1\n")
	for _, f := range []string{a.ID, a.Kind, a.From.Product, a.From.Name, a.From.URL, a.From.Root, a.Request, a.Key} {
		out = field(out, f)
	}
	return out
}

func aead(own *ecdh.PrivateKey, other *ecdh.PublicKey, ephemeral, recipient []byte) (cipher.AEAD, error) {
	shared, err := own.ECDH(other)
	if err != nil {
		return nil, ErrFormat // Punkt kleiner Ordnung
	}
	key, err := hkdf.Key(sha256.New, shared, append(bytes.Clone(ephemeral), recipient...), "garrulus-verbund v1 aes-256-gcm", 32)
	if err != nil {
		return nil, err
	}
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(c)
}

// Seal schreibt die Antwort des Anbieters from auf den Antrag.
func (r *Request) Seal(from Party, s Secret) ([]byte, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return r.seal(from, s, k, nonce)
}

func (r *Request) seal(from Party, s Secret, k *ecdh.PrivateKey, nonce []byte) ([]byte, error) {
	if err := from.Check(); err != nil {
		return nil, err
	}
	if from.Product != r.To {
		return nil, ErrMatch
	}
	if err := s.check(); err != nil {
		return nil, err
	}
	pub, err := r.public()
	if err != nil {
		return nil, err
	}
	g, err := aead(k, pub, k.PublicKey().Bytes(), pub.Bytes())
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	a := Answer{Contract: Version, Type: typeAnswer, ID: r.ID, Kind: r.Kind, From: from, Request: r.hash(), Key: b64(k.PublicKey().Bytes()), Nonce: b64(nonce)}
	a.Box = b64(g.Seal(nil, nonce, plain, a.bind()))
	b := encode(a)
	if len(b) > MaxSize {
		return nil, ErrFormat
	}
	return b, nil
}

func (s Secret) check() error {
	if len(s.Value) > 500 || strings.ContainsFunc(s.Value, func(r rune) bool { return r <= ' ' || r >= 0x7f }) ||
		(s.Tenant != "" && !tenantRE.MatchString(s.Tenant)) || len(s.Data) > 20 {
		return ErrFormat
	}
	for k, v := range s.Data {
		if !dataRE.MatchString(k) || !cleanText(v, maxData) {
			return ErrFormat
		}
	}
	return nil
}

// ParseAnswer liest eine Antwort, ohne sie zu öffnen.
func ParseAnswer(b []byte) (*Answer, error) {
	var a Answer
	if err := decode(b, &a); err != nil {
		return nil, err
	}
	if a.Type != typeAnswer || !idRE.MatchString(a.ID) || !kindRE.MatchString(a.Kind) {
		return nil, ErrFormat
	}
	return &a, a.From.Check()
}

// Open prüft, dass die Antwort zu genau diesem Antrag gehört, und liest das
// Geheimnis. private ist der Schlüssel aus NewRequest.
func (r *Request) Open(private []byte, a *Answer, now time.Time) (*Secret, error) {
	if !now.Before(r.Expires) {
		return nil, ErrExpired
	}
	if a.ID != r.ID || a.Kind != r.Kind || a.From.Product != r.To || a.Request != r.hash() {
		return nil, ErrMatch
	}
	k, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil || b64(k.PublicKey().Bytes()) != r.Key {
		return nil, ErrMatch
	}
	eph, err := unb64(a.Key, 32)
	if err != nil {
		return nil, err
	}
	pub, err := ecdh.X25519().NewPublicKey(eph)
	if err != nil {
		return nil, ErrFormat
	}
	nonce, err := unb64(a.Nonce, 12)
	if err != nil {
		return nil, err
	}
	box, err := unb64(a.Box, 0)
	if err != nil {
		return nil, err
	}
	g, err := aead(k, pub, eph, k.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	plain, err := g.Open(nil, nonce, box, a.bind())
	if err != nil {
		return nil, ErrMatch
	}
	var s Secret
	d := json.NewDecoder(bytes.NewReader(plain))
	d.DisallowUnknownFields()
	if d.Decode(&s) != nil {
		return nil, ErrFormat
	}
	return &s, s.check()
}
