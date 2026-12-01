// SPDX-License-Identifier: AGPL-3.0-only

// Package pki stellt die HTTPS-Zertifikate der Oberfläche aus, wenn
// OpenExclusa TLS selbst macht (ohne Reverse Proxy): eine eigene Wurzel mit
// Name Constraints, das Serverzertifikat dazu, ein vorläufiges Zertifikat für
// die Einrichtung und die Prüfung hochgeladener Zertifikate. Nur
// Standardbibliothek, ECDSA P-256.
package pki

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
)

// CA ist die eigene Wurzel der Oberfläche.
type CA struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
}

func serial() (*big.Int, error) {
	// 128 Bit Zufall, positiv
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}

// CertPEM ist das CA-Zertifikat als PEM.
func (ca *CA) CertPEM() []byte { return CertToPEM(ca.Cert) }

// KeyDER ist der private Schlüssel (PKCS#8) zum verschlüsselten Speichern.
func (ca *CA) KeyDER() ([]byte, error) { return x509.MarshalPKCS8PrivateKey(ca.Key) }

// LoadCA setzt eine CA aus gespeichertem Zertifikat (PEM) und Schlüssel (PKCS#8) zusammen.
func LoadCA(certPEM, keyDER []byte) (*CA, error) {
	cert, err := ParseCertPEM(certPEM)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(keyDER)
	if err != nil {
		return nil, err
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok || !key.PublicKey.Equal(cert.PublicKey) {
		return nil, errors.New("Schlüssel der Wurzel passt nicht zum Zertifikat")
	}
	if !cert.IsCA {
		return nil, errors.New("Gespeichertes Zertifikat ist keine Wurzel")
	}
	return &CA{Cert: cert, Key: key}, nil
}

// CertToPEM kodiert ein Zertifikat als PEM.
func CertToPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// ParseCertPEM liest das erste Zertifikat aus PEM.
func ParseCertPEM(b []byte) (*x509.Certificate, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("Kein PEM-Zertifikat")
	}
	return x509.ParseCertificate(blk.Bytes)
}
