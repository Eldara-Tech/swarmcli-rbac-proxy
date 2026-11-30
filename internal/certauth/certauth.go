// SPDX-License-Identifier: AGPL-3.0-only
// Copyright © 2026 Eldara Tech

package certauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// userURN prefixes the URI SAN that binds a client certificate to the store
// user it was issued to. The value is the user's ID, which is new each time a
// user is created, so a certificate issued to a user who was deleted no longer
// authenticates as a later user of the same name.
const userURN = "swarmcli:user:"

// UserID returns the user ID a certificate was issued to, and false for a
// certificate that carries none: one the bootstrap signed, or one issued
// before certificates were bound to their user.
func UserID(cert *x509.Certificate) (string, bool) {
	for _, u := range cert.URIs {
		if u.Scheme == "urn" && strings.HasPrefix(u.Opaque, userURN) {
			return strings.TrimPrefix(u.Opaque, userURN), true
		}
	}
	return "", false
}

// CA signs client certificates using a loaded certificate authority keypair.
type CA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	serial  *big.Int
	mu      sync.Mutex
}

// LoadCA reads a PEM-encoded CA certificate and private key from disk.
func LoadCA(certPath, keyPath string) (*CA, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("read CA cert: %w", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, fmt.Errorf("no PEM block in CA cert %s", certPath)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA cert: %w", err)
	}

	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read CA key: %w", err)
	}
	var keyBlock *pem.Block
	rest := keyPEM
	for {
		keyBlock, rest = pem.Decode(rest)
		if keyBlock == nil {
			return nil, fmt.Errorf("no EC PRIVATE KEY block in %s", keyPath)
		}
		if keyBlock.Type == "EC PRIVATE KEY" {
			break
		}
	}
	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA key: %w", err)
	}

	if !cert.PublicKey.(*ecdsa.PublicKey).Equal(&key.PublicKey) {
		return nil, fmt.Errorf("CA cert and key do not match")
	}

	// Seed serial from crypto/rand to avoid collisions across restarts.
	seed, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("seed serial: %w", err)
	}

	return &CA{cert: cert, key: key, certPEM: certPEM, serial: seed}, nil
}

// IssueCert generates an ECDSA P-256 keypair and signs a client certificate
// with the given username as the Subject CN, bound to userID (see UserID). The
// returned PEM data is ready for use with Docker CLI contexts.
func (ca *CA) IssueCert(username, userID string) (certPEM, keyPEM []byte, err error) {
	ca.mu.Lock()
	ca.serial.Add(ca.serial, big.NewInt(1))
	serial := new(big.Int).Set(ca.serial)
	ca.mu.Unlock()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate key: %w", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: username},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		URIs:         []*url.URL{{Scheme: "urn", Opaque: userURN + userID}},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, nil, fmt.Errorf("sign certificate: %w", err)
	}

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal key: %w", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	return certPEM, keyPEM, nil
}

// CACertPEM returns the CA certificate as PEM-encoded bytes.
func (ca *CA) CACertPEM() []byte {
	return ca.certPEM
}

// GenerateCA creates a new self-signed ECDSA P-256 CA keypair in memory.
func GenerateCA() (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate CA key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "SwarmCLI CA"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("sign CA cert: %w", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse CA cert: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	return &CA{cert: cert, key: key, certPEM: certPEM, serial: serial}, nil
}
