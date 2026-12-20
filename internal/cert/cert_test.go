package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/KidusAlemayehu/phalanx/internal/config"
)

func writeTestPKI(t *testing.T, dir string, cn string) config.TLSConfig {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Phalanx Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen server key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"service1.local"},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caTmpl, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}

	srvKeyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		t.Fatalf("marshal server key: %v", err)
	}

	caPath := filepath.Join(dir, "ca.crt")
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")

	writePEM(t, caPath, "CERTIFICATE", caDER)
	writePEM(t, certPath, "CERTIFICATE", srvDER)
	writePEM(t, keyPath, "EC PRIVATE KEY", srvKeyDER)

	return config.TLSConfig{
		CertFile:   certPath,
		KeyFile:    keyPath,
		CACertFile: caPath,
	}
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	data := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestManagerReload(t *testing.T) {
	dir := t.TempDir()
	tlsCfg := writeTestPKI(t, dir, "server-v1")

	mgr, err := NewManager(tlsCfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	first := mgr.bundle.Load()

	// Rotate certificate on disk
	writeTestPKI(t, dir, "server-v2")
	if err := mgr.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	second := mgr.bundle.Load()
	if first == second {
		t.Fatal("expected Reload to publish a new certBundle pointer")
	}

	// Corrupt cert file: Reload must fail while preserving the active bundle
	if err := os.WriteFile(tlsCfg.CertFile, []byte("invalid pem"), 0o600); err != nil {
		t.Fatalf("corrupt cert: %v", err)
	}
	if err := mgr.Reload(); err == nil {
		t.Fatal("expected Reload to fail on invalid PEM")
	}
	if mgr.bundle.Load() != second {
		t.Fatal("expected previous valid certBundle to remain active after failed Reload")
	}
}

func TestNewManagerMissingFile(t *testing.T) {
	_, err := NewManager(config.TLSConfig{
		CertFile:   "/nonexistent/server.crt",
		KeyFile:    "/nonexistent/server.key",
		CACertFile: "/nonexistent/ca.crt",
	})
	if err == nil {
		t.Fatal("expected error for missing cert files")
	}
}
