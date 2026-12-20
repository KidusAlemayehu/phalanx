package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/KidusAlemayehu/phalanx/internal/config"
)

func generateInMemoryPKI(t *testing.T, dir string) (*x509.CertPool, tls.Certificate, config.TLSConfig) {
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
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	writeCertKey := func(prefix string, eku x509.ExtKeyUsage, dns []string) (string, string, tls.Certificate) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("gen %s key: %v", prefix, err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: prefix},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
			DNSNames:     dns,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatalf("sign %s: %v", prefix, err)
		}
		kDER, _ := x509.MarshalECPrivateKey(k)
		cPath := filepath.Join(dir, prefix+".crt")
		kPath := filepath.Join(dir, prefix+".key")
		_ = os.WriteFile(cPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
		_ = os.WriteFile(kPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kDER}), 0o600)
		pair, err := tls.LoadX509KeyPair(cPath, kPath)
		if err != nil {
			t.Fatalf("load %s pair: %v", prefix, err)
		}
		return cPath, kPath, pair
	}

	caPath := filepath.Join(dir, "ca.crt")
	_ = os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600)
	srvCert, srvKey, _ := writeCertKey("server", x509.ExtKeyUsageServerAuth, []string{"service1.local", "service2.local"})
	_, _, cliPair := writeCertKey("client", x509.ExtKeyUsageClientAuth, []string{"client.local"})

	return pool, cliPair, config.TLSConfig{
		CertFile:   srvCert,
		KeyFile:    srvKey,
		CACertFile: caPath,
	}
}

func startDummyBackend(t *testing.T, name string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen %s: %v", name, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.ReadAll(conn)
				_, _ = conn.Write([]byte(name))
			}(c)
		}
	}()
	return ln.Addr().String()
}

func reserveEphemeralAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve addr: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestProxyRouting(t *testing.T) {
	caPool, clientCert, tlsCfg := generateInMemoryPKI(t, t.TempDir())
	b1 := startDummyBackend(t, "backend1")
	b2 := startDummyBackend(t, "backend2")

	proxyAddr := reserveEphemeralAddr(t)
	cfg := &config.Config{
		ListenAddr: proxyAddr,
		Services: map[string]string{
			"service1.local": b1,
			"service2.local": b2,
		},
		Limits: config.LimitsConfig{
			MaxConnections:   16,
			MaxHandshakes:    8,
			HandshakeTimeout: 2 * time.Second,
			DialTimeout:      2 * time.Second,
			IdleTimeout:      2 * time.Second,
			DrainTimeout:     2 * time.Second,
		},
		TLS: tlsCfg,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- Serve(ctx, cfg)
	}()

	// Wait until proxy accepts TCP connections without fixed sleeps
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", proxyAddr, 50*time.Millisecond)
		if err == nil {
			_ = c.Close()
			break
		}
	}

	for sni, want := range map[string]string{
		"service1.local": "backend1",
		"service2.local": "backend2",
	} {
		conn, err := tls.Dial("tcp", proxyAddr, &tls.Config{
			RootCAs:      caPool,
			Certificates: []tls.Certificate{clientCert},
			ServerName:   sni,
		})
		if err != nil {
			t.Fatalf("dial %s: %v", sni, err)
		}
		_, _ = conn.Write([]byte("ping"))
		_ = conn.CloseWrite()
		resp, err := io.ReadAll(conn)
		_ = conn.Close()
		if err != nil {
			t.Fatalf("read %s: %v", sni, err)
		}
		if string(resp) != want {
			t.Errorf("for SNI %s got %q, want %q", sni, string(resp), want)
		}
	}

	cancel()
	if err := <-serveDone; err != nil {
		t.Fatalf("Serve returned error: %v", err)
	}
}
