package listener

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
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KidusAlemayehu/phalanx/internal/cert"
	"github.com/KidusAlemayehu/phalanx/internal/config"
	"github.com/KidusAlemayehu/phalanx/internal/router"
)

type testPKI struct {
	caPool     *x509.CertPool
	caCert     *x509.Certificate
	caKey      *ecdsa.PrivateKey
	serverCert tls.Certificate
	clientCert tls.Certificate
	tlsCfg     config.TLSConfig
	dir        string
}

func newTestPKI(t *testing.T, spiffeID string) *testPKI {
	t.Helper()
	dir := t.TempDir()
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
		t.Fatalf("create CA: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	caPath := filepath.Join(dir, "ca.crt")
	writePEMFile(t, caPath, "CERTIFICATE", caDER)

	srvCert, srvPath, srvKeyPath := issueCert(t, dir, "server", caCert, caKey, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, []string{"service1.local", "service2.local"}, "")
	cliCert, _, _ := issueCert(t, dir, "client", caCert, caKey, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, []string{"client.local"}, spiffeID)

	return &testPKI{
		caPool:     caPool,
		caCert:     caCert,
		caKey:      caKey,
		serverCert: srvCert,
		clientCert: cliCert,
		dir:        dir,
		tlsCfg: config.TLSConfig{
			CertFile:   srvPath,
			KeyFile:    srvKeyPath,
			CACertFile: caPath,
		},
	}
}

func issueCert(t *testing.T, dir, prefix string, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, eku []x509.ExtKeyUsage, dnsNames []string, uriStr string) (tls.Certificate, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: prefix},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  eku,
		DNSNames:     dnsNames,
	}
	if uriStr != "" {
		u, err := url.Parse(uriStr)
		if err != nil {
			t.Fatalf("parse uri %q: %v", uriStr, err)
		}
		tmpl.URIs = []*url.URL{u}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("sign cert: %v", err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	certPath := filepath.Join(dir, prefix+".crt")
	keyPath := filepath.Join(dir, prefix+".key")
	writePEMFile(t, certPath, "CERTIFICATE", der)
	writePEMFile(t, keyPath, "EC PRIVATE KEY", keyDER)
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("load keypair: %v", err)
	}
	return pair, certPath, keyPath
}

func writePEMFile(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func startEchoBackend(t *testing.T, tag string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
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
				req, _ := io.ReadAll(conn)
				_, _ = conn.Write([]byte(tag + ":" + string(req)))
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startTestServer(t *testing.T, pki *testPKI, routes []config.RouteConfig, limits config.LimitsConfig) (*Server, string, context.CancelFunc) {
	t.Helper()
	cfg := &config.Config{
		ListenAddr: "127.0.0.1:0",
		Routes:     routes,
		Limits:     limits,
		TLS:        pki.tlsCfg,
	}
	mgr, err := cert.NewManager(pki.tlsCfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	r := router.NewRouter(routes)
	srv := NewServer(cfg, r, mgr)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		_ = srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
	})
	return srv, ln.Addr().String(), cancel
}

func TestServerRoutingAndSecurityPolicies(t *testing.T) {
	pki := newTestPKI(t, "spiffe://phalanx/ns/default/svc/checkout")
	untrustedPKI := newTestPKI(t, "spiffe://phalanx/ns/default/svc/evil")

	b1 := startEchoBackend(t, "b1")
	b2 := startEchoBackend(t, "b2")

	routes := []config.RouteConfig{
		{SNI: "service1.local", Backends: []string{b1}, Allow: []string{"spiffe://phalanx/ns/default/svc/checkout"}},
		{SNI: "service2.local", Backends: []string{b2}, Allow: []string{"spiffe://phalanx/ns/default/svc/other"}},
	}
	limits := config.LimitsConfig{
		MaxConnections:   32,
		MaxHandshakes:    16,
		HandshakeTimeout: 2 * time.Second,
		DialTimeout:      2 * time.Second,
		IdleTimeout:      2 * time.Second,
		DrainTimeout:     2 * time.Second,
	}
	_, addr, _ := startTestServer(t, pki, routes, limits)

	dialAndSend := func(sni string, clientCerts []tls.Certificate) (string, error) {
		conn, err := tls.Dial("tcp", addr, &tls.Config{
			RootCAs:      pki.caPool,
			Certificates: clientCerts,
			ServerName:   sni,
		})
		if err != nil {
			return "", err
		}
		defer conn.Close()
		if _, err := conn.Write([]byte("ping")); err != nil {
			return "", err
		}
		_ = conn.CloseWrite()
		resp, err := io.ReadAll(conn)
		return string(resp), err
	}

	// Valid SNI + authorized SPIFFE identity
	resp, err := dialAndSend("service1.local", []tls.Certificate{pki.clientCert})
	if err != nil || resp != "b1:ping" {
		t.Fatalf("expected b1:ping, got %q, err=%v", resp, err)
	}

	// Mixed-case and trailing-dot SNI
	resp, err = dialAndSend("SERVICE1.local.", []tls.Certificate{pki.clientCert})
	if err != nil || resp != "b1:ping" {
		t.Fatalf("expected normalized SNI to return b1:ping, got %q, err=%v", resp, err)
	}

	// Unknown SNI rejected before handshake completes
	if _, err := dialAndSend("unknown.local", []tls.Certificate{pki.clientCert}); err == nil {
		t.Fatal("expected unknown SNI to fail handshake")
	}

	// Missing client certificate refused
	if _, err := dialAndSend("service1.local", nil); err == nil {
		t.Fatal("expected missing client certificate to be refused")
	}

	// Wrong CA refused
	if _, err := dialAndSend("service1.local", []tls.Certificate{untrustedPKI.clientCert}); err == nil {
		t.Fatal("expected untrusted CA client certificate to be refused")
	}

	// Server certificate presented as client certificate refused
	if _, err := dialAndSend("service1.local", []tls.Certificate{pki.serverCert}); err == nil {
		t.Fatal("expected server certificate to be refused as client identity")
	}

	// Valid client cert without permission for service2.local refused
	if _, err := dialAndSend("service2.local", []tls.Certificate{pki.clientCert}); err == nil {
		t.Fatal("expected unauthorized identity for service2.local to be refused")
	}
}

func TestServerMaxConnectionsAndGracefulDrain(t *testing.T) {
	pki := newTestPKI(t, "spiffe://phalanx/ns/default/svc/checkout")

	// Slow backend that holds connection until signaled
	releaseBackend := make(chan struct{})
	lnBackend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	defer lnBackend.Close()
	go func() {
		for {
			c, err := lnBackend.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				<-releaseBackend
				_, _ = conn.Write([]byte("drained"))
			}(c)
		}
	}()

	routes := []config.RouteConfig{
		{SNI: "service1.local", Backends: []string{lnBackend.Addr().String()}},
	}
	limits := config.LimitsConfig{
		MaxConnections:   1,
		MaxHandshakes:    1,
		HandshakeTimeout: 2 * time.Second,
		DialTimeout:      2 * time.Second,
		IdleTimeout:      5 * time.Second,
		DrainTimeout:     2 * time.Second,
	}
	srv, addr, cancel := startTestServer(t, pki, routes, limits)

	// Occupy the single connection slot
	c1, err := tls.Dial("tcp", addr, &tls.Config{
		RootCAs:      pki.caPool,
		Certificates: []tls.Certificate{pki.clientCert},
		ServerName:   "service1.local",
	})
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	defer c1.Close()

	// Second connection should be rejected because MaxConnections=1
	c2, err := tls.Dial("tcp", addr, &tls.Config{
		RootCAs:      pki.caPool,
		Certificates: []tls.Certificate{pki.clientCert},
		ServerName:   "service1.local",
	})
	if err == nil {
		// If TCP accepted before immediate close, handshake or read must fail
		_ = c2.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, readErr := c2.Read(make([]byte, 1))
		_ = c2.Close()
		if readErr == nil {
			t.Fatal("expected second connection to be dropped due to MaxConnections=1")
		}
	}

	// Trigger graceful shutdown while c1 is still active
	cancel()
	shutdownDone := make(chan error, 1)
	go func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutCancel()
		shutdownDone <- srv.Shutdown(shutCtx)
	}()

	// Release backend and verify c1 receives full response during drain
	close(releaseBackend)
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, err := io.ReadAll(c1)
	_ = c1.Close()
	if err != nil || !strings.Contains(string(resp), "drained") {
		t.Fatalf("expected drained response, got %q, err=%v", string(resp), err)
	}

	if err := <-shutdownDone; err != nil {
		t.Fatalf("expected clean graceful shutdown, got %v", err)
	}
}
