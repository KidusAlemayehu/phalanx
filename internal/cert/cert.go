package cert

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"os"
	"sync/atomic"
	"time"

	"github.com/KidusAlemayehu/phalanx/internal/config"
	"github.com/KidusAlemayehu/phalanx/internal/identity"
	"github.com/KidusAlemayehu/phalanx/internal/sni"
)

type certBundle struct {
	serverCert tls.Certificate
	caPool     *x509.CertPool
	mtimes     [3]time.Time
}

// Manager owns the active TLS server certificate and client CA pool with atomic rotation.
type Manager struct {
	certFile   string
	keyFile    string
	caCertFile string
	bundle     atomic.Pointer[certBundle]
}

// NewManager loads the initial server keypair and CA bundle from disk.
func NewManager(cfg config.TLSConfig) (*Manager, error) {
	m := &Manager{
		certFile:   cfg.CertFile,
		keyFile:    cfg.KeyFile,
		caCertFile: cfg.CACertFile,
	}
	if err := m.Reload(); err != nil {
		return nil, err
	}
	return m, nil
}

// Reload reads the server certificate, key, and CA bundle and atomically swaps the active bundle.
func (m *Manager) Reload() error {
	serverCert, err := tls.LoadX509KeyPair(m.certFile, m.keyFile)
	if err != nil {
		return fmt.Errorf("load server keypair (%s, %s): %w", m.certFile, m.keyFile, err)
	}

	caPEM, err := os.ReadFile(m.caCertFile)
	if err != nil {
		return fmt.Errorf("read CA bundle %q: %w", m.caCertFile, err)
	}

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return fmt.Errorf("parse CA bundle %q: no valid certificates found", m.caCertFile)
	}

	mtimes := m.statFiles()
	m.bundle.Store(&certBundle{
		serverCert: serverCert,
		caPool:     caPool,
		mtimes:     mtimes,
	})
	return nil
}

func (m *Manager) statFiles() [3]time.Time {
	var times [3]time.Time
	for i, path := range [3]string{m.certFile, m.keyFile, m.caCertFile} {
		if info, err := os.Stat(path); err == nil {
			times[i] = info.ModTime()
		}
	}
	return times
}

// Watch reloads certificates when signaled via reloadCh or when file modification times change.
func (m *Manager) Watch(ctx context.Context, interval time.Duration, reloadCh <-chan struct{}) {
	var tickerC <-chan time.Time
	if interval > 0 {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		tickerC = ticker.C
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-reloadCh:
			if err := m.Reload(); err != nil {
				log.Printf("certificate reload failed: %v", err)
			} else {
				log.Printf("certificate bundle reloaded on signal")
			}
		case <-tickerC:
			cur := m.bundle.Load()
			if cur != nil && m.statFiles() != cur.mtimes {
				if err := m.Reload(); err != nil {
					log.Printf("certificate reload failed: %v", err)
				} else {
					log.Printf("certificate bundle reloaded after file change")
				}
			}
		}
	}
}

// RouteLookup resolves a normalized SNI to its allowed client identities.
type RouteLookup func(normalizedSNI string) (allowed []string, ok bool)

// TLSConfig returns a tls.Config that dynamically selects the active bundle,
// rejects unknown SNIs before key exchange, and enforces clientAuth EKU + SAN allowlists.
func (m *Manager) TLSConfig(lookup RouteLookup) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			name := sni.Normalize(hello.ServerName)
			if name == "" {
				return nil, fmt.Errorf("missing SNI server name")
			}

			allowed, ok := lookup(name)
			if !ok {
				return nil, fmt.Errorf("unknown SNI %q", name)
			}

			b := m.bundle.Load()
			if b == nil {
				return nil, fmt.Errorf("no active certificate bundle")
			}

			return &tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{b.serverCert},
				ClientCAs:    b.caPool,
				ClientAuth:   tls.RequireAndVerifyClientCert,
				VerifyConnection: func(cs tls.ConnectionState) error {
					return identity.VerifyClientConnection(cs, allowed)
				},
			}, nil
		},
	}
}

// LoadTLSConfig loads a static TLSConfig from cfg for simple callers.
func LoadTLSConfig(cfg *config.Config) (*tls.Config, error) {
	mgr, err := NewManager(cfg.TLS)
	if err != nil {
		return nil, err
	}
	b := mgr.bundle.Load()
	return &tls.Config{
		Certificates: []tls.Certificate{b.serverCert},
		ClientCAs:    b.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
		VerifyConnection: func(cs tls.ConnectionState) error {
			return identity.VerifyClientConnection(cs, nil)
		},
	}, nil
}
