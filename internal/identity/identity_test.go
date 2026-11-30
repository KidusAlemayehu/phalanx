package identity

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net/url"
	"testing"
)

func TestVerifyClientConnection(t *testing.T) {
	spiffeID, _ := url.Parse("spiffe://phalanx/ns/default/svc/checkout")

	validClient := &x509.Certificate{
		Subject:     pkix.Name{CommonName: "checkout"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:        []*url.URL{spiffeID},
		DNSNames:    []string{"checkout.default.svc"},
	}
	serverCert := &x509.Certificate{
		Subject:     pkix.Name{CommonName: "server"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"service1.local"},
	}
	noEKU := &x509.Certificate{
		Subject:  pkix.Name{CommonName: "legacy"},
		DNSNames: []string{"checkout.default.svc"},
	}

	if err := VerifyClientConnection(tls.ConnectionState{}, nil); !errors.Is(err, ErrNoClientCert) {
		t.Fatalf("expected ErrNoClientCert, got %v", err)
	}
	if err := VerifyClientConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{serverCert}}, nil); !errors.Is(err, ErrMissingClientEKU) {
		t.Fatalf("expected ErrMissingClientEKU for server cert, got %v", err)
	}
	if err := VerifyClientConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{noEKU}}, nil); !errors.Is(err, ErrMissingClientEKU) {
		t.Fatalf("expected ErrMissingClientEKU for cert without EKU, got %v", err)
	}

	cs := tls.ConnectionState{PeerCertificates: []*x509.Certificate{validClient}}
	if err := VerifyClientConnection(cs, nil); err != nil {
		t.Fatalf("expected pass with empty allowlist, got %v", err)
	}
	if err := VerifyClientConnection(cs, []string{"spiffe://phalanx/ns/default/svc/checkout"}); err != nil {
		t.Fatalf("expected pass for matching SPIFFE URI, got %v", err)
	}
	if err := VerifyClientConnection(cs, []string{"checkout.default.svc"}); err != nil {
		t.Fatalf("expected pass for matching DNS SAN, got %v", err)
	}
	if err := VerifyClientConnection(cs, []string{"spiffe://phalanx/ns/default/svc/other"}); !errors.Is(err, ErrIdentityNotAllowed) {
		t.Fatalf("expected ErrIdentityNotAllowed, got %v", err)
	}
}
