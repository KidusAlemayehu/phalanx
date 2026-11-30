package identity

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
)

var (
	ErrNoClientCert       = errors.New("no client certificate presented")
	ErrMissingClientEKU   = errors.New("client certificate missing clientAuth extended key usage")
	ErrIdentityNotAllowed = errors.New("client identity is not authorized for route")
)

// VerifyClientConnection enforces clientAuth EKU and optional per-route SAN allowlist.
func VerifyClientConnection(cs tls.ConnectionState, allowed []string) error {
	if len(cs.PeerCertificates) == 0 {
		return ErrNoClientCert
	}
	leaf := cs.PeerCertificates[0]

	if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return ErrMissingClientEKU
	}

	if len(allowed) == 0 {
		return nil
	}

	if matchesAllowlist(leaf, allowed) {
		return nil
	}

	return fmt.Errorf("%w: %s", ErrIdentityNotAllowed, ExtractIdentity(leaf))
}

func matchesAllowlist(leaf *x509.Certificate, allowed []string) bool {
	for _, uri := range leaf.URIs {
		if slices.Contains(allowed, uri.String()) {
			return true
		}
	}
	for _, dns := range leaf.DNSNames {
		if slices.Contains(allowed, dns) {
			return true
		}
	}
	return false
}

// ExtractIdentity returns the primary workload identity from a leaf certificate.
func ExtractIdentity(leaf *x509.Certificate) string {
	if leaf == nil {
		return ""
	}
	if len(leaf.URIs) > 0 {
		return leaf.URIs[0].String()
	}
	if len(leaf.DNSNames) > 0 {
		return leaf.DNSNames[0]
	}
	return leaf.Subject.CommonName
}
