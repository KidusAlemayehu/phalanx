package sni

import "strings"

// Normalize canonicalizes an SNI hostname for case-insensitive, trailing-dot-tolerant lookups.
func Normalize(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}
