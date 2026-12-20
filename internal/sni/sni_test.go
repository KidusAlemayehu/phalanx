package sni

import "testing"

func TestNormalize(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"service1.local", "service1.local"},
		{"SERVICE1.LOCAL", "service1.local"},
		{"Service1.Local.", "service1.local"},
		{"  billing.internal. ", "billing.internal"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := Normalize(tc.in); got != tc.want {
			t.Errorf("Normalize(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
