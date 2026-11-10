package main

import "testing"

func TestRunVersionFlag(t *testing.T) {
	if code := run([]string{"-version"}); code != 0 {
		t.Fatalf("expected exit code 0 for -version, got %d", code)
	}
}

func TestRunMissingConfig(t *testing.T) {
	if code := run([]string{"-conf", "/nonexistent/config.yaml"}); code != 1 {
		t.Fatalf("expected exit code 1 for missing config, got %d", code)
	}
}

func TestRunInvalidFlag(t *testing.T) {
	if code := run([]string{"-unknown-flag"}); code != 2 {
		t.Fatalf("expected exit code 2 for invalid flag, got %d", code)
	}
}
