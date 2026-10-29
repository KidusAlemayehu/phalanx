package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestLoadShippedConfig(t *testing.T) {
	cfg, err := LoadConfig(filepath.Join("..", "..", "config.yaml"))
	if err != nil {
		t.Fatalf("LoadConfig(shipped config.yaml) failed: %v", err)
	}
	if cfg.ListenAddr != ":8443" {
		t.Errorf("expected ListenAddr :8443, got %q", cfg.ListenAddr)
	}
	expected := map[string]string{
		"service1.local": "localhost:8081",
		"service2.local": "localhost:8082",
	}
	if !reflect.DeepEqual(cfg.Services, expected) {
		t.Errorf("expected Services %v, got %v", expected, cfg.Services)
	}
}

func TestLoadConfig(t *testing.T) {
	yamlContent := `
listen_addr: ":8443"
services:
  "SERVICE1.local.": "localhost:8081"
routes:
  - sni: "billing.internal"
    backends:
      - "10.0.0.1:8080"
      - "10.0.0.2:8080"
    allow:
      - "spiffe://phalanx/ns/default/svc/checkout"
tls:
  cert_file: "certs/server.crt"
  key_file: "certs/server.key"
  ca_cert_file: "certs/ca.crt"
`
	path := writeTempConfig(t, yamlContent)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}

	if cfg.Services["service1.local"] != "localhost:8081" {
		t.Errorf("expected normalized SNI key service1.local, got %v", cfg.Services)
	}
	if cfg.Limits.MaxConnections != DefaultMaxConnections {
		t.Errorf("expected default MaxConnections %d, got %d", DefaultMaxConnections, cfg.Limits.MaxConnections)
	}
	if len(cfg.Routes) != 1 || len(cfg.Routes[0].Backends) != 2 {
		t.Errorf("unexpected routes: %+v", cfg.Routes)
	}
}

func TestLoadConfigRejectsUnknownFields(t *testing.T) {
	yamlContent := `
listen_addr: ":8443"
backends:
  "service1.local": "localhost:8081"
tls:
  cert_file: "certs/server.crt"
  key_file: "certs/server.key"
  ca_cert_file: "certs/ca.crt"
`
	path := writeTempConfig(t, yamlContent)
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("expected error for unknown YAML key 'backends', got nil")
	}
}

func TestLoadConfigValidationErrors(t *testing.T) {
	cases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "missing listen_addr",
			yaml: `
services:
  "a.local": "127.0.0.1:8080"
tls:
  cert_file: "a"
  key_file: "b"
  ca_cert_file: "c"
`,
			wantErr: "listen_addr is required",
		},
		{
			name: "no routes",
			yaml: `
listen_addr: ":8443"
tls:
  cert_file: "a"
  key_file: "b"
  ca_cert_file: "c"
`,
			wantErr: "at least one service, route, or discovery provider",
		},
		{
			name: "invalid backend host port",
			yaml: `
listen_addr: ":8443"
services:
  "a.local": "not-a-host-port"
tls:
  cert_file: "a"
  key_file: "b"
  ca_cert_file: "c"
`,
			wantErr: "invalid backend address",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTempConfig(t, tc.yaml)
			_, err := LoadConfig(path)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func writeTempConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	return path
}
