package config

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/KidusAlemayehu/phalanx/internal/sni"
	"gopkg.in/yaml.v3"
)

const (
	DefaultMaxConnections   = 10000
	DefaultMaxHandshakes    = 256
	DefaultHandshakeTimeout = 10 * time.Second
	DefaultDialTimeout      = 5 * time.Second
	DefaultIdleTimeout      = 5 * time.Minute
	DefaultDrainTimeout     = 15 * time.Second
)

type Config struct {
	ListenAddr string            `yaml:"listen_addr"`
	Services   map[string]string `yaml:"services"`
	Routes     []RouteConfig     `yaml:"routes"`
	Discovery  DiscoveryConfig   `yaml:"discovery"`
	Limits     LimitsConfig      `yaml:"limits"`
	TLS        TLSConfig         `yaml:"tls"`
}

type DiscoveryConfig struct {
	Nomad NomadConfig `yaml:"nomad"`
}

type NomadConfig struct {
	Address   string        `yaml:"address"`
	Namespace string        `yaml:"namespace"`
	TagPrefix string        `yaml:"tag_prefix"`
	WaitTime  time.Duration `yaml:"wait_time"`
}

type RouteConfig struct {
	SNI      string   `yaml:"sni"`
	Backends []string `yaml:"backends"`
	Allow    []string `yaml:"allow"`
}

type LimitsConfig struct {
	MaxConnections   int           `yaml:"max_connections"`
	MaxHandshakes    int           `yaml:"max_handshakes"`
	HandshakeTimeout time.Duration `yaml:"handshake_timeout"`
	DialTimeout      time.Duration `yaml:"dial_timeout"`
	IdleTimeout      time.Duration `yaml:"idle_timeout"`
	DrainTimeout     time.Duration `yaml:"drain_timeout"`
}

type TLSConfig struct {
	CertFile   string `yaml:"cert_file"`
	KeyFile    string `yaml:"key_file"`
	CACertFile string `yaml:"ca_cert_file"`
}

// LoadConfig reads, parses with strict field checking, applies defaults, and validates a YAML config file.
func LoadConfig(configFilePath string) (*Config, error) {
	data, err := os.ReadFile(configFilePath)
	if err != nil {
		return nil, fmt.Errorf("read config file %q: %w", configFilePath, err)
	}

	var cfg Config
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse config file %q: %w", configFilePath, err)
	}

	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validate config %q: %w", configFilePath, err)
	}

	return &cfg, nil
}

func (c *Config) applyDefaults() {
	if c.Limits.MaxConnections == 0 {
		c.Limits.MaxConnections = DefaultMaxConnections
	}
	if c.Limits.MaxHandshakes == 0 {
		c.Limits.MaxHandshakes = DefaultMaxHandshakes
	}
	if c.Limits.HandshakeTimeout == 0 {
		c.Limits.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if c.Limits.DialTimeout == 0 {
		c.Limits.DialTimeout = DefaultDialTimeout
	}
	if c.Limits.IdleTimeout == 0 {
		c.Limits.IdleTimeout = DefaultIdleTimeout
	}
	if c.Limits.DrainTimeout == 0 {
		c.Limits.DrainTimeout = DefaultDrainTimeout
	}
	if c.Discovery.Nomad.Address != "" {
		if c.Discovery.Nomad.Namespace == "" {
			c.Discovery.Nomad.Namespace = "default"
		}
		if c.Discovery.Nomad.TagPrefix == "" {
			c.Discovery.Nomad.TagPrefix = "phalanx."
		}
		if c.Discovery.Nomad.WaitTime == 0 {
			c.Discovery.Nomad.WaitTime = 5 * time.Minute
		}
	}
}

// Validate checks required fields, addresses, limits, and normalizes SNI route keys.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.ListenAddr) == "" {
		return errors.New("listen_addr is required")
	}
	if _, _, err := net.SplitHostPort(c.ListenAddr); err != nil {
		return fmt.Errorf("invalid listen_addr %q: %w", c.ListenAddr, err)
	}

	if len(c.Services) == 0 && len(c.Routes) == 0 && strings.TrimSpace(c.Discovery.Nomad.Address) == "" {
		return errors.New("at least one service, route, or discovery provider must be configured")
	}

	normalizedServices := make(map[string]string, len(c.Services))
	for rawSNI, addr := range c.Services {
		norm := sni.Normalize(rawSNI)
		if norm == "" {
			return errors.New("service SNI key must not be empty")
		}
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return fmt.Errorf("invalid backend address %q for service %q: %w", addr, rawSNI, err)
		}
		if _, exists := normalizedServices[norm]; exists {
			return fmt.Errorf("duplicate normalized service SNI %q", norm)
		}
		normalizedServices[norm] = addr
	}
	c.Services = normalizedServices

	seenRoutes := make(map[string]struct{}, len(c.Routes))
	for i := range c.Routes {
		norm := sni.Normalize(c.Routes[i].SNI)
		if norm == "" {
			return fmt.Errorf("route[%d] sni must not be empty", i)
		}
		if _, exists := seenRoutes[norm]; exists {
			return fmt.Errorf("duplicate route sni %q", norm)
		}
		if _, exists := c.Services[norm]; exists {
			return fmt.Errorf("sni %q defined in both services and routes", norm)
		}
		seenRoutes[norm] = struct{}{}
		c.Routes[i].SNI = norm

		if len(c.Routes[i].Backends) == 0 {
			return fmt.Errorf("route %q must have at least one backend", norm)
		}
		for _, addr := range c.Routes[i].Backends {
			if _, _, err := net.SplitHostPort(addr); err != nil {
				return fmt.Errorf("invalid backend address %q for route %q: %w", addr, norm, err)
			}
		}
	}

	if strings.TrimSpace(c.TLS.CertFile) == "" {
		return errors.New("tls.cert_file is required")
	}
	if strings.TrimSpace(c.TLS.KeyFile) == "" {
		return errors.New("tls.key_file is required")
	}
	if strings.TrimSpace(c.TLS.CACertFile) == "" {
		return errors.New("tls.ca_cert_file is required")
	}

	if c.Limits.MaxConnections < 0 || c.Limits.MaxHandshakes < 0 {
		return errors.New("connection and handshake limits must be non-negative")
	}
	if c.Limits.HandshakeTimeout < 0 || c.Limits.DialTimeout < 0 || c.Limits.IdleTimeout < 0 || c.Limits.DrainTimeout < 0 {
		return errors.New("timeouts must be non-negative")
	}

	return nil
}

// EffectiveRoutes returns the unified list of routes from both Services and Routes.
func (c *Config) EffectiveRoutes() []RouteConfig {
	out := make([]RouteConfig, 0, len(c.Services)+len(c.Routes))
	for name, addr := range c.Services {
		out = append(out, RouteConfig{
			SNI:      sni.Normalize(name),
			Backends: []string{addr},
		})
	}
	for _, r := range c.Routes {
		backends := make([]string, len(r.Backends))
		copy(backends, r.Backends)
		allow := make([]string, len(r.Allow))
		copy(allow, r.Allow)
		out = append(out, RouteConfig{
			SNI:      sni.Normalize(r.SNI),
			Backends: backends,
			Allow:    allow,
		})
	}
	return out
}
