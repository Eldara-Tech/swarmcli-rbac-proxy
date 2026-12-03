// SPDX-License-Identifier: AGPL-3.0-only
// Copyright © 2026 Eldara Tech

package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// DefaultOnboardingTokenTTL is the default lifetime for newly issued
// onboarding tokens when PROXY_ONBOARDING_TOKEN_TTL is unset. Leaked
// tokens in wikis, CI logs, or chat stop being usable after this window.
const DefaultOnboardingTokenTTL = Duration(24 * time.Hour)

// DefaultDatabaseConnectTimeout is how long the proxy waits (with backoff) for
// PostgreSQL to become reachable at startup when PROXY_DATABASE_CONNECT_TIMEOUT
// is unset.
const DefaultDatabaseConnectTimeout = Duration(30 * time.Second)

// Duration is a time.Duration that JSON-decodes from either a Go duration
// string ("30s", "2h") or a raw nanosecond number, so config.json accepts the
// same human-friendly form as the PROXY_* duration env vars (stock
// encoding/json rejects a JSON string into a bare time.Duration).
type Duration time.Duration

// String renders the underlying duration (e.g. "24h0m0s") for logs and errors.
func (d Duration) String() string { return time.Duration(d).String() }

// UnmarshalJSON accepts a Go duration string ("30s") or a nanosecond number.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	switch x := v.(type) {
	case string:
		parsed, err := time.ParseDuration(x)
		if err != nil {
			return fmt.Errorf("invalid duration %q: %w", x, err)
		}
		*d = Duration(parsed)
	case float64:
		*d = Duration(int64(x))
	case nil:
		// JSON null leaves the value unchanged, as it did for time.Duration.
	default:
		return fmt.Errorf("duration must be a string like \"30s\" or a nanosecond number, got %T", v)
	}
	return nil
}

// Config holds all proxy configuration values.
type Config struct {
	Listen         string `json:"listen"`
	DockerURL      string `json:"docker_url"`
	DockerSocket   string `json:"docker_socket"`
	TLSCert        string `json:"tls_cert"`
	TLSKey         string `json:"tls_key"`
	TLSClientCA    string `json:"tls_client_ca"`
	TLSClientCAKey string `json:"tls_client_ca_key"`
	DockerTLSCA    string `json:"docker_tls_ca"`
	DockerTLSCert  string `json:"docker_tls_cert"`
	DockerTLSKey   string `json:"docker_tls_key"`
	// AgentManager*TLS* secure the rbac-proxy → agent-manager hop with
	// mutual TLS at the application layer. Set together by bootstrap so the
	// agent-net overlay no longer needs to be an encrypted (IPsec/ESP)
	// network — the requirement that broke worker-node shells on clusters
	// that block ESP. Mirror the PROXY_DOCKER_TLS_* backend-TLS pattern.
	AgentManagerTLSCA   string `json:"agent_manager_tls_ca"`
	AgentManagerTLSCert string `json:"agent_manager_tls_cert"`
	AgentManagerTLSKey  string `json:"agent_manager_tls_key"`
	// AgentManagerTLSBundle is the consolidated form: one PEM file holding the
	// internal-client cert, its key, and the internal CA cert (the
	// `internal-client` Docker secret). When set it supersedes the CA/Cert/Key
	// trio above; the trio remains the fallback for older bootstraps.
	AgentManagerTLSBundle string `json:"agent_manager_tls_bundle"`
	Store                 string `json:"store"`
	DatabasePath          string `json:"database_path"`
	DatabaseURL           string `json:"database_url"`
	AdminToken            string `json:"admin_token"`
	Env                   string `json:"env"`
	LogLevel              string `json:"log_level"`
	AgentManagerURL       string `json:"agent_manager_url"`
	SeedUsername          string `json:"seed_username"`
	SeedRole              string `json:"seed_role"`
	ExternalURL           string `json:"external_url"`
	InternalListen        string `json:"internal_listen"`
	ProtectedStack        string `json:"protected_stack"`
	// BackupDir overrides where `swcproxy backup` (default-location mode) and
	// the /startbackup endpoint write artifacts. When empty it is derived from
	// DatabasePath (`<db-dir>/backup`) — but a non-file backend (postgres) has
	// no meaningful DatabasePath, so set this to land backups on a persistent
	// volume rather than the proxy's working directory.
	BackupDir string `json:"backup_dir"`

	// OnboardingTokenTTL is the expiry window for newly issued onboarding
	// tokens. Zero is interpreted as DefaultOnboardingTokenTTL after Load.
	// Must be strictly positive after defaults are applied; Load returns
	// an error on non-positive values.
	OnboardingTokenTTL Duration `json:"onboarding_token_ttl"`

	// DatabaseConnectTimeout bounds how long the proxy waits for PostgreSQL to
	// become reachable at startup before giving up (the server retries with
	// backoff so a stack deploy where postgres starts alongside the proxy does
	// not crash-loop). Zero is interpreted as DefaultDatabaseConnectTimeout
	// after Load. Applies to the server only; the CLI/migrate paths fail fast.
	DatabaseConnectTimeout Duration `json:"database_connect_timeout"`
}

// envOverrides maps Config fields to their environment variable names.
var envOverrides = []struct {
	key  string
	dest func(*Config) *string
}{
	{"PROXY_LISTEN", func(c *Config) *string { return &c.Listen }},
	{"PROXY_DOCKER_URL", func(c *Config) *string { return &c.DockerURL }},
	{"PROXY_DOCKER_SOCKET", func(c *Config) *string { return &c.DockerSocket }},
	{"PROXY_TLS_CERT", func(c *Config) *string { return &c.TLSCert }},
	{"PROXY_TLS_KEY", func(c *Config) *string { return &c.TLSKey }},
	{"PROXY_TLS_CLIENT_CA", func(c *Config) *string { return &c.TLSClientCA }},
	{"PROXY_TLS_CLIENT_CA_KEY", func(c *Config) *string { return &c.TLSClientCAKey }},
	{"PROXY_DOCKER_TLS_CA", func(c *Config) *string { return &c.DockerTLSCA }},
	{"PROXY_DOCKER_TLS_CERT", func(c *Config) *string { return &c.DockerTLSCert }},
	{"PROXY_DOCKER_TLS_KEY", func(c *Config) *string { return &c.DockerTLSKey }},
	{"PROXY_STORE", func(c *Config) *string { return &c.Store }},
	{"PROXY_DATABASE_PATH", func(c *Config) *string { return &c.DatabasePath }},
	{"PROXY_DATABASE_URL", func(c *Config) *string { return &c.DatabaseURL }},
	{"PROXY_ADMIN_TOKEN", func(c *Config) *string { return &c.AdminToken }},
	{"PROXY_ENV", func(c *Config) *string { return &c.Env }},
	{"PROXY_LOG_LEVEL", func(c *Config) *string { return &c.LogLevel }},
	{"PROXY_AGENT_MANAGER_URL", func(c *Config) *string { return &c.AgentManagerURL }},
	{"PROXY_AGENT_MANAGER_TLS_CA", func(c *Config) *string { return &c.AgentManagerTLSCA }},
	{"PROXY_AGENT_MANAGER_TLS_CERT", func(c *Config) *string { return &c.AgentManagerTLSCert }},
	{"PROXY_AGENT_MANAGER_TLS_KEY", func(c *Config) *string { return &c.AgentManagerTLSKey }},
	{"PROXY_AGENT_MANAGER_TLS_BUNDLE", func(c *Config) *string { return &c.AgentManagerTLSBundle }},
	{"PROXY_SEED_USERNAME", func(c *Config) *string { return &c.SeedUsername }},
	{"PROXY_SEED_ROLE", func(c *Config) *string { return &c.SeedRole }},
	{"PROXY_EXTERNAL_URL", func(c *Config) *string { return &c.ExternalURL }},
	{"PROXY_INTERNAL_LISTEN", func(c *Config) *string { return &c.InternalListen }},
	{"PROXY_PROTECTED_STACK", func(c *Config) *string { return &c.ProtectedStack }},
	{"PROXY_BACKUP_DIR", func(c *Config) *string { return &c.BackupDir }},
}

// Load reads configuration from an optional JSON file, then applies
// environment variable overrides (env vars always win), then fills defaults.
func Load(path string) (Config, error) {
	var cfg Config

	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return cfg, fmt.Errorf("read config file: %w", err)
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return cfg, fmt.Errorf("parse config file: %w", err)
		}
	}

	for _, ov := range envOverrides {
		if v := os.Getenv(ov.key); v != "" {
			*ov.dest(&cfg) = v
		}
	}

	// PROXY_ADMIN_TOKEN_FILE delivers the admin token via a file path —
	// e.g. a Docker Swarm secret mounted at /run/secrets/admin-token —
	// so callers don't have to interpolate the plaintext into stack YAML
	// where it would be visible to anyone with `docker service inspect`.
	// Trailing whitespace/newlines are trimmed; the env var still wins
	// when both are set, matching the precedence already used elsewhere.
	if cfg.AdminToken == "" {
		if path := os.Getenv("PROXY_ADMIN_TOKEN_FILE"); path != "" {
			data, err := os.ReadFile(path)
			if err != nil {
				return cfg, fmt.Errorf("read PROXY_ADMIN_TOKEN_FILE %q: %w", path, err)
			}
			cfg.AdminToken = strings.TrimRight(string(data), " \t\r\n")
		}
	}

	// PROXY_DATABASE_URL_FILE does the same for the PostgreSQL connection
	// string, which carries the database password.
	if cfg.DatabaseURL == "" {
		if path := os.Getenv("PROXY_DATABASE_URL_FILE"); path != "" {
			data, err := os.ReadFile(path)
			if err != nil {
				return cfg, fmt.Errorf("read PROXY_DATABASE_URL_FILE %q: %w", path, err)
			}
			cfg.DatabaseURL = strings.TrimRight(string(data), " \t\r\n")
		}
	}

	if v := os.Getenv("PROXY_ONBOARDING_TOKEN_TTL"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return cfg, fmt.Errorf("parse PROXY_ONBOARDING_TOKEN_TTL %q: %w", v, err)
		}
		if d <= 0 {
			return cfg, fmt.Errorf("PROXY_ONBOARDING_TOKEN_TTL must be a positive duration, got %q", v)
		}
		cfg.OnboardingTokenTTL = Duration(d)
	}

	if v := os.Getenv("PROXY_DATABASE_CONNECT_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return cfg, fmt.Errorf("parse PROXY_DATABASE_CONNECT_TIMEOUT %q: %w", v, err)
		}
		if d < 0 {
			return cfg, fmt.Errorf("PROXY_DATABASE_CONNECT_TIMEOUT must not be negative, got %q", v)
		}
		cfg.DatabaseConnectTimeout = Duration(d)
	}

	if cfg.Store == "" {
		cfg.Store = "sqlite"
	}
	if cfg.DatabasePath == "" {
		cfg.DatabasePath = "proxy.db"
	}
	if cfg.OnboardingTokenTTL == 0 {
		cfg.OnboardingTokenTTL = DefaultOnboardingTokenTTL
	}
	if cfg.DatabaseConnectTimeout == 0 {
		cfg.DatabaseConnectTimeout = DefaultDatabaseConnectTimeout
	}
	if cfg.OnboardingTokenTTL < 0 {
		return cfg, fmt.Errorf("onboarding_token_ttl must be a positive duration, got %s", cfg.OnboardingTokenTTL)
	}
	if cfg.DatabaseConnectTimeout < 0 {
		return cfg, fmt.Errorf("database_connect_timeout must not be negative, got %s", cfg.DatabaseConnectTimeout)
	}

	return cfg, nil
}
