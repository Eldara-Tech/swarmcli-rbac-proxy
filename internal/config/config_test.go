// SPDX-License-Identifier: AGPL-3.0-only
// Copyright © 2026 Eldara Tech

package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoad_JSONOnly(t *testing.T) {
	f := writeJSON(t, `{"listen":":9999","store":"memory","admin_token":"secret"}`)

	cfg, err := Load(f)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != ":9999" {
		t.Errorf("Listen = %q, want %q", cfg.Listen, ":9999")
	}
	if cfg.Store != "memory" {
		t.Errorf("Store = %q, want %q", cfg.Store, "memory")
	}
	if cfg.AdminToken != "secret" {
		t.Errorf("AdminToken = %q, want %q", cfg.AdminToken, "secret")
	}
}

func TestLoad_JSONAllFields(t *testing.T) {
	f := writeJSON(t, `{
		"listen":          ":9999",
		"docker_url":      "tcp://remote:2375",
		"docker_socket":   "/tmp/docker.sock",
		"tls_cert":        "/cert.pem",
		"tls_key":         "/key.pem",
		"tls_client_ca":     "/client-ca.pem",
		"tls_client_ca_key": "/client-ca-key.pem",
		"docker_tls_ca":   "/ca.pem",
		"docker_tls_cert": "/dcert.pem",
		"docker_tls_key":  "/dkey.pem",
		"store":           "memory",
		"database_path":   "/data/proxy.db",
		"database_url":    "postgres://localhost/db",
		"admin_token":     "secret",
		"env":             "dev",
		"log_level":       "debug",
		"agent_manager_url": "tcp://agent:9090",
		"seed_username":   "admin",
		"protected_stack": "swarmcli-infra"
	}`)

	cfg, err := Load(f)
	if err != nil {
		t.Fatal(err)
	}
	checks := []struct {
		name, got, want string
	}{
		{"Listen", cfg.Listen, ":9999"},
		{"DockerURL", cfg.DockerURL, "tcp://remote:2375"},
		{"DockerSocket", cfg.DockerSocket, "/tmp/docker.sock"},
		{"TLSCert", cfg.TLSCert, "/cert.pem"},
		{"TLSKey", cfg.TLSKey, "/key.pem"},
		{"TLSClientCA", cfg.TLSClientCA, "/client-ca.pem"},
		{"TLSClientCAKey", cfg.TLSClientCAKey, "/client-ca-key.pem"},
		{"DockerTLSCA", cfg.DockerTLSCA, "/ca.pem"},
		{"DockerTLSCert", cfg.DockerTLSCert, "/dcert.pem"},
		{"DockerTLSKey", cfg.DockerTLSKey, "/dkey.pem"},
		{"Store", cfg.Store, "memory"},
		{"DatabasePath", cfg.DatabasePath, "/data/proxy.db"},
		{"DatabaseURL", cfg.DatabaseURL, "postgres://localhost/db"},
		{"AdminToken", cfg.AdminToken, "secret"},
		{"Env", cfg.Env, "dev"},
		{"LogLevel", cfg.LogLevel, "debug"},
		{"AgentManagerURL", cfg.AgentManagerURL, "tcp://agent:9090"},
		{"SeedUsername", cfg.SeedUsername, "admin"},
		{"ProtectedStack", cfg.ProtectedStack, "swarmcli-infra"},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %q, want %q", c.name, c.got, c.want)
		}
	}
}

func TestLoad_UnknownJSONKey(t *testing.T) {
	f := writeJSON(t, `{"listen":":9999","UnknownField":"value"}`)

	_, err := Load(f)
	if err == nil {
		t.Fatal("expected error for unknown JSON key")
	}
}

func TestLoad_EnvOverridesJSON(t *testing.T) {
	f := writeJSON(t, `{"listen":":9999","store":"memory"}`)
	t.Setenv("PROXY_LISTEN", ":8888")
	t.Setenv("PROXY_STORE", "postgres")

	cfg, err := Load(f)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != ":8888" {
		t.Errorf("Listen = %q, want %q (env override)", cfg.Listen, ":8888")
	}
	if cfg.Store != "postgres" {
		t.Errorf("Store = %q, want %q (env override)", cfg.Store, "postgres")
	}
}

func TestLoad_EmptyPath_EnvOnly(t *testing.T) {
	t.Setenv("PROXY_LISTEN", ":7777")
	t.Setenv("PROXY_STORE", "memory")

	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != ":7777" {
		t.Errorf("Listen = %q, want %q", cfg.Listen, ":7777")
	}
	if cfg.Store != "memory" {
		t.Errorf("Store = %q, want %q", cfg.Store, "memory")
	}
}

func TestLoad_Defaults(t *testing.T) {
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Store != "sqlite" {
		t.Errorf("Store = %q, want default %q", cfg.Store, "sqlite")
	}
	if cfg.DatabasePath != "proxy.db" {
		t.Errorf("DatabasePath = %q, want default %q", cfg.DatabasePath, "proxy.db")
	}
}

func TestLoad_MissingFile(t *testing.T) {
	_, err := Load("/nonexistent/config.json")
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestLoad_InvalidJSON(t *testing.T) {
	f := writeJSON(t, `{invalid}`)

	_, err := Load(f)
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestLoad_AllEnvVars(t *testing.T) {
	envs := map[string]string{
		"PROXY_LISTEN":            ":1111",
		"PROXY_DOCKER_URL":        "tcp://remote:2375",
		"PROXY_DOCKER_SOCKET":     "/tmp/docker.sock",
		"PROXY_TLS_CERT":          "/cert.pem",
		"PROXY_TLS_KEY":           "/key.pem",
		"PROXY_TLS_CLIENT_CA":     "/client-ca.pem",
		"PROXY_TLS_CLIENT_CA_KEY": "/client-ca-key.pem",
		"PROXY_DOCKER_TLS_CA":     "/ca.pem",
		"PROXY_DOCKER_TLS_CERT":   "/dcert.pem",
		"PROXY_DOCKER_TLS_KEY":    "/dkey.pem",
		"PROXY_STORE":             "postgres",
		"PROXY_DATABASE_PATH":     "/data/proxy.db",
		"PROXY_DATABASE_URL":      "postgres://localhost/db",
		"PROXY_ADMIN_TOKEN":       "tok",
		"PROXY_ENV":               "dev",
		"PROXY_LOG_LEVEL":         "debug",
		"PROXY_AGENT_MANAGER_URL": "tcp://agent:9090",
		"PROXY_SEED_USERNAME":     "admin",
		"PROXY_PROTECTED_STACK":   "mystack",
	}
	for k, v := range envs {
		t.Setenv(k, v)
	}

	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != ":1111" {
		t.Errorf("Listen = %q", cfg.Listen)
	}
	if cfg.DockerURL != "tcp://remote:2375" {
		t.Errorf("DockerURL = %q", cfg.DockerURL)
	}
	if cfg.DockerSocket != "/tmp/docker.sock" {
		t.Errorf("DockerSocket = %q", cfg.DockerSocket)
	}
	if cfg.TLSCert != "/cert.pem" {
		t.Errorf("TLSCert = %q", cfg.TLSCert)
	}
	if cfg.TLSKey != "/key.pem" {
		t.Errorf("TLSKey = %q", cfg.TLSKey)
	}
	if cfg.TLSClientCA != "/client-ca.pem" {
		t.Errorf("TLSClientCA = %q", cfg.TLSClientCA)
	}
	if cfg.TLSClientCAKey != "/client-ca-key.pem" {
		t.Errorf("TLSClientCAKey = %q", cfg.TLSClientCAKey)
	}
	if cfg.DockerTLSCA != "/ca.pem" {
		t.Errorf("DockerTLSCA = %q", cfg.DockerTLSCA)
	}
	if cfg.DockerTLSCert != "/dcert.pem" {
		t.Errorf("DockerTLSCert = %q", cfg.DockerTLSCert)
	}
	if cfg.DockerTLSKey != "/dkey.pem" {
		t.Errorf("DockerTLSKey = %q", cfg.DockerTLSKey)
	}
	if cfg.Store != "postgres" {
		t.Errorf("Store = %q", cfg.Store)
	}
	if cfg.DatabasePath != "/data/proxy.db" {
		t.Errorf("DatabasePath = %q", cfg.DatabasePath)
	}
	if cfg.DatabaseURL != "postgres://localhost/db" {
		t.Errorf("DatabaseURL = %q", cfg.DatabaseURL)
	}
	if cfg.AdminToken != "tok" {
		t.Errorf("AdminToken = %q", cfg.AdminToken)
	}
	if cfg.Env != "dev" {
		t.Errorf("Env = %q", cfg.Env)
	}
	if cfg.LogLevel != "debug" {
		t.Errorf("LogLevel = %q", cfg.LogLevel)
	}
	if cfg.AgentManagerURL != "tcp://agent:9090" {
		t.Errorf("AgentManagerURL = %q", cfg.AgentManagerURL)
	}
	if cfg.SeedUsername != "admin" {
		t.Errorf("SeedUsername = %q", cfg.SeedUsername)
	}
	if cfg.ProtectedStack != "mystack" {
		t.Errorf("ProtectedStack = %q", cfg.ProtectedStack)
	}
}

func TestLoad_AgentManagerTLSBundle(t *testing.T) {
	t.Setenv("PROXY_AGENT_MANAGER_TLS_BUNDLE", "/run/secrets/internal-client")
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AgentManagerTLSBundle != "/run/secrets/internal-client" {
		t.Errorf("AgentManagerTLSBundle = %q", cfg.AgentManagerTLSBundle)
	}
}

func TestLoad_OnboardingTokenTTL(t *testing.T) {
	t.Run("unset uses default", func(t *testing.T) {
		cfg, err := Load("")
		if err != nil {
			t.Fatal(err)
		}
		if cfg.OnboardingTokenTTL != DefaultOnboardingTokenTTL {
			t.Errorf("OnboardingTokenTTL = %s, want %s", cfg.OnboardingTokenTTL, DefaultOnboardingTokenTTL)
		}
	})
	t.Run("valid duration parses", func(t *testing.T) {
		t.Setenv("PROXY_ONBOARDING_TOKEN_TTL", "2h")
		cfg, err := Load("")
		if err != nil {
			t.Fatal(err)
		}
		if cfg.OnboardingTokenTTL != Duration(2*time.Hour) {
			t.Errorf("OnboardingTokenTTL = %s, want 2h", cfg.OnboardingTokenTTL)
		}
	})
	t.Run("zero is rejected", func(t *testing.T) {
		t.Setenv("PROXY_ONBOARDING_TOKEN_TTL", "0")
		if _, err := Load(""); err == nil {
			t.Fatal("expected error for PROXY_ONBOARDING_TOKEN_TTL=0")
		}
	})
	t.Run("negative is rejected", func(t *testing.T) {
		t.Setenv("PROXY_ONBOARDING_TOKEN_TTL", "-5m")
		if _, err := Load(""); err == nil {
			t.Fatal("expected error for negative PROXY_ONBOARDING_TOKEN_TTL")
		}
	})
	t.Run("disabled string is rejected", func(t *testing.T) {
		t.Setenv("PROXY_ONBOARDING_TOKEN_TTL", "disabled")
		if _, err := Load(""); err == nil {
			t.Fatal("expected error for PROXY_ONBOARDING_TOKEN_TTL=disabled (no longer supported)")
		}
	})
	t.Run("invalid duration is rejected", func(t *testing.T) {
		t.Setenv("PROXY_ONBOARDING_TOKEN_TTL", "not-a-duration")
		if _, err := Load(""); err == nil {
			t.Fatal("expected parse error")
		}
	})
}

func TestLoad_DatabaseConnectTimeout(t *testing.T) {
	t.Run("unset uses default", func(t *testing.T) {
		cfg, err := Load("")
		if err != nil {
			t.Fatal(err)
		}
		if cfg.DatabaseConnectTimeout != DefaultDatabaseConnectTimeout {
			t.Errorf("DatabaseConnectTimeout = %s, want %s", cfg.DatabaseConnectTimeout, DefaultDatabaseConnectTimeout)
		}
	})
	t.Run("valid duration parses", func(t *testing.T) {
		t.Setenv("PROXY_DATABASE_CONNECT_TIMEOUT", "5s")
		cfg, err := Load("")
		if err != nil {
			t.Fatal(err)
		}
		if cfg.DatabaseConnectTimeout != Duration(5*time.Second) {
			t.Errorf("DatabaseConnectTimeout = %s, want 5s", cfg.DatabaseConnectTimeout)
		}
	})
	t.Run("negative is rejected", func(t *testing.T) {
		t.Setenv("PROXY_DATABASE_CONNECT_TIMEOUT", "-5s")
		if _, err := Load(""); err == nil {
			t.Fatal("expected error for negative PROXY_DATABASE_CONNECT_TIMEOUT")
		}
	})
	t.Run("zero falls back to default", func(t *testing.T) {
		t.Setenv("PROXY_DATABASE_CONNECT_TIMEOUT", "0")
		cfg, err := Load("")
		if err != nil {
			t.Fatal(err)
		}
		if cfg.DatabaseConnectTimeout != DefaultDatabaseConnectTimeout {
			t.Errorf("DatabaseConnectTimeout = %s, want %s (default)", cfg.DatabaseConnectTimeout, DefaultDatabaseConnectTimeout)
		}
	})
	t.Run("invalid duration is rejected", func(t *testing.T) {
		t.Setenv("PROXY_DATABASE_CONNECT_TIMEOUT", "not-a-duration")
		if _, err := Load(""); err == nil {
			t.Fatal("expected parse error")
		}
	})
}

func TestLoad_JSONDurations(t *testing.T) {
	t.Run("duration strings decode", func(t *testing.T) {
		p := writeJSON(t, `{"onboarding_token_ttl": "12h", "database_connect_timeout": "45s"}`)
		cfg, err := Load(p)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.OnboardingTokenTTL != Duration(12*time.Hour) {
			t.Errorf("OnboardingTokenTTL = %s, want 12h", cfg.OnboardingTokenTTL)
		}
		if cfg.DatabaseConnectTimeout != Duration(45*time.Second) {
			t.Errorf("DatabaseConnectTimeout = %s, want 45s", cfg.DatabaseConnectTimeout)
		}
	})
	t.Run("nanosecond number still decodes", func(t *testing.T) {
		p := writeJSON(t, `{"database_connect_timeout": 5000000000}`)
		cfg, err := Load(p)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.DatabaseConnectTimeout != Duration(5*time.Second) {
			t.Errorf("DatabaseConnectTimeout = %s, want 5s", cfg.DatabaseConnectTimeout)
		}
	})
	t.Run("null keeps the default", func(t *testing.T) {
		p := writeJSON(t, `{"onboarding_token_ttl": null, "database_connect_timeout": null}`)
		cfg, err := Load(p)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.OnboardingTokenTTL != DefaultOnboardingTokenTTL {
			t.Errorf("OnboardingTokenTTL = %s, want %s (default)", cfg.OnboardingTokenTTL, DefaultOnboardingTokenTTL)
		}
		if cfg.DatabaseConnectTimeout != DefaultDatabaseConnectTimeout {
			t.Errorf("DatabaseConnectTimeout = %s, want %s (default)", cfg.DatabaseConnectTimeout, DefaultDatabaseConnectTimeout)
		}
	})
	t.Run("invalid duration string is rejected", func(t *testing.T) {
		p := writeJSON(t, `{"database_connect_timeout": "not-a-duration"}`)
		if _, err := Load(p); err == nil {
			t.Fatal("expected error for invalid duration string")
		}
	})
	t.Run("negative duration is rejected", func(t *testing.T) {
		p := writeJSON(t, `{"database_connect_timeout": "-5s"}`)
		if _, err := Load(p); err == nil {
			t.Fatal("expected error for negative database_connect_timeout")
		}
	})
}

func TestLoad_AdminTokenFile(t *testing.T) {
	t.Run("reads token from file when env unset", func(t *testing.T) {
		path := writeFile(t, "admin-token", "admin:abcdef0123456789\n")
		t.Setenv("PROXY_ADMIN_TOKEN_FILE", path)

		cfg, err := Load("")
		if err != nil {
			t.Fatal(err)
		}
		if cfg.AdminToken != "admin:abcdef0123456789" {
			t.Errorf("AdminToken = %q, want %q (trailing newline trimmed)", cfg.AdminToken, "admin:abcdef0123456789")
		}
	})

	t.Run("env var takes precedence over file", func(t *testing.T) {
		path := writeFile(t, "admin-token", "from-file")
		t.Setenv("PROXY_ADMIN_TOKEN", "from-env")
		t.Setenv("PROXY_ADMIN_TOKEN_FILE", path)

		cfg, err := Load("")
		if err != nil {
			t.Fatal(err)
		}
		if cfg.AdminToken != "from-env" {
			t.Errorf("AdminToken = %q, want %q", cfg.AdminToken, "from-env")
		}
	})

	t.Run("missing file returns error", func(t *testing.T) {
		t.Setenv("PROXY_ADMIN_TOKEN_FILE", "/nonexistent/admin-token")
		if _, err := Load(""); err == nil {
			t.Fatal("expected error for missing PROXY_ADMIN_TOKEN_FILE path")
		}
	})

	t.Run("trims only trailing whitespace, preserves leading", func(t *testing.T) {
		path := writeFile(t, "admin-token", " leading-space-token\r\n")
		t.Setenv("PROXY_ADMIN_TOKEN_FILE", path)

		cfg, err := Load("")
		if err != nil {
			t.Fatal(err)
		}
		if cfg.AdminToken != " leading-space-token" {
			t.Errorf("AdminToken = %q, want %q (only trailing trimmed)", cfg.AdminToken, " leading-space-token")
		}
	})

	t.Run("empty file leaves token empty", func(t *testing.T) {
		path := writeFile(t, "admin-token", "")
		t.Setenv("PROXY_ADMIN_TOKEN_FILE", path)

		cfg, err := Load("")
		if err != nil {
			t.Fatal(err)
		}
		if cfg.AdminToken != "" {
			t.Errorf("AdminToken = %q, want empty for empty file", cfg.AdminToken)
		}
	})
}

func TestLoad_DatabaseURLFile(t *testing.T) {
	t.Run("reads the URL from file when env unset", func(t *testing.T) {
		path := writeFile(t, "database-url", "postgres://proxy:secret@db:5432/rbac\n")
		t.Setenv("PROXY_DATABASE_URL_FILE", path)

		cfg, err := Load("")
		if err != nil {
			t.Fatal(err)
		}
		if cfg.DatabaseURL != "postgres://proxy:secret@db:5432/rbac" {
			t.Errorf("DatabaseURL = %q, want the file's URL with the newline trimmed", cfg.DatabaseURL)
		}
	})

	t.Run("env var takes precedence over file", func(t *testing.T) {
		path := writeFile(t, "database-url", "postgres://from-file")
		t.Setenv("PROXY_DATABASE_URL", "postgres://from-env")
		t.Setenv("PROXY_DATABASE_URL_FILE", path)

		cfg, err := Load("")
		if err != nil {
			t.Fatal(err)
		}
		if cfg.DatabaseURL != "postgres://from-env" {
			t.Errorf("DatabaseURL = %q, want %q", cfg.DatabaseURL, "postgres://from-env")
		}
	})

	t.Run("missing file returns error", func(t *testing.T) {
		t.Setenv("PROXY_DATABASE_URL_FILE", "/nonexistent/database-url")
		if _, err := Load(""); err == nil {
			t.Fatal("expected error for missing PROXY_DATABASE_URL_FILE path")
		}
	})
}

func writeJSON(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
