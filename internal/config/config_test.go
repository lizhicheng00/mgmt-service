package config

import (
	"strings"
	"testing"
	"time"
)

func TestLoadDefaults(t *testing.T) {
	t.Setenv("DATABASE_DSN", "user:password@tcp(localhost:3306)/mgmt")
	t.Setenv("API_KEY_PEPPER", strings.Repeat("p", 32))
	t.Setenv("IAM_TRUSTED_PROXY_TOKEN", strings.Repeat("t", 32))
	t.Setenv("SERVER_ADDRESS", "")
	t.Setenv("API_KEY_TTL_HOURS", "")
	t.Setenv("API_KEY_MAX_ACTIVE", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Address != ":8080" || cfg.APIKeyTTL != 90*24*time.Hour || cfg.MaxActiveKeys != 5 {
		t.Fatalf("Load() defaults = %#v", cfg)
	}
}

func TestLoadRequiresSecrets(t *testing.T) {
	t.Setenv("DATABASE_DSN", "")
	t.Setenv("API_KEY_PEPPER", "short")
	t.Setenv("IAM_TRUSTED_PROXY_TOKEN", "short")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() succeeded without required secrets")
	}
	for _, name := range []string{"DATABASE_DSN", "API_KEY_PEPPER", "IAM_TRUSTED_PROXY_TOKEN"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("Load() error %q does not mention %s", err, name)
		}
	}
}

func TestLoadRejectsInvalidNumericConfiguration(t *testing.T) {
	t.Setenv("DATABASE_DSN", "user:password@tcp(localhost:3306)/mgmt")
	t.Setenv("API_KEY_PEPPER", strings.Repeat("p", 32))
	t.Setenv("IAM_TRUSTED_PROXY_TOKEN", strings.Repeat("t", 32))
	t.Setenv("API_KEY_TTL_HOURS", "0")

	if _, err := Load(); err == nil {
		t.Fatal("Load() accepted zero API_KEY_TTL_HOURS")
	}
}
