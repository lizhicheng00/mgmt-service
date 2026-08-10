package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	defaultAddress     = ":8080"
	defaultKeyTTLHours = 24 * 90
	defaultMaxKeys     = 5
)

type Config struct {
	Address           string
	DatabaseDSN       string
	APIKeyPepper      string
	TrustedProxyToken string
	APIKeyTTL         time.Duration
	MaxActiveKeys     int
}

func Load() (Config, error) {
	ttlHours, err := positiveInt("API_KEY_TTL_HOURS", defaultKeyTTLHours)
	if err != nil {
		return Config{}, err
	}
	maxKeys, err := positiveInt("API_KEY_MAX_ACTIVE", defaultMaxKeys)
	if err != nil {
		return Config{}, err
	}

	cfg := Config{
		Address:           valueOrDefault("SERVER_ADDRESS", defaultAddress),
		DatabaseDSN:       strings.TrimSpace(os.Getenv("DATABASE_DSN")),
		APIKeyPepper:      os.Getenv("API_KEY_PEPPER"),
		TrustedProxyToken: os.Getenv("IAM_TRUSTED_PROXY_TOKEN"),
		APIKeyTTL:         time.Duration(ttlHours) * time.Hour,
		MaxActiveKeys:     maxKeys,
	}

	var missing []string
	if cfg.DatabaseDSN == "" {
		missing = append(missing, "DATABASE_DSN")
	}
	if len(cfg.APIKeyPepper) < 32 {
		missing = append(missing, "API_KEY_PEPPER (at least 32 characters)")
	}
	if len(cfg.TrustedProxyToken) < 32 {
		missing = append(missing, "IAM_TRUSTED_PROXY_TOKEN (at least 32 characters)")
	}
	if len(missing) > 0 {
		return Config{}, errors.New("missing or invalid configuration: " + strings.Join(missing, ", "))
	}
	return cfg, nil
}

func positiveInt(name string, fallback int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer", name)
	}
	return value, nil
}

func valueOrDefault(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}
