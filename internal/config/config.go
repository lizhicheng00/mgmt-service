package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

const defaultAddress = ":8080"

type Config struct {
	Address           string
	DatabaseDSN       string
	RedisAddress      string
	RedisPassword     string
	RedisDB           int
	APIKeyPepper      string
	TrustedProxyToken string
}

func Load() (Config, error) {
	redisDB, err := nonNegativeInt("REDIS_DB", 0)
	if err != nil {
		return Config{}, err
	}
	cfg := Config{
		Address:           valueOrDefault("SERVER_ADDRESS", defaultAddress),
		DatabaseDSN:       strings.TrimSpace(os.Getenv("DATABASE_DSN")),
		RedisAddress:      valueOrDefault("REDIS_ADDRESS", "localhost:6379"),
		RedisPassword:     os.Getenv("REDIS_PASSWORD"),
		RedisDB:           redisDB,
		APIKeyPepper:      os.Getenv("API_KEY_PEPPER"),
		TrustedProxyToken: os.Getenv("IAM_TRUSTED_PROXY_TOKEN"),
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

func nonNegativeInt(name string, fallback int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 0 {
		return 0, fmt.Errorf("%s must be a non-negative integer", name)
	}
	return value, nil
}

func valueOrDefault(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}
