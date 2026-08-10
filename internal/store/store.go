package store

import (
	"context"
	"errors"
	"time"

	"github.com/lizhicheng00/mgmt-service/internal/domain"
)

var (
	ErrNotFound     = errors.New("not found")
	ErrConflict     = errors.New("conflict")
	ErrKeyLimit     = errors.New("API key limit reached")
	ErrUnauthorized = errors.New("unauthorized")
)

type Store interface {
	Ping(context.Context) error
	Close() error
	ResolveIdentity(context.Context, domain.IAMIdentity, domain.IdentitySeed) (domain.Identity, error)
	ReplaceClientKey(context.Context, domain.NewAPIKey, int) (domain.APIKey, error)
	CreateAPIKey(context.Context, domain.NewAPIKey, int) (domain.APIKey, error)
	RotateAPIKey(context.Context, string, domain.NewAPIKey) (domain.APIKey, error)
	RevokeAPIKey(context.Context, string, string, string, time.Time) error
	ListAPIKeys(context.Context, string, string) ([]domain.APIKey, error)
	FindCredential(context.Context, string) (domain.Credential, error)
	TouchAPIKey(context.Context, string, time.Time) error
}
