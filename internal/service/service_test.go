package service

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/lizhicheng00/mgmt-service/internal/apikey"
	"github.com/lizhicheng00/mgmt-service/internal/domain"
	"github.com/lizhicheng00/mgmt-service/internal/store"
)

var testIdentity = domain.Identity{
	AccountID:        "acc_test",
	AccountNamespace: "ns-account",
	PrincipalID:      "prn_test",
	NamespaceID:      "nsp_test",
	Namespace:        "ns-user",
	IAMDomainID:      "domain-1",
	IAMUserID:        "user-1",
	IAMUserName:      "user",
}

type fakeStore struct {
	identity   domain.Identity
	newKey     domain.NewAPIKey
	credential domain.Credential
	replaceErr error
	touched    bool
}

func (f *fakeStore) Ping(context.Context) error { return nil }
func (f *fakeStore) Close() error               { return nil }
func (f *fakeStore) ResolveIdentity(
	context.Context, domain.IAMIdentity, domain.IdentitySeed,
) (domain.Identity, error) {
	return f.identity, nil
}
func (f *fakeStore) ReplaceClientKey(
	_ context.Context, key domain.NewAPIKey, _ int,
) (domain.APIKey, error) {
	f.newKey = key
	if f.replaceErr != nil {
		return domain.APIKey{}, f.replaceErr
	}
	return metadata(key), nil
}
func (f *fakeStore) CreateAPIKey(
	_ context.Context, key domain.NewAPIKey, _ int,
) (domain.APIKey, error) {
	f.newKey = key
	return metadata(key), nil
}
func (f *fakeStore) RotateAPIKey(
	_ context.Context, _ string, key domain.NewAPIKey,
) (domain.APIKey, error) {
	f.newKey = key
	return metadata(key), nil
}
func (f *fakeStore) RevokeAPIKey(context.Context, string, string, string, time.Time) error {
	return nil
}
func (f *fakeStore) ListAPIKeys(context.Context, string, string) ([]domain.APIKey, error) {
	return []domain.APIKey{}, nil
}
func (f *fakeStore) FindCredential(context.Context, string) (domain.Credential, error) {
	if f.credential.APIKeyID == "" {
		return domain.Credential{}, store.ErrNotFound
	}
	return f.credential, nil
}
func (f *fakeStore) TouchAPIKey(context.Context, string, time.Time) error {
	f.touched = true
	return nil
}

func TestExchangeIAMIssuesUsableAPIKey(t *testing.T) {
	repository := &fakeStore{identity: testIdentity}
	application := newTestService(repository)
	now := time.Date(2026, 8, 10, 8, 0, 0, 0, time.UTC)
	application.now = func() time.Time { return now }

	result, err := application.ExchangeIAM(context.Background(), domain.IAMIdentity{
		DomainID: "domain-1", UserID: "user-1", UserName: "user",
	}, "workstation-1", "developer laptop")
	if err != nil {
		t.Fatalf("ExchangeIAM() error = %v", err)
	}
	if result.Namespace != testIdentity.Namespace || result.APIKey.Value == "" {
		t.Fatalf("ExchangeIAM() result = %#v", result)
	}
	if string(repository.newKey.SecretHash) == result.APIKey.Value {
		t.Fatal("store received plaintext API key")
	}

	repository.credential = domain.Credential{
		Identity:   testIdentity,
		APIKeyID:   repository.newKey.ID,
		Status:     "active",
		SecretHash: repository.newKey.SecretHash,
		ExpiresAt:  repository.newKey.ExpiresAt,
	}
	identity, err := application.Authenticate(context.Background(), result.APIKey.Value)
	if err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}
	if identity.Namespace != testIdentity.Namespace || !repository.touched {
		t.Fatalf("Authenticate() identity = %#v, touched = %v", identity, repository.touched)
	}
	if _, err := application.Authenticate(
		context.Background(), result.APIKey.Value+"x"); err == nil {
		t.Fatal("Authenticate() accepted modified API key")
	}
}

func TestAuthenticateRejectsExpiredKey(t *testing.T) {
	repository := &fakeStore{identity: testIdentity}
	application := newTestService(repository)
	now := time.Date(2026, 8, 10, 8, 0, 0, 0, time.UTC)
	application.now = func() time.Time { return now }
	result, err := application.ExchangeIAM(context.Background(), domain.IAMIdentity{
		DomainID: "domain-1", UserID: "user-1",
	}, "workstation-1", "")
	if err != nil {
		t.Fatalf("ExchangeIAM() error = %v", err)
	}
	repository.credential = domain.Credential{
		Identity:   testIdentity,
		APIKeyID:   repository.newKey.ID,
		Status:     "active",
		SecretHash: repository.newKey.SecretHash,
		ExpiresAt:  now.Add(-time.Second),
	}
	if _, err := application.Authenticate(context.Background(), result.APIKey.Value); err == nil {
		t.Fatal("Authenticate() accepted expired API key")
	}
}

func TestExchangeIAMMapsKeyLimit(t *testing.T) {
	repository := &fakeStore{identity: testIdentity, replaceErr: store.ErrKeyLimit}
	application := newTestService(repository)
	_, err := application.ExchangeIAM(context.Background(), domain.IAMIdentity{
		DomainID: "domain-1", UserID: "user-1",
	}, "workstation-1", "")
	applicationError, ok := err.(*Error)
	if !ok || applicationError.Code != "API_KEY_LIMIT" {
		t.Fatalf("ExchangeIAM() error = %#v", err)
	}
}

func TestExchangeIAMValidatesIdentityBeforeStore(t *testing.T) {
	repository := &fakeStore{identity: testIdentity}
	application := newTestService(repository)
	_, err := application.ExchangeIAM(context.Background(), domain.IAMIdentity{
		DomainID: "invalid value", UserID: "user-1",
	}, "workstation-1", "")
	applicationError, ok := err.(*Error)
	if !ok || applicationError.Target != "X-IAM-Domain-Id" {
		t.Fatalf("ExchangeIAM() error = %#v", err)
	}
}

func newTestService(repository store.Store) *Service {
	return New(
		repository,
		apikey.NewCodec("01234567890123456789012345678901"),
		90*24*time.Hour,
		5,
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
}

func metadata(key domain.NewAPIKey) domain.APIKey {
	return domain.APIKey{
		ID:        key.ID,
		ClientID:  key.ClientID,
		Name:      key.Name,
		Prefix:    key.Prefix,
		Status:    "active",
		ExpiresAt: key.ExpiresAt,
		CreatedAt: time.Now().UTC(),
	}
}
