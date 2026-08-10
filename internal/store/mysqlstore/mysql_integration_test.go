package mysqlstore

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/lizhicheng00/mgmt-service/internal/domain"
)

func TestStoreIdentityAndAPIKeyLifecycle(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_DSN")
	if dsn == "" {
		t.Skip("TEST_DATABASE_DSN is not configured")
	}
	repository, err := Open(dsn)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer repository.Close()
	ctx := context.Background()
	if err := repository.Ping(ctx); err != nil {
		t.Fatalf("Ping() error = %v", err)
	}

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	iam := domain.IAMIdentity{
		DomainID: "domain-" + suffix,
		UserID:   "user-" + suffix,
		UserName: "integration-user",
	}
	seed := domain.IdentitySeed{
		AccountID:        "acc_" + suffix,
		AccountNamespace: "ns-a-" + suffix,
		PrincipalID:      "prn_" + suffix,
		NamespaceID:      "nsp_" + suffix,
		Namespace:        "ns-u-" + suffix,
		Source:           "native",
	}
	identity, err := repository.ResolveIdentity(ctx, iam, seed)
	if err != nil {
		t.Fatalf("ResolveIdentity() error = %v", err)
	}
	repeated, err := repository.ResolveIdentity(ctx, iam, domain.IdentitySeed{
		AccountID:        "unused-account",
		AccountNamespace: "ns-a-unused-" + suffix,
		PrincipalID:      "unused-principal",
		NamespaceID:      "unused-namespace",
		Namespace:        "ns-u-unused-" + suffix,
		Source:           "native",
	})
	if err != nil {
		t.Fatalf("repeated ResolveIdentity() error = %v", err)
	}
	if repeated.Namespace != identity.Namespace || repeated.AccountNamespace != identity.AccountNamespace {
		t.Fatalf("repeated identity = %#v, want %#v", repeated, identity)
	}

	first := integrationKey("keyfirst"+suffix, identity, "client-1", time.Now().Add(time.Hour))
	created, err := repository.ReplaceClientKey(ctx, first, 2)
	if err != nil {
		t.Fatalf("ReplaceClientKey() error = %v", err)
	}
	credential, err := repository.FindCredential(ctx, created.ID)
	if err != nil {
		t.Fatalf("FindCredential() error = %v", err)
	}
	if !bytes.Equal(credential.SecretHash, first.SecretHash) || credential.Namespace != identity.Namespace {
		t.Fatalf("FindCredential() = %#v", credential)
	}

	second := integrationKey("keysecond"+suffix, identity, "client-1", time.Now().Add(2*time.Hour))
	if _, err := repository.ReplaceClientKey(ctx, second, 2); err != nil {
		t.Fatalf("second ReplaceClientKey() error = %v", err)
	}
	oldCredential, err := repository.FindCredential(ctx, first.ID)
	if err != nil {
		t.Fatalf("FindCredential(old) error = %v", err)
	}
	if oldCredential.Status != "revoked" {
		t.Fatalf("old credential status = %q", oldCredential.Status)
	}

	keys, err := repository.ListAPIKeys(ctx, identity.PrincipalID, identity.NamespaceID)
	if err != nil {
		t.Fatalf("ListAPIKeys() error = %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("ListAPIKeys() count = %d, want 2", len(keys))
	}
	if err := repository.RevokeAPIKey(
		ctx, identity.PrincipalID, identity.NamespaceID, second.ID, time.Now()); err != nil {
		t.Fatalf("RevokeAPIKey() error = %v", err)
	}
}

func integrationKey(
	id string,
	identity domain.Identity,
	clientID string,
	expiresAt time.Time,
) domain.NewAPIKey {
	return domain.NewAPIKey{
		ID:          id,
		NamespaceID: identity.NamespaceID,
		PrincipalID: identity.PrincipalID,
		ClientID:    clientID,
		Name:        "integration",
		Prefix:      "dbk_" + id + "_",
		SecretHash:  bytes.Repeat([]byte{1}, 32),
		ExpiresAt:   expiresAt,
	}
}
