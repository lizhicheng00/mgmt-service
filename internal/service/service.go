package service

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/lizhicheng00/mgmt-service/internal/apikey"
	"github.com/lizhicheng00/mgmt-service/internal/domain"
	"github.com/lizhicheng00/mgmt-service/internal/idgen"
	"github.com/lizhicheng00/mgmt-service/internal/store"
)

const defaultKeyName = "devbridge-cli"

type Service struct {
	store   store.Store
	codec   apikey.Codec
	keyTTL  time.Duration
	maxKeys int
	now     func() time.Time
	logger  *slog.Logger
}

func New(
	repository store.Store,
	codec apikey.Codec,
	keyTTL time.Duration,
	maxKeys int,
	logger *slog.Logger,
) *Service {
	return &Service{
		store:   repository,
		codec:   codec,
		keyTTL:  keyTTL,
		maxKeys: maxKeys,
		now:     time.Now,
		logger:  logger,
	}
}

func (s *Service) ExchangeIAM(
	ctx context.Context,
	iam domain.IAMIdentity,
	clientID, keyName string,
) (domain.LoginResult, error) {
	if err := validateIAMIdentity(iam); err != nil {
		return domain.LoginResult{}, err
	}
	clientID, keyName, err := validateKeyInput(clientID, keyName)
	if err != nil {
		return domain.LoginResult{}, err
	}

	seed, err := newIdentitySeed()
	if err != nil {
		return domain.LoginResult{}, internal("failed to generate identity", err)
	}
	identity, err := s.store.ResolveIdentity(ctx, iam, seed)
	if err != nil {
		return domain.LoginResult{}, s.mapStoreError("failed to resolve IAM identity", err)
	}
	issued, err := s.issueKey(ctx, identity, clientID, keyName, true)
	if err != nil {
		return domain.LoginResult{}, err
	}
	return domain.LoginResult{Identity: identity, APIKey: issued}, nil
}

func (s *Service) Authenticate(ctx context.Context, rawKey string) (domain.Identity, error) {
	keyID, secret, err := s.codec.Parse(strings.TrimSpace(rawKey))
	if err != nil {
		return domain.Identity{}, unauthorized()
	}
	credential, err := s.store.FindCredential(ctx, keyID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return domain.Identity{}, unauthorized()
		}
		return domain.Identity{}, internal("failed to authenticate API key", err)
	}
	now := s.now().UTC()
	if credential.Status != "active" || !credential.ExpiresAt.After(now) ||
		!s.codec.Verify(keyID, secret, credential.SecretHash) {
		return domain.Identity{}, unauthorized()
	}
	if err := s.store.TouchAPIKey(ctx, keyID, now); err != nil {
		s.logger.Debug("failed to update API key usage", "keyId", keyID, "error", err)
	}
	return credential.Identity, nil
}

func (s *Service) ListAPIKeys(ctx context.Context, identity domain.Identity) ([]domain.APIKey, error) {
	keys, err := s.store.ListAPIKeys(ctx, identity.PrincipalID, identity.NamespaceID)
	if err != nil {
		return nil, internal("failed to list API keys", err)
	}
	return keys, nil
}

func (s *Service) CreateAPIKey(
	ctx context.Context,
	identity domain.Identity,
	clientID, keyName string,
) (domain.IssuedAPIKey, error) {
	clientID, keyName, err := validateKeyInput(clientID, keyName)
	if err != nil {
		return domain.IssuedAPIKey{}, err
	}
	return s.issueKey(ctx, identity, clientID, keyName, false)
}

func (s *Service) RotateAPIKey(
	ctx context.Context,
	identity domain.Identity,
	currentID string,
) (domain.IssuedAPIKey, error) {
	if !validIdentifier(currentID, 32) {
		return domain.IssuedAPIKey{}, invalid("keyId", "keyId is invalid")
	}
	key, value, err := s.newKey(identity, "", "")
	if err != nil {
		return domain.IssuedAPIKey{}, internal("failed to generate API key", err)
	}
	created, err := s.store.RotateAPIKey(ctx, currentID, key)
	if err != nil {
		return domain.IssuedAPIKey{}, s.mapStoreError("failed to rotate API key", err)
	}
	return domain.IssuedAPIKey{APIKey: created, Value: value}, nil
}

func (s *Service) RevokeAPIKey(
	ctx context.Context,
	identity domain.Identity,
	keyID string,
) error {
	if !validIdentifier(keyID, 32) {
		return invalid("keyId", "keyId is invalid")
	}
	err := s.store.RevokeAPIKey(
		ctx, identity.PrincipalID, identity.NamespaceID, keyID, s.now().UTC())
	if err != nil {
		return s.mapStoreError("failed to revoke API key", err)
	}
	return nil
}

func (s *Service) issueKey(
	ctx context.Context,
	identity domain.Identity,
	clientID, keyName string,
	replaceClient bool,
) (domain.IssuedAPIKey, error) {
	key, value, err := s.newKey(identity, clientID, keyName)
	if err != nil {
		return domain.IssuedAPIKey{}, internal("failed to generate API key", err)
	}
	var created domain.APIKey
	if replaceClient {
		created, err = s.store.ReplaceClientKey(ctx, key, s.maxKeys)
	} else {
		created, err = s.store.CreateAPIKey(ctx, key, s.maxKeys)
	}
	if err != nil {
		return domain.IssuedAPIKey{}, s.mapStoreError("failed to issue API key", err)
	}
	return domain.IssuedAPIKey{APIKey: created, Value: value}, nil
}

func (s *Service) newKey(
	identity domain.Identity,
	clientID, keyName string,
) (domain.NewAPIKey, string, error) {
	id, err := idgen.New("")
	if err != nil {
		return domain.NewAPIKey{}, "", err
	}
	value, prefix, hash, err := s.codec.Generate(id)
	if err != nil {
		return domain.NewAPIKey{}, "", err
	}
	return domain.NewAPIKey{
		ID:          id,
		NamespaceID: identity.NamespaceID,
		PrincipalID: identity.PrincipalID,
		ClientID:    clientID,
		Name:        keyName,
		Prefix:      prefix,
		SecretHash:  hash,
		ExpiresAt:   s.now().UTC().Add(s.keyTTL),
	}, value, nil
}

func (s *Service) mapStoreError(operation string, err error) error {
	switch {
	case errors.Is(err, store.ErrUnauthorized):
		return unauthorized()
	case errors.Is(err, store.ErrNotFound):
		return &Error{Kind: KindNotFound, Code: "NOT_FOUND", Message: "resource not found"}
	case errors.Is(err, store.ErrConflict):
		return &Error{
			Kind:    KindConflict,
			Code:    "API_KEY_CONFLICT",
			Message: "an active API key already exists for this clientId",
			Target:  "clientId",
		}
	case errors.Is(err, store.ErrKeyLimit):
		return &Error{
			Kind:    KindConflict,
			Code:    "API_KEY_LIMIT",
			Message: "the active API key limit has been reached",
		}
	default:
		return internal(operation, err)
	}
}

func newIdentitySeed() (domain.IdentitySeed, error) {
	accountID, err := idgen.New("acc_")
	if err != nil {
		return domain.IdentitySeed{}, err
	}
	accountNamespace, err := idgen.New("ns-a-")
	if err != nil {
		return domain.IdentitySeed{}, err
	}
	principalID, err := idgen.New("prn_")
	if err != nil {
		return domain.IdentitySeed{}, err
	}
	namespaceID, err := idgen.New("nsp_")
	if err != nil {
		return domain.IdentitySeed{}, err
	}
	namespace, err := idgen.New("ns-u-")
	if err != nil {
		return domain.IdentitySeed{}, err
	}
	return domain.IdentitySeed{
		AccountID:        accountID,
		AccountNamespace: accountNamespace,
		PrincipalID:      principalID,
		NamespaceID:      namespaceID,
		Namespace:        namespace,
		Source:           "native",
	}, nil
}

func validateIAMIdentity(identity domain.IAMIdentity) error {
	if !validIdentifier(identity.DomainID, 128) {
		return invalid("X-IAM-Domain-Id", "IAM domain ID is invalid")
	}
	if !validIdentifier(identity.UserID, 128) {
		return invalid("X-IAM-User-Id", "IAM user ID is invalid")
	}
	if len(identity.UserName) > 128 || containsControl(identity.UserName) {
		return invalid("X-IAM-User-Name", "IAM user name is invalid")
	}
	return nil
}

func validateKeyInput(clientID, keyName string) (string, string, error) {
	clientID = strings.TrimSpace(clientID)
	if !validIdentifier(clientID, 128) {
		return "", "", invalid("clientId", "clientId is invalid")
	}
	keyName = strings.TrimSpace(keyName)
	if keyName == "" {
		keyName = defaultKeyName
	}
	if len(keyName) > 64 || containsControl(keyName) {
		return "", "", invalid("name", "name is invalid")
	}
	return clientID, keyName, nil
}

func validIdentifier(value string, maxLength int) bool {
	if len(value) == 0 || len(value) > maxLength {
		return false
	}
	for index, char := range value {
		if isAlphaNumeric(char) || (index > 0 && strings.ContainsRune("._:-", char)) {
			continue
		}
		return false
	}
	return true
}

func isAlphaNumeric(char rune) bool {
	return char >= 'a' && char <= 'z' ||
		char >= 'A' && char <= 'Z' ||
		char >= '0' && char <= '9'
}

func containsControl(value string) bool {
	for _, char := range value {
		if char < 0x20 || char == 0x7f {
			return true
		}
	}
	return false
}
