package mysqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"

	"github.com/lizhicheng00/mgmt-service/internal/domain"
	"github.com/lizhicheng00/mgmt-service/internal/store"
)

type Store struct {
	db *sql.DB
}

func Open(dsn string) (*Store, error) {
	db, err := openDB(dsn, false)
	if err != nil {
		return nil, err
	}
	return &Store{db: db}, nil
}

func OpenMigrationDB(dsn string) (*sql.DB, error) {
	return openDB(dsn, true)
}

func openDB(dsn string, multiStatements bool) (*sql.DB, error) {
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse database DSN: %w", err)
	}
	cfg.ParseTime = true
	cfg.Loc = time.UTC
	cfg.MultiStatements = multiStatements
	if cfg.Params == nil {
		cfg.Params = make(map[string]string)
	}
	cfg.Params["charset"] = "utf8mb4"
	cfg.Params["time_zone"] = "'+00:00'"

	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	db.SetMaxOpenConns(20)
	db.SetMaxIdleConns(10)
	db.SetConnMaxLifetime(30 * time.Minute)
	return db, nil
}

func (s *Store) Ping(ctx context.Context) error {
	if err := s.db.PingContext(ctx); err != nil {
		return fmt.Errorf("ping database: %w", err)
	}
	return nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) ResolveIdentity(
	ctx context.Context,
	iam domain.IAMIdentity,
	seed domain.IdentitySeed,
) (domain.Identity, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.Identity{}, fmt.Errorf("begin identity transaction: %w", err)
	}
	defer rollback(tx)

	_, err = tx.ExecContext(ctx, `
		INSERT INTO iam_account (id, iam_domain_id, account_namespace)
		VALUES (?, ?, ?)
		ON DUPLICATE KEY UPDATE id = id`,
		seed.AccountID, iam.DomainID, seed.AccountNamespace)
	if err != nil {
		return domain.Identity{}, mapWriteError("upsert IAM account", err)
	}

	var identity domain.Identity
	var accountStatus string
	err = tx.QueryRowContext(ctx, `
		SELECT id, account_namespace, status
		FROM iam_account
		WHERE iam_domain_id = ?
		FOR UPDATE`, iam.DomainID).Scan(
		&identity.AccountID, &identity.AccountNamespace, &accountStatus)
	if err != nil {
		return domain.Identity{}, mapQueryError("load IAM account", err)
	}
	if accountStatus != "active" {
		return domain.Identity{}, store.ErrUnauthorized
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO iam_principal (id, account_id, iam_user_id, iam_user_name)
		VALUES (?, ?, ?, NULLIF(?, ''))
		ON DUPLICATE KEY UPDATE id = id`,
		seed.PrincipalID, identity.AccountID, iam.UserID, iam.UserName)
	if err != nil {
		return domain.Identity{}, mapWriteError("upsert IAM principal", err)
	}

	var principalStatus string
	err = tx.QueryRowContext(ctx, `
		SELECT id, COALESCE(iam_user_name, ''), status
		FROM iam_principal
		WHERE account_id = ? AND iam_user_id = ?
		FOR UPDATE`, identity.AccountID, iam.UserID).Scan(
		&identity.PrincipalID, &identity.IAMUserName, &principalStatus)
	if err != nil {
		return domain.Identity{}, mapQueryError("load IAM principal", err)
	}
	if principalStatus != "active" {
		return domain.Identity{}, store.ErrUnauthorized
	}
	if iam.UserName != "" {
		_, err = tx.ExecContext(ctx, `
			UPDATE iam_principal SET iam_user_name = ? WHERE id = ?`,
			iam.UserName, identity.PrincipalID)
		if err != nil {
			return domain.Identity{}, fmt.Errorf("update IAM user name: %w", err)
		}
		identity.IAMUserName = iam.UserName
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO namespace (id, account_id, owner_principal_id, name, source)
		VALUES (?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE id = id`,
		seed.NamespaceID, identity.AccountID, identity.PrincipalID, seed.Namespace, seed.Source)
	if err != nil {
		return domain.Identity{}, mapWriteError("upsert namespace", err)
	}

	var namespaceStatus string
	err = tx.QueryRowContext(ctx, `
		SELECT id, name, status
		FROM namespace
		WHERE owner_principal_id = ?
		FOR UPDATE`, identity.PrincipalID).Scan(
		&identity.NamespaceID, &identity.Namespace, &namespaceStatus)
	if err != nil {
		return domain.Identity{}, mapQueryError("load namespace", err)
	}
	if namespaceStatus != "active" {
		return domain.Identity{}, store.ErrUnauthorized
	}

	_, err = tx.ExecContext(ctx, `
		INSERT IGNORE INTO namespace_member (namespace_id, principal_id, role)
		VALUES (?, ?, 'owner')`, identity.NamespaceID, identity.PrincipalID)
	if err != nil {
		return domain.Identity{}, fmt.Errorf("upsert namespace member: %w", err)
	}

	identity.IAMDomainID = iam.DomainID
	identity.IAMUserID = iam.UserID
	if err := tx.Commit(); err != nil {
		return domain.Identity{}, fmt.Errorf("commit identity transaction: %w", err)
	}
	return identity, nil
}

func (s *Store) ReplaceClientKey(
	ctx context.Context,
	key domain.NewAPIKey,
	maxActive int,
) (domain.APIKey, error) {
	return s.createKey(ctx, key, maxActive, true)
}

func (s *Store) CreateAPIKey(
	ctx context.Context,
	key domain.NewAPIKey,
	maxActive int,
) (domain.APIKey, error) {
	return s.createKey(ctx, key, maxActive, false)
}

func (s *Store) createKey(
	ctx context.Context,
	key domain.NewAPIKey,
	maxActive int,
	replaceClient bool,
) (domain.APIKey, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.APIKey{}, fmt.Errorf("begin API key transaction: %w", err)
	}
	defer rollback(tx)

	if err := lockPrincipal(ctx, tx, key.PrincipalID); err != nil {
		return domain.APIKey{}, err
	}
	now := time.Now().UTC()
	if err := expireKeys(ctx, tx, key.PrincipalID, now); err != nil {
		return domain.APIKey{}, err
	}

	var existing int
	err = tx.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM api_key
		WHERE principal_id = ? AND client_id = ? AND status = 'active'`,
		key.PrincipalID, key.ClientID).Scan(&existing)
	if err != nil {
		return domain.APIKey{}, fmt.Errorf("check API key client: %w", err)
	}
	if existing > 0 && !replaceClient {
		return domain.APIKey{}, store.ErrConflict
	}
	if replaceClient && existing > 0 {
		_, err = tx.ExecContext(ctx, `
			UPDATE api_key
			SET status = 'revoked', revoked_at = ?
			WHERE principal_id = ? AND client_id = ? AND status = 'active'`,
			now, key.PrincipalID, key.ClientID)
		if err != nil {
			return domain.APIKey{}, fmt.Errorf("revoke previous client API key: %w", err)
		}
	}

	var active int
	err = tx.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM api_key WHERE principal_id = ? AND status = 'active'`,
		key.PrincipalID).Scan(&active)
	if err != nil {
		return domain.APIKey{}, fmt.Errorf("count active API keys: %w", err)
	}
	if active >= maxActive {
		return domain.APIKey{}, store.ErrKeyLimit
	}

	if err := insertAPIKey(ctx, tx, key); err != nil {
		return domain.APIKey{}, err
	}
	created, err := queryAPIKey(ctx, tx, key.ID)
	if err != nil {
		return domain.APIKey{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.APIKey{}, fmt.Errorf("commit API key transaction: %w", err)
	}
	return created, nil
}

func (s *Store) RotateAPIKey(
	ctx context.Context,
	currentID string,
	replacement domain.NewAPIKey,
) (domain.APIKey, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.APIKey{}, fmt.Errorf("begin API key rotation: %w", err)
	}
	defer rollback(tx)

	if err := lockPrincipal(ctx, tx, replacement.PrincipalID); err != nil {
		return domain.APIKey{}, err
	}
	var namespaceID, clientID, name string
	err = tx.QueryRowContext(ctx, `
		SELECT namespace_id, client_id, name
		FROM api_key
		WHERE id = ? AND principal_id = ? AND namespace_id = ? AND status = 'active'
		FOR UPDATE`, currentID, replacement.PrincipalID, replacement.NamespaceID).Scan(
		&namespaceID, &clientID, &name)
	if err != nil {
		return domain.APIKey{}, mapQueryError("load API key for rotation", err)
	}

	now := time.Now().UTC()
	result, err := tx.ExecContext(ctx, `
		UPDATE api_key SET status = 'revoked', revoked_at = ? WHERE id = ? AND status = 'active'`,
		now, currentID)
	if err != nil {
		return domain.APIKey{}, fmt.Errorf("revoke rotated API key: %w", err)
	}
	if err := requireAffected(result); err != nil {
		return domain.APIKey{}, err
	}

	replacement.NamespaceID = namespaceID
	replacement.ClientID = clientID
	replacement.Name = name
	if err := insertAPIKey(ctx, tx, replacement); err != nil {
		return domain.APIKey{}, err
	}
	created, err := queryAPIKey(ctx, tx, replacement.ID)
	if err != nil {
		return domain.APIKey{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.APIKey{}, fmt.Errorf("commit API key rotation: %w", err)
	}
	return created, nil
}

func (s *Store) RevokeAPIKey(
	ctx context.Context,
	principalID, namespaceID, keyID string,
	now time.Time,
) error {
	result, err := s.db.ExecContext(ctx, `
		UPDATE api_key
		SET status = 'revoked', revoked_at = ?
		WHERE id = ? AND principal_id = ? AND namespace_id = ? AND status = 'active'`,
		now.UTC(), keyID, principalID, namespaceID)
	if err != nil {
		return fmt.Errorf("revoke API key: %w", err)
	}
	return requireAffected(result)
}

func (s *Store) ListAPIKeys(
	ctx context.Context,
	principalID, namespaceID string,
) ([]domain.APIKey, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, client_id, name, key_prefix,
		       CASE WHEN status = 'active' AND expires_at <= ? THEN 'expired' ELSE status END,
		       expires_at, last_used_at, created_at, revoked_at
		FROM api_key
		WHERE principal_id = ? AND namespace_id = ?
		ORDER BY created_at DESC
		LIMIT 100`, time.Now().UTC(), principalID, namespaceID)
	if err != nil {
		return nil, fmt.Errorf("list API keys: %w", err)
	}
	defer rows.Close()

	keys := make([]domain.APIKey, 0)
	for rows.Next() {
		var key domain.APIKey
		if err := rows.Scan(
			&key.ID, &key.ClientID, &key.Name, &key.Prefix, &key.Status,
			&key.ExpiresAt, &key.LastUsedAt, &key.CreatedAt, &key.RevokedAt,
		); err != nil {
			return nil, fmt.Errorf("scan API key: %w", err)
		}
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate API keys: %w", err)
	}
	return keys, nil
}

func (s *Store) FindCredential(ctx context.Context, keyID string) (domain.Credential, error) {
	var credential domain.Credential
	err := s.db.QueryRowContext(ctx, `
		SELECT a.id, a.account_namespace, p.id, n.id, n.name,
		       a.iam_domain_id, p.iam_user_id, COALESCE(p.iam_user_name, ''),
		       k.id, k.status, k.secret_hash, k.expires_at
		FROM api_key k
		JOIN namespace n ON n.id = k.namespace_id
		JOIN iam_principal p ON p.id = k.principal_id
		JOIN iam_account a ON a.id = p.account_id
		WHERE k.id = ?
		  AND a.status = 'active'
		  AND p.status = 'active'
		  AND n.status = 'active'`, keyID).Scan(
		&credential.AccountID,
		&credential.AccountNamespace,
		&credential.PrincipalID,
		&credential.NamespaceID,
		&credential.Namespace,
		&credential.IAMDomainID,
		&credential.IAMUserID,
		&credential.IAMUserName,
		&credential.APIKeyID,
		&credential.Status,
		&credential.SecretHash,
		&credential.ExpiresAt,
	)
	if err != nil {
		return domain.Credential{}, mapQueryError("find API credential", err)
	}
	return credential, nil
}

func (s *Store) TouchAPIKey(ctx context.Context, keyID string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE api_key
		SET last_used_at = ?
		WHERE id = ? AND (last_used_at IS NULL OR last_used_at < ?)`,
		now.UTC(), keyID, now.UTC().Add(-time.Hour))
	if err != nil {
		return fmt.Errorf("touch API key: %w", err)
	}
	return nil
}

func lockPrincipal(ctx context.Context, tx *sql.Tx, principalID string) error {
	var status string
	err := tx.QueryRowContext(ctx,
		"SELECT status FROM iam_principal WHERE id = ? FOR UPDATE", principalID).Scan(&status)
	if err != nil {
		return mapQueryError("lock IAM principal", err)
	}
	if status != "active" {
		return store.ErrUnauthorized
	}
	return nil
}

func expireKeys(ctx context.Context, tx *sql.Tx, principalID string, now time.Time) error {
	_, err := tx.ExecContext(ctx, `
		UPDATE api_key
		SET status = 'expired'
		WHERE principal_id = ? AND status = 'active' AND expires_at <= ?`,
		principalID, now)
	if err != nil {
		return fmt.Errorf("expire API keys: %w", err)
	}
	return nil
}

func insertAPIKey(ctx context.Context, tx *sql.Tx, key domain.NewAPIKey) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO api_key (
			id, namespace_id, principal_id, client_id, name,
			key_prefix, secret_hash, status, expires_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?)`,
		key.ID, key.NamespaceID, key.PrincipalID, key.ClientID, key.Name,
		key.Prefix, key.SecretHash, key.ExpiresAt.UTC())
	if err != nil {
		return mapWriteError("insert API key", err)
	}
	return nil
}

func queryAPIKey(ctx context.Context, tx *sql.Tx, keyID string) (domain.APIKey, error) {
	var key domain.APIKey
	err := tx.QueryRowContext(ctx, `
		SELECT id, client_id, name, key_prefix, status,
		       expires_at, last_used_at, created_at, revoked_at
		FROM api_key WHERE id = ?`, keyID).Scan(
		&key.ID, &key.ClientID, &key.Name, &key.Prefix, &key.Status,
		&key.ExpiresAt, &key.LastUsedAt, &key.CreatedAt, &key.RevokedAt,
	)
	if err != nil {
		return domain.APIKey{}, mapQueryError("load API key", err)
	}
	return key, nil
}

func requireAffected(result sql.Result) error {
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read affected rows: %w", err)
	}
	if rows == 0 {
		return store.ErrNotFound
	}
	return nil
}

func mapQueryError(operation string, err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	return fmt.Errorf("%s: %w", operation, err)
}

func mapWriteError(operation string, err error) error {
	var mysqlErr *mysqldriver.MySQLError
	if errors.As(err, &mysqlErr) && mysqlErr.Number == 1062 {
		return store.ErrConflict
	}
	return fmt.Errorf("%s: %w", operation, err)
}

func rollback(tx *sql.Tx) {
	_ = tx.Rollback()
}
