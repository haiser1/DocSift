package repo

import (
	"context"
	"errors"
	"fmt"

	"github.com/docsift/gateway/internal/model"
	"github.com/jackc/pgx/v5"
)

const apiKeyColumns = `id::text, user_id::text, name, key_prefix, scopes, rate_limit_rpm, last_used_at, expires_at, revoked_at, created_at`

func scanAPIKey(row pgx.Row) (model.APIKey, error) {
	var k model.APIKey
	err := row.Scan(
		&k.ID, &k.UserID, &k.Name, &k.KeyPrefix, &k.Scopes, &k.RateLimitRPM,
		&k.LastUsedAt, &k.ExpiresAt, &k.RevokedAt, &k.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return model.APIKey{}, ErrNotFound
	}
	if err != nil {
		return model.APIKey{}, fmt.Errorf("scan api key: %w", err)
	}
	return k, nil
}

func (s *Store) CreateAPIKey(ctx context.Context, in model.APIKeyCreate) (model.APIKey, error) {
	row := s.pool.QueryRow(ctx, `
		INSERT INTO api_keys (user_id, name, key_prefix, key_hash, rate_limit_rpm, expires_at)
		VALUES ($1::uuid, $2, $3, $4, $5, $6)
		RETURNING `+apiKeyColumns,
		in.UserID, in.Name, in.KeyPrefix, in.KeyHash, in.RateLimitRPM, in.ExpiresAt,
	)
	return scanAPIKey(row)
}

func (s *Store) ListAPIKeys(ctx context.Context, userID string) ([]model.APIKey, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+apiKeyColumns+`
		FROM api_keys
		WHERE user_id = $1::uuid AND revoked_at IS NULL
		ORDER BY created_at DESC`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("list api keys: %w", err)
	}
	defer rows.Close()

	keys := make([]model.APIKey, 0)
	for rows.Next() {
		key, err := scanAPIKey(rows)
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate api keys: %w", err)
	}
	return keys, nil
}

func (s *Store) RevokeAPIKey(ctx context.Context, userID, keyID string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE api_keys
		SET revoked_at = NOW()
		WHERE id = $1::uuid AND user_id = $2::uuid AND revoked_at IS NULL`,
		keyID, userID,
	)
	if err != nil {
		return fmt.Errorf("revoke api key: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// AuthenticateAPIKey looks up an active key by hash, updates last_used_at and returns
// the owning user in a single statement.
func (s *Store) AuthenticateAPIKey(ctx context.Context, keyHash string) (model.APIKeyPrincipal, error) {
	row := s.pool.QueryRow(ctx, `
		UPDATE api_keys k
		SET last_used_at = NOW()
		FROM users u
		WHERE k.user_id = u.id
		  AND k.key_hash = $1
		  AND k.revoked_at IS NULL
		  AND (k.expires_at IS NULL OR k.expires_at > NOW())
		RETURNING k.id::text, k.name, k.key_prefix, k.scopes, k.rate_limit_rpm,
		          u.id::text, u.google_sub, u.email, u.name, COALESCE(u.avatar_url, ''),
		          u.created_at, u.last_login_at`,
		keyHash,
	)
	var p model.APIKeyPrincipal
	err := row.Scan(
		&p.APIKeyID, &p.APIKeyName, &p.KeyPrefix, &p.Scopes, &p.RateLimitRPM,
		&p.User.ID, &p.User.GoogleSub, &p.User.Email, &p.User.Name, &p.User.AvatarURL,
		&p.User.CreatedAt, &p.User.LastLoginAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return model.APIKeyPrincipal{}, ErrNotFound
	}
	if err != nil {
		return model.APIKeyPrincipal{}, fmt.Errorf("authenticate api key: %w", err)
	}
	return p, nil
}
