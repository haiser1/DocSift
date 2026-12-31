package repo

import (
	"context"
	"errors"
	"fmt"

	"github.com/docsift/gateway/internal/model"
	"github.com/jackc/pgx/v5"
)

const userColumns = `id::text, google_sub, email, name, COALESCE(avatar_url, ''), created_at, last_login_at`

func scanUser(row pgx.Row) (model.User, error) {
	var u model.User
	err := row.Scan(&u.ID, &u.GoogleSub, &u.Email, &u.Name, &u.AvatarURL, &u.CreatedAt, &u.LastLoginAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return model.User{}, ErrNotFound
	}
	if err != nil {
		return model.User{}, fmt.Errorf("scan user: %w", err)
	}
	return u, nil
}

func (s *Store) UpsertUser(ctx context.Context, identity model.GoogleIdentity) (model.User, error) {
	row := s.pool.QueryRow(ctx, `
		INSERT INTO users (google_sub, email, name, avatar_url)
		VALUES ($1, $2, $3, NULLIF($4, ''))
		ON CONFLICT (google_sub) DO UPDATE
		SET email = EXCLUDED.email,
		    name = EXCLUDED.name,
		    avatar_url = EXCLUDED.avatar_url,
		    last_login_at = NOW()
		RETURNING `+userColumns,
		identity.Sub, identity.Email, identity.Name, identity.Picture,
	)
	return scanUser(row)
}

func (s *Store) GetUserByID(ctx context.Context, userID string) (model.User, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE id = $1::uuid`, userID)
	return scanUser(row)
}
