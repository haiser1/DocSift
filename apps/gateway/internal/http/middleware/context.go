package middleware

import (
	"context"

	"github.com/docsift/gateway/internal/model"
)

type contextKey string

const (
	userContextKey   contextKey = "docsift.user"
	apiKeyContextKey contextKey = "docsift.api_key"
)

func WithUser(ctx context.Context, user model.User) context.Context {
	return context.WithValue(ctx, userContextKey, user)
}

func UserFromContext(ctx context.Context) (model.User, bool) {
	user, ok := ctx.Value(userContextKey).(model.User)
	return user, ok
}

func WithAPIKey(ctx context.Context, principal model.APIKeyPrincipal) context.Context {
	return withAPIKey(ctx, principal)
}

func withAPIKey(ctx context.Context, principal model.APIKeyPrincipal) context.Context {
	return context.WithValue(ctx, apiKeyContextKey, principal)
}

func APIKeyFromContext(ctx context.Context) (model.APIKeyPrincipal, bool) {
	principal, ok := ctx.Value(apiKeyContextKey).(model.APIKeyPrincipal)
	return principal, ok
}
