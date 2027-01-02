package middleware

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/docsift/gateway/internal/http/httpx"
	"github.com/docsift/gateway/internal/model"
	"github.com/docsift/gateway/internal/repo"
	"github.com/docsift/gateway/internal/security"
)

type APIKeyAuthenticator interface {
	AuthenticateAPIKey(ctx context.Context, keyHash string) (model.APIKeyPrincipal, error)
}

// APIKeyAuth authenticates ds_live_* keys and applies the key's per-minute rate limit.
func APIKeyAuth(store APIKeyAuthenticator, limiter Limiter, logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw := apiKeyFromRequest(r)
			if raw == "" || !security.LooksLikeAPIKey(raw) {
				httpx.WriteError(w, r, http.StatusUnauthorized, "invalid_api_key", "missing or invalid API key")
				return
			}
			principal, err := store.AuthenticateAPIKey(r.Context(), security.HashToken(raw))
			if err != nil {
				if logger != nil && !errors.Is(err, repo.ErrNotFound) {
					logger.Error("apikey.lookup_failed", "error", err)
				}
				httpx.WriteError(w, r, http.StatusUnauthorized, "invalid_api_key", "missing or invalid API key")
				return
			}
			if limiter != nil && !checkRateLimit(w, r, limiter, "apikey:"+principal.APIKeyID, principal.RateLimitRPM, "api_key", logger) {
				return
			}
			ctx := WithUser(r.Context(), principal.User)
			ctx = withAPIKey(ctx, principal)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

const (
	ScopeSanitizeWrite = "sanitize:write"
	ScopeJobsRead      = "jobs:read"
)

// RequireScope enforces the scope on API-key principals; JWT sessions pass through.
func RequireScope(scope string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			principal, ok := APIKeyFromContext(r.Context())
			if !ok || slices.Contains(principal.Scopes, scope) {
				next.ServeHTTP(w, r)
				return
			}
			httpx.WriteError(w, r, http.StatusForbidden, "insufficient_scope", "API key lacks required scope")
		})
	}
}

func apiKeyFromRequest(r *http.Request) string {
	if key := strings.TrimSpace(r.Header.Get("X-API-Key")); key != "" {
		return key
	}
	if token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		return strings.TrimSpace(token)
	}
	return ""
}
