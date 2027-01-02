package middleware

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/docsift/gateway/internal/model"
	"github.com/docsift/gateway/internal/security"
)

// RequireAuth accepts an API key (X-API-Key or Bearer ds_live_...) or a JWT (cookie or Bearer).
func RequireAuth(tokens *security.TokenManager, apiKeys APIKeyAuthenticator, limiter Limiter, logger *slog.Logger) func(http.Handler) http.Handler {
	jwtHandler := RequireJWT(tokens)
	apiKeyHandler := APIKeyAuth(apiKeys, limiter, logger)
	return func(next http.Handler) http.Handler {
		jwtNext := jwtHandler(next)
		apiKeyNext := apiKeyHandler(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if isAPIKeyRequest(r) {
				apiKeyNext.ServeHTTP(w, r)
				return
			}
			jwtNext.ServeHTTP(w, r)
		})
	}
}

// OptionalAuth authenticates a supplied API key or JWT but lets requests without credentials through.
// Invalid API keys are rejected; an invalid JWT is ignored so a demo token can still authorize the request.
func OptionalAuth(tokens *security.TokenManager, apiKeys APIKeyAuthenticator, limiter Limiter, logger *slog.Logger) func(http.Handler) http.Handler {
	apiKeyHandler := APIKeyAuth(apiKeys, limiter, logger)
	return func(next http.Handler) http.Handler {
		apiKeyNext := apiKeyHandler(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if isAPIKeyRequest(r) {
				apiKeyNext.ServeHTTP(w, r)
				return
			}
			if tokens != nil {
				if raw := accessTokenFromRequest(r); raw != "" {
					if claims, err := tokens.ParseAccess(raw); err == nil {
						user := model.User{ID: claims.Subject, Email: claims.Email, Name: claims.Name}
						r = r.WithContext(WithUser(r.Context(), user))
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func isAPIKeyRequest(r *http.Request) bool {
	if strings.TrimSpace(r.Header.Get("X-API-Key")) != "" {
		return true
	}
	if token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		return security.LooksLikeAPIKey(strings.TrimSpace(token))
	}
	return false
}
