package middleware

import (
	"net/http"
	"strings"

	"github.com/docsift/gateway/internal/http/httpx"
	"github.com/docsift/gateway/internal/model"
	"github.com/docsift/gateway/internal/security"
)

// RequireJWT accepts the short-lived access JWT from the HttpOnly cookie or a Bearer header.
func RequireJWT(tokens *security.TokenManager) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw := accessTokenFromRequest(r)
			if raw == "" {
				httpx.WriteError(w, r, http.StatusUnauthorized, "unauthorized", "missing access token")
				return
			}
			claims, err := tokens.ParseAccess(raw)
			if err != nil {
				httpx.WriteError(w, r, http.StatusUnauthorized, "unauthorized", "invalid or expired access token")
				return
			}
			user := model.User{ID: claims.Subject, Email: claims.Email, Name: claims.Name}
			next.ServeHTTP(w, r.WithContext(WithUser(r.Context(), user)))
		})
	}
}

func accessTokenFromRequest(r *http.Request) string {
	if token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		token = strings.TrimSpace(token)
		if token != "" && !security.LooksLikeAPIKey(token) {
			return token
		}
	}
	if cookie, err := r.Cookie(security.AccessCookieName); err == nil && cookie.Value != "" {
		return cookie.Value
	}
	return ""
}
