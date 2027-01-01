package http

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/docsift/gateway/internal/config"
	"github.com/docsift/gateway/internal/http/handlers"
	"github.com/docsift/gateway/internal/http/httpx"
	"github.com/docsift/gateway/internal/http/middleware"
	"github.com/docsift/gateway/internal/security"
	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
)

type RouterDeps struct {
	Config       *config.Config
	Logger       *slog.Logger
	Limiter      middleware.Limiter
	Tokens       *security.TokenManager
	APIKeyAuth   middleware.APIKeyAuthenticator
	Auth         *handlers.Auth
	APIKeys      *handlers.APIKeys
	Sanitize     *handlers.Sanitize
	DemoSanitize *handlers.DemoSanitize
	Health       *handlers.Health
}

func NewRouter(deps RouterDeps) http.Handler {
	r := chi.NewRouter()
	r.Use(chimw.RequestID)
	r.Use(middleware.ResponseRequestID)
	r.Use(chimw.Logger)
	r.Use(middleware.Recoverer(deps.Logger))
	r.Use(chimw.Timeout(30 * time.Second))
	r.Use(middleware.SecurityHeaders)
	if deps.Config != nil && deps.Config.WebBaseURL != "" {
		r.Use(cors.Handler(cors.Options{
			AllowedOrigins:   []string{deps.Config.WebBaseURL},
			AllowedMethods:   []string{http.MethodGet, http.MethodPost, http.MethodPatch, http.MethodDelete, http.MethodOptions},
			AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type", "X-API-Key", "X-Job-Token", "X-Request-Id"},
			ExposedHeaders:   []string{"X-Request-Id", "X-RateLimit-Limit", "X-RateLimit-Remaining", "Retry-After"},
			AllowCredentials: true,
			MaxAge:           300,
		}))
	}

	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		httpx.WriteError(w, r, http.StatusNotFound, "not_found", "resource not found")
	})
	r.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		httpx.WriteError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
	})

	r.Get("/healthz", deps.Health.Live)
	r.Get("/readyz", deps.Health.Ready)

	r.Route("/v1", func(r chi.Router) {
		authRPM := 30
		if deps.Config != nil && deps.Config.AuthRateLimitRPM > 0 {
			authRPM = deps.Config.AuthRateLimitRPM
		}
		r.With(middleware.IPRateLimit(deps.Limiter, "auth_login", authRPM, deps.Logger)).
			Get("/auth/google/login", deps.Auth.Login)
		r.Get("/auth/google/callback", deps.Auth.Callback)
		r.Post("/auth/refresh", deps.Auth.Refresh)
		r.Post("/auth/logout", deps.Auth.Logout)

		demoRPM := 10
		if deps.Config != nil && deps.Config.DemoRateLimitRPM > 0 {
			demoRPM = deps.Config.DemoRateLimitRPM
		}
		r.With(middleware.IPRateLimit(deps.Limiter, "demo_sanitize", demoRPM, deps.Logger)).
			Post("/demo/sanitize", deps.DemoSanitize.Create)
		r.With(
			middleware.RequireAuth(deps.Tokens, deps.APIKeyAuth, deps.Limiter, deps.Logger),
			middleware.RequireScope(middleware.ScopeSanitizeWrite),
		).Post("/sanitize", deps.Sanitize.Upload)

		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireJWT(deps.Tokens))
			r.Get("/auth/me", deps.Auth.Me)
			r.Get("/api-keys", deps.APIKeys.List)
			r.Post("/api-keys", deps.APIKeys.Create)
			r.Delete("/api-keys/{id}", deps.APIKeys.Revoke)
		})
	})

	return r
}
