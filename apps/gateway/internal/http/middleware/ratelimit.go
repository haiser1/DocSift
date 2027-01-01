package middleware

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/docsift/gateway/internal/http/httpx"
	"github.com/docsift/gateway/internal/ratelimit"
	"github.com/docsift/gateway/internal/security"
)

type Limiter interface {
	Allow(ctx context.Context, key string, limit int, window time.Duration) (ratelimit.Result, error)
}

// IPRateLimit applies a per-IP fixed-window limit; the Redis key stores only a hashed IP.
func IPRateLimit(limiter Limiter, scope string, rpm int, logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if limiter != nil {
				key := scope + ":" + security.HashClientIP(clientIP(r))
				if !checkRateLimit(w, r, limiter, key, rpm, scope, logger) {
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func checkRateLimit(w http.ResponseWriter, r *http.Request, limiter Limiter, key string, limit int, scope string, logger *slog.Logger) bool {
	result, err := limiter.Allow(r.Context(), key, limit, time.Minute)
	if err != nil {
		// shortcut: fail open if Redis is unavailable so requests keep working; switch to fail-closed if abuse becomes a problem.
		if logger == nil {
			logger = slog.Default()
		}
		logger.Warn("ratelimit.backend_error", "scope", scope, "error", err)
		return true
	}
	w.Header().Set("X-RateLimit-Limit", strconv.Itoa(limit))
	w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(result.Remaining))
	if !result.Allowed {
		retryAfter := int(result.RetryAfter.Seconds() + 0.999)
		if retryAfter < 1 {
			retryAfter = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		httpx.WriteError(w, r, http.StatusTooManyRequests, "rate_limited", "rate limit exceeded, try again later")
		return false
	}
	return true
}

// ClientIP returns the client host without port, as used for rate-limit keys.
func ClientIP(r *http.Request) string {
	return clientIP(r)
}

func clientIP(r *http.Request) string {
	addr := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}
