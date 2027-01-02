package middleware

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/docsift/gateway/internal/http/httpx"
	"github.com/docsift/gateway/internal/model"
	"github.com/docsift/gateway/internal/ratelimit"
	"github.com/docsift/gateway/internal/repo"
	"github.com/docsift/gateway/internal/security"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/redis/go-redis/v9"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func decodeError(t *testing.T, rec *httptest.ResponseRecorder) httpx.ErrorBody {
	t.Helper()
	var body httpx.ErrorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode error body %q: %v", rec.Body.String(), err)
	}
	return body
}

func TestRequireJWT(t *testing.T) {
	tokens := security.NewTokenManager([]byte(strings.Repeat("k", 32)), 15*time.Minute)
	raw, err := tokens.IssueAccess("user-1", "alice@example.com", "Alice", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, ok := UserFromContext(r.Context())
		if !ok || user.ID != "user-1" || user.Email != "alice@example.com" {
			t.Errorf("context user = %+v ok=%v", user, ok)
		}
		w.WriteHeader(http.StatusOK)
	})
	handler := chimw.RequestID(RequireJWT(tokens)(next))

	t.Run("cookie", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/auth/me", nil)
		req.AddCookie(&http.Cookie{Name: security.AccessCookieName, Value: raw})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("bearer", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/auth/me", nil)
		req.Header.Set("Authorization", "Bearer "+raw)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("missing", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/auth/me", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
		body := decodeError(t, rec)
		if body.Error.Code != "unauthorized" || body.Error.RequestID == "" {
			t.Errorf("error body = %+v", body)
		}
	})

	t.Run("invalid token", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/auth/me", nil)
		req.AddCookie(&http.Cookie{Name: security.AccessCookieName, Value: raw + "x"})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", rec.Code)
		}
	})

	t.Run("api key bearer is not a JWT", func(t *testing.T) {
		full, _, _, err := security.GenerateAPIKey()
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "/v1/auth/me", nil)
		req.Header.Set("Authorization", "Bearer "+full)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", rec.Code)
		}
	})
}

func newRateLimiter(t *testing.T) (*ratelimit.Limiter, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return ratelimit.New(client), mr
}

func TestIPRateLimit(t *testing.T) {
	limiter, mr := newRateLimiter(t)
	calls := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusOK)
	})
	handler := chimw.RequestID(IPRateLimit(limiter, "auth_login", 2, discardLogger())(next))

	do := func(remote string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/v1/auth/google/login", nil)
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	for i := 1; i <= 2; i++ {
		rec := do("203.0.113.9:1234")
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d status = %d, want 200", i, rec.Code)
		}
		if got := rec.Header().Get("X-RateLimit-Limit"); got != "2" {
			t.Errorf("X-RateLimit-Limit = %q, want 2", got)
		}
		if got, want := rec.Header().Get("X-RateLimit-Remaining"), strconv.Itoa(2-i); got != want {
			t.Errorf("request %d X-RateLimit-Remaining = %q, want %q", i, got, want)
		}
	}

	rec := do("203.0.113.9:9999")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("third request status = %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("Retry-After header missing on 429")
	}
	body := decodeError(t, rec)
	if body.Error.Code != "rate_limited" || body.Error.RequestID == "" {
		t.Errorf("429 body = %+v", body)
	}
	if calls != 2 {
		t.Errorf("next called %d times, want 2", calls)
	}

	other := do("203.0.113.10:1234")
	if other.Code != http.StatusOK {
		t.Errorf("different IP status = %d, want 200", other.Code)
	}

	for _, key := range mr.Keys() {
		if strings.Contains(key, "203.0.113.9") {
			t.Errorf("raw client IP leaked into Redis key %q", key)
		}
		if !strings.HasPrefix(key, "ratelimit:auth_login:") || len(key) != len("ratelimit:auth_login:")+64 {
			t.Errorf("unexpected rate limit key %q", key)
		}
	}
}

func TestIPRateLimitIgnoresForwardedFor(t *testing.T) {
	limiter, _ := newRateLimiter(t)
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	handler := IPRateLimit(limiter, "auth_login", 1, discardLogger())(next)

	do := func(xff string) int {
		req := httptest.NewRequest(http.MethodGet, "/v1/auth/google/login", nil)
		req.RemoteAddr = "203.0.113.9:1234"
		req.Header.Set("X-Forwarded-For", xff)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := do("198.51.100.1"); code != http.StatusOK {
		t.Fatalf("first status = %d, want 200", code)
	}
	if code := do("198.51.100.2"); code != http.StatusTooManyRequests {
		t.Errorf("spoofed X-Forwarded-For status = %d, want 429", code)
	}
}

func TestRequireScope(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	handler := chimw.RequestID(RequireScope(ScopeSanitizeWrite)(next))

	run := func(ctx context.Context) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/sanitize", nil).WithContext(ctx)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	rec := run(withAPIKey(context.Background(), model.APIKeyPrincipal{Scopes: []string{"jobs:read"}}))
	if rec.Code != http.StatusForbidden || decodeError(t, rec).Error.Code != "insufficient_scope" {
		t.Errorf("missing scope status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = run(withAPIKey(context.Background(), model.APIKeyPrincipal{Scopes: []string{ScopeSanitizeWrite}}))
	if rec.Code != http.StatusOK {
		t.Errorf("with scope status=%d", rec.Code)
	}
	rec = run(context.Background())
	if rec.Code != http.StatusOK {
		t.Errorf("JWT/no API key status=%d", rec.Code)
	}
}

func TestIPRateLimitFailsOpenOnRedisError(t *testing.T) {
	client := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1, DialTimeout: 50 * time.Millisecond, ReadTimeout: 50 * time.Millisecond})
	t.Cleanup(func() { _ = client.Close() })
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	handler := IPRateLimit(ratelimit.New(client), "auth_login", 2, discardLogger())(next)
	req := httptest.NewRequest(http.MethodGet, "/v1/auth/google/login", nil)
	req.RemoteAddr = "203.0.113.9:1234"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 (fail open)", rec.Code)
	}
}

type fakeAPIKeyStore struct {
	principal model.APIKeyPrincipal
	err       error
	calls     int
	lastHash  string
}

func (f *fakeAPIKeyStore) AuthenticateAPIKey(_ context.Context, keyHash string) (model.APIKeyPrincipal, error) {
	f.calls++
	f.lastHash = keyHash
	if f.err != nil {
		return model.APIKeyPrincipal{}, f.err
	}
	return f.principal, nil
}

func TestAPIKeyAuth(t *testing.T) {
	full, prefix, hash, err := security.GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	store := &fakeAPIKeyStore{principal: model.APIKeyPrincipal{
		APIKeyID:     "key-1",
		KeyPrefix:    prefix,
		RateLimitRPM: 2,
		User:         model.User{ID: "user-1", Email: "dev@example.com"},
	}}
	limiter, _ := newRateLimiter(t)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, ok := UserFromContext(r.Context())
		principal, ok2 := APIKeyFromContext(r.Context())
		if !ok || !ok2 || user.ID != "user-1" || principal.APIKeyID != "key-1" {
			t.Errorf("context user=%+v principal=%+v", user, principal)
		}
		w.WriteHeader(http.StatusOK)
	})
	handler := chimw.RequestID(APIKeyAuth(store, limiter, discardLogger())(next))

	t.Run("x-api-key", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/sanitize", nil)
		req.Header.Set("X-API-Key", full)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		if store.lastHash != hash {
			t.Errorf("looked up hash %q, want %q", store.lastHash, hash)
		}
		if got := rec.Header().Get("X-RateLimit-Limit"); got != "2" {
			t.Errorf("X-RateLimit-Limit = %q, want 2", got)
		}
	})

	t.Run("bearer api key rate limited", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/sanitize", nil)
		req.Header.Set("Authorization", "Bearer "+full)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("second request status = %d, want 200", rec.Code)
		}

		req2 := httptest.NewRequest(http.MethodPost, "/v1/sanitize", nil)
		req2.Header.Set("Authorization", "Bearer "+full)
		rec2 := httptest.NewRecorder()
		handler.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusTooManyRequests {
			t.Fatalf("third request status = %d, want 429", rec2.Code)
		}
		if decodeError(t, rec2).Error.Code != "rate_limited" {
			t.Errorf("unexpected 429 body: %s", rec2.Body.String())
		}
	})

	t.Run("malformed key rejected without lookup", func(t *testing.T) {
		before := store.calls
		req := httptest.NewRequest(http.MethodPost, "/v1/sanitize", nil)
		req.Header.Set("X-API-Key", "ds_live_short")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", rec.Code)
		}
		if store.calls != before {
			t.Error("store was queried for a malformed key")
		}
	})

	t.Run("unknown key rejected", func(t *testing.T) {
		other, _, _, err := security.GenerateAPIKey()
		if err != nil {
			t.Fatal(err)
		}
		store.err = repo.ErrNotFound
		req := httptest.NewRequest(http.MethodPost, "/v1/sanitize", nil)
		req.Header.Set("X-API-Key", other)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", rec.Code)
		}
		if decodeError(t, rec).Error.Code != "invalid_api_key" {
			t.Errorf("unexpected body: %s", rec.Body.String())
		}
	})

	t.Run("missing key", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/sanitize", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", rec.Code)
		}
	})
}

func TestRequireAuth(t *testing.T) {
	tokens := security.NewTokenManager([]byte(strings.Repeat("k", 32)), 15*time.Minute)
	jwt, err := tokens.IssueAccess("user-1", "alice@example.com", "Alice", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	full, prefix, hash, err := security.GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	store := &fakeAPIKeyStore{principal: model.APIKeyPrincipal{
		APIKeyID:     "key-1",
		KeyPrefix:    prefix,
		RateLimitRPM: 10,
		User:         model.User{ID: "key-user", Email: "dev@example.com"},
	}}
	limiter, _ := newRateLimiter(t)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := UserFromContext(r.Context()); !ok {
			t.Error("handler reached without user in context")
		}
		w.WriteHeader(http.StatusOK)
	})
	handler := chimw.RequestID(RequireAuth(tokens, store, limiter, discardLogger())(next))

	t.Run("jwt bearer", func(t *testing.T) {
		before := store.calls
		req := httptest.NewRequest(http.MethodPost, "/v1/sanitize", nil)
		req.Header.Set("Authorization", "Bearer "+jwt)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		if store.calls != before {
			t.Error("JWT request queried API key store")
		}
	})

	t.Run("jwt cookie", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/sanitize", nil)
		req.AddCookie(&http.Cookie{Name: security.AccessCookieName, Value: jwt})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
	})

	t.Run("x-api-key", func(t *testing.T) {
		before := store.calls
		req := httptest.NewRequest(http.MethodPost, "/v1/sanitize", nil)
		req.Header.Set("X-API-Key", full)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		if store.calls != before+1 || store.lastHash != hash {
			t.Errorf("store calls/hash = %d/%q", store.calls-before, store.lastHash)
		}
		if rec.Header().Get("X-RateLimit-Limit") != "10" {
			t.Errorf("X-RateLimit-Limit = %q", rec.Header().Get("X-RateLimit-Limit"))
		}
	})

	t.Run("bearer api key", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/sanitize", nil)
		req.Header.Set("Authorization", "Bearer "+full)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("malformed api key rejected without lookup", func(t *testing.T) {
		before := store.calls
		req := httptest.NewRequest(http.MethodPost, "/v1/sanitize", nil)
		req.Header.Set("X-API-Key", "ds_live_short")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
		if body := decodeError(t, rec); body.Error.Code != "invalid_api_key" {
			t.Errorf("error code = %q", body.Error.Code)
		}
		if store.calls != before {
			t.Error("store was queried for malformed API key")
		}
	})

	t.Run("missing credentials", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/sanitize", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
		if body := decodeError(t, rec); body.Error.Code != "unauthorized" {
			t.Errorf("error code = %q", body.Error.Code)
		}
	})
}

func TestRecoverer(t *testing.T) {
	h := chimw.RequestID(Recoverer(discardLogger())(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom-secret-stack")
	})))
	req := httptest.NewRequest(http.MethodGet, "/v1/panic", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "boom-secret-stack") {
		t.Error("panic value leaked to client")
	}
	body := decodeError(t, rec)
	if body.Error.Code != "internal_error" || body.Error.RequestID == "" {
		t.Errorf("body = %+v", body)
	}
}

func TestSecurityHeaders(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	h := SecurityHeaders(next)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/jobs", nil))
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
		rec.Header().Get("X-Frame-Options") != "DENY" ||
		rec.Header().Get("Referrer-Policy") != "no-referrer" ||
		rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("unexpected security headers: %v", rec.Header())
	}

	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec2.Header().Get("Cache-Control") != "" {
		t.Errorf("Cache-Control set on /healthz: %q", rec2.Header().Get("Cache-Control"))
	}
}

func TestOptionalAuth(t *testing.T) {
	tokens := security.NewTokenManager([]byte(strings.Repeat("k", 32)), 15*time.Minute)
	jwt, err := tokens.IssueAccess("user-1", "alice@example.com", "Alice", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	full, prefix, _, err := security.GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	store := &fakeAPIKeyStore{principal: model.APIKeyPrincipal{
		APIKeyID:     "key-1",
		KeyPrefix:    prefix,
		RateLimitRPM: 10,
		User:         model.User{ID: "key-user"},
	}}
	limiter, _ := newRateLimiter(t)
	var gotUser string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser = ""
		if user, ok := UserFromContext(r.Context()); ok {
			gotUser = user.ID
		}
		w.WriteHeader(http.StatusOK)
	})
	handler := OptionalAuth(tokens, store, limiter, discardLogger())(next)

	run := func(req *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	if rec := run(httptest.NewRequest(http.MethodGet, "/v1/jobs/x", nil)); rec.Code != http.StatusOK || gotUser != "" {
		t.Errorf("no credentials: status=%d user=%q", rec.Code, gotUser)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/jobs/x", nil)
	req.AddCookie(&http.Cookie{Name: security.AccessCookieName, Value: jwt})
	if rec := run(req); rec.Code != http.StatusOK || gotUser != "user-1" {
		t.Errorf("jwt cookie: status=%d user=%q", rec.Code, gotUser)
	}
	req = httptest.NewRequest(http.MethodGet, "/v1/jobs/x", nil)
	req.Header.Set("X-API-Key", full)
	if rec := run(req); rec.Code != http.StatusOK || gotUser != "key-user" {
		t.Errorf("api key: status=%d user=%q", rec.Code, gotUser)
	}
	req = httptest.NewRequest(http.MethodGet, "/v1/jobs/x", nil)
	req.Header.Set("X-Job-Token", "demo")
	req.Header.Set("Authorization", "Bearer not-a-jwt")
	if rec := run(req); rec.Code != http.StatusOK || gotUser != "" {
		t.Errorf("invalid jwt with demo token: status=%d user=%q", rec.Code, gotUser)
	}
	req = httptest.NewRequest(http.MethodGet, "/v1/jobs/x", nil)
	req.Header.Set("X-API-Key", "ds_live_short")
	if rec := run(req); rec.Code != http.StatusUnauthorized || decodeError(t, rec).Error.Code != "invalid_api_key" {
		t.Errorf("malformed api key: status=%d body=%s", rec.Code, rec.Body.String())
	}
}
