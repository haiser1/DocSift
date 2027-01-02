package http

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/docsift/gateway/internal/config"
	"github.com/docsift/gateway/internal/http/handlers"
	"github.com/docsift/gateway/internal/http/httpx"
	"github.com/docsift/gateway/internal/http/middleware"
	"github.com/docsift/gateway/internal/model"
	"github.com/docsift/gateway/internal/ratelimit"
	"github.com/docsift/gateway/internal/repo"
	"github.com/docsift/gateway/internal/security"
	"github.com/redis/go-redis/v9"
)

type stubStore struct {
	scopes []string
}

func (stubStore) UpsertUser(context.Context, model.GoogleIdentity) (model.User, error) {
	return model.User{ID: "user-1"}, nil
}
func (stubStore) GetUserByID(context.Context, string) (model.User, error) {
	return model.User{ID: "user-1", Email: "alice@example.com", Name: "Alice"}, nil
}
func (stubStore) CreateRefreshToken(context.Context, string, string, time.Time) error { return nil }
func (stubStore) RotateRefreshToken(context.Context, string, string, time.Time) (model.User, error) {
	return model.User{ID: "user-1"}, nil
}
func (stubStore) RevokeRefreshToken(context.Context, string) error { return nil }
func (stubStore) CreateAPIKey(context.Context, model.APIKeyCreate) (model.APIKey, error) {
	return model.APIKey{ID: "key-1"}, nil
}
func (stubStore) ListAPIKeys(context.Context, string) ([]model.APIKey, error) { return nil, nil }
func (stubStore) RevokeAPIKey(context.Context, string, string) error          { return nil }
func (stubStore) Ping(context.Context) error                                  { return nil }
func (s stubStore) AuthenticateAPIKey(context.Context, string) (model.APIKeyPrincipal, error) {
	return model.APIKeyPrincipal{
		APIKeyID:     "key-1",
		KeyPrefix:    "abcd1234",
		RateLimitRPM: 60,
		Scopes:       s.scopes,
		User:         model.User{ID: "user-1", Email: "alice@example.com"},
	}, nil
}

type stubProvider struct{ configured bool }

func (p stubProvider) Configured() bool { return p.configured }
func (p stubProvider) AuthCodeURL(state, _ string) string {
	return "https://accounts.google.com/o/oauth2/v2/auth?state=" + state
}
func (p stubProvider) Exchange(context.Context, string, string) (string, error) {
	return "", nil
}
func (p stubProvider) VerifyIDToken(context.Context, string) (model.GoogleIdentity, error) {
	return model.GoogleIdentity{}, nil
}

type stubStorage struct{ backend string }

func (s stubStorage) Health(context.Context) error { return nil }
func (s stubStorage) Backend() string              { return s.backend }

type stubPinger struct{}

func (stubPinger) Ping(context.Context) error { return nil }

func newTestRouter(t *testing.T, provider handlers.OAuthProvider) (http.Handler, *security.TokenManager) {
	t.Helper()
	return newTestRouterWithScopes(t, provider, []string{middleware.ScopeSanitizeWrite})
}

func newTestRouterWithScopes(t *testing.T, provider handlers.OAuthProvider, scopes []string) (http.Handler, *security.TokenManager) {
	t.Helper()
	return newTestRouterWithJobs(t, provider, scopes, nil)
}

func newTestRouterWithJobs(t *testing.T, provider handlers.OAuthProvider, scopes []string, jobs handlers.JobsStore) (http.Handler, *security.TokenManager) {
	t.Helper()
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	secret := []byte(strings.Repeat("r", 32))
	cfg := &config.Config{
		WebBaseURL:       "http://localhost:3000",
		AuthRateLimitRPM: 30,
		DemoRateLimitRPM: 1,
		CookieSecure:     false,
		JWTSecret:        secret,
	}
	tokens := security.NewTokenManager(secret, 15*time.Minute)
	store := stubStore{scopes: scopes}
	authHandler := &handlers.Auth{
		Store:       store,
		Tokens:      tokens,
		Provider:    provider,
		StateSecret: secret,
		WebBaseURL:  cfg.WebBaseURL,
		Now:         time.Now,
	}
	return NewRouter(RouterDeps{
		Config:       cfg,
		Limiter:      ratelimit.New(client),
		Tokens:       tokens,
		APIKeyAuth:   store,
		Auth:         authHandler,
		APIKeys:      handlers.NewAPIKeys(store, nil),
		Sanitize:     &handlers.Sanitize{},
		DemoSanitize: &handlers.DemoSanitize{},
		Jobs:         handlers.NewJobs(jobs, nil, nil, nil),
		Health: &handlers.Health{
			DB:      store,
			Redis:   stubPinger{},
			Storage: stubStorage{backend: "local"},
			Timeout: time.Second,
		},
	}), tokens
}

func decodeRouterError(t *testing.T, rec *httptest.ResponseRecorder) httpx.ErrorBody {
	t.Helper()
	var body httpx.ErrorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode error body %q: %v", rec.Body.String(), err)
	}
	return body
}

func TestRouterHealthAndErrors(t *testing.T) {
	router, _ := newTestRouter(t, stubProvider{configured: false})

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("X-Request-Id") == "" {
		t.Errorf("healthz status=%d request_id=%q", rec.Code, rec.Header().Get("X-Request-Id"))
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Errorf("readyz status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/missing", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("missing route status=%d", rec.Code)
	}
	if body := decodeRouterError(t, rec); body.Error.Code != "not_found" || body.Error.RequestID == "" {
		t.Errorf("404 body = %+v", body)
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/healthz", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("method not allowed status=%d", rec.Code)
	}
	if body := decodeRouterError(t, rec); body.Error.Code != "method_not_allowed" {
		t.Errorf("405 body = %+v", body)
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/auth/google/login", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("unconfigured login status=%d", rec.Code)
	}
	if body := decodeRouterError(t, rec); body.Error.Code != "oauth_not_configured" {
		t.Errorf("login body = %+v", body)
	}
}

func TestRouterSanitizeRoutes(t *testing.T) {
	router, tokens := newTestRouter(t, stubProvider{configured: true})

	postPlain := func(headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/sanitize", strings.NewReader("x"))
		req.Header.Set("Content-Type", "text/plain")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	rec := postPlain(nil)
	if rec.Code != http.StatusUnauthorized || decodeRouterError(t, rec).Error.Code != "unauthorized" {
		t.Errorf("unauthenticated /v1/sanitize status=%d body=%s", rec.Code, rec.Body.String())
	}

	jwt, err := tokens.IssueAccess("user-1", "alice@example.com", "Alice", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec = postPlain(map[string]string{"Authorization": "Bearer " + jwt})
	if rec.Code != http.StatusBadRequest || decodeRouterError(t, rec).Error.Code != "invalid_content_type" {
		t.Errorf("JWT /v1/sanitize status=%d body=%s", rec.Code, rec.Body.String())
	}

	full, _, _, err := security.GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	rec = postPlain(map[string]string{"X-API-Key": full})
	if rec.Code != http.StatusBadRequest || decodeRouterError(t, rec).Error.Code != "invalid_content_type" {
		t.Errorf("API key /v1/sanitize status=%d body=%s", rec.Code, rec.Body.String())
	}

	demoReq := httptest.NewRequest(http.MethodPost, "/v1/demo/sanitize", strings.NewReader("x"))
	demoReq.Header.Set("Content-Type", "text/plain")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, demoReq)
	if rec.Code != http.StatusBadRequest || decodeRouterError(t, rec).Error.Code != "invalid_content_type" {
		t.Errorf("demo route status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestRouterIgnoresForwardedFor(t *testing.T) {
	router, _ := newTestRouter(t, stubProvider{configured: true})
	do := func(xff string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/demo/sanitize", strings.NewReader("x"))
		req.RemoteAddr = "203.0.113.9:1234"
		req.Header.Set("Content-Type", "text/plain")
		req.Header.Set("X-Forwarded-For", xff)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	if rec := do("198.51.100.1"); rec.Code != http.StatusBadRequest {
		t.Fatalf("first status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
	if rec := do("198.51.100.2"); rec.Code != http.StatusTooManyRequests {
		t.Errorf("spoofed X-Forwarded-For status = %d, want 429", rec.Code)
	}
}

func TestRouterAPIKeyScopeRequired(t *testing.T) {
	router, _ := newTestRouterWithScopes(t, stubProvider{configured: true}, nil)
	full, _, _, err := security.GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/sanitize", strings.NewReader("x"))
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("X-API-Key", full)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || decodeRouterError(t, rec).Error.Code != "insufficient_scope" {
		t.Errorf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestRouterJWTAuthAndCORS(t *testing.T) {
	router, tokens := newTestRouter(t, stubProvider{configured: true})

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/api-keys", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated api-keys status=%d", rec.Code)
	}
	if body := decodeRouterError(t, rec); body.Error.Code != "unauthorized" {
		t.Errorf("401 body = %+v", body)
	}

	token, err := tokens.IssueAccess("user-1", "alice@example.com", "Alice", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/api-keys", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"api_keys":[]`) {
		t.Errorf("authenticated api-keys status=%d body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodOptions, "/v1/api-keys", nil)
	req.Header.Set("Origin", "http://localhost:3000")
	req.Header.Set("Access-Control-Request-Method", http.MethodGet)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Header().Get("Access-Control-Allow-Origin") != "http://localhost:3000" ||
		rec.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Errorf("allowed origin CORS headers missing: %v", rec.Header())
	}
	if rec.Code >= 300 {
		t.Errorf("preflight status=%d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodOptions, "/v1/api-keys", nil)
	req.Header.Set("Origin", "http://localhost:3000")
	req.Header.Set("Access-Control-Request-Method", http.MethodPatch)
	req.Header.Set("Access-Control-Request-Headers", "X-Job-Token")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if methods := rec.Header().Get("Access-Control-Allow-Methods"); !strings.Contains(methods, http.MethodPatch) {
		t.Errorf("preflight allowed methods %q missing PATCH", methods)
	}
	if headers := rec.Header().Get("Access-Control-Allow-Headers"); !strings.Contains(headers, "X-Job-Token") {
		t.Errorf("preflight allowed headers %q missing X-Job-Token", headers)
	}

	req = httptest.NewRequest(http.MethodOptions, "/v1/api-keys", nil)
	req.Header.Set("Origin", "http://evil.example.com")
	req.Header.Set("Access-Control-Request-Method", http.MethodGet)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("disallowed origin got CORS header %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}
}

type deadlineJobsStore struct {
	mu          sync.Mutex
	sawDeadline bool
}

func (s *deadlineJobsStore) record(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, s.sawDeadline = ctx.Deadline()
}

func (s *deadlineJobsStore) ListJobs(context.Context, string) ([]model.JobRecord, error) {
	return nil, nil
}

func (s *deadlineJobsStore) GetJob(ctx context.Context, _, _, _, _ string) (model.JobRecord, error) {
	s.record(ctx)
	return model.JobRecord{}, repo.ErrNotFound
}

func (s *deadlineJobsStore) ListJobFindings(context.Context, string) ([]model.Finding, error) {
	return nil, nil
}

func (s *deadlineJobsStore) SoftDeleteJob(context.Context, string, string, string, string) error {
	return repo.ErrNotFound
}

func (s *deadlineJobsStore) hasDeadline() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sawDeadline
}

func TestStreamRouteSkipsTimeout(t *testing.T) {
	store := &deadlineJobsStore{}
	router, tokens := newTestRouterWithJobs(t, stubProvider{configured: false}, nil, store)
	raw, err := tokens.IssueAccess("user-1", "alice@example.com", "Alice", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	const jobID = "11111111-1111-4111-8111-111111111111"

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/jobs/"+jobID+"/stream", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("stream status = %d, want 404; body=%s", rec.Code, rec.Body.String())
	}
	if store.hasDeadline() {
		t.Error("stream route still carries a request deadline; the 30s timeout would cancel it")
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/v1/jobs/"+jobID, nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	router.ServeHTTP(rec, req)
	if !store.hasDeadline() {
		t.Error("non-stream jobs route lost its timeout deadline")
	}
}
