package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/docsift/gateway/internal/http/httpx"
	"github.com/docsift/gateway/internal/http/middleware"
	"github.com/docsift/gateway/internal/model"
	"github.com/docsift/gateway/internal/repo"
	"github.com/docsift/gateway/internal/security"
)

const testSecret = "0123456789abcdef0123456789abcdef"

var fixedNow = time.Now().UTC().Truncate(time.Second)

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

func findCookie(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

type fakeAuthStore struct {
	user         model.User
	upsertErr    error
	getErr       error
	rotateErr    error
	revokeErr    error
	lastIdentity model.GoogleIdentity
	upsertCalls  int
	refresh      []struct {
		UserID    string
		Hash      string
		ExpiresAt time.Time
	}
	lastOldHash string
	lastNewHash string
	lastExpiry  time.Time
	revoked     []string
}

func (f *fakeAuthStore) UpsertUser(_ context.Context, identity model.GoogleIdentity) (model.User, error) {
	f.upsertCalls++
	f.lastIdentity = identity
	if f.upsertErr != nil {
		return model.User{}, f.upsertErr
	}
	return f.user, nil
}

func (f *fakeAuthStore) GetUserByID(_ context.Context, _ string) (model.User, error) {
	if f.getErr != nil {
		return model.User{}, f.getErr
	}
	return f.user, nil
}

func (f *fakeAuthStore) CreateRefreshToken(_ context.Context, userID, tokenHash string, expiresAt time.Time) error {
	f.refresh = append(f.refresh, struct {
		UserID    string
		Hash      string
		ExpiresAt time.Time
	}{userID, tokenHash, expiresAt})
	return nil
}

func (f *fakeAuthStore) RotateRefreshToken(_ context.Context, oldHash, newHash string, newExpiry time.Time) (model.User, error) {
	f.lastOldHash = oldHash
	f.lastNewHash = newHash
	f.lastExpiry = newExpiry
	if f.rotateErr != nil {
		return model.User{}, f.rotateErr
	}
	return f.user, nil
}

func (f *fakeAuthStore) RevokeRefreshToken(_ context.Context, tokenHash string) error {
	f.revoked = append(f.revoked, tokenHash)
	return f.revokeErr
}

type fakeProvider struct {
	configured    bool
	authURL       string
	lastState     string
	lastChallenge string
	idToken       string
	identity      model.GoogleIdentity
	exchangeErr   error
	verifyErr     error
	exchangedCode string
	exchangedVerf string
	exchanged     bool
}

func (p *fakeProvider) Configured() bool { return p.configured }

func (p *fakeProvider) AuthCodeURL(state, challenge string) string {
	p.lastState = state
	p.lastChallenge = challenge
	if p.authURL != "" {
		return p.authURL
	}
	return "https://accounts.google.com/o/oauth2/v2/auth?state=" + url.QueryEscape(state)
}

func (p *fakeProvider) Exchange(_ context.Context, code, verifier string) (string, error) {
	p.exchanged = true
	p.exchangedCode = code
	p.exchangedVerf = verifier
	return p.idToken, p.exchangeErr
}

func (p *fakeProvider) VerifyIDToken(_ context.Context, _ string) (model.GoogleIdentity, error) {
	return p.identity, p.verifyErr
}

func newTestAuth(store AuthStore, provider OAuthProvider) (*Auth, *security.TokenManager) {
	secret := []byte(testSecret)
	tokens := security.NewTokenManager(secret, 15*time.Minute)
	return &Auth{
		Store:         store,
		Tokens:        tokens,
		Provider:      provider,
		StateSecret:   secret,
		WebBaseURL:    "https://app.example.com",
		CookieSecure:  true,
		AccessTTL:     15 * time.Minute,
		RefreshTTL:    7 * 24 * time.Hour,
		OAuthStateTTL: 10 * time.Minute,
		Now:           func() time.Time { return fixedNow },
		Logger:        discardLogger(),
	}, tokens
}

func TestLoginNotConfigured(t *testing.T) {
	auth, _ := newTestAuth(&fakeAuthStore{}, &fakeProvider{configured: false})
	rec := httptest.NewRecorder()
	auth.Login(rec, httptest.NewRequest(http.MethodGet, "/v1/auth/google/login", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if body := decodeError(t, rec); body.Error.Code != "oauth_not_configured" {
		t.Errorf("error code = %q", body.Error.Code)
	}
}

func TestLoginRedirectsWithPKCEAndSignedState(t *testing.T) {
	provider := &fakeProvider{configured: true}
	auth, _ := newTestAuth(&fakeAuthStore{}, provider)

	rec := httptest.NewRecorder()
	auth.Login(rec, httptest.NewRequest(http.MethodGet, "/v1/auth/google/login", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if !strings.HasPrefix(rec.Header().Get("Location"), "https://accounts.google.com/") {
		t.Errorf("Location = %q", rec.Header().Get("Location"))
	}
	cookie := findCookie(rec, security.OAuthStateCookieName)
	if cookie == nil || cookie.Value == "" {
		t.Fatal("oauth state cookie missing")
	}
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode {
		t.Errorf("cookie attributes = %+v", cookie)
	}
	if cookie.Path != security.OAuthStateCookiePath || cookie.MaxAge != 600 {
		t.Errorf("cookie path=%q maxage=%d", cookie.Path, cookie.MaxAge)
	}
	state, err := security.VerifyOAuthState(cookie.Value, []byte(testSecret), fixedNow)
	if err != nil {
		t.Fatalf("VerifyOAuthState() error = %v", err)
	}
	if state.State != provider.lastState {
		t.Errorf("state cookie %q != auth URL state %q", state.State, provider.lastState)
	}
	if security.PKCEChallenge(state.Verifier) != provider.lastChallenge {
		t.Error("code challenge in auth URL does not match verifier in state cookie")
	}
	if state.ExpiresAt != fixedNow.Add(10*time.Minute).Unix() {
		t.Errorf("state expiry = %d, want %d", state.ExpiresAt, fixedNow.Add(10*time.Minute).Unix())
	}
}

func callbackRequest(t *testing.T, query string, stateCookie *http.Cookie) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/v1/auth/google/callback?"+query, nil)
	if stateCookie != nil {
		req.AddCookie(stateCookie)
	}
	return req
}

func signedStateCookie(t *testing.T) *http.Cookie {
	t.Helper()
	signed, err := security.SignOAuthState(security.OAuthState{
		State:     "state-123",
		Verifier:  "verifier-456",
		ExpiresAt: fixedNow.Add(5 * time.Minute).Unix(),
	}, []byte(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: security.OAuthStateCookieName, Value: signed}
}

func TestCallbackSuccess(t *testing.T) {
	store := &fakeAuthStore{user: model.User{
		ID: "user-1", Email: "alice@example.com", Name: "Alice", CreatedAt: fixedNow, LastLoginAt: fixedNow,
	}}
	provider := &fakeProvider{
		configured: true,
		idToken:    "raw-id-token",
		identity: model.GoogleIdentity{
			Sub: "google-sub-1", Email: "alice@example.com", EmailVerified: true,
			Name: "Alice", Picture: "https://example.com/a.png",
		},
	}
	auth, tokens := newTestAuth(store, provider)

	rec := httptest.NewRecorder()
	auth.Callback(rec, callbackRequest(t, "state=state-123&code=code-789", signedStateCookie(t)))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != "https://app.example.com/settings/api-keys?auth=success" {
		t.Errorf("Location = %q", got)
	}
	if provider.exchangedCode != "code-789" || provider.exchangedVerf != "verifier-456" {
		t.Errorf("exchange used code=%q verifier=%q", provider.exchangedCode, provider.exchangedVerf)
	}
	if store.upsertCalls != 1 || store.lastIdentity.Email != "alice@example.com" {
		t.Errorf("upsert calls=%d identity=%+v", store.upsertCalls, store.lastIdentity)
	}

	access := findCookie(rec, security.AccessCookieName)
	if access == nil || access.Value == "" {
		t.Fatal("access cookie missing")
	}
	if !access.HttpOnly || !access.Secure || access.SameSite != http.SameSiteLaxMode || access.Path != "/" || access.MaxAge != 900 {
		t.Errorf("access cookie attributes = %+v", access)
	}
	claims, err := tokens.ParseAccess(access.Value)
	if err != nil {
		t.Fatalf("ParseAccess() error = %v", err)
	}
	if claims.Subject != "user-1" || claims.Email != "alice@example.com" || claims.Name != "Alice" {
		t.Errorf("claims = %+v", claims)
	}

	refresh := findCookie(rec, security.RefreshCookieName)
	if refresh == nil || refresh.Value == "" {
		t.Fatal("refresh cookie missing")
	}
	if !refresh.HttpOnly || !refresh.Secure || refresh.SameSite != http.SameSiteLaxMode ||
		refresh.Path != security.RefreshCookiePath || refresh.MaxAge != 7*24*3600 {
		t.Errorf("refresh cookie attributes = %+v", refresh)
	}
	if len(store.refresh) != 1 {
		t.Fatalf("stored refresh tokens = %d, want 1", len(store.refresh))
	}
	stored := store.refresh[0]
	if stored.UserID != "user-1" || stored.Hash != security.HashToken(refresh.Value) {
		t.Errorf("stored refresh = %+v", stored)
	}
	if stored.Hash == refresh.Value {
		t.Error("refresh token stored in plaintext")
	}
	if !stored.ExpiresAt.Equal(fixedNow.Add(7 * 24 * time.Hour)) {
		t.Errorf("refresh expiry = %v", stored.ExpiresAt)
	}

	cleared := findCookie(rec, security.OAuthStateCookieName)
	if cleared == nil || cleared.MaxAge >= 0 {
		t.Errorf("oauth state cookie not cleared: %+v", cleared)
	}
}

func TestCallbackFailures(t *testing.T) {
	baseStore := func() *fakeAuthStore {
		return &fakeAuthStore{user: model.User{ID: "user-1", Email: "alice@example.com", Name: "Alice"}}
	}
	verifiedIdentity := model.GoogleIdentity{Sub: "sub", Email: "alice@example.com", EmailVerified: true, Name: "Alice"}

	tests := []struct {
		name       string
		query      string
		cookie     func(*testing.T) *http.Cookie
		provider   *fakeProvider
		store      *fakeAuthStore
		wantReason string
	}{
		{
			name: "missing state cookie", query: "state=state-123&code=abc", cookie: func(*testing.T) *http.Cookie { return nil },
			provider: &fakeProvider{configured: true, identity: verifiedIdentity}, store: baseStore(), wantReason: "oauth_state_invalid",
		},
		{
			name: "state mismatch", query: "state=other&code=abc", cookie: signedStateCookie,
			provider: &fakeProvider{configured: true, identity: verifiedIdentity}, store: baseStore(), wantReason: "oauth_state_invalid",
		},
		{
			name: "tampered cookie", query: "state=state-123&code=abc",
			cookie: func(*testing.T) *http.Cookie {
				c := signedStateCookie(t)
				c.Value = "x" + c.Value
				return c
			},
			provider: &fakeProvider{configured: true, identity: verifiedIdentity}, store: baseStore(), wantReason: "oauth_state_invalid",
		},
		{
			name: "google denied", query: "state=state-123&error=access_denied", cookie: signedStateCookie,
			provider: &fakeProvider{configured: true, identity: verifiedIdentity}, store: baseStore(), wantReason: "oauth_denied",
		},
		{
			name: "missing code", query: "state=state-123", cookie: signedStateCookie,
			provider: &fakeProvider{configured: true, identity: verifiedIdentity}, store: baseStore(), wantReason: "oauth_failed",
		},
		{
			name: "exchange error", query: "state=state-123&code=abc", cookie: signedStateCookie,
			provider: &fakeProvider{configured: true, exchangeErr: errors.New("network"), identity: verifiedIdentity}, store: baseStore(), wantReason: "oauth_failed",
		},
		{
			name: "verify error", query: "state=state-123&code=abc", cookie: signedStateCookie,
			provider: &fakeProvider{configured: true, verifyErr: errors.New("bad token"), identity: verifiedIdentity}, store: baseStore(), wantReason: "oauth_failed",
		},
		{
			name: "email unverified", query: "state=state-123&code=abc", cookie: signedStateCookie,
			provider: &fakeProvider{configured: true, identity: model.GoogleIdentity{Sub: "sub", Email: "alice@example.com", EmailVerified: false}},
			store:    baseStore(), wantReason: "oauth_email_unverified",
		},
		{
			name: "upsert error", query: "state=state-123&code=abc", cookie: signedStateCookie,
			provider: &fakeProvider{configured: true, identity: verifiedIdentity}, store: &fakeAuthStore{upsertErr: errors.New("db down")}, wantReason: "oauth_failed",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			auth, _ := newTestAuth(tc.store, tc.provider)
			rec := httptest.NewRecorder()
			auth.Callback(rec, callbackRequest(t, tc.query, tc.cookie(t)))
			if rec.Code != http.StatusFound {
				t.Fatalf("status = %d, want 302", rec.Code)
			}
			want := "https://app.example.com/settings/api-keys?auth=error&reason=" + tc.wantReason
			if got := rec.Header().Get("Location"); got != want {
				t.Errorf("Location = %q, want %q", got, want)
			}
			if len(tc.store.refresh) != 0 || findCookie(rec, security.AccessCookieName) != nil {
				t.Error("session issued despite callback failure")
			}
		})
	}
}

func TestCallbackUsesEmailLocalPartWhenNameMissing(t *testing.T) {
	store := &fakeAuthStore{user: model.User{ID: "user-1"}}
	provider := &fakeProvider{
		configured: true,
		identity:   model.GoogleIdentity{Sub: "sub", Email: "bob@example.com", EmailVerified: true},
	}
	auth, _ := newTestAuth(store, provider)
	rec := httptest.NewRecorder()
	auth.Callback(rec, callbackRequest(t, "state=state-123&code=abc", signedStateCookie(t)))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d", rec.Code)
	}
	if store.lastIdentity.Name != "bob" {
		t.Errorf("fallback name = %q, want bob", store.lastIdentity.Name)
	}
}

func TestRefreshRotation(t *testing.T) {
	store := &fakeAuthStore{user: model.User{ID: "user-1", Email: "alice@example.com", Name: "Alice"}}
	auth, tokens := newTestAuth(store, &fakeProvider{})

	req := httptest.NewRequest(http.MethodPost, "/v1/auth/refresh", nil)
	req.AddCookie(&http.Cookie{Name: security.RefreshCookieName, Value: "old-refresh-token"})
	rec := httptest.NewRecorder()
	auth.Refresh(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var user model.User
	if err := json.Unmarshal(rec.Body.Bytes(), &user); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if user.ID != "user-1" || user.Email != "alice@example.com" {
		t.Errorf("body user = %+v", user)
	}
	if store.lastOldHash != security.HashToken("old-refresh-token") {
		t.Errorf("old hash = %q", store.lastOldHash)
	}
	newRefresh := findCookie(rec, security.RefreshCookieName)
	if newRefresh == nil || newRefresh.Value == "" || newRefresh.Value == "old-refresh-token" {
		t.Fatalf("new refresh cookie = %+v", newRefresh)
	}
	if store.lastNewHash != security.HashToken(newRefresh.Value) {
		t.Error("stored new hash does not match new refresh cookie")
	}
	if !store.lastExpiry.Equal(fixedNow.Add(7 * 24 * time.Hour)) {
		t.Errorf("new expiry = %v", store.lastExpiry)
	}
	if newRefresh.Path != security.RefreshCookiePath || newRefresh.MaxAge != 7*24*3600 || !newRefresh.HttpOnly {
		t.Errorf("refresh cookie attrs = %+v", newRefresh)
	}
	access := findCookie(rec, security.AccessCookieName)
	if access == nil || access.Value == "" {
		t.Fatal("access cookie missing after refresh")
	}
	claims, err := tokens.ParseAccess(access.Value)
	if err != nil || claims.Subject != "user-1" {
		t.Errorf("ParseAccess() = %+v err=%v", claims, err)
	}
}

func TestRefreshRejectsInvalidToken(t *testing.T) {
	store := &fakeAuthStore{rotateErr: repo.ErrNotFound}
	auth, _ := newTestAuth(store, &fakeProvider{})
	req := httptest.NewRequest(http.MethodPost, "/v1/auth/refresh", nil)
	req.AddCookie(&http.Cookie{Name: security.RefreshCookieName, Value: "revoked-token"})
	rec := httptest.NewRecorder()
	auth.Refresh(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if decodeError(t, rec).Error.Code != "invalid_refresh_token" {
		t.Errorf("body = %s", rec.Body.String())
	}
	access := findCookie(rec, security.AccessCookieName)
	refresh := findCookie(rec, security.RefreshCookieName)
	if access == nil || access.MaxAge >= 0 || refresh == nil || refresh.MaxAge >= 0 {
		t.Error("auth cookies were not cleared on invalid refresh token")
	}
}

func TestRefreshMissingCookieAndStoreError(t *testing.T) {
	auth, _ := newTestAuth(&fakeAuthStore{}, &fakeProvider{})
	rec := httptest.NewRecorder()
	auth.Refresh(rec, httptest.NewRequest(http.MethodPost, "/v1/auth/refresh", nil))
	if rec.Code != http.StatusUnauthorized || decodeError(t, rec).Error.Code != "invalid_refresh_token" {
		t.Errorf("missing cookie: status=%d body=%s", rec.Code, rec.Body.String())
	}

	auth, _ = newTestAuth(&fakeAuthStore{rotateErr: errors.New("db down")}, &fakeProvider{})
	req := httptest.NewRequest(http.MethodPost, "/v1/auth/refresh", nil)
	req.AddCookie(&http.Cookie{Name: security.RefreshCookieName, Value: "token"})
	rec = httptest.NewRecorder()
	auth.Refresh(rec, req)
	if rec.Code != http.StatusInternalServerError || decodeError(t, rec).Error.Code != "internal_error" {
		t.Errorf("store error: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestLogoutRevokesRefreshAndClearsCookies(t *testing.T) {
	store := &fakeAuthStore{}
	auth, _ := newTestAuth(store, &fakeProvider{})
	req := httptest.NewRequest(http.MethodPost, "/v1/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: security.RefreshCookieName, Value: "refresh-token"})
	rec := httptest.NewRecorder()
	auth.Logout(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	if len(store.revoked) != 1 || store.revoked[0] != security.HashToken("refresh-token") {
		t.Errorf("revoked = %v", store.revoked)
	}
	for _, name := range []string{security.AccessCookieName, security.RefreshCookieName} {
		if c := findCookie(rec, name); c == nil || c.MaxAge >= 0 {
			t.Errorf("cookie %s not cleared: %+v", name, c)
		}
	}
}

func TestLogoutReturns500WhenRevokeFails(t *testing.T) {
	store := &fakeAuthStore{revokeErr: errors.New("db down")}
	auth, _ := newTestAuth(store, &fakeProvider{})
	req := httptest.NewRequest(http.MethodPost, "/v1/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: security.RefreshCookieName, Value: "refresh-token"})
	rec := httptest.NewRecorder()
	auth.Logout(rec, req)
	if rec.Code != http.StatusInternalServerError || decodeError(t, rec).Error.Code != "internal_error" {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	for _, name := range []string{security.AccessCookieName, security.RefreshCookieName} {
		if c := findCookie(rec, name); c != nil {
			t.Errorf("cookie %s cleared despite revoke failure: %+v", name, c)
		}
	}
}

func TestMe(t *testing.T) {
	store := &fakeAuthStore{user: model.User{ID: "user-1", Email: "alice@example.com", Name: "Alice"}}
	auth, _ := newTestAuth(store, &fakeProvider{})
	ctx := middleware.WithUser(context.Background(), model.User{ID: "user-1"})
	req := httptest.NewRequest(http.MethodGet, "/v1/auth/me", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	auth.Me(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var user model.User
	if err := json.Unmarshal(rec.Body.Bytes(), &user); err != nil {
		t.Fatal(err)
	}
	if user.ID != "user-1" || user.Email != "alice@example.com" {
		t.Errorf("user = %+v", user)
	}

	rec = httptest.NewRecorder()
	auth.Me(rec, httptest.NewRequest(http.MethodGet, "/v1/auth/me", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("missing context status = %d, want 401", rec.Code)
	}

	store.getErr = repo.ErrNotFound
	rec = httptest.NewRecorder()
	auth.Me(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("deleted user status = %d, want 401", rec.Code)
	}
}
