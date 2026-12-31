package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/docsift/gateway/internal/http/middleware"
	"github.com/docsift/gateway/internal/model"
	"github.com/docsift/gateway/internal/repo"
	"github.com/docsift/gateway/internal/security"
	"github.com/go-chi/chi/v5"
)

type fakeAPIKeyStore struct {
	createErr  error
	lastCreate model.APIKeyCreate
	createCall int
	keys       []model.APIKey
	listErr    error
	listUserID string
	revokeErr  error
	revokeArgs [2]string
	revokeCall int
}

func (f *fakeAPIKeyStore) CreateAPIKey(_ context.Context, in model.APIKeyCreate) (model.APIKey, error) {
	f.createCall++
	f.lastCreate = in
	if f.createErr != nil {
		return model.APIKey{}, f.createErr
	}
	exp := in.ExpiresAt
	return model.APIKey{
		ID:           "key-1",
		UserID:       in.UserID,
		Name:         in.Name,
		KeyPrefix:    in.KeyPrefix,
		Scopes:       []string{"sanitize:write", "jobs:read"},
		RateLimitRPM: in.RateLimitRPM,
		ExpiresAt:    &exp,
		CreatedAt:    fixedNow,
	}, nil
}

func (f *fakeAPIKeyStore) ListAPIKeys(_ context.Context, userID string) ([]model.APIKey, error) {
	f.listUserID = userID
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.keys, nil
}

func (f *fakeAPIKeyStore) RevokeAPIKey(_ context.Context, userID, keyID string) error {
	f.revokeCall++
	f.revokeArgs = [2]string{userID, keyID}
	return f.revokeErr
}

func userRequest(method, target, body string) *http.Request {
	var req *http.Request
	if body == "" {
		req = httptest.NewRequest(method, target, nil)
	} else {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
	}
	req.Header.Set("Content-Type", "application/json")
	return req.WithContext(middleware.WithUser(req.Context(), model.User{ID: "user-1", Email: "alice@example.com"}))
}

func TestCreateAPIKeyDefaults(t *testing.T) {
	store := &fakeAPIKeyStore{}
	handler := NewAPIKeys(store, discardLogger())
	handler.Now = func() time.Time { return fixedNow }

	rec := httptest.NewRecorder()
	handler.Create(rec, userRequest(http.MethodPost, "/v1/api-keys", `{"name":"  CI key  "}`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	var resp createAPIKeyResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !security.LooksLikeAPIKey(resp.Key) {
		t.Errorf("returned key %q has wrong format", resp.Key)
	}
	if resp.KeyPrefix != store.lastCreate.KeyPrefix || len(resp.KeyPrefix) != 8 {
		t.Errorf("prefix mismatch: response=%q stored=%q", resp.KeyPrefix, store.lastCreate.KeyPrefix)
	}
	if !strings.Contains(resp.Key, "_"+resp.KeyPrefix+"_") {
		t.Errorf("key %q does not contain prefix %q", resp.Key, resp.KeyPrefix)
	}
	if store.lastCreate.KeyHash != security.HashToken(resp.Key) {
		t.Error("stored hash is not SHA-256 of returned plaintext key")
	}
	if store.lastCreate.KeyHash == resp.Key {
		t.Error("plaintext key stored as hash")
	}
	if store.lastCreate.UserID != "user-1" || store.lastCreate.Name != "CI key" {
		t.Errorf("stored create = %+v", store.lastCreate)
	}
	if store.lastCreate.RateLimitRPM != 30 {
		t.Errorf("default rate limit = %d, want 30", store.lastCreate.RateLimitRPM)
	}
	if !store.lastCreate.ExpiresAt.Equal(fixedNow.Add(90 * 24 * time.Hour)) {
		t.Errorf("default expiry = %v", store.lastCreate.ExpiresAt)
	}
	if resp.ID != "key-1" || resp.Name != "CI key" || resp.KeyPrefix != store.lastCreate.KeyPrefix {
		t.Errorf("response = %+v", resp)
	}
	if strings.Contains(rec.Body.String(), "key_hash") || strings.Contains(rec.Body.String(), store.lastCreate.KeyHash) {
		t.Error("response leaked key hash")
	}
}

func TestCreateAPIKeyCustomOptions(t *testing.T) {
	store := &fakeAPIKeyStore{}
	handler := NewAPIKeys(store, discardLogger())
	handler.Now = func() time.Time { return fixedNow }

	rec := httptest.NewRecorder()
	handler.Create(rec, userRequest(http.MethodPost, "/v1/api-keys", `{"name":"short","expires_in_days":7,"rate_limit_rpm":5}`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	if store.lastCreate.RateLimitRPM != 5 {
		t.Errorf("rate limit = %d, want 5", store.lastCreate.RateLimitRPM)
	}
	if !store.lastCreate.ExpiresAt.Equal(fixedNow.Add(7 * 24 * time.Hour)) {
		t.Errorf("expiry = %v", store.lastCreate.ExpiresAt)
	}
}

func TestCreateAPIKeyValidation(t *testing.T) {
	tests := []struct {
		name     string
		body     string
		wantCode string
	}{
		{"invalid json", `{`, "invalid_json"},
		{"unknown field", `{"name":"x","admin":true}`, "invalid_json"},
		{"empty name", `{"name":"   "}`, "invalid_name"},
		{"long name", `{"name":"` + strings.Repeat("a", 101) + `"}`, "invalid_name"},
		{"zero expiry", `{"name":"x","expires_in_days":0}`, "invalid_expires_in_days"},
		{"too long expiry", `{"name":"x","expires_in_days":366}`, "invalid_expires_in_days"},
		{"zero rate limit", `{"name":"x","rate_limit_rpm":0}`, "invalid_rate_limit_rpm"},
		{"too high rate limit", `{"name":"x","rate_limit_rpm":601}`, "invalid_rate_limit_rpm"},
		{"two objects", `{"name":"x"}{"name":"y"}`, "invalid_json"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := &fakeAPIKeyStore{}
			handler := NewAPIKeys(store, discardLogger())
			rec := httptest.NewRecorder()
			handler.Create(rec, userRequest(http.MethodPost, "/v1/api-keys", tc.body))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
			}
			if body := decodeError(t, rec); body.Error.Code != tc.wantCode {
				t.Errorf("error code = %q, want %q", body.Error.Code, tc.wantCode)
			}
			if store.createCall != 0 {
				t.Error("store called for invalid request")
			}
		})
	}
}

func TestCreateAPIKeyRequiresAuth(t *testing.T) {
	handler := NewAPIKeys(&fakeAPIKeyStore{}, discardLogger())
	rec := httptest.NewRecorder()
	handler.Create(rec, httptest.NewRequest(http.MethodPost, "/v1/api-keys", strings.NewReader(`{"name":"x"}`)))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}

	store := &fakeAPIKeyStore{createErr: errors.New("db down")}
	handler = NewAPIKeys(store, discardLogger())
	rec = httptest.NewRecorder()
	handler.Create(rec, userRequest(http.MethodPost, "/v1/api-keys", `{"name":"x"}`))
	if rec.Code != http.StatusInternalServerError || decodeError(t, rec).Error.Code != "internal_error" {
		t.Errorf("store error: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestListAPIKeys(t *testing.T) {
	exp := fixedNow.Add(24 * time.Hour)
	store := &fakeAPIKeyStore{keys: []model.APIKey{
		{ID: "key-1", Name: "one", KeyPrefix: "abcdefgh", KeyHash: "secret-hash", Scopes: []string{"sanitize:write"}, RateLimitRPM: 30, ExpiresAt: &exp, CreatedAt: fixedNow},
		{ID: "key-2", Name: "two", KeyPrefix: "12345678", RateLimitRPM: 10, CreatedAt: fixedNow},
	}}
	handler := NewAPIKeys(store, discardLogger())
	rec := httptest.NewRecorder()
	handler.List(rec, userRequest(http.MethodGet, "/v1/api-keys", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if store.listUserID != "user-1" {
		t.Errorf("listed for user %q, want user-1", store.listUserID)
	}
	raw := rec.Body.String()
	if strings.Contains(raw, "secret-hash") || strings.Contains(raw, "key_hash") || strings.Contains(raw, "user_id") {
		t.Errorf("list response leaked sensitive fields: %s", raw)
	}
	var body struct {
		APIKeys []model.APIKey `json:"api_keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.APIKeys) != 2 || body.APIKeys[0].KeyPrefix != "abcdefgh" {
		t.Errorf("api_keys = %+v", body.APIKeys)
	}

	store.keys = nil
	rec = httptest.NewRecorder()
	handler.List(rec, userRequest(http.MethodGet, "/v1/api-keys", ""))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"api_keys":[]`) {
		t.Errorf("nil list response: status=%d body=%s", rec.Code, rec.Body.String())
	}

	store.listErr = errors.New("db down")
	rec = httptest.NewRecorder()
	handler.List(rec, userRequest(http.MethodGet, "/v1/api-keys", ""))
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("store error status = %d, want 500", rec.Code)
	}
}

func TestRevokeAPIKey(t *testing.T) {
	store := &fakeAPIKeyStore{}
	handler := NewAPIKeys(store, discardLogger())

	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(middleware.WithUser(req.Context(), model.User{ID: "user-1"})))
		})
	})
	r.Delete("/v1/api-keys/{id}", handler.Revoke)

	keyID := "7b0e2f3a-1c2d-4e5f-8a9b-0c1d2e3f4a5b"
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/v1/api-keys/"+keyID, nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204; body=%s", rec.Code, rec.Body.String())
	}
	if store.revokeArgs != [2]string{"user-1", keyID} {
		t.Errorf("revoke args = %v, want [user-1 %s]", store.revokeArgs, keyID)
	}

	for _, id := range []string{"not-a-uuid", "00000000-0000-4000-8000-000000000000"} {
		store.revokeCall = 0
		store.revokeErr = nil
		if id == "00000000-0000-4000-8000-000000000000" {
			store.revokeErr = repo.ErrNotFound
		}
		rec = httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/v1/api-keys/"+id, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("id=%s status = %d, want 404", id, rec.Code)
		}
		if id == "not-a-uuid" && store.revokeCall != 0 {
			t.Error("store called with invalid uuid")
		}
	}

	store.revokeErr = errors.New("db down")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/v1/api-keys/"+keyID, nil))
	if rec.Code != http.StatusInternalServerError || decodeError(t, rec).Error.Code != "internal_error" {
		t.Errorf("store error: status=%d body=%s", rec.Code, rec.Body.String())
	}
}
