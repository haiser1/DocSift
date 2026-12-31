package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/docsift/gateway/internal/http/httpx"
	"github.com/docsift/gateway/internal/http/middleware"
	"github.com/docsift/gateway/internal/model"
	"github.com/docsift/gateway/internal/repo"
	"github.com/docsift/gateway/internal/security"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

const (
	defaultAPIKeyExpiryDays = 90
	maxAPIKeyExpiryDays     = 365
	defaultAPIKeyRateLimit  = 30
	maxAPIKeyRateLimit      = 600
)

type APIKeyStore interface {
	CreateAPIKey(ctx context.Context, in model.APIKeyCreate) (model.APIKey, error)
	ListAPIKeys(ctx context.Context, userID string) ([]model.APIKey, error)
	RevokeAPIKey(ctx context.Context, userID, keyID string) error
}

type APIKeys struct {
	Store  APIKeyStore
	Now    func() time.Time
	Logger *slog.Logger
}

func NewAPIKeys(store APIKeyStore, logger *slog.Logger) *APIKeys {
	if logger == nil {
		logger = slog.Default()
	}
	return &APIKeys{Store: store, Now: time.Now, Logger: logger}
}

type createAPIKeyRequest struct {
	Name          string `json:"name"`
	ExpiresInDays *int   `json:"expires_in_days"`
	RateLimitRPM  *int   `json:"rate_limit_rpm"`
}

type createAPIKeyResponse struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Key          string     `json:"key"`
	KeyPrefix    string     `json:"key_prefix"`
	Scopes       []string   `json:"scopes"`
	RateLimitRPM int        `json:"rate_limit_rpm"`
	ExpiresAt    *time.Time `json:"expires_at"`
	CreatedAt    time.Time  `json:"created_at"`
}

func (a *APIKeys) Create(w http.ResponseWriter, r *http.Request) {
	user, ok := middleware.UserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	var req createAPIKeyRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_json", "request body must be a valid JSON object")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || utf8.RuneCountInString(name) > 100 {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_name", "name must be between 1 and 100 characters")
		return
	}
	days := defaultAPIKeyExpiryDays
	if req.ExpiresInDays != nil {
		days = *req.ExpiresInDays
	}
	if days < 1 || days > maxAPIKeyExpiryDays {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_expires_in_days", "expires_in_days must be between 1 and 365")
		return
	}
	rpm := defaultAPIKeyRateLimit
	if req.RateLimitRPM != nil {
		rpm = *req.RateLimitRPM
	}
	if rpm < 1 || rpm > maxAPIKeyRateLimit {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_rate_limit_rpm", "rate_limit_rpm must be between 1 and 600")
		return
	}

	fullKey, prefix, hash, err := security.GenerateAPIKey()
	if err != nil {
		a.Logger.Error("apikeys.generate_failed", "error", err)
		httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	now := a.now()
	created, err := a.Store.CreateAPIKey(r.Context(), model.APIKeyCreate{
		UserID:       user.ID,
		Name:         name,
		KeyPrefix:    prefix,
		KeyHash:      hash,
		RateLimitRPM: rpm,
		ExpiresAt:    now.Add(time.Duration(days) * 24 * time.Hour),
	})
	if err != nil {
		a.Logger.Error("apikeys.create_failed", "error", err)
		httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, createAPIKeyResponse{
		ID:           created.ID,
		Name:         created.Name,
		Key:          fullKey,
		KeyPrefix:    created.KeyPrefix,
		Scopes:       created.Scopes,
		RateLimitRPM: created.RateLimitRPM,
		ExpiresAt:    created.ExpiresAt,
		CreatedAt:    created.CreatedAt,
	})
}

func (a *APIKeys) List(w http.ResponseWriter, r *http.Request) {
	user, ok := middleware.UserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	keys, err := a.Store.ListAPIKeys(r.Context(), user.ID)
	if err != nil {
		a.Logger.Error("apikeys.list_failed", "error", err)
		httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if keys == nil {
		keys = []model.APIKey{}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"api_keys": keys})
}

func (a *APIKeys) Revoke(w http.ResponseWriter, r *http.Request) {
	user, ok := middleware.UserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	keyID := chi.URLParam(r, "id")
	if _, err := uuid.Parse(keyID); err != nil {
		httpx.WriteError(w, r, http.StatusNotFound, "not_found", "API key not found")
		return
	}
	if err := a.Store.RevokeAPIKey(r.Context(), user.ID, keyID); err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			httpx.WriteError(w, r, http.StatusNotFound, "not_found", "API key not found")
			return
		}
		a.Logger.Error("apikeys.revoke_failed", "error", err)
		httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *APIKeys) now() time.Time {
	if a.Now != nil {
		return a.Now().UTC()
	}
	return time.Now().UTC()
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	body := http.MaxBytesReader(w, r.Body, 16<<10)
	defer body.Close()
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}
