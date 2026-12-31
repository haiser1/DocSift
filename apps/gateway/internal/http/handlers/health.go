package handlers

import (
	"context"
	"net/http"
	"time"

	"github.com/docsift/gateway/internal/http/httpx"
	"github.com/go-chi/chi/v5/middleware"
)

type Pinger interface {
	Ping(ctx context.Context) error
}

type StorageHealth interface {
	Health(ctx context.Context) error
	Backend() string
}

type Health struct {
	DB      Pinger
	Redis   Pinger
	Storage StorageHealth
	Timeout time.Duration
}

func (h *Health) Live(w http.ResponseWriter, _ *http.Request) {
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Health) Ready(w http.ResponseWriter, r *http.Request) {
	timeout := h.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	checks := map[string]string{
		"database": "ok",
		"redis":    "ok",
		"storage":  "ok",
	}
	ready := true
	if err := h.DB.Ping(ctx); err != nil {
		checks["database"] = "unavailable"
		ready = false
	}
	if err := h.Redis.Ping(ctx); err != nil {
		checks["redis"] = "unavailable"
		ready = false
	}
	if err := h.Storage.Health(ctx); err != nil {
		checks["storage"] = "unavailable"
		ready = false
	}
	mode := h.Storage.Backend()

	if !ready {
		httpx.WriteJSON(w, http.StatusServiceUnavailable, struct {
			Error       httpx.ErrorDetail `json:"error"`
			Checks      map[string]string `json:"checks"`
			StorageMode string            `json:"storage_mode"`
		}{
			Error: httpx.ErrorDetail{
				Code:      "not_ready",
				Message:   "one or more dependencies are unavailable",
				RequestID: middleware.GetReqID(r.Context()),
			},
			Checks:      checks,
			StorageMode: mode,
		})
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"status":       "ok",
		"checks":       checks,
		"storage_mode": mode,
	})
}
