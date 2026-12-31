package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/docsift/gateway/internal/http/httpx"
	"github.com/go-chi/chi/v5/middleware"
)

type fakePinger struct{ err error }

func (f fakePinger) Ping(context.Context) error { return f.err }

type fakeStorageHealth struct {
	err     error
	backend string
}

func (f fakeStorageHealth) Health(context.Context) error { return f.err }
func (f fakeStorageHealth) Backend() string              { return f.backend }

func TestLive(t *testing.T) {
	h := &Health{}
	rec := httptest.NewRecorder()
	h.Live(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["status"] != "ok" {
		t.Errorf("body = %s err=%v", rec.Body.String(), err)
	}
}

func TestReady(t *testing.T) {
	t.Run("all ok", func(t *testing.T) {
		h := &Health{
			DB:      fakePinger{},
			Redis:   fakePinger{},
			Storage: fakeStorageHealth{backend: "local"},
			Timeout: time.Second,
		}
		rec := httptest.NewRecorder()
		h.Ready(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		var body struct {
			Status      string            `json:"status"`
			StorageMode string            `json:"storage_mode"`
			Checks      map[string]string `json:"checks"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body.Status != "ok" || body.StorageMode != "local" {
			t.Errorf("body = %+v", body)
		}
		for _, name := range []string{"database", "redis", "storage"} {
			if body.Checks[name] != "ok" {
				t.Errorf("check %s = %q, want ok", name, body.Checks[name])
			}
		}
	})

	t.Run("dependency down", func(t *testing.T) {
		h := &Health{
			DB:      fakePinger{err: errors.New("down")},
			Redis:   fakePinger{},
			Storage: fakeStorageHealth{backend: "r2", err: errors.New("no bucket")},
			Timeout: time.Second,
		}
		handler := middleware.RequestID(http.HandlerFunc(h.Ready))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", rec.Code)
		}
		var body struct {
			Error       httpx.ErrorDetail `json:"error"`
			StorageMode string            `json:"storage_mode"`
			Checks      map[string]string `json:"checks"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body.Error.Code != "not_ready" || body.Error.RequestID == "" {
			t.Errorf("error = %+v", body.Error)
		}
		if body.Checks["database"] != "unavailable" || body.Checks["redis"] != "ok" || body.Checks["storage"] != "unavailable" {
			t.Errorf("checks = %+v", body.Checks)
		}
		if body.StorageMode != "r2" {
			t.Errorf("storage_mode = %q", body.StorageMode)
		}
	})
}
