package handlers

import (
	"bytes"
	"log/slog"
	"net/http"
	"time"

	"github.com/docsift/gateway/internal/http/httpx"
	"github.com/docsift/gateway/internal/http/middleware"
	"github.com/docsift/gateway/internal/model"
	"github.com/docsift/gateway/internal/queue"
	"github.com/docsift/gateway/internal/security"
)

type Sanitize struct {
	Store           JobStore
	Storage         ObjectStore
	Queue           JobEnqueuer
	DefaultTTLHours int
	Now             func() time.Time
	Logger          *slog.Logger
}

func NewSanitize(store JobStore, objectStore ObjectStore, jobQueue JobEnqueuer, defaultTTL int, logger *slog.Logger) *Sanitize {
	if logger == nil {
		logger = slog.Default()
	}
	return &Sanitize{
		Store:           store,
		Storage:         objectStore,
		Queue:           jobQueue,
		DefaultTTLHours: defaultTTL,
		Now:             time.Now,
		Logger:          logger,
	}
}

type sanitizeAcceptedResponse struct {
	JobID string `json:"job_id"`
}

func (s *Sanitize) Upload(w http.ResponseWriter, r *http.Request) {
	user, ok := middleware.UserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	form, err := parseMultipartUpload(w, r, maxAuthUploadBytes)
	if err != nil {
		writeMultipartError(w, r, err)
		return
	}

	rawProfile, hasProfile := form.last("profile")
	profile, err := parseProfileField(rawProfile, hasProfile)
	if err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_profile", "profile must be strict, balanced, or audit")
		return
	}
	rawTTL, hasTTL := form.last("ttl_hours")
	ttl, err := parseTTLField(rawTTL, hasTTL, s.DefaultTTLHours)
	if err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_ttl_hours", "ttl_hours must be an integer")
		return
	}
	scanURLs, err := parseScanURLs(form.fields["scan_urls"])
	if err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_scan_urls", "scan_urls must be valid http(s) URLs")
		return
	}
	rawDelete, hasDelete := form.last("delete_raw_immediately")
	deleteRaw, err := parseDeleteRawField(rawDelete, hasDelete)
	if err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_delete_raw_immediately", "delete_raw_immediately must be a boolean")
		return
	}
	if !form.hasFile {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_file", "file is required")
		return
	}

	info, err := security.InspectUpload(form.file, maxAuthPDFPages)
	if err != nil {
		writeInspectError(w, r, err)
		return
	}
	key, err := security.NewObjectKey("raw", info.Extension)
	if err != nil {
		s.Logger.Error("sanitize.object_key_failed", "error", err)
		httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if err := s.Storage.Put(r.Context(), key, bytes.NewReader(form.file), int64(len(form.file)), info.MimeType); err != nil {
		s.Logger.Error("sanitize.storage_put_failed", "error", err)
		httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	userID := user.ID
	var apiKeyID *string
	if principal, ok := middleware.APIKeyFromContext(r.Context()); ok {
		id := principal.APIKeyID
		apiKeyID = &id
	}
	rawKey := key
	now := s.now()
	job, err := s.Store.CreateJob(r.Context(), model.JobCreate{
		UserID:            &userID,
		APIKeyID:          apiKeyID,
		FilenameSanitized: security.SanitizeFilename(form.filename),
		MimeType:          info.MimeType,
		FileSizeBytes:     int64(len(form.file)),
		PageCount:         info.PageCount,
		Profile:           profile,
		StorageBackend:    s.Storage.Backend(),
		RawObjectKey:      &rawKey,
		TTLHours:          ttl,
		ExpiresAt:         now.Add(time.Duration(ttl) * time.Hour),
	})
	if err != nil {
		deleteObjectBestEffort(s.Storage, key, s.Logger)
		s.Logger.Error("sanitize.create_job_failed", "error", err)
		httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if err := s.Queue.Enqueue(r.Context(), queue.Job{
		JobID:                job.ID,
		StorageKey:           key,
		Profile:              profile,
		MimeType:             info.MimeType,
		ScanURLs:             scanURLs,
		DeleteRawImmediately: deleteRaw,
	}); err != nil {
		deleteObjectBestEffort(s.Storage, key, s.Logger)
		deleteJobBestEffort(s.Store, job.ID, s.Logger)
		s.Logger.Error("sanitize.enqueue_failed", "error", err)
		httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, sanitizeAcceptedResponse{JobID: job.ID})
}

func (s *Sanitize) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}
