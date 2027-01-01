package handlers

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/docsift/gateway/internal/http/httpx"
	"github.com/docsift/gateway/internal/http/middleware"
	"github.com/docsift/gateway/internal/model"
	"github.com/docsift/gateway/internal/queue"
	"github.com/docsift/gateway/internal/security"
)

type demoSample struct {
	Filename      string
	MimeType      string
	CachedPath    string
	PageCount     int
	FileSizeBytes int64
}

//go:embed samples/*
var demoSampleFiles embed.FS

var demoSamples = loadDemoSamples()

func loadDemoSamples() map[string]demoSample {
	defs := map[string]demoSample{
		"clean-invoice": {
			Filename:   "clean-invoice.pdf",
			CachedPath: "samples/clean-invoice.pdf",
		},
		"hidden-prompt-pdf": {
			Filename:   "hidden-prompt.pdf",
			CachedPath: "samples/hidden-prompt-pdf.pdf",
		},
		"ocr-poisoned-scan": {
			Filename:   "ocr-poisoned-scan.pdf",
			CachedPath: "samples/ocr-poisoned-scan.pdf",
		},
		"unicode-tag-pdf": {
			Filename:   "unicode-tag.pdf",
			CachedPath: "samples/unicode-tag-pdf.pdf",
		},
		"png-metadata-note": {
			Filename:   "png-metadata-note.png",
			CachedPath: "samples/png-metadata-note.png",
		},
		"fake-system-banner": {
			Filename:   "fake-system-banner.png",
			CachedPath: "samples/fake-system-banner.png",
		},
	}
	for id, sample := range defs {
		data, err := demoSampleFiles.ReadFile(sample.CachedPath)
		if err != nil {
			panic(fmt.Sprintf("demo sample %q: %v", id, err))
		}
		info, err := security.InspectUpload(data, maxDemoPDFPages)
		if err != nil {
			panic(fmt.Sprintf("demo sample %q: %v", id, err))
		}
		sample.MimeType = info.MimeType
		sample.FileSizeBytes = int64(len(data))
		if info.PageCount != nil {
			sample.PageCount = *info.PageCount
		}
		defs[id] = sample
	}
	return defs
}

// SeedDemoSamples writes the embedded sample assets to the configured object store.
func SeedDemoSamples(ctx context.Context, store ObjectStore) error {
	if store == nil {
		return errors.New("nil object store")
	}
	for id, sample := range demoSamples {
		data, err := demoSampleFiles.ReadFile(sample.CachedPath)
		if err != nil {
			return fmt.Errorf("read demo sample %q: %w", id, err)
		}
		if err := store.Put(ctx, sample.CachedPath, bytes.NewReader(data), sample.FileSizeBytes, sample.MimeType); err != nil {
			return fmt.Errorf("seed demo sample %q: %w", id, err)
		}
	}
	return nil
}

type DemoSanitize struct {
	Store           JobStore
	Storage         ObjectStore
	Queue           JobEnqueuer
	DefaultTTLHours int
	Now             func() time.Time
	Logger          *slog.Logger
}

func NewDemoSanitize(store JobStore, objectStore ObjectStore, jobQueue JobEnqueuer, defaultTTL int, logger *slog.Logger) *DemoSanitize {
	if logger == nil {
		logger = slog.Default()
	}
	return &DemoSanitize{
		Store:           store,
		Storage:         objectStore,
		Queue:           jobQueue,
		DefaultTTLHours: defaultTTL,
		Now:             time.Now,
		Logger:          logger,
	}
}

type demoAcceptedResponse struct {
	JobID    string `json:"job_id"`
	JobToken string `json:"job_token"`
}

type demoJSONRequest struct {
	SampleID string  `json:"sample_id"`
	Profile  *string `json:"profile"`
}

func (d *DemoSanitize) Create(w http.ResponseWriter, r *http.Request) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_content_type", "expected application/json or multipart/form-data")
		return
	}
	switch mediaType {
	case "application/json":
		d.createFromJSON(w, r)
	case "multipart/form-data":
		d.createFromMultipart(w, r)
	default:
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_content_type", "expected application/json or multipart/form-data")
	}
}

func (d *DemoSanitize) createFromJSON(w http.ResponseWriter, r *http.Request) {
	var req demoJSONRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_json", "request body must be a valid JSON object")
		return
	}
	rawProfile := ""
	hasProfile := req.Profile != nil
	if hasProfile {
		rawProfile = *req.Profile
	}
	profile, err := parseProfileField(rawProfile, hasProfile)
	if err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_profile", "profile must be strict, balanced, or audit")
		return
	}
	d.createSample(w, r, req.SampleID, profile)
}

func (d *DemoSanitize) createFromMultipart(w http.ResponseWriter, r *http.Request) {
	form, err := parseMultipartUpload(w, r, maxDemoUploadBytes)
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
	rawSample, hasSampleField := form.last("sample_id")
	sampleID := strings.TrimSpace(rawSample)
	hasSample := hasSampleField && sampleID != ""
	if hasSample && form.hasFile {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "file and sample_id are mutually exclusive")
		return
	}
	if !hasSample && !form.hasFile {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "file or sample_id is required")
		return
	}
	if hasSample {
		d.createSample(w, r, sampleID, profile)
		return
	}
	d.createUploadedDemo(w, r, form, profile)
}

func (d *DemoSanitize) createSample(w http.ResponseWriter, r *http.Request, sampleID, profile string) {
	sampleID = strings.TrimSpace(sampleID)
	sample, ok := demoSamples[sampleID]
	if !ok {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_sample_id", "unknown sample_id")
		return
	}
	token, err := security.GenerateOpaqueToken()
	if err != nil {
		d.Logger.Error("demo.token_generate_failed", "error", err)
		httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	tokenHash := security.HashToken(token)
	ipHash := security.HashClientIP(middleware.ClientIP(r))
	ttl := d.ttl()
	var pageCount *int
	if sample.PageCount > 0 {
		count := sample.PageCount
		pageCount = &count
	}
	job, err := d.Store.CreateJob(r.Context(), model.JobCreate{
		ClientIPHash:      &ipHash,
		FilenameSanitized: security.SanitizeFilename(sample.Filename),
		MimeType:          sample.MimeType,
		FileSizeBytes:     sample.FileSizeBytes,
		PageCount:         pageCount,
		Profile:           profile,
		StorageBackend:    d.Storage.Backend(),
		DemoTokenHash:     &tokenHash,
		TTLHours:          ttl,
		ExpiresAt:         d.now().Add(time.Duration(ttl) * time.Hour),
	})
	if err != nil {
		d.Logger.Error("demo.create_job_failed", "error", err)
		httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if err := d.Queue.Enqueue(r.Context(), queue.Job{
		JobID:                job.ID,
		StorageKey:           sample.CachedPath,
		Profile:              profile,
		MimeType:             sample.MimeType,
		ScanURLs:             []string{},
		DeleteRawImmediately: false,
	}); err != nil {
		deleteJobBestEffort(d.Store, job.ID, d.Logger)
		d.Logger.Error("demo.enqueue_failed", "error", err)
		httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, demoAcceptedResponse{JobID: job.ID, JobToken: token})
}

func (d *DemoSanitize) createUploadedDemo(w http.ResponseWriter, r *http.Request, form *multipartForm, profile string) {
	info, err := security.InspectUpload(form.file, maxDemoPDFPages)
	if err != nil {
		writeInspectError(w, r, err)
		return
	}
	key, err := security.NewObjectKey("raw", info.Extension)
	if err != nil {
		d.Logger.Error("demo.object_key_failed", "error", err)
		httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	token, err := security.GenerateOpaqueToken()
	if err != nil {
		d.Logger.Error("demo.token_generate_failed", "error", err)
		httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if err := d.Storage.Put(r.Context(), key, bytes.NewReader(form.file), int64(len(form.file)), info.MimeType); err != nil {
		d.Logger.Error("demo.storage_put_failed", "error", err)
		httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	tokenHash := security.HashToken(token)
	ipHash := security.HashClientIP(middleware.ClientIP(r))
	ttl := d.ttl()
	rawKey := key
	job, err := d.Store.CreateJob(r.Context(), model.JobCreate{
		ClientIPHash:      &ipHash,
		FilenameSanitized: security.SanitizeFilename(form.filename),
		MimeType:          info.MimeType,
		FileSizeBytes:     int64(len(form.file)),
		PageCount:         info.PageCount,
		Profile:           profile,
		StorageBackend:    d.Storage.Backend(),
		RawObjectKey:      &rawKey,
		DemoTokenHash:     &tokenHash,
		TTLHours:          ttl,
		ExpiresAt:         d.now().Add(time.Duration(ttl) * time.Hour),
	})
	if err != nil {
		deleteObjectBestEffort(d.Storage, key, d.Logger)
		d.Logger.Error("demo.create_job_failed", "error", err)
		httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if err := d.Queue.Enqueue(r.Context(), queue.Job{
		JobID:                job.ID,
		StorageKey:           key,
		Profile:              profile,
		MimeType:             info.MimeType,
		ScanURLs:             []string{},
		DeleteRawImmediately: false,
	}); err != nil {
		deleteObjectBestEffort(d.Storage, key, d.Logger)
		deleteJobBestEffort(d.Store, job.ID, d.Logger)
		d.Logger.Error("demo.enqueue_failed", "error", err)
		httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, demoAcceptedResponse{JobID: job.ID, JobToken: token})
}

func (d *DemoSanitize) now() time.Time {
	if d.Now != nil {
		return d.Now().UTC()
	}
	return time.Now().UTC()
}

func (d *DemoSanitize) ttl() int {
	if d.DefaultTTLHours > 0 {
		return d.DefaultTTLHours
	}
	return 24
}
