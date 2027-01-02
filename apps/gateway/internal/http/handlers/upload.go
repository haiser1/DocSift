package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/docsift/gateway/internal/config"
	"github.com/docsift/gateway/internal/http/httpx"
	"github.com/docsift/gateway/internal/model"
	"github.com/docsift/gateway/internal/queue"
	"github.com/docsift/gateway/internal/security"
	"github.com/docsift/gateway/internal/storage"
)

const (
	maxAuthUploadBytes   = 25 << 20
	maxDemoUploadBytes   = 5 << 20
	maxMultipartOverhead = 1 << 20
	maxFormParts         = 64
	maxFormFieldBytes    = 64 << 10
	maxScanURLs          = 20
	maxAuthPDFPages      = 500
	maxDemoPDFPages      = 3
)

var (
	errUploadTooLarge     = errors.New("upload too large")
	errInvalidForm        = errors.New("invalid multipart form")
	errInvalidContentType = errors.New("invalid content type")
	errInvalidProfile     = errors.New("invalid profile")
	errInvalidTTL         = errors.New("invalid ttl_hours")
	errInvalidScanURLs    = errors.New("invalid scan_urls")
	errInvalidDeleteRaw   = errors.New("invalid delete_raw_immediately")
)

type JobStore interface {
	CreateJob(ctx context.Context, in model.JobCreate) (model.Job, error)
	DeleteJob(ctx context.Context, id string) error
}

type ObjectStore interface {
	Backend() string
	Put(ctx context.Context, key string, r io.Reader, size int64, contentType string) error
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	Delete(ctx context.Context, key string) error
	PresignGet(ctx context.Context, key string, expiry time.Duration) (string, error)
}

type JobEnqueuer interface {
	Enqueue(ctx context.Context, job queue.Job) error
}

type multipartForm struct {
	file     []byte
	filename string
	hasFile  bool
	fields   map[string][]string
}

func (f *multipartForm) last(name string) (string, bool) {
	values := f.fields[name]
	if len(values) == 0 {
		return "", false
	}
	return values[len(values)-1], true
}

func parseMultipartUpload(w http.ResponseWriter, r *http.Request, maxFileBytes int64) (*multipartForm, error) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/form-data" {
		return nil, errInvalidContentType
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFileBytes+maxMultipartOverhead)
	reader, err := r.MultipartReader()
	if err != nil {
		return nil, errInvalidForm
	}
	form := &multipartForm{fields: make(map[string][]string)}
	for parts := 0; ; parts++ {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			return form, nil
		}
		if err != nil {
			if isBodyTooLarge(err) {
				return nil, errUploadTooLarge
			}
			return nil, errInvalidForm
		}
		if parts >= maxFormParts {
			_ = part.Close()
			return nil, errInvalidForm
		}
		name := part.FormName()
		if name == "file" {
			if form.hasFile {
				_ = part.Close()
				return nil, errInvalidForm
			}
			data, readErr := io.ReadAll(io.LimitReader(part, maxFileBytes+1))
			_ = part.Close()
			if readErr != nil {
				if isBodyTooLarge(readErr) {
					return nil, errUploadTooLarge
				}
				return nil, errInvalidForm
			}
			if int64(len(data)) > maxFileBytes {
				return nil, errUploadTooLarge
			}
			form.file = data
			form.filename = part.FileName()
			form.hasFile = true
			continue
		}
		if name == "" {
			_ = part.Close()
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(part, maxFormFieldBytes+1))
		_ = part.Close()
		if readErr != nil {
			if isBodyTooLarge(readErr) {
				return nil, errUploadTooLarge
			}
			return nil, errInvalidForm
		}
		if len(data) > maxFormFieldBytes {
			return nil, errInvalidForm
		}
		form.fields[name] = append(form.fields[name], string(data))
	}
}

func isBodyTooLarge(err error) bool {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		return true
	}
	return strings.Contains(err.Error(), "request body too large")
}

func writeMultipartError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, errUploadTooLarge):
		httpx.WriteError(w, r, http.StatusRequestEntityTooLarge, "payload_too_large", "upload exceeds the size limit")
	case errors.Is(err, errInvalidContentType):
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_content_type", "expected multipart/form-data")
	default:
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_form", "invalid multipart form")
	}
}

func writeInspectError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, security.ErrInvalidPDF), errors.Is(err, security.ErrPDFTooManyPages), errors.Is(err, security.ErrPDFBomb):
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_pdf", "file is not a safe PDF")
	default:
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_file_type", "file must be a PDF, PNG, JPEG, or WebP")
	}
}

func parseProfileField(raw string, present bool) (string, error) {
	if !present {
		return "balanced", nil
	}
	switch strings.TrimSpace(raw) {
	case "strict":
		return "strict", nil
	case "balanced":
		return "balanced", nil
	case "audit":
		return "audit", nil
	default:
		return "", errInvalidProfile
	}
}

func parseTTLField(raw string, present bool, fallback int) (int, error) {
	if fallback <= 0 {
		fallback = config.DefaultTTLHours
	}
	if !present {
		return fallback, nil
	}
	ttl, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, errInvalidTTL
	}
	if ttl < config.MinTTLHours {
		ttl = config.MinTTLHours
	}
	if ttl > config.MaxTTLHours {
		ttl = config.MaxTTLHours
	}
	return ttl, nil
}

func parseScanURLs(values []string) ([]string, error) {
	urls := make([]string, 0)
	for _, raw := range values {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.HasPrefix(raw, "[") {
			var batch []string
			if err := json.Unmarshal([]byte(raw), &batch); err != nil {
				return nil, errInvalidScanURLs
			}
			urls = append(urls, batch...)
			continue
		}
		urls = append(urls, raw)
	}
	if len(urls) > maxScanURLs {
		return nil, errInvalidScanURLs
	}
	cleaned := make([]string, 0, len(urls))
	for _, raw := range urls {
		raw = strings.TrimSpace(raw)
		parsed, err := url.Parse(raw)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return nil, errInvalidScanURLs
		}
		cleaned = append(cleaned, raw)
	}
	return cleaned, nil
}

func parseDeleteRawField(raw string, present bool) (bool, error) {
	if !present {
		return false, nil
	}
	value, err := strconv.ParseBool(strings.TrimSpace(raw))
	if err != nil {
		return false, errInvalidDeleteRaw
	}
	return value, nil
}

func deleteObjectBestEffort(store ObjectStore, key string, logger *slog.Logger) {
	if store == nil || key == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := store.Delete(ctx, key); err != nil && !errors.Is(err, storage.ErrNotFound) {
		if logger != nil {
			logger.Warn("upload.cleanup_failed", "error", err)
		}
	}
}

func deleteJobBestEffort(store JobStore, id string, logger *slog.Logger) {
	if store == nil || id == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := store.DeleteJob(ctx, id); err != nil {
		if logger != nil {
			logger.Warn("upload.job_cleanup_failed", "error", err)
		}
	}
}
