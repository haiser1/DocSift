package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/docsift/gateway/internal/http/middleware"
	"github.com/docsift/gateway/internal/ratelimit"
	"github.com/docsift/gateway/internal/security"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const demoClientIP = "203.0.113.7"

func newDemoHandler() (*DemoSanitize, *fakeJobStore, *fakeObjectStore, *fakeQueue) {
	store := &fakeJobStore{}
	objectStore := &fakeObjectStore{}
	jobQueue := &fakeQueue{}
	handler := NewDemoSanitize(store, objectStore, jobQueue, 24, discardLogger())
	handler.Now = func() time.Time { return fixedNow }
	return handler, store, objectStore, jobQueue
}

func newDemoJSONRequest(body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/v1/demo/sanitize", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = demoClientIP + ":1234"
	return req
}

func serveDemo(t *testing.T, handler *DemoSanitize, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	handler.Create(rec, req)
	return rec
}

func decodeDemoAccepted(t *testing.T, rec *httptest.ResponseRecorder) (string, string) {
	t.Helper()
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("decode response: %v; body=%s", err, rec.Body.String())
	}
	if len(raw) != 2 {
		t.Fatalf("response keys = %v, want exactly job_id and job_token", raw)
	}
	var body demoAcceptedResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return body.JobID, body.JobToken
}

func TestDemoSampleCatalog(t *testing.T) {
	if len(demoSamples) != 6 {
		t.Fatalf("demoSamples = %d, want 6", len(demoSamples))
	}
	for sampleID, sample := range demoSamples {
		t.Run(sampleID, func(t *testing.T) {
			handler, store, objectStore, jobQueue := newDemoHandler()
			req := newDemoJSONRequest(`{"sample_id":"` + sampleID + `"}`)
			rec := serveDemo(t, handler, req)
			if rec.Code != http.StatusAccepted {
				t.Fatalf("status = %d, want 202; body=%s", rec.Code, rec.Body.String())
			}
			jobID, token := decodeDemoAccepted(t, rec)
			if _, err := uuid.Parse(jobID); err != nil {
				t.Errorf("job_id %q is not a UUID: %v", jobID, err)
			}
			if token == "" {
				t.Fatal("job_token is empty")
			}
			if strings.Contains(rec.Body.String(), "token_hash") || strings.Contains(rec.Body.String(), "sample") {
				t.Errorf("response leaked extra fields: %s", rec.Body.String())
			}

			if len(store.jobs) != 1 {
				t.Fatalf("created jobs = %d, want 1", len(store.jobs))
			}
			created := store.jobs[0]
			if created.UserID != nil || created.APIKeyID != nil {
				t.Errorf("demo job has owner: user=%v api_key=%v", created.UserID, created.APIKeyID)
			}
			if created.RawObjectKey != nil {
				t.Errorf("RawObjectKey = %v, want nil for cached sample", *created.RawObjectKey)
			}
			if created.DemoTokenHash == nil || *created.DemoTokenHash != security.HashToken(token) {
				t.Errorf("DemoTokenHash = %v, want hash of returned token", created.DemoTokenHash)
			}
			if created.DemoTokenHash != nil && *created.DemoTokenHash == token {
				t.Error("demo token stored in plaintext")
			}
			if created.ClientIPHash == nil || *created.ClientIPHash != security.HashClientIP(demoClientIP) {
				t.Errorf("ClientIPHash = %v", created.ClientIPHash)
			}
			if created.FilenameSanitized != sample.Filename || created.MimeType != sample.MimeType {
				t.Errorf("filename/mime = %q/%q", created.FilenameSanitized, created.MimeType)
			}
			if created.FileSizeBytes != sample.FileSizeBytes || created.Profile != "balanced" || created.TTLHours != 24 {
				t.Errorf("job = %+v", created)
			}
			if !created.ExpiresAt.Equal(fixedNow.Add(24 * time.Hour)) {
				t.Errorf("ExpiresAt = %v", created.ExpiresAt)
			}
			if created.StorageBackend != "local" {
				t.Errorf("StorageBackend = %q", created.StorageBackend)
			}
			if sample.PageCount > 0 {
				if created.PageCount == nil || *created.PageCount != sample.PageCount {
					t.Errorf("PageCount = %v, want %d", created.PageCount, sample.PageCount)
				}
			} else if created.PageCount != nil {
				t.Errorf("PageCount = %v, want nil", *created.PageCount)
			}

			if len(jobQueue.jobs) != 1 {
				t.Fatalf("queued jobs = %d, want 1", len(jobQueue.jobs))
			}
			queued := jobQueue.jobs[0]
			if queued.JobID != jobID || queued.StorageKey != sample.CachedPath || queued.Profile != "balanced" ||
				queued.MimeType != sample.MimeType || queued.DeleteRawImmediately {
				t.Errorf("queued = %+v", queued)
			}
			if queued.ScanURLs == nil || len(queued.ScanURLs) != 0 {
				t.Errorf("queued scan_urls = %#v, want empty non-nil", queued.ScanURLs)
			}
			if len(objectStore.puts) != 0 || len(objectStore.deletes) != 0 {
				t.Errorf("sample job touched storage: puts=%+v deletes=%v", objectStore.puts, objectStore.deletes)
			}
		})
	}
}

func TestDemoSampleAssetsMetadataMatches(t *testing.T) {
	if len(demoSamples) != 6 {
		t.Fatalf("demoSamples = %d, want 6", len(demoSamples))
	}
	for id, sample := range demoSamples {
		data, err := demoSampleFiles.ReadFile(sample.CachedPath)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		info, err := security.InspectUpload(data, maxDemoPDFPages)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if sample.FileSizeBytes != int64(len(data)) {
			t.Errorf("%s: FileSizeBytes = %d, want %d", id, sample.FileSizeBytes, len(data))
		}
		if sample.MimeType != info.MimeType {
			t.Errorf("%s: MimeType = %q, want %q", id, sample.MimeType, info.MimeType)
		}
		wantPages := 0
		if info.PageCount != nil {
			wantPages = *info.PageCount
		}
		if sample.PageCount != wantPages {
			t.Errorf("%s: PageCount = %d, want %d", id, sample.PageCount, wantPages)
		}
	}
}

func TestSeedDemoSamples(t *testing.T) {
	store := &fakeObjectStore{}
	if err := SeedDemoSamples(context.Background(), store); err != nil {
		t.Fatalf("SeedDemoSamples() error = %v", err)
	}
	if len(store.puts) != len(demoSamples) {
		t.Fatalf("puts = %d, want %d", len(store.puts), len(demoSamples))
	}
	byKey := make(map[string]putCall, len(store.puts))
	for _, put := range store.puts {
		byKey[put.key] = put
	}
	for id, sample := range demoSamples {
		put, ok := byKey[sample.CachedPath]
		if !ok {
			t.Errorf("%s: sample key %q was not seeded", id, sample.CachedPath)
			continue
		}
		data, err := demoSampleFiles.ReadFile(sample.CachedPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(put.data, data) {
			t.Errorf("%s: seeded bytes differ from embedded asset", id)
		}
		if put.contentType != sample.MimeType || int64(len(put.data)) != sample.FileSizeBytes {
			t.Errorf("%s: seeded content type/size = %q/%d", id, put.contentType, len(put.data))
		}
	}
	if err := SeedDemoSamples(context.Background(), nil); err == nil {
		t.Error("SeedDemoSamples(nil store) returned nil error")
	}
	if err := SeedDemoSamples(context.Background(), &fakeObjectStore{putErr: errTest}); err == nil {
		t.Error("SeedDemoSamples() returned nil error on put failure")
	}
}

func TestDemoSampleMultipartAndProfile(t *testing.T) {
	handler, store, _, jobQueue := newDemoHandler()
	req := multipartRequest(t, http.MethodPost, "/v1/demo/sanitize", map[string][]string{
		"sample_id": {"hidden-prompt-pdf"},
		"profile":   {"strict"},
	}, "", nil)
	req.RemoteAddr = demoClientIP + ":1234"
	rec := serveDemo(t, handler, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202; body=%s", rec.Code, rec.Body.String())
	}
	if _, token := decodeDemoAccepted(t, rec); token == "" {
		t.Fatal("job_token is empty")
	}
	if len(store.jobs) != 1 || store.jobs[0].Profile != "strict" {
		t.Errorf("jobs = %+v", store.jobs)
	}
	if len(jobQueue.jobs) != 1 || jobQueue.jobs[0].Profile != "strict" ||
		jobQueue.jobs[0].StorageKey != "samples/hidden-prompt-pdf.pdf" {
		t.Errorf("queued = %+v", jobQueue.jobs)
	}
}

func TestDemoUploadPNG(t *testing.T) {
	handler, store, objectStore, jobQueue := newDemoHandler()
	req := multipartRequest(t, http.MethodPost, "/v1/demo/sanitize", map[string][]string{
		"profile": {"audit"},
	}, "photo.png", testPNG)
	req.RemoteAddr = demoClientIP + ":1234"
	rec := serveDemo(t, handler, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202; body=%s", rec.Code, rec.Body.String())
	}
	jobID, token := decodeDemoAccepted(t, rec)
	if len(store.jobs) != 1 || len(objectStore.puts) != 1 || len(jobQueue.jobs) != 1 {
		t.Fatalf("jobs=%d puts=%d queued=%d", len(store.jobs), len(objectStore.puts), len(jobQueue.jobs))
	}
	put := objectStore.puts[0]
	if !strings.HasPrefix(put.key, "raw/") || !strings.HasSuffix(put.key, ".png") || put.contentType != "image/png" {
		t.Errorf("put = %+v", put)
	}
	if string(put.data) != string(testPNG) {
		t.Error("stored bytes differ from upload")
	}
	created := store.jobs[0]
	if created.RawObjectKey == nil || *created.RawObjectKey != put.key {
		t.Errorf("RawObjectKey = %v, want %q", created.RawObjectKey, put.key)
	}
	if created.DemoTokenHash == nil || *created.DemoTokenHash != security.HashToken(token) {
		t.Error("DemoTokenHash does not match returned token")
	}
	if created.FilenameSanitized != "photo.png" || created.MimeType != "image/png" || created.Profile != "audit" {
		t.Errorf("job = %+v", created)
	}
	if created.FileSizeBytes != int64(len(testPNG)) || created.PageCount != nil {
		t.Errorf("size=%d pages=%v", created.FileSizeBytes, created.PageCount)
	}
	if created.UserID != nil || created.APIKeyID != nil {
		t.Error("demo uploaded job has an owner")
	}
	if created.ClientIPHash == nil || *created.ClientIPHash != security.HashClientIP(demoClientIP) {
		t.Errorf("ClientIPHash = %v", created.ClientIPHash)
	}
	queued := jobQueue.jobs[0]
	if queued.JobID != jobID || queued.StorageKey != put.key || queued.Profile != "audit" ||
		queued.MimeType != "image/png" || queued.ScanURLs == nil || len(queued.ScanURLs) != 0 {
		t.Errorf("queued = %+v", queued)
	}
}

func TestDemoUploadRejectsInvalid(t *testing.T) {
	tests := []struct {
		name     string
		filename string
		content  []byte
		wantCode int
		wantErr  string
	}{
		{"oversize", "big.png", append(append([]byte(nil), testPNG...), make([]byte, maxDemoUploadBytes)...), http.StatusRequestEntityTooLarge, "payload_too_large"},
		{"too many pages", "big.pdf", testPDF(4), http.StatusBadRequest, "invalid_pdf"},
		{"fake extension", "invoice.pdf", []byte("plain text pretending to be pdf"), http.StatusBadRequest, "invalid_file_type"},
		{"pdf bomb", "bomb.pdf", []byte("%PDF-1.7\n1 0 obj << /Type /Pages /Count 999999 >> endobj"), http.StatusBadRequest, "invalid_pdf"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			handler, store, objectStore, jobQueue := newDemoHandler()
			req := multipartRequest(t, http.MethodPost, "/v1/demo/sanitize", nil, tc.filename, tc.content)
			req.RemoteAddr = demoClientIP + ":1234"
			rec := serveDemo(t, handler, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tc.wantCode, rec.Body.String())
			}
			if body := decodeError(t, rec); body.Error.Code != tc.wantErr {
				t.Errorf("error code = %q, want %q", body.Error.Code, tc.wantErr)
			}
			if len(store.jobs) != 0 || len(objectStore.puts) != 0 || len(jobQueue.jobs) != 0 {
				t.Error("invalid demo upload reached storage, DB, or queue")
			}
		})
	}
}

func TestDemoRequestValidation(t *testing.T) {
	tests := []struct {
		name     string
		req      func() *http.Request
		wantCode int
		wantErr  string
	}{
		{"unknown sample json", func() *http.Request { return newDemoJSONRequest(`{"sample_id":"nope"}`) }, http.StatusBadRequest, "invalid_sample_id"},
		{"missing sample id", func() *http.Request { return newDemoJSONRequest(`{}`) }, http.StatusBadRequest, "invalid_sample_id"},
		{"blank sample id", func() *http.Request { return newDemoJSONRequest(`{"sample_id":"  "}`) }, http.StatusBadRequest, "invalid_sample_id"},
		{"invalid json", func() *http.Request { return newDemoJSONRequest(`{`) }, http.StatusBadRequest, "invalid_json"},
		{"invalid profile json", func() *http.Request { return newDemoJSONRequest(`{"sample_id":"clean-invoice","profile":"lenient"}`) }, http.StatusBadRequest, "invalid_profile"},
		{"wrong content type", func() *http.Request {
			req := httptest.NewRequest(http.MethodPost, "/v1/demo/sanitize", strings.NewReader(`{}`))
			req.Header.Set("Content-Type", "text/plain")
			return req
		}, http.StatusBadRequest, "invalid_content_type"},
		{"missing content type", func() *http.Request {
			return httptest.NewRequest(http.MethodPost, "/v1/demo/sanitize", strings.NewReader(`{}`))
		}, http.StatusBadRequest, "invalid_content_type"},
		{"multipart both file and sample", func() *http.Request {
			req := multipartRequest(t, http.MethodPost, "/v1/demo/sanitize", map[string][]string{"sample_id": {"clean-invoice"}}, "doc.pdf", testPDF(1))
			return req
		}, http.StatusBadRequest, "invalid_request"},
		{"multipart neither", func() *http.Request {
			return multipartRequest(t, http.MethodPost, "/v1/demo/sanitize", map[string][]string{"profile": {"strict"}}, "", nil)
		}, http.StatusBadRequest, "invalid_request"},
		{"multipart unknown sample", func() *http.Request {
			return multipartRequest(t, http.MethodPost, "/v1/demo/sanitize", map[string][]string{"sample_id": {"nope"}}, "", nil)
		}, http.StatusBadRequest, "invalid_sample_id"},
		{"multipart invalid profile", func() *http.Request {
			return multipartRequest(t, http.MethodPost, "/v1/demo/sanitize", map[string][]string{"sample_id": {"clean-invoice"}, "profile": {"lenient"}}, "", nil)
		}, http.StatusBadRequest, "invalid_profile"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			handler, store, _, _ := newDemoHandler()
			req := tc.req()
			req.RemoteAddr = demoClientIP + ":1234"
			rec := serveDemo(t, handler, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tc.wantCode, rec.Body.String())
			}
			if body := decodeError(t, rec); body.Error.Code != tc.wantErr {
				t.Errorf("error code = %q, want %q", body.Error.Code, tc.wantErr)
			}
			if len(store.jobs) != 0 {
				t.Error("invalid request created a job")
			}
		})
	}
}

func TestDemoStorageAndQueueFailures(t *testing.T) {
	t.Run("put failure", func(t *testing.T) {
		handler, store, objectStore, jobQueue := newDemoHandler()
		objectStore.putErr = errTest
		req := multipartRequest(t, http.MethodPost, "/v1/demo/sanitize", nil, "photo.png", testPNG)
		req.RemoteAddr = demoClientIP + ":1234"
		rec := serveDemo(t, handler, req)
		if rec.Code != http.StatusInternalServerError || decodeError(t, rec).Error.Code != "internal_error" {
			t.Errorf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if len(store.jobs) != 0 || len(jobQueue.jobs) != 0 {
			t.Error("put failure still created/queued a job")
		}
	})

	t.Run("store failure deletes object", func(t *testing.T) {
		handler, store, objectStore, jobQueue := newDemoHandler()
		store.err = errTest
		req := multipartRequest(t, http.MethodPost, "/v1/demo/sanitize", nil, "photo.png", testPNG)
		req.RemoteAddr = demoClientIP + ":1234"
		rec := serveDemo(t, handler, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
		if len(objectStore.puts) != 1 || len(objectStore.deletes) != 1 || objectStore.deletes[0] != objectStore.puts[0].key {
			t.Errorf("puts=%+v deletes=%v", objectStore.puts, objectStore.deletes)
		}
		if len(jobQueue.jobs) != 0 {
			t.Error("job queued after DB failure")
		}
	})

	t.Run("queue failure deletes object and job row", func(t *testing.T) {
		handler, store, objectStore, jobQueue := newDemoHandler()
		jobQueue.err = errTest
		req := multipartRequest(t, http.MethodPost, "/v1/demo/sanitize", nil, "photo.png", testPNG)
		req.RemoteAddr = demoClientIP + ":1234"
		rec := serveDemo(t, handler, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
		if len(store.jobs) != 1 || len(store.deleted) != 1 || store.deleted[0] != testJobID {
			t.Errorf("created=%d deleted=%v", len(store.jobs), store.deleted)
		}
		if len(objectStore.deletes) != 1 || objectStore.deletes[0] != objectStore.puts[0].key {
			t.Errorf("puts=%+v deletes=%v", objectStore.puts, objectStore.deletes)
		}
	})

	t.Run("sample queue failure removes job row but keeps cached sample", func(t *testing.T) {
		handler, store, objectStore, jobQueue := newDemoHandler()
		jobQueue.err = errTest
		rec := serveDemo(t, handler, newDemoJSONRequest(`{"sample_id":"clean-invoice"}`))
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
		if len(store.jobs) != 1 || len(store.deleted) != 1 || store.deleted[0] != testJobID {
			t.Errorf("created=%d deleted=%v", len(store.jobs), store.deleted)
		}
		if len(objectStore.deletes) != 0 || len(objectStore.puts) != 0 {
			t.Errorf("sample request touched storage: puts=%+v deletes=%v", objectStore.puts, objectStore.deletes)
		}
	})
}

func TestDemoRateLimitHeadersAndRejection(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	handler, store, _, _ := newDemoHandler()
	protected := middleware.IPRateLimit(ratelimit.New(client), "demo_sanitize", 1, discardLogger())(http.HandlerFunc(handler.Create))

	firstReq := newDemoJSONRequest(`{"sample_id":"clean-invoice"}`)
	first := httptest.NewRecorder()
	protected.ServeHTTP(first, firstReq)
	if first.Code != http.StatusAccepted {
		t.Fatalf("first status = %d, want 202; body=%s", first.Code, first.Body.String())
	}
	if first.Header().Get("X-RateLimit-Limit") != "1" || first.Header().Get("X-RateLimit-Remaining") != "0" {
		t.Errorf("first rate headers = %q/%q", first.Header().Get("X-RateLimit-Limit"), first.Header().Get("X-RateLimit-Remaining"))
	}

	secondReq := newDemoJSONRequest(`{"sample_id":"clean-invoice"}`)
	second := httptest.NewRecorder()
	protected.ServeHTTP(second, secondReq)
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("second status = %d, want 429; body=%s", second.Code, second.Body.String())
	}
	if body := decodeError(t, second); body.Error.Code != "rate_limited" {
		t.Errorf("error code = %q", body.Error.Code)
	}
	if second.Header().Get("Retry-After") == "" {
		t.Error("missing Retry-After header")
	}
	if len(store.jobs) != 1 {
		t.Errorf("created jobs = %d, want 1 (second request was rate-limited)", len(store.jobs))
	}

	keys := mr.Keys()
	if len(keys) != 1 {
		t.Fatalf("redis keys = %v, want 1", keys)
	}
	if strings.Contains(keys[0], demoClientIP) {
		t.Errorf("rate limit key contains raw client IP: %q", keys[0])
	}
	wantKey := "ratelimit:demo_sanitize:" + security.HashClientIP(demoClientIP)
	if keys[0] != wantKey {
		t.Errorf("rate limit key = %q, want %q", keys[0], wantKey)
	}

	otherReq := newDemoJSONRequest(`{"sample_id":"clean-invoice"}`)
	otherReq.RemoteAddr = "198.51.100.9:9999"
	other := httptest.NewRecorder()
	protected.ServeHTTP(other, otherReq)
	if other.Code != http.StatusAccepted {
		t.Errorf("different IP status = %d, want 202", other.Code)
	}
}
