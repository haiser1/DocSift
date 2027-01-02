package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/docsift/gateway/internal/http/middleware"
	"github.com/docsift/gateway/internal/model"
	"github.com/docsift/gateway/internal/queue"
	"github.com/docsift/gateway/internal/security"
	"github.com/docsift/gateway/internal/storage"
	"github.com/redis/go-redis/v9"
)

const testJobID = "11111111-1111-4111-8111-111111111111"

var errTest = errors.New("test failure")

type fakeJobStore struct {
	jobs      []model.JobCreate
	deleted   []string
	err       error
	deleteErr error
}

func (f *fakeJobStore) CreateJob(_ context.Context, in model.JobCreate) (model.Job, error) {
	f.jobs = append(f.jobs, in)
	if f.err != nil {
		return model.Job{}, f.err
	}
	return model.Job{ID: testJobID, CreatedAt: fixedNow}, nil
}

func (f *fakeJobStore) DeleteJob(_ context.Context, id string) error {
	f.deleted = append(f.deleted, id)
	return f.deleteErr
}

type putCall struct {
	key         string
	data        []byte
	contentType string
}

type fakeObjectStore struct {
	backend   string
	puts      []putCall
	deletes   []string
	putErr    error
	deleteErr error
}

func (f *fakeObjectStore) Backend() string {
	if f.backend == "" {
		return "local"
	}
	return f.backend
}

func (f *fakeObjectStore) Put(_ context.Context, key string, r io.Reader, size int64, contentType string) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if int64(len(data)) != size {
		return errors.New("size mismatch")
	}
	if f.putErr != nil {
		return f.putErr
	}
	copied := append([]byte(nil), data...)
	f.puts = append(f.puts, putCall{key: key, data: copied, contentType: contentType})
	return nil
}

func (f *fakeObjectStore) Get(_ context.Context, key string) (io.ReadCloser, error) {
	for _, put := range f.puts {
		if put.key == key {
			return io.NopCloser(bytes.NewReader(put.data)), nil
		}
	}
	return nil, storage.ErrNotFound
}

func (f *fakeObjectStore) PresignGet(context.Context, string, time.Duration) (string, error) {
	return "", nil
}

func (f *fakeObjectStore) Delete(_ context.Context, key string) error {
	f.deletes = append(f.deletes, key)
	return f.deleteErr
}

type fakeQueue struct {
	jobs []queue.Job
	err  error
}

func (f *fakeQueue) Enqueue(_ context.Context, job queue.Job) error {
	if f.err != nil {
		return f.err
	}
	f.jobs = append(f.jobs, job)
	return nil
}

func multipartRequest(t *testing.T, method, target string, fields map[string][]string, filename string, content []byte) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for name, values := range fields {
		for _, value := range values {
			if err := mw.WriteField(name, value); err != nil {
				t.Fatalf("write field %q: %v", name, err)
			}
		}
	}
	if filename != "" {
		fw, err := mw.CreateFormFile("file", filename)
		if err != nil {
			t.Fatalf("create file part: %v", err)
		}
		if _, err := fw.Write(content); err != nil {
			t.Fatalf("write file part: %v", err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart writer: %v", err)
	}
	req := httptest.NewRequest(method, target, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

func withTestUser(r *http.Request) *http.Request {
	return r.WithContext(middleware.WithUser(r.Context(), model.User{ID: "user-1", Email: "alice@example.com"}))
}

func testPDF(pages int) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	offsets := []int{0}
	writeObj := func(body string) {
		offsets = append(offsets, b.Len())
		b.WriteString(body)
	}
	writeObj("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
	kids := make([]string, pages)
	for i := range kids {
		kids[i] = fmt.Sprintf("%d 0 R", 3+i)
	}
	writeObj(fmt.Sprintf("2 0 obj\n<< /Type /Pages /Kids [%s] /Count %d >>\nendobj\n", strings.Join(kids, " "), pages))
	for i := 0; i < pages; i++ {
		writeObj(fmt.Sprintf("%d 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>\nendobj\n", 3+i))
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(offsets))
	for _, off := range offsets[1:] {
		fmt.Fprintf(&b, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets), xref)
	return b.Bytes()
}

var testPNG = append([]byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}, []byte("png-body")...)

func newSanitizeHandler() (*Sanitize, *fakeJobStore, *fakeObjectStore, *fakeQueue) {
	store := &fakeJobStore{}
	objectStore := &fakeObjectStore{}
	jobQueue := &fakeQueue{}
	handler := NewSanitize(store, objectStore, jobQueue, 24, discardLogger())
	handler.Now = func() time.Time { return fixedNow }
	return handler, store, objectStore, jobQueue
}

func serveSanitize(t *testing.T, handler *Sanitize, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	handler.Upload(rec, req)
	return rec
}

func TestSanitizeUploadSuccess(t *testing.T) {
	handler, store, objectStore, jobQueue := newSanitizeHandler()
	req := multipartRequest(t, http.MethodPost, "/v1/sanitize", map[string][]string{
		"profile":                {"strict"},
		"ttl_hours":              {"5"},
		"scan_urls":              {"https://a.example/page", "https://b.example/doc"},
		"delete_raw_immediately": {"true"},
	}, "../../invoice.pdf", testPDF(2))
	rec := serveSanitize(t, handler, withTestUser(req))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202; body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		JobID string `json:"job_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.JobID != testJobID {
		t.Errorf("job_id = %q, want %q", body.JobID, testJobID)
	}
	if strings.Contains(rec.Body.String(), "job_token") {
		t.Error("authenticated response leaked demo job_token field")
	}

	if len(store.jobs) != 1 {
		t.Fatalf("created jobs = %d, want 1", len(store.jobs))
	}
	created := store.jobs[0]
	if created.UserID == nil || *created.UserID != "user-1" {
		t.Errorf("UserID = %v, want user-1", created.UserID)
	}
	if created.APIKeyID != nil {
		t.Errorf("APIKeyID = %v, want nil", *created.APIKeyID)
	}
	if created.FilenameSanitized != "invoice.pdf" {
		t.Errorf("FilenameSanitized = %q, want invoice.pdf", created.FilenameSanitized)
	}
	if created.MimeType != "application/pdf" || created.FileSizeBytes != int64(len(testPDF(2))) {
		t.Errorf("mime/size = %q/%d", created.MimeType, created.FileSizeBytes)
	}
	if created.PageCount == nil || *created.PageCount != 2 {
		t.Errorf("PageCount = %v, want 2", created.PageCount)
	}
	if created.Profile != "strict" || created.TTLHours != 5 {
		t.Errorf("profile/ttl = %q/%d, want strict/5", created.Profile, created.TTLHours)
	}
	if created.StorageBackend != "local" {
		t.Errorf("StorageBackend = %q, want local", created.StorageBackend)
	}
	if !created.ExpiresAt.Equal(fixedNow.Add(5 * time.Hour)) {
		t.Errorf("ExpiresAt = %v, want %v", created.ExpiresAt, fixedNow.Add(5*time.Hour))
	}
	if created.RawObjectKey == nil {
		t.Fatal("RawObjectKey is nil")
	}
	key := *created.RawObjectKey
	if !strings.HasPrefix(key, "raw/") || !strings.HasSuffix(key, ".pdf") || strings.Contains(key, "invoice") {
		t.Errorf("raw object key = %q, want random raw/*.pdf", key)
	}

	if len(objectStore.puts) != 1 || objectStore.puts[0].key != key || objectStore.puts[0].contentType != "application/pdf" {
		t.Fatalf("puts = %+v", objectStore.puts)
	}
	if !bytes.Equal(objectStore.puts[0].data, testPDF(2)) {
		t.Error("stored bytes do not match upload")
	}

	if len(jobQueue.jobs) != 1 {
		t.Fatalf("queued jobs = %d, want 1", len(jobQueue.jobs))
	}
	queued := jobQueue.jobs[0]
	if queued.JobID != testJobID || queued.StorageKey != key || queued.Profile != "strict" ||
		queued.MimeType != "application/pdf" || !queued.DeleteRawImmediately {
		t.Errorf("queued job = %+v", queued)
	}
	if len(queued.ScanURLs) != 2 || queued.ScanURLs[0] != "https://a.example/page" || queued.ScanURLs[1] != "https://b.example/doc" {
		t.Errorf("queued scan_urls = %v", queued.ScanURLs)
	}
}

func TestSanitizeDefaults(t *testing.T) {
	handler, store, _, jobQueue := newSanitizeHandler()
	req := multipartRequest(t, http.MethodPost, "/v1/sanitize", nil, "scan.png", testPNG)
	rec := serveSanitize(t, handler, withTestUser(req))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202; body=%s", rec.Code, rec.Body.String())
	}
	if len(store.jobs) != 1 {
		t.Fatalf("created jobs = %d, want 1", len(store.jobs))
	}
	created := store.jobs[0]
	if created.Profile != "balanced" || created.TTLHours != 24 {
		t.Errorf("profile/ttl = %q/%d, want balanced/24", created.Profile, created.TTLHours)
	}
	if !created.ExpiresAt.Equal(fixedNow.Add(24 * time.Hour)) {
		t.Errorf("ExpiresAt = %v, want +24h", created.ExpiresAt)
	}
	if created.PageCount != nil {
		t.Errorf("PageCount = %v, want nil for image", *created.PageCount)
	}
	if created.MimeType != "image/png" || created.FilenameSanitized != "scan.png" {
		t.Errorf("mime/filename = %q/%q", created.MimeType, created.FilenameSanitized)
	}
	if len(jobQueue.jobs) != 1 {
		t.Fatalf("queued jobs = %d, want 1", len(jobQueue.jobs))
	}
	queued := jobQueue.jobs[0]
	if queued.Profile != "balanced" || queued.DeleteRawImmediately || len(queued.ScanURLs) != 0 || queued.ScanURLs == nil {
		t.Errorf("queued job = %+v", queued)
	}
	if !strings.HasPrefix(queued.StorageKey, "raw/") || !strings.HasSuffix(queued.StorageKey, ".png") {
		t.Errorf("storage key = %q", queued.StorageKey)
	}
}

func TestSanitizeTTLClamping(t *testing.T) {
	tests := []struct {
		name   string
		fields map[string][]string
		want   int
	}{
		{"omitted", nil, 24},
		{"zero clamps up", map[string][]string{"ttl_hours": {"0"}}, 1},
		{"negative clamps up", map[string][]string{"ttl_hours": {"-5"}}, 1},
		{"minimum", map[string][]string{"ttl_hours": {"1"}}, 1},
		{"maximum", map[string][]string{"ttl_hours": {"168"}}, 168},
		{"too high clamps down", map[string][]string{"ttl_hours": {"999"}}, 168},
		{"valid middle", map[string][]string{"ttl_hours": {"12"}}, 12},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			handler, store, _, _ := newSanitizeHandler()
			req := multipartRequest(t, http.MethodPost, "/v1/sanitize", tc.fields, "doc.pdf", testPDF(1))
			rec := serveSanitize(t, handler, withTestUser(req))
			if rec.Code != http.StatusAccepted {
				t.Fatalf("status = %d, want 202; body=%s", rec.Code, rec.Body.String())
			}
			if len(store.jobs) != 1 {
				t.Fatalf("created jobs = %d, want 1", len(store.jobs))
			}
			created := store.jobs[0]
			if created.TTLHours != tc.want {
				t.Errorf("TTLHours = %d, want %d", created.TTLHours, tc.want)
			}
			if !created.ExpiresAt.Equal(fixedNow.Add(time.Duration(tc.want) * time.Hour)) {
				t.Errorf("ExpiresAt = %v, want +%dh", created.ExpiresAt, tc.want)
			}
		})
	}
}

func TestSanitizeRejectsInvalidFiles(t *testing.T) {
	tests := []struct {
		name     string
		filename string
		content  []byte
		wantCode string
	}{
		{"fake extension text as pdf", "invoice.pdf", []byte("not a real pdf"), "invalid_file_type"},
		{"fake extension zip as pdf", "invoice.pdf", []byte("PK\x03\x04fake"), "invalid_file_type"},
		{"malformed pdf header", "doc.pdf", []byte("%PDF-x.y\n"), "invalid_pdf"},
		{"too many pdf pages", "big.pdf", testPDF(maxAuthPDFPages + 1), "invalid_pdf"},
		{"pdf bomb declared count", "bomb.pdf", []byte("%PDF-1.7\n1 0 obj << /Type /Pages /Count 999999 >> endobj"), "invalid_pdf"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			handler, store, objectStore, jobQueue := newSanitizeHandler()
			req := multipartRequest(t, http.MethodPost, "/v1/sanitize", nil, tc.filename, tc.content)
			rec := serveSanitize(t, handler, withTestUser(req))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
			}
			if body := decodeError(t, rec); body.Error.Code != tc.wantCode {
				t.Errorf("error code = %q, want %q", body.Error.Code, tc.wantCode)
			}
			if len(store.jobs) != 0 || len(objectStore.puts) != 0 || len(jobQueue.jobs) != 0 {
				t.Error("invalid file reached storage, DB, or queue")
			}
		})
	}
}

func TestSanitizeRejectsOversizeFile(t *testing.T) {
	handler, store, objectStore, jobQueue := newSanitizeHandler()
	big := make([]byte, maxAuthUploadBytes+1)
	copy(big, testPNG)
	req := multipartRequest(t, http.MethodPost, "/v1/sanitize", nil, "big.png", big)
	rec := serveSanitize(t, handler, withTestUser(req))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413; body=%s", rec.Code, rec.Body.String())
	}
	if body := decodeError(t, rec); body.Error.Code != "payload_too_large" {
		t.Errorf("error code = %q, want payload_too_large", body.Error.Code)
	}
	if len(store.jobs) != 0 || len(objectStore.puts) != 0 || len(jobQueue.jobs) != 0 {
		t.Error("oversize upload reached storage, DB, or queue")
	}
}

func TestSanitizeFieldValidation(t *testing.T) {
	manyURLs := make([]string, 0, maxScanURLs+1)
	for i := 0; i <= maxScanURLs; i++ {
		manyURLs = append(manyURLs, fmt.Sprintf("https://a.example/%d", i))
	}
	tests := []struct {
		name     string
		fields   map[string][]string
		wantCode string
	}{
		{"invalid profile", map[string][]string{"profile": {"lenient"}}, "invalid_profile"},
		{"invalid ttl", map[string][]string{"ttl_hours": {"abc"}}, "invalid_ttl_hours"},
		{"invalid scan url scheme", map[string][]string{"scan_urls": {"ftp://example.com"}}, "invalid_scan_urls"},
		{"invalid scan url missing host", map[string][]string{"scan_urls": {"https://"}}, "invalid_scan_urls"},
		{"too many scan urls", map[string][]string{"scan_urls": manyURLs}, "invalid_scan_urls"},
		{"invalid delete bool", map[string][]string{"delete_raw_immediately": {"maybe"}}, "invalid_delete_raw_immediately"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			handler, store, _, _ := newSanitizeHandler()
			req := multipartRequest(t, http.MethodPost, "/v1/sanitize", tc.fields, "doc.pdf", testPDF(1))
			rec := serveSanitize(t, handler, withTestUser(req))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
			}
			if body := decodeError(t, rec); body.Error.Code != tc.wantCode {
				t.Errorf("error code = %q, want %q", body.Error.Code, tc.wantCode)
			}
			if len(store.jobs) != 0 {
				t.Error("invalid field request created a job")
			}
		})
	}

	t.Run("missing file", func(t *testing.T) {
		handler, store, _, _ := newSanitizeHandler()
		req := multipartRequest(t, http.MethodPost, "/v1/sanitize", map[string][]string{"profile": {"balanced"}}, "", nil)
		rec := serveSanitize(t, handler, withTestUser(req))
		if rec.Code != http.StatusBadRequest || decodeError(t, rec).Error.Code != "invalid_file" {
			t.Errorf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if len(store.jobs) != 0 {
			t.Error("missing file created a job")
		}
	})

	t.Run("wrong content type", func(t *testing.T) {
		handler, _, _, _ := newSanitizeHandler()
		req := httptest.NewRequest(http.MethodPost, "/v1/sanitize", strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		rec := serveSanitize(t, handler, withTestUser(req))
		if rec.Code != http.StatusBadRequest || decodeError(t, rec).Error.Code != "invalid_content_type" {
			t.Errorf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("json array scan urls accepted", func(t *testing.T) {
		handler, _, _, jobQueue := newSanitizeHandler()
		req := multipartRequest(t, http.MethodPost, "/v1/sanitize", map[string][]string{
			"scan_urls": {`["https://one.example/a","https://two.example/b"]`},
		}, "doc.pdf", testPDF(1))
		rec := serveSanitize(t, handler, withTestUser(req))
		if rec.Code != http.StatusAccepted {
			t.Fatalf("status = %d, want 202; body=%s", rec.Code, rec.Body.String())
		}
		if len(jobQueue.jobs) != 1 || len(jobQueue.jobs[0].ScanURLs) != 2 {
			t.Errorf("queued scan_urls = %+v", jobQueue.jobs)
		}
	})
}

func TestSanitizeRequiresUser(t *testing.T) {
	handler, store, _, _ := newSanitizeHandler()
	req := multipartRequest(t, http.MethodPost, "/v1/sanitize", nil, "doc.pdf", testPDF(1))
	rec := serveSanitize(t, handler, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if body := decodeError(t, rec); body.Error.Code != "unauthorized" {
		t.Errorf("error code = %q", body.Error.Code)
	}
	if len(store.jobs) != 0 {
		t.Error("unauthenticated request created a job")
	}
}

func TestSanitizeCleanupOnFailure(t *testing.T) {
	t.Run("put failure", func(t *testing.T) {
		handler, store, objectStore, jobQueue := newSanitizeHandler()
		objectStore.putErr = errors.New("r2 down")
		req := multipartRequest(t, http.MethodPost, "/v1/sanitize", nil, "doc.pdf", testPDF(1))
		rec := serveSanitize(t, handler, withTestUser(req))
		if rec.Code != http.StatusInternalServerError || decodeError(t, rec).Error.Code != "internal_error" {
			t.Errorf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if len(store.jobs) != 0 || len(jobQueue.jobs) != 0 || len(objectStore.deletes) != 0 {
			t.Errorf("unexpected side effects: jobs=%d queued=%d deletes=%d", len(store.jobs), len(jobQueue.jobs), len(objectStore.deletes))
		}
	})

	t.Run("store failure removes uploaded object", func(t *testing.T) {
		handler, store, objectStore, jobQueue := newSanitizeHandler()
		store.err = errors.New("db down")
		req := multipartRequest(t, http.MethodPost, "/v1/sanitize", nil, "doc.pdf", testPDF(1))
		rec := serveSanitize(t, handler, withTestUser(req))
		if rec.Code != http.StatusInternalServerError || decodeError(t, rec).Error.Code != "internal_error" {
			t.Errorf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if len(objectStore.puts) != 1 || len(objectStore.deletes) != 1 || objectStore.deletes[0] != objectStore.puts[0].key {
			t.Errorf("put=%+v deletes=%v", objectStore.puts, objectStore.deletes)
		}
		if len(jobQueue.jobs) != 0 {
			t.Error("job was queued after DB failure")
		}
	})

	t.Run("queue failure removes uploaded object and job row", func(t *testing.T) {
		handler, store, objectStore, jobQueue := newSanitizeHandler()
		jobQueue.err = errors.New("redis down")
		req := multipartRequest(t, http.MethodPost, "/v1/sanitize", nil, "doc.pdf", testPDF(1))
		rec := serveSanitize(t, handler, withTestUser(req))
		if rec.Code != http.StatusInternalServerError || decodeError(t, rec).Error.Code != "internal_error" {
			t.Errorf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if len(store.jobs) != 1 || len(store.deleted) != 1 || store.deleted[0] != testJobID {
			t.Errorf("created=%d deleted=%v", len(store.jobs), store.deleted)
		}
		if len(objectStore.deletes) != 1 || objectStore.deletes[0] != objectStore.puts[0].key {
			t.Errorf("puts=%d deletes=%v", len(objectStore.puts), objectStore.deletes)
		}
	})
}

type fakeAPIKeyAuthenticator struct {
	principal model.APIKeyPrincipal
}

func (f fakeAPIKeyAuthenticator) AuthenticateAPIKey(context.Context, string) (model.APIKeyPrincipal, error) {
	return f.principal, nil
}

func TestSanitizeAPIKeyPrincipal(t *testing.T) {
	handler, store, _, _ := newSanitizeHandler()
	fullKey, prefix, _, err := security.GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	auth := middleware.APIKeyAuth(fakeAPIKeyAuthenticator{principal: model.APIKeyPrincipal{
		APIKeyID:     "key-1",
		KeyPrefix:    prefix,
		RateLimitRPM: 30,
		Scopes:       []string{middleware.ScopeSanitizeWrite},
		User:         model.User{ID: "user-1", Email: "dev@example.com"},
	}}, nil, discardLogger())

	req := multipartRequest(t, http.MethodPost, "/v1/sanitize", nil, "doc.pdf", testPDF(1))
	req.Header.Set("X-API-Key", fullKey)
	rec := httptest.NewRecorder()
	auth(middleware.RequireScope(middleware.ScopeSanitizeWrite)(http.HandlerFunc(handler.Upload))).ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202; body=%s", rec.Code, rec.Body.String())
	}
	if len(store.jobs) != 1 {
		t.Fatalf("created jobs = %d, want 1", len(store.jobs))
	}
	created := store.jobs[0]
	if created.UserID == nil || *created.UserID != "user-1" {
		t.Errorf("UserID = %v", created.UserID)
	}
	if created.APIKeyID == nil || *created.APIKeyID != "key-1" {
		t.Errorf("APIKeyID = %v", created.APIKeyID)
	}
}

func TestSanitizeEnqueuesMetadataOnlyPayload(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })

	store := &fakeJobStore{}
	objectStore := &fakeObjectStore{}
	handler := NewSanitize(store, objectStore, queue.NewProducer(client), 24, discardLogger())
	handler.Now = func() time.Time { return fixedNow }

	secret := []byte("SECRET_RAW_FILE_BYTES_DO_NOT_QUEUE")
	file := append(testPDF(1), secret...)
	req := multipartRequest(t, http.MethodPost, "/v1/sanitize", map[string][]string{
		"profile":   {"strict"},
		"scan_urls": {"https://a.example/page"},
	}, "doc.pdf", file)
	rec := serveSanitize(t, handler, withTestUser(req))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202; body=%s", rec.Code, rec.Body.String())
	}

	entries, err := client.XRange(context.Background(), queue.StreamName, "-", "+").Result()
	if err != nil {
		t.Fatalf("XRange: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("stream entries = %d, want 1", len(entries))
	}
	payload, ok := entries[0].Values["payload"].(string)
	if !ok {
		t.Fatalf("payload = %#v", entries[0].Values)
	}
	for _, needle := range []string{"SECRET_RAW_FILE_BYTES_DO_NOT_QUEUE", string(secret)} {
		if strings.Contains(payload, needle) {
			t.Fatalf("stream payload contains raw file bytes: %q", payload)
		}
	}

	var decoded map[string]any
	if err := json.Unmarshal([]byte(payload), &decoded); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	wantKeys := []string{"job_id", "storage_key", "profile", "mime_type", "scan_urls", "delete_raw_immediately"}
	if len(decoded) != len(wantKeys) {
		t.Errorf("payload keys = %v, want exactly %v", decoded, wantKeys)
	}
	for _, key := range wantKeys {
		if _, ok := decoded[key]; !ok {
			t.Errorf("payload missing %q", key)
		}
	}
	if decoded["job_id"] != testJobID || decoded["profile"] != "strict" || decoded["mime_type"] != "application/pdf" ||
		decoded["delete_raw_immediately"] != false {
		t.Errorf("decoded payload = %v", decoded)
	}
	if len(objectStore.puts) != 1 || decoded["storage_key"] != objectStore.puts[0].key {
		t.Errorf("storage_key = %v, put key = %+v", decoded["storage_key"], objectStore.puts)
	}
	urls, ok := decoded["scan_urls"].([]any)
	if !ok || len(urls) != 1 || urls[0] != "https://a.example/page" {
		t.Errorf("scan_urls = %#v", decoded["scan_urls"])
	}
}
