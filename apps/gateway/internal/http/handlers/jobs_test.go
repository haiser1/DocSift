package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/docsift/gateway/internal/http/middleware"
	"github.com/docsift/gateway/internal/model"
	"github.com/docsift/gateway/internal/repo"
	"github.com/docsift/gateway/internal/security"
	"github.com/go-chi/chi/v5"
)

const (
	ownerUserID = "11111111-1111-4111-8111-111111111110"
	otherUserID = "22222222-2222-4222-8222-222222222220"
	ownerAPIKey = "33333333-3333-4333-8333-333333333330"
	otherAPIKey = "44444444-4444-4444-8444-444444444440"
	demoToken   = "demo-token-owner"
	otherToken  = "demo-token-other"
)

func testJobRecord() model.JobRecord {
	clean := "clean/" + testJobID + ".pdf"
	report := "report/" + testJobID + ".json"
	return model.JobRecord{
		ID: testJobID, Filename: "invoice.pdf", MimeType: "application/pdf",
		FileSizeBytes: 10, Profile: "balanced", Status: "processing",
		LayersTriggered: []string{}, StorageBackend: "local", TTLHours: 24,
		ExpiresAt: fixedNow.Add(24 * time.Hour), CreatedAt: fixedNow,
		CleanObjectKey: &clean, ReportObjectKey: &report,
	}
}

type fakeJobsStore struct {
	mu       sync.Mutex
	job      model.JobRecord
	getErr   error
	findings []model.Finding
	findErr  error
	jobs     []model.JobRecord
	listErr  error
	softDel  int
	softErr  error
	lastSoft [4]string
}

func (f *fakeJobsStore) setStatus(status string) {
	f.mu.Lock()
	f.job.Status = status
	f.mu.Unlock()
}

func (f *fakeJobsStore) ListJobs(context.Context, string) ([]model.JobRecord, error) {
	return f.jobs, f.listErr
}

func (f *fakeJobsStore) GetJob(_ context.Context, id, userID, apiKeyID, tokenHash string) (model.JobRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.getErr != nil {
		return model.JobRecord{}, f.getErr
	}
	if id != f.job.ID {
		return model.JobRecord{}, repo.ErrNotFound
	}
	owned := (userID != "" && userID == ownerUserID) ||
		(apiKeyID != "" && apiKeyID == ownerAPIKey) ||
		(tokenHash != "" && tokenHash == security.HashToken(demoToken))
	if !owned {
		return model.JobRecord{}, repo.ErrNotFound
	}
	return f.job, nil
}

func (f *fakeJobsStore) ListJobFindings(context.Context, string) ([]model.Finding, error) {
	return f.findings, f.findErr
}

func (f *fakeJobsStore) SoftDeleteJob(_ context.Context, id, userID, apiKeyID, tokenHash string) error {
	f.softDel++
	f.lastSoft = [4]string{id, userID, apiKeyID, tokenHash}
	return f.softErr
}

func newJobsHandler(store *fakeJobsStore, objectStore *fakeObjectStore) *Jobs {
	return NewJobs(store, objectStore, nil, discardLogger())
}

func jobsRequest(method, target string) *http.Request {
	return httptest.NewRequest(method, target, nil)
}

func withRouteParams(r *http.Request, kv ...string) *http.Request {
	rctx := chi.NewRouteContext()
	for i := 0; i+1 < len(kv); i += 2 {
		rctx.URLParams.Add(kv[i], kv[i+1])
	}
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
}

func withJobID(r *http.Request, id string) *http.Request {
	return withRouteParams(r, "id", id)
}

func TestJobsListRequiresJWTAndReturnsOwnJobs(t *testing.T) {
	store := &fakeJobsStore{jobs: []model.JobRecord{testJobRecord()}}
	handler := newJobsHandler(store, &fakeObjectStore{})

	rec := httptest.NewRecorder()
	handler.List(rec, jobsRequest(http.MethodGet, "/v1/jobs"))
	if rec.Code != http.StatusUnauthorized || decodeError(t, rec).Error.Code != "unauthorized" {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}

	req := jobsRequest(http.MethodGet, "/v1/jobs")
	req = req.WithContext(middleware.WithUser(req.Context(), model.User{ID: ownerUserID}))
	rec = httptest.NewRecorder()
	handler.List(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		Jobs []map[string]any `json:"jobs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Jobs) != 1 || body.Jobs[0]["id"] != testJobID {
		t.Fatalf("jobs=%v", body.Jobs)
	}
	for _, leaked := range []string{"metrics", "findings"} {
		if _, has := body.Jobs[0][leaked]; has {
			t.Errorf("list leaked %q", leaked)
		}
	}
}

func TestJobsGetOwnershipMatrix(t *testing.T) {
	store := &fakeJobsStore{job: testJobRecord()}
	handler := newJobsHandler(store, &fakeObjectStore{})

	cases := []struct {
		name   string
		userID string
		apiKey string
		token  string
		want   int
	}{
		{"owner jwt", ownerUserID, "", "", http.StatusOK},
		{"cross-user jwt", otherUserID, "", "", http.StatusNotFound},
		{"owner api key", "", ownerAPIKey, "", http.StatusOK},
		{"cross-key", "", otherAPIKey, "", http.StatusNotFound},
		{"demo token", "", "", demoToken, http.StatusOK},
		{"wrong demo token", "", "", otherToken, http.StatusNotFound},
		{"no auth", "", "", "", http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := withJobID(jobsRequest(http.MethodGet, "/v1/jobs/"+testJobID), testJobID)
			ctx := req.Context()
			if tc.userID != "" {
				ctx = middleware.WithUser(ctx, model.User{ID: tc.userID})
			}
			if tc.apiKey != "" {
				ctx = middleware.WithAPIKey(ctx, model.APIKeyPrincipal{APIKeyID: tc.apiKey})
			}
			req = req.WithContext(ctx)
			if tc.token != "" {
				req.Header.Set("X-Job-Token", tc.token)
			}
			rec := httptest.NewRecorder()
			handler.Get(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status=%d want=%d body=%s", rec.Code, tc.want, rec.Body.String())
			}
			if tc.want == http.StatusNotFound && decodeError(t, rec).Error.Code != "not_found" {
				t.Errorf("body=%s", rec.Body.String())
			}
			if tc.want != http.StatusOK {
				return
			}
			var body map[string]json.RawMessage
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"id", "filename", "mime_type", "file_size_bytes", "page_count", "profile", "status", "verdict", "risk_score", "layers_triggered", "storage_backend", "ttl_hours", "expires_at", "deleted_at", "created_at", "completed_at", "error_code", "findings", "metrics", "artifacts"} {
				if _, has := body[key]; !has {
					t.Errorf("missing field %q", key)
				}
			}
			var artifacts struct {
				Clean struct {
					Available   bool    `json:"available"`
					DownloadURL *string `json:"download_url"`
				} `json:"clean"`
			}
			if err := json.Unmarshal(body["artifacts"], &artifacts); err != nil {
				t.Fatal(err)
			}
			want := "/v1/artifacts/" + testJobID + "/clean"
			if !artifacts.Clean.Available || artifacts.Clean.DownloadURL == nil || *artifacts.Clean.DownloadURL != want {
				t.Errorf("clean artifact = %+v, want url %q", artifacts.Clean, want)
			}
		})
	}
}

func TestJobsGetMalformedIDIs404(t *testing.T) {
	handler := newJobsHandler(&fakeJobsStore{job: testJobRecord()}, &fakeObjectStore{})
	req := withJobID(jobsRequest(http.MethodGet, "/v1/jobs/nope"), "nope")
	req = req.WithContext(middleware.WithUser(req.Context(), model.User{ID: ownerUserID}))
	rec := httptest.NewRecorder()
	handler.Get(rec, req)
	if rec.Code != http.StatusNotFound || decodeError(t, rec).Error.Code != "not_found" {
		t.Errorf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestJobsDeleteOwnershipAndObjects(t *testing.T) {
	t.Run("owner deletes objects and soft deletes", func(t *testing.T) {
		store := &fakeJobsStore{job: testJobRecord()}
		objects := &fakeObjectStore{}
		handler := newJobsHandler(store, objects)
		req := withJobID(jobsRequest(http.MethodDelete, "/v1/jobs/"+testJobID), testJobID)
		req = req.WithContext(middleware.WithUser(req.Context(), model.User{ID: ownerUserID}))
		rec := httptest.NewRecorder()
		handler.Delete(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if store.softDel != 1 || store.lastSoft[0] != testJobID || store.lastSoft[1] != ownerUserID {
			t.Errorf("soft delete args = %+v", store.lastSoft)
		}
		if len(objects.deletes) != 2 || objects.deletes[0] != "clean/"+testJobID+".pdf" || objects.deletes[1] != "report/"+testJobID+".json" {
			t.Errorf("deletes=%v", objects.deletes)
		}
	})

	t.Run("cross-user gets 404 and nothing is touched", func(t *testing.T) {
		store := &fakeJobsStore{job: testJobRecord()}
		objects := &fakeObjectStore{}
		handler := newJobsHandler(store, objects)
		req := withJobID(jobsRequest(http.MethodDelete, "/v1/jobs/"+testJobID), testJobID)
		req = req.WithContext(middleware.WithUser(req.Context(), model.User{ID: otherUserID}))
		rec := httptest.NewRecorder()
		handler.Delete(rec, req)
		if rec.Code != http.StatusNotFound || decodeError(t, rec).Error.Code != "not_found" {
			t.Errorf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if store.softDel != 0 || len(objects.deletes) != 0 {
			t.Errorf("softDel=%d deletes=%v", store.softDel, objects.deletes)
		}
	})

	t.Run("demo token scope", func(t *testing.T) {
		store := &fakeJobsStore{job: testJobRecord()}
		handler := newJobsHandler(store, &fakeObjectStore{})
		req := withJobID(jobsRequest(http.MethodDelete, "/v1/jobs/"+testJobID), testJobID)
		req.Header.Set("X-Job-Token", demoToken)
		rec := httptest.NewRecorder()
		handler.Delete(rec, req)
		if rec.Code != http.StatusNoContent || store.lastSoft[3] != security.HashToken(demoToken) {
			t.Errorf("status=%d softArgs=%+v", rec.Code, store.lastSoft)
		}

		store2 := &fakeJobsStore{job: testJobRecord()}
		handler2 := newJobsHandler(store2, &fakeObjectStore{})
		req2 := withJobID(jobsRequest(http.MethodDelete, "/v1/jobs/"+testJobID), testJobID)
		req2.Header.Set("X-Job-Token", otherToken)
		rec2 := httptest.NewRecorder()
		handler2.Delete(rec2, req2)
		if rec2.Code != http.StatusNotFound || store2.softDel != 0 {
			t.Errorf("status=%d softDel=%d", rec2.Code, store2.softDel)
		}
	})

	t.Run("object delete failure leaves job intact", func(t *testing.T) {
		store := &fakeJobsStore{job: testJobRecord()}
		objects := &fakeObjectStore{deleteErr: errTest}
		handler := newJobsHandler(store, objects)
		req := withJobID(jobsRequest(http.MethodDelete, "/v1/jobs/"+testJobID), testJobID)
		req = req.WithContext(middleware.WithUser(req.Context(), model.User{ID: ownerUserID}))
		rec := httptest.NewRecorder()
		handler.Delete(rec, req)
		if rec.Code != http.StatusInternalServerError || decodeError(t, rec).Error.Code != "internal_error" {
			t.Errorf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if store.softDel != 0 {
			t.Error("soft deleted despite object delete failure")
		}
	})
}

func TestJobsArtifacts(t *testing.T) {
	setup := func() *Jobs {
		store := &fakeJobsStore{job: testJobRecord()}
		return newJobsHandler(store, &fakeObjectStore{})
	}
	artifactReq := func(kind, token, userID string) (*http.Request, *httptest.ResponseRecorder) {
		req := withRouteParams(jobsRequest(http.MethodGet, "/v1/artifacts/"+testJobID+"/"+kind), "id", testJobID, "artifact", kind)
		if userID != "" {
			req = req.WithContext(middleware.WithUser(req.Context(), model.User{ID: userID}))
		}
		if token != "" {
			req.Header.Set("X-Job-Token", token)
		}
		return req, httptest.NewRecorder()
	}

	t.Run("streams local artifact to owner", func(t *testing.T) {
		handler := setup()
		objects := &fakeObjectStore{}
		handler.Storage = objects
		objects.puts = append(objects.puts, putCall{key: "clean/" + testJobID + ".pdf", data: []byte("%PDF-clean"), contentType: "application/pdf"})
		req, rec := artifactReq("clean", "", ownerUserID)
		handler.Artifact(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if rec.Body.String() != "%PDF-clean" {
			t.Errorf("body=%q", rec.Body.String())
		}
		if !strings.Contains(rec.Header().Get("Content-Type"), "application/pdf") {
			t.Errorf("content-type=%q", rec.Header().Get("Content-Type"))
		}
		if rec.Header().Get("Content-Disposition") == "" {
			t.Error("missing Content-Disposition")
		}
	})

	t.Run("missing artifact is 404 for owner", func(t *testing.T) {
		handler := setup()
		req, rec := artifactReq("xray", "", ownerUserID)
		handler.Artifact(rec, req)
		if rec.Code != http.StatusNotFound || decodeError(t, rec).Error.Code != "not_found" {
			t.Errorf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("unknown artifact kind is 404", func(t *testing.T) {
		handler := setup()
		req, rec := artifactReq("raw", "", ownerUserID)
		handler.Artifact(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("cross-user artifact is 404 without bytes", func(t *testing.T) {
		handler := setup()
		objects := &fakeObjectStore{}
		handler.Storage = objects
		objects.puts = append(objects.puts, putCall{key: "clean/" + testJobID + ".pdf", data: []byte("%PDF-secret")})
		req, rec := artifactReq("clean", "", otherUserID)
		handler.Artifact(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "%PDF") {
			t.Error("artifact bytes leaked to non-owner")
		}
	})

	t.Run("demo token artifact scope", func(t *testing.T) {
		handler := setup()
		objects := &fakeObjectStore{}
		handler.Storage = objects
		objects.puts = append(objects.puts, putCall{key: "report/" + testJobID + ".json", data: []byte(`{"report":true}`)})

		req, rec := artifactReq("report", demoToken, "")
		handler.Artifact(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != `{"report":true}` {
			t.Errorf("owner token status=%d body=%s", rec.Code, rec.Body.String())
		}

		req, rec = artifactReq("report", otherToken, "")
		handler.Artifact(rec, req)
		if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "report") {
			t.Errorf("wrong token status=%d body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("storage miss is 404", func(t *testing.T) {
		handler := setup()
		handler.Storage = &fakeObjectStore{}
		req, rec := artifactReq("clean", "", ownerUserID)
		handler.Artifact(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("malformed id is 404", func(t *testing.T) {
		handler := setup()
		req := withRouteParams(jobsRequest(http.MethodGet, "/v1/artifacts/not-a-uuid/clean"), "id", "not-a-uuid", "artifact", "clean")
		req = req.WithContext(middleware.WithUser(req.Context(), model.User{ID: ownerUserID}))
		rec := httptest.NewRecorder()
		handler.Artifact(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	})
}

func TestJobsGetXRayArtifactMetadata(t *testing.T) {
	check := func(t *testing.T, withKey bool) {
		store := &fakeJobsStore{job: testJobRecord()}
		if withKey {
			xray := "xray/" + testJobID + ".png"
			store.job.XRayObjectKey = &xray
		}
		handler := newJobsHandler(store, &fakeObjectStore{})
		req := withJobID(jobsRequest(http.MethodGet, "/v1/jobs/"+testJobID), testJobID)
		req = req.WithContext(middleware.WithUser(req.Context(), model.User{ID: ownerUserID}))
		rec := httptest.NewRecorder()
		handler.Get(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var body struct {
			Artifacts struct {
				XRay map[string]json.RawMessage `json:"xray"`
			} `json:"artifacts"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if len(body.Artifacts.XRay) != 2 {
			t.Fatalf("xray keys = %v, want only available and download_url", body.Artifacts.XRay)
		}
		var available bool
		if err := json.Unmarshal(body.Artifacts.XRay["available"], &available); err != nil || available != withKey {
			t.Errorf("available = %v err=%v want=%v", available, err, withKey)
		}
		var url *string
		if err := json.Unmarshal(body.Artifacts.XRay["download_url"], &url); err != nil {
			t.Fatal(err)
		}
		if withKey {
			want := "/v1/artifacts/" + testJobID + "/xray"
			if url == nil || *url != want {
				t.Errorf("download_url = %v, want %q", url, want)
			}
		} else if url != nil {
			t.Errorf("download_url = %q, want null", *url)
		}
	}
	t.Run("available", func(t *testing.T) { check(t, true) })
	t.Run("unavailable", func(t *testing.T) { check(t, false) })
}

func TestJobsExpiredJobIs404(t *testing.T) {
	cases := []struct {
		name   string
		method string
		target string
		call   func(*Jobs, http.ResponseWriter, *http.Request)
		params []string
	}{
		{"get", http.MethodGet, "/v1/jobs/" + testJobID, (*Jobs).Get, []string{"id", testJobID}},
		{"delete", http.MethodDelete, "/v1/jobs/" + testJobID, (*Jobs).Delete, []string{"id", testJobID}},
		{"stream", http.MethodGet, "/v1/jobs/" + testJobID + "/stream", (*Jobs).Stream, []string{"id", testJobID}},
		{"artifact", http.MethodGet, "/v1/artifacts/" + testJobID + "/clean", (*Jobs).Artifact, []string{"id", testJobID, "artifact", "clean"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &fakeJobsStore{job: testJobRecord()}
			store.job.ExpiresAt = time.Now().Add(-time.Minute)
			handler := newJobsHandler(store, &fakeObjectStore{})
			req := withRouteParams(jobsRequest(tc.method, tc.target), tc.params...)
			req = req.WithContext(middleware.WithUser(req.Context(), model.User{ID: ownerUserID}))
			rec := httptest.NewRecorder()
			tc.call(handler, rec, req)
			if rec.Code != http.StatusNotFound || decodeError(t, rec).Error.Code != "not_found" {
				t.Errorf("status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestJobsArtifactXRayPageParam(t *testing.T) {
	store := &fakeJobsStore{job: testJobRecord()}
	xray := "xray/" + testJobID + ".png"
	store.job.XRayObjectKey = &xray
	objects := &fakeObjectStore{}
	objects.puts = append(objects.puts, putCall{key: xray, data: []byte("png-bytes")})
	handler := newJobsHandler(store, objects)

	get := func(query string) *httptest.ResponseRecorder {
		req := withRouteParams(jobsRequest(http.MethodGet, "/v1/artifacts/"+testJobID+"/xray"+query), "id", testJobID, "artifact", "xray")
		req = req.WithContext(middleware.WithUser(req.Context(), model.User{ID: ownerUserID}))
		rec := httptest.NewRecorder()
		handler.Artifact(rec, req)
		return rec
	}
	if rec := get(""); rec.Code != http.StatusOK || rec.Body.String() != "png-bytes" {
		t.Errorf("default page: status=%d body=%q", rec.Code, rec.Body.String())
	}
	if rec := get("?page=1"); rec.Code != http.StatusOK || rec.Body.String() != "png-bytes" {
		t.Errorf("page=1: status=%d body=%q", rec.Code, rec.Body.String())
	}
	for _, query := range []string{"?page=2", "?page=0", "?page=abc"} {
		rec := get(query)
		if rec.Code != http.StatusNotFound || decodeError(t, rec).Error.Code != "not_found" {
			t.Errorf("%s: status=%d body=%s", query, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "png") {
			t.Errorf("%s leaked bytes", query)
		}
	}
}
