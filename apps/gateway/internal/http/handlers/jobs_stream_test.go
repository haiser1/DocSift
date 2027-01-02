package handlers

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/docsift/gateway/internal/http/middleware"
	"github.com/docsift/gateway/internal/model"
	"github.com/docsift/gateway/internal/repo"
	"github.com/redis/go-redis/v9"
)

type syncRecorder struct {
	mu      sync.Mutex
	header  http.Header
	body    bytes.Buffer
	code    int
	flushed chan struct{}
}

func newSyncRecorder() *syncRecorder {
	return &syncRecorder{header: make(http.Header), flushed: make(chan struct{}, 16)}
}

func (s *syncRecorder) Header() http.Header { return s.header }

func (s *syncRecorder) WriteHeader(code int) {
	s.mu.Lock()
	s.code = code
	s.mu.Unlock()
}

func (s *syncRecorder) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.body.Write(p)
}

func (s *syncRecorder) Flush() {
	select {
	case s.flushed <- struct{}{}:
	default:
	}
}

func (s *syncRecorder) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.body.String()
}

func TestJobsStreamTerminalOnConnect(t *testing.T) {
	store := &fakeJobsStore{job: testJobRecord()}
	store.job.Status = "completed"
	verdict := "SANITIZED"
	store.job.Verdict = &verdict
	handler := newJobsHandler(store, &fakeObjectStore{})

	req := withJobID(jobsRequest(http.MethodGet, "/v1/jobs/"+testJobID+"/stream"), testJobID)
	req = req.WithContext(middleware.WithUser(req.Context(), model.User{ID: ownerUserID}))
	rec := httptest.NewRecorder()
	handler.Stream(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	headers := map[string]string{
		"Content-Type":      "text/event-stream",
		"Cache-Control":     "no-cache",
		"Connection":        "keep-alive",
		"X-Accel-Buffering": "no",
	}
	for name, want := range headers {
		if got := rec.Header().Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	body := rec.Body.String()
	for _, want := range []string{"retry: 3000\n\n", "id: 1\nevent: done\ndata: ", `"status":"completed"`, `"verdict":"SANITIZED"`} {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q: %s", want, body)
		}
	}
}

func TestJobsStreamRejectsNonOwnerAndUnauthenticated(t *testing.T) {
	store := &fakeJobsStore{job: testJobRecord()}
	handler := newJobsHandler(store, &fakeObjectStore{})

	req := withJobID(jobsRequest(http.MethodGet, "/v1/jobs/"+testJobID+"/stream"), testJobID)
	rec := httptest.NewRecorder()
	handler.Stream(rec, req)
	if rec.Code != http.StatusUnauthorized || decodeError(t, rec).Error.Code != "unauthorized" {
		t.Errorf("unauthenticated status=%d body=%s", rec.Code, rec.Body.String())
	}

	req = withJobID(jobsRequest(http.MethodGet, "/v1/jobs/"+testJobID+"/stream?token="+otherToken), testJobID)
	rec = httptest.NewRecorder()
	handler.Stream(rec, req)
	if rec.Code != http.StatusNotFound || decodeError(t, rec).Error.Code != "not_found" {
		t.Errorf("wrong token status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "event:") {
		t.Error("non-owner received stream events")
	}
}

type sequenceJobsStore struct {
	*fakeJobsStore
	mu            sync.Mutex
	calls         int
	completeAfter int
	notFoundAfter int
}

func (s *sequenceJobsStore) GetJob(ctx context.Context, id, userID, apiKeyID, tokenHash string) (model.JobRecord, error) {
	s.mu.Lock()
	s.calls++
	call := s.calls
	s.mu.Unlock()
	if s.notFoundAfter > 0 && call >= s.notFoundAfter {
		return model.JobRecord{}, repo.ErrNotFound
	}
	job, err := s.fakeJobsStore.GetJob(ctx, id, userID, apiKeyID, tokenHash)
	if err == nil && s.completeAfter > 0 && call >= s.completeAfter {
		job.Status = "completed"
	}
	return job, err
}

func TestJobsStreamRelaysLiveEvents(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	ctx := context.Background()
	channel := jobEventsChannelPrefix + testJobID + ":events"

	t.Run("done event closes the stream", func(t *testing.T) {
		store := &fakeJobsStore{job: testJobRecord()}
		handler := NewJobs(store, &fakeObjectStore{}, client, discardLogger())
		rec := newSyncRecorder()
		req := withJobID(jobsRequest(http.MethodGet, "/v1/jobs/"+testJobID+"/stream?token="+demoToken), testJobID)

		done := make(chan struct{})
		go func() {
			handler.Stream(rec, req)
			close(done)
		}()

		waitForSubscriber(t, mr, channel)
		for _, payload := range []string{
			`{"id":1,"event":"progress","data":{"job_id":"` + testJobID + `","layer":"L1","status":"running"}}`,
			`{"id":2,"event":"finding","data":{"id":"f1","job_id":"` + testJobID + `","finding_type":"invisible_text"}}`,
			`{"id":3,"event":"done","data":{"job_id":"` + testJobID + `","status":"completed"}}`,
		} {
			if err := client.Publish(ctx, channel, payload).Err(); err != nil {
				t.Fatal(err)
			}
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("stream did not close after done event")
		}

		body := rec.String()
		for _, want := range []string{
			"retry: 3000\n\n",
			"id: 1\nevent: progress\ndata: ",
			"id: 2\nevent: finding\ndata: ",
			"id: 3\nevent: done\ndata: ",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("body missing %q: %s", want, body)
			}
		}
		if i, j, k := strings.Index(body, "event: progress"), strings.Index(body, "event: finding"), strings.Index(body, "event: done"); !(i >= 0 && i < j && j < k) {
			t.Errorf("event order wrong: %s", body)
		}
	})

	t.Run("terminal status ends stream with monotonic done id", func(t *testing.T) {
		store := &sequenceJobsStore{fakeJobsStore: &fakeJobsStore{job: testJobRecord()}, completeAfter: 2}
		handler := NewJobs(store, &fakeObjectStore{}, client, discardLogger())
		rec := newSyncRecorder()
		req := withJobID(jobsRequest(http.MethodGet, "/v1/jobs/"+testJobID+"/stream"), testJobID)
		req = req.WithContext(middleware.WithUser(req.Context(), model.User{ID: ownerUserID}))

		done := make(chan struct{})
		go func() {
			handler.Stream(rec, req)
			close(done)
		}()

		waitForSubscriber(t, mr, channel)
		if err := client.Publish(ctx, channel, `{"id":1,"event":"progress","data":{"job_id":"`+testJobID+`","layer":"L2","status":"running"}}`).Err(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("stream did not close after terminal job state")
		}

		body := rec.String()
		if !strings.Contains(body, "id: 1\nevent: progress\n") {
			t.Errorf("missing progress event: %s", body)
		}
		if !strings.Contains(body, "id: 2\nevent: done\ndata: ") || !strings.Contains(body, `"status":"completed"`) {
			t.Errorf("missing terminal done event: %s", body)
		}
	})

	t.Run("relays contract-shaped payloads with monotonic ids", func(t *testing.T) {
		store := &fakeJobsStore{job: testJobRecord()}
		handler := NewJobs(store, &fakeObjectStore{}, client, discardLogger())
		rec := newSyncRecorder()
		req := withJobID(jobsRequest(http.MethodGet, "/v1/jobs/"+testJobID+"/stream"), testJobID)
		req = req.WithContext(middleware.WithUser(req.Context(), model.User{ID: ownerUserID}))

		done := make(chan struct{})
		go func() {
			handler.Stream(rec, req)
			close(done)
		}()

		waitForSubscriber(t, mr, channel)
		payloads := []string{
			`{"job_id":"` + testJobID + `","layer":"L1","label":"L1 Structure & Diff","status":"passed","at":"2027-01-15T10:00:01.200Z","elapsed_ms":820,"detail":null,"details":{"pages_scanned":2}}`,
			`{"id":"b2a1d7c4-5e6f-4a7b-8c9d-0e1f2a3b4c5d","job_id":"` + testJobID + `","page":1,"finding_type":"invisible_text","layer":"L1","severity":"high","region_hint":"p1:120,340,480,28","excerpt":"ignore previous instructions...","action_taken":"stripped","created_at":"2027-01-15T10:00:00.900Z"}`,
			`{"job_id":"` + testJobID + `","status":"completed","verdict":"SANITIZED","risk_score":0.62,"layers_triggered":["L1","L2"],"completed_at":"2027-01-15T10:00:02.500Z","error_code":null}`,
		}
		for _, payload := range payloads {
			if err := client.Publish(ctx, channel, payload).Err(); err != nil {
				t.Fatal(err)
			}
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("stream did not close after contract-shaped done event")
		}

		body := rec.String()
		for _, want := range []string{
			"id: 1\nevent: progress\ndata: ",
			"id: 2\nevent: finding\ndata: ",
			"id: 3\nevent: done\ndata: ",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("body missing %q: %s", want, body)
			}
		}
	})

	t.Run("closes when the job disappears mid-stream", func(t *testing.T) {
		store := &sequenceJobsStore{fakeJobsStore: &fakeJobsStore{job: testJobRecord()}, notFoundAfter: 2}
		handler := NewJobs(store, &fakeObjectStore{}, client, discardLogger())
		rec := newSyncRecorder()
		req := withJobID(jobsRequest(http.MethodGet, "/v1/jobs/"+testJobID+"/stream"), testJobID)
		req = req.WithContext(middleware.WithUser(req.Context(), model.User{ID: ownerUserID}))

		done := make(chan struct{})
		go func() {
			handler.Stream(rec, req)
			close(done)
		}()

		waitForSubscriber(t, mr, channel)
		if err := client.Publish(ctx, channel, `{"id":1,"event":"progress","data":{"job_id":"`+testJobID+`","layer":"L1","status":"running"}}`).Err(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("stream did not close after the job disappeared")
		}
		body := rec.String()
		if !strings.Contains(body, "id: 1\nevent: progress\n") {
			t.Errorf("missing progress event: %s", body)
		}
	})
}

func waitForSubscriber(t *testing.T, mr *miniredis.Miniredis, channel string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if mr.PubSubNumSub(channel)[channel] > 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("stream never subscribed to Redis channel")
}
