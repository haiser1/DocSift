package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/docsift/gateway/internal/http/httpx"
	"github.com/docsift/gateway/internal/http/middleware"
	"github.com/docsift/gateway/internal/model"
	"github.com/docsift/gateway/internal/repo"
	"github.com/docsift/gateway/internal/security"
	"github.com/docsift/gateway/internal/storage"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const jobEventsChannelPrefix = "docsift:job:"

type JobsStore interface {
	ListJobs(context.Context, string) ([]model.JobRecord, error)
	GetJob(context.Context, string, string, string, string) (model.JobRecord, error)
	ListJobFindings(context.Context, string) ([]model.Finding, error)
	SoftDeleteJob(context.Context, string, string, string, string) error
}

type JobEvents interface {
	Subscribe(context.Context, ...string) *redis.PubSub
}

type Jobs struct {
	Store   JobsStore
	Storage ObjectStore
	Redis   JobEvents
	Logger  *slog.Logger
}

func NewJobs(store JobsStore, objectStore ObjectStore, events JobEvents, logger *slog.Logger) *Jobs {
	if logger == nil {
		logger = slog.Default()
	}
	return &Jobs{Store: store, Storage: objectStore, Redis: events, Logger: logger}
}

func (j *Jobs) List(w http.ResponseWriter, r *http.Request) {
	user, ok := middleware.UserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	jobs, err := j.Store.ListJobs(r.Context(), user.ID)
	if err != nil {
		j.internalError(w, r, "jobs.list_failed", err)
		return
	}
	for i := range jobs {
		jobs[i].Metrics = nil
		jobs[i].Findings = nil
		jobs[i].RawObjectKey = nil
		jobs[i].CleanObjectKey = nil
		jobs[i].XRayObjectKey = nil
		jobs[i].MarkdownKey = nil
		jobs[i].ReportObjectKey = nil
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"jobs": jobs})
}

func (j *Jobs) Get(w http.ResponseWriter, r *http.Request) {
	job, _, ok := j.ownedJob(w, r)
	if !ok {
		return
	}
	findings, err := j.Store.ListJobFindings(r.Context(), job.ID)
	if err != nil {
		j.internalError(w, r, "jobs.findings_failed", err)
		return
	}
	if job.Metrics == nil {
		job.Metrics = json.RawMessage("null")
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"id": job.ID, "filename": job.Filename, "mime_type": job.MimeType,
		"file_size_bytes": job.FileSizeBytes, "page_count": job.PageCount, "profile": job.Profile,
		"status": job.Status, "verdict": job.Verdict, "risk_score": job.RiskScore,
		"layers_triggered": nonNilStrings(job.LayersTriggered), "storage_backend": job.StorageBackend,
		"ttl_hours": job.TTLHours, "expires_at": job.ExpiresAt, "deleted_at": job.DeletedAt,
		"created_at": job.CreatedAt, "completed_at": job.CompletedAt, "error_code": job.ErrorCode,
		"findings": findings, "metrics": job.Metrics, "artifacts": j.artifactMetadata(job),
	})
}

func (j *Jobs) Delete(w http.ResponseWriter, r *http.Request) {
	job, principal, ok := j.ownedJob(w, r)
	if !ok {
		return
	}
	for _, key := range []*string{job.RawObjectKey, job.CleanObjectKey, job.XRayObjectKey, job.MarkdownKey, job.ReportObjectKey} {
		if key == nil || *key == "" {
			continue
		}
		if err := j.Storage.Delete(r.Context(), *key); err != nil && !errors.Is(err, storage.ErrNotFound) {
			j.internalError(w, r, "jobs.object_delete_failed", err)
			return
		}
	}
	if err := j.Store.SoftDeleteJob(r.Context(), job.ID, principal.userID, principal.apiKeyID, principal.tokenHash); err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeNotFound(w, r)
			return
		}
		j.internalError(w, r, "jobs.delete_failed", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (j *Jobs) Artifact(w http.ResponseWriter, r *http.Request) {
	job, _, ok := j.ownedJob(w, r)
	if !ok {
		return
	}
	var key *string
	contentType := "application/octet-stream"
	switch chi.URLParam(r, "artifact") {
	case "clean":
		key = job.CleanObjectKey
		contentType = job.MimeType
	case "xray":
		if page := r.URL.Query().Get("page"); page != "" && page != "1" {
			writeNotFound(w, r)
			return
		}
		key = job.XRayObjectKey
		contentType = "image/png"
	case "markdown":
		key = job.MarkdownKey
		contentType = "text/markdown; charset=utf-8"
	case "report":
		key = job.ReportObjectKey
		contentType = "application/json"
	default:
		writeNotFound(w, r)
		return
	}
	if key == nil || *key == "" {
		writeNotFound(w, r)
		return
	}
	url, err := j.Storage.PresignGet(r.Context(), *key, 5*time.Minute)
	if err != nil {
		j.internalError(w, r, "jobs.artifact_presign_failed", err)
		return
	}
	if url != "" {
		http.Redirect(w, r, url, http.StatusFound)
		return
	}
	body, err := j.Storage.Get(r.Context(), *key)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeNotFound(w, r)
			return
		}
		j.internalError(w, r, "jobs.artifact_read_failed", err)
		return
	}
	defer body.Close()
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", safeArtifactFilename(job.Filename, chi.URLParam(r, "artifact"))))
	if _, err := io.Copy(w, body); err != nil {
		j.Logger.Warn("jobs.artifact_stream_failed", "error", err)
	}
}

func (j *Jobs) Stream(w http.ResponseWriter, r *http.Request) {
	job, principal, ok := j.ownedJob(w, r)
	if !ok {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "streaming is unavailable")
		return
	}
	if controller := http.NewResponseController(w); controller != nil {
		_ = controller.SetWriteDeadline(time.Time{})
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, "retry: 3000\n\n")
	if terminal(job.Status) {
		j.writeDone(w, flusher, job, 1)
		return
	}
	if j.Redis == nil {
		return
	}
	pubsub := j.Redis.Subscribe(r.Context(), jobEventsChannelPrefix+job.ID+":events")
	defer pubsub.Close()
	if _, err := pubsub.Receive(r.Context()); err != nil {
		return
	}
	messages := pubsub.Channel()
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	var lastID int64
	for {
		select {
		case <-r.Context().Done():
			return
		case <-heartbeat.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case message, open := <-messages:
			if !open {
				return
			}
			name, id, payload := parseSSEEvent(message.Payload)
			if id > lastID {
				lastID = id
			} else {
				lastID++
			}
			if _, err := writeSSEEvent(w, lastID, name, payload); err != nil {
				return
			}
			flusher.Flush()
			if name == "done" {
				return
			}
			if name == "finding" {
				continue
			}
			current, err := j.Store.GetJob(r.Context(), job.ID, principal.userID, principal.apiKeyID, principal.tokenHash)
			if err != nil {
				if errors.Is(err, repo.ErrNotFound) {
					return
				}
				continue
			}
			if terminal(current.Status) {
				j.writeDone(w, flusher, current, lastID+1)
				return
			}
		}
	}
}

type principal struct {
	userID    string
	apiKeyID  string
	tokenHash string
}

func (j *Jobs) ownedJob(w http.ResponseWriter, r *http.Request) (model.JobRecord, principal, bool) {
	id := chi.URLParam(r, "id")
	if _, err := uuid.Parse(id); err != nil {
		writeNotFound(w, r)
		return model.JobRecord{}, principal{}, false
	}
	userID, apiKeyID := principals(r)
	p := principal{userID: userID, apiKeyID: apiKeyID}
	if token := demoTokenFromRequest(r); token != "" {
		p.tokenHash = security.HashToken(token)
	}
	if p.userID == "" && p.apiKeyID == "" && p.tokenHash == "" {
		httpx.WriteError(w, r, http.StatusUnauthorized, "unauthorized", "authentication required")
		return model.JobRecord{}, principal{}, false
	}
	job, err := j.Store.GetJob(r.Context(), id, p.userID, p.apiKeyID, p.tokenHash)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			writeNotFound(w, r)
			return model.JobRecord{}, principal{}, false
		}
		j.internalError(w, r, "jobs.get_failed", err)
		return model.JobRecord{}, principal{}, false
	}
	if !job.ExpiresAt.After(time.Now()) {
		writeNotFound(w, r)
		return model.JobRecord{}, principal{}, false
	}
	return job, p, true
}

func demoTokenFromRequest(r *http.Request) string {
	if token := strings.TrimSpace(r.Header.Get("X-Job-Token")); token != "" {
		return token
	}
	return r.URL.Query().Get("token")
}

func (j *Jobs) artifactMetadata(job model.JobRecord) map[string]any {
	file := func(key *string, kind string) map[string]any {
		if key == nil || *key == "" {
			return map[string]any{"available": false, "download_url": nil}
		}
		return map[string]any{"available": true, "download_url": "/v1/artifacts/" + job.ID + "/" + kind}
	}
	return map[string]any{
		"clean": file(job.CleanObjectKey, "clean"), "markdown": file(job.MarkdownKey, "markdown"),
		"report": file(job.ReportObjectKey, "report"), "xray": file(job.XRayObjectKey, "xray"),
	}
}

func parseSSEEvent(raw string) (string, int64, string) {
	var envelope struct {
		ID     json.RawMessage `json:"id"`
		Event  string          `json:"event"`
		Type   string          `json:"type"`
		Status string          `json:"status"`
		Data   json.RawMessage `json:"data"`
	}
	if json.Unmarshal([]byte(raw), &envelope) == nil && len(envelope.Data) > 0 && string(envelope.Data) != "null" {
		name := envelope.Event
		if name == "" {
			name = envelope.Type
		}
		payload := string(envelope.Data)
		if envelope.Status != "" {
			var data map[string]any
			if json.Unmarshal(envelope.Data, &data) == nil {
				data["status"] = envelope.Status
				if encoded, err := json.Marshal(data); err == nil {
					payload = string(encoded)
				}
			}
		}
		if name == "" {
			name = inferEventName(payload)
		}
		return safeEventName(name), parseEventID(envelope.ID), payload
	}
	name := ""
	var id int64
	var flat struct {
		ID    json.RawMessage `json:"id"`
		Event string          `json:"event"`
		Type  string          `json:"type"`
	}
	if json.Unmarshal([]byte(raw), &flat) == nil {
		name = flat.Event
		if name == "" {
			name = flat.Type
		}
		id = parseEventID(flat.ID)
	}
	if name == "" {
		name = inferEventName(raw)
	}
	return safeEventName(name), id, raw
}

func parseEventID(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if err := json.Unmarshal(raw, &n); err == nil {
		return n
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if v, err := strconv.ParseInt(s, 10, 64); err == nil {
			return v
		}
	}
	return 0
}

func inferEventName(raw string) string {
	var event map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &event) != nil {
		return "progress"
	}
	if _, ok := event["finding_type"]; ok {
		return "finding"
	}
	if _, ok := event["layer"]; ok {
		return "progress"
	}
	if _, ok := event["job_id"]; ok {
		var status string
		if rawStatus, ok := event["status"]; ok {
			_ = json.Unmarshal(rawStatus, &status)
		}
		if status == "completed" || status == "failed" {
			return "done"
		}
	}
	return "progress"
}

func writeSSEEvent(w io.Writer, id int64, name, payload string) (int, error) {
	payload = strings.ReplaceAll(payload, "\r", "")
	var b strings.Builder
	if id > 0 {
		fmt.Fprintf(&b, "id: %d\n", id)
	}
	fmt.Fprintf(&b, "event: %s\n", safeEventName(name))
	for _, line := range strings.Split(payload, "\n") {
		fmt.Fprintf(&b, "data: %s\n", line)
	}
	b.WriteString("\n")
	return io.WriteString(w, b.String())
}

func (j *Jobs) internalError(w http.ResponseWriter, r *http.Request, event string, err error) {
	j.Logger.Error(event, "error", err)
	httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
}

func (j *Jobs) writeDone(w http.ResponseWriter, flusher http.Flusher, job model.JobRecord, id int64) {
	payload, err := json.Marshal(map[string]any{
		"job_id": job.ID, "status": job.Status, "verdict": job.Verdict,
		"risk_score": job.RiskScore, "layers_triggered": nonNilStrings(job.LayersTriggered),
		"completed_at": job.CompletedAt, "error_code": job.ErrorCode,
	})
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(w, "id: %d\nevent: done\ndata: %s\n\n", id, payload)
	flusher.Flush()
}

func principals(r *http.Request) (string, string) {
	userID := ""
	if user, ok := middleware.UserFromContext(r.Context()); ok {
		userID = user.ID
	}
	apiKeyID := ""
	if key, ok := middleware.APIKeyFromContext(r.Context()); ok {
		apiKeyID = key.APIKeyID
	}
	return userID, apiKeyID
}

func writeNotFound(w http.ResponseWriter, r *http.Request) {
	httpx.WriteError(w, r, http.StatusNotFound, "not_found", "resource not found")
}

func nonNilStrings(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func terminal(status string) bool {
	return status == "completed" || status == "failed"
}

func safeEventName(name string) string {
	switch name {
	case "progress", "finding", "done":
		return name
	default:
		return "message"
	}
}

func safeArtifactFilename(name, kind string) string {
	name = strings.ReplaceAll(name, "\\", "_")
	name = strings.ReplaceAll(name, "/", "_")
	if name == "" {
		name = "document"
	}
	return name + "." + kind
}
