package repo

import (
	"context"
	"errors"
	"fmt"

	"github.com/docsift/gateway/internal/model"
	"github.com/jackc/pgx/v5"
)

func (s *Store) CreateJob(ctx context.Context, in model.JobCreate) (model.Job, error) {
	var job model.Job
	err := s.pool.QueryRow(ctx, `
		INSERT INTO jobs (
			user_id, api_key_id, client_ip_hash, filename_sanitized, mime_type,
			file_size_bytes, page_count, profile, status, storage_backend,
			raw_object_key, demo_token_hash, ttl_hours, expires_at
		)
		VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, 'queued', $9, $10, $11, $12, $13)
		RETURNING id::text, created_at`,
		in.UserID,
		in.APIKeyID,
		in.ClientIPHash,
		in.FilenameSanitized,
		in.MimeType,
		in.FileSizeBytes,
		in.PageCount,
		in.Profile,
		in.StorageBackend,
		in.RawObjectKey,
		in.DemoTokenHash,
		in.TTLHours,
		in.ExpiresAt,
	).Scan(&job.ID, &job.CreatedAt)
	if err != nil {
		return model.Job{}, fmt.Errorf("create job: %w", err)
	}
	return job, nil
}

func (s *Store) ListExpiredJobs(ctx context.Context, limit int) ([]model.ExpiredJob, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id::text,
		       COALESCE(raw_object_key, ''),
		       COALESCE(clean_object_key, ''),
		       COALESCE(xray_object_key, ''),
		       COALESCE(markdown_object_key, ''),
		       COALESCE(report_object_key, '')
		FROM jobs
		WHERE (deleted_at IS NULL AND expires_at <= NOW())
		   OR (deleted_at IS NOT NULL AND (
			COALESCE(raw_object_key, '') <> ''
			OR COALESCE(clean_object_key, '') <> ''
			OR COALESCE(xray_object_key, '') <> ''
			OR COALESCE(markdown_object_key, '') <> ''
			OR COALESCE(report_object_key, '') <> ''
		   ))
		ORDER BY expires_at ASC
		LIMIT $1`,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list expired jobs: %w", err)
	}
	defer rows.Close()

	jobs := make([]model.ExpiredJob, 0)
	for rows.Next() {
		var j model.ExpiredJob
		if err := rows.Scan(&j.ID, &j.RawObjectKey, &j.CleanObjectKey, &j.XRayObjectKey, &j.MarkdownObjectKey, &j.ReportObjectKey); err != nil {
			return nil, fmt.Errorf("scan expired job: %w", err)
		}
		jobs = append(jobs, j)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate expired jobs: %w", err)
	}
	return jobs, nil
}

const jobColumns = `id::text,
	COALESCE(filename_sanitized, ''),
	mime_type,
	file_size_bytes,
	page_count,
	profile,
	status,
	verdict,
	risk_score,
	layers_triggered,
	storage_backend,
	ttl_hours,
	expires_at,
	deleted_at,
	created_at,
	completed_at,
	error_code,
	raw_object_key,
	clean_object_key,
	xray_object_key,
	markdown_object_key,
	report_object_key,
	metrics_json`

func scanJob(row pgx.Row) (model.JobRecord, error) {
	var job model.JobRecord
	err := row.Scan(
		&job.ID, &job.Filename, &job.MimeType, &job.FileSizeBytes, &job.PageCount,
		&job.Profile, &job.Status, &job.Verdict, &job.RiskScore, &job.LayersTriggered,
		&job.StorageBackend, &job.TTLHours, &job.ExpiresAt, &job.DeletedAt, &job.CreatedAt,
		&job.CompletedAt, &job.ErrorCode,
		&job.RawObjectKey, &job.CleanObjectKey, &job.XRayObjectKey, &job.MarkdownKey, &job.ReportObjectKey,
		&job.Metrics,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return model.JobRecord{}, ErrNotFound
	}
	if err != nil {
		return model.JobRecord{}, fmt.Errorf("scan job: %w", err)
	}
	return job, nil
}

// ListJobs returns the user's jobs, newest first.
func (s *Store) ListJobs(ctx context.Context, userID string) ([]model.JobRecord, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+jobColumns+`
		FROM jobs
		WHERE user_id = $1::uuid AND deleted_at IS NULL
		ORDER BY created_at DESC
		LIMIT 200`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("list jobs: %w", err)
	}
	defer rows.Close()

	jobs := make([]model.JobRecord, 0)
	for rows.Next() {
		job, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		jobs = append(jobs, job)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate jobs: %w", err)
	}
	return jobs, nil
}

// GetJob returns the job when it belongs to the caller (user, API key, or demo token hash).
func (s *Store) GetJob(ctx context.Context, id, userID, apiKeyID, demoTokenHash string) (model.JobRecord, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT `+jobColumns+`
		FROM jobs
		WHERE id = $1::uuid
		  AND deleted_at IS NULL
		  AND expires_at > NOW()
		  AND (
			user_id = NULLIF($2, '')::uuid
			OR api_key_id = NULLIF($3, '')::uuid
			OR ($4 <> '' AND demo_token_hash = $4)
		  )`,
		id,
		userID,
		apiKeyID,
		demoTokenHash,
	)
	return scanJob(row)
}

// ListJobFindings returns findings for a job, oldest first.
func (s *Store) ListJobFindings(ctx context.Context, jobID string) ([]model.Finding, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, job_id::text, page, finding_type, layer, severity,
		       region_hint, excerpt, action_taken, created_at
		FROM job_findings
		WHERE job_id = $1::uuid
		ORDER BY created_at ASC, id ASC`,
		jobID,
	)
	if err != nil {
		return nil, fmt.Errorf("list job findings: %w", err)
	}
	defer rows.Close()

	findings := make([]model.Finding, 0)
	for rows.Next() {
		var f model.Finding
		if err := rows.Scan(&f.ID, &f.JobID, &f.Page, &f.FindingType, &f.Layer, &f.Severity,
			&f.RegionHint, &f.Excerpt, &f.ActionTaken, &f.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan job finding: %w", err)
		}
		findings = append(findings, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate job findings: %w", err)
	}
	return findings, nil
}

// SoftDeleteJob marks the job deleted when it belongs to the caller; returns ErrNotFound otherwise.
func (s *Store) SoftDeleteJob(ctx context.Context, id, userID, apiKeyID, demoTokenHash string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE jobs
		SET deleted_at = NOW(),
		    raw_object_key = NULL,
		    clean_object_key = NULL,
		    xray_object_key = NULL,
		    markdown_object_key = NULL,
		    report_object_key = NULL
		WHERE id = $1::uuid
		  AND deleted_at IS NULL
		  AND (
			user_id = NULLIF($2, '')::uuid
			OR api_key_id = NULLIF($3, '')::uuid
			OR ($4 <> '' AND demo_token_hash = $4)
		  )`,
		id,
		userID,
		apiKeyID,
		demoTokenHash,
	)
	if err != nil {
		return fmt.Errorf("soft delete job: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteJob(ctx context.Context, id string) error {
	if _, err := s.pool.Exec(ctx, `
		DELETE FROM jobs
		WHERE id = $1::uuid`,
		id,
	); err != nil {
		return fmt.Errorf("delete job: %w", err)
	}
	return nil
}

func (s *Store) MarkJobDeleted(ctx context.Context, id string) error {
	if _, err := s.pool.Exec(ctx, `
		UPDATE jobs
		SET deleted_at = COALESCE(deleted_at, NOW()),
		    raw_object_key = NULL,
		    clean_object_key = NULL,
		    xray_object_key = NULL,
		    markdown_object_key = NULL,
		    report_object_key = NULL
		WHERE id = $1::uuid`,
		id,
	); err != nil {
		return fmt.Errorf("mark job deleted: %w", err)
	}
	return nil
}
