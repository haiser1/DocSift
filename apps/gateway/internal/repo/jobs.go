package repo

import (
	"context"
	"fmt"

	"github.com/docsift/gateway/internal/model"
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
		WHERE expires_at <= NOW() AND deleted_at IS NULL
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
		SET deleted_at = NOW()
		WHERE id = $1::uuid AND deleted_at IS NULL`,
		id,
	); err != nil {
		return fmt.Errorf("mark job deleted: %w", err)
	}
	return nil
}
