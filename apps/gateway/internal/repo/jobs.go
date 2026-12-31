package repo

import (
	"context"
	"fmt"

	"github.com/docsift/gateway/internal/model"
)

func (s *Store) ListExpiredJobs(ctx context.Context, limit int) ([]model.ExpiredJob, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id::text,
		       COALESCE(raw_object_key, ''),
		       COALESCE(clean_object_key, ''),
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
		if err := rows.Scan(&j.ID, &j.RawObjectKey, &j.CleanObjectKey, &j.ReportObjectKey); err != nil {
			return nil, fmt.Errorf("scan expired job: %w", err)
		}
		jobs = append(jobs, j)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate expired jobs: %w", err)
	}
	return jobs, nil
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
