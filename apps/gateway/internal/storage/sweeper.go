package storage

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/docsift/gateway/internal/model"
)

type ExpiredJobStore interface {
	ListExpiredJobs(ctx context.Context, limit int) ([]model.ExpiredJob, error)
	MarkJobDeleted(ctx context.Context, id string) error
}

// Sweeper deletes stored objects for jobs past expires_at and then marks the job deleted.
type Sweeper struct {
	storage   Storage
	repo      ExpiredJobStore
	interval  time.Duration
	batchSize int
	logger    *slog.Logger
}

func NewSweeper(store Storage, repo ExpiredJobStore, interval time.Duration, logger *slog.Logger) *Sweeper {
	if logger == nil {
		logger = slog.Default()
	}
	if interval <= 0 {
		interval = 15 * time.Minute
	}
	return &Sweeper{storage: store, repo: repo, interval: interval, batchSize: 100, logger: logger}
}

func (s *Sweeper) Run(ctx context.Context) {
	s.SweepOnce(ctx)
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.SweepOnce(ctx)
		}
	}
}

// SweepOnce purges one batch of expired jobs and returns how many jobs were marked deleted.
func (s *Sweeper) SweepOnce(ctx context.Context) int {
	jobs, err := s.repo.ListExpiredJobs(ctx, s.batchSize)
	if err != nil {
		if ctx.Err() == nil {
			s.logger.Error("ttl.list_failed", "error", err)
		}
		return 0
	}
	deleted := 0
	for _, job := range jobs {
		if err := s.purgeJob(ctx, job); err != nil {
			if ctx.Err() == nil {
				s.logger.Error("ttl.purge_failed", "job_id", job.ID, "error", err)
			}
			continue
		}
		deleted++
	}
	if deleted > 0 {
		s.logger.Info("ttl.swept", "deleted", deleted, "expired_found", len(jobs))
	}
	return deleted
}

func (s *Sweeper) purgeJob(ctx context.Context, job model.ExpiredJob) error {
	for _, key := range []string{job.RawObjectKey, job.CleanObjectKey, job.XRayObjectKey, job.MarkdownObjectKey, job.ReportObjectKey} {
		if key == "" {
			continue
		}
		if err := s.storage.Delete(ctx, key); err != nil && !errors.Is(err, ErrNotFound) {
			return fmt.Errorf("delete object %q: %w", key, err)
		}
	}
	if err := s.repo.MarkJobDeleted(ctx, job.ID); err != nil {
		return fmt.Errorf("mark job deleted: %w", err)
	}
	return nil
}
