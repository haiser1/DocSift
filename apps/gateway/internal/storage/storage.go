package storage

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"time"
)

var (
	ErrNotFound   = errors.New("object not found")
	ErrInvalidKey = errors.New("invalid object key")
)

// Storage is the object storage contract shared by R2 and the local-disk fallback.
type Storage interface {
	Backend() string
	Put(ctx context.Context, key string, r io.Reader, size int64, contentType string) error
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	Delete(ctx context.Context, key string) error
	// PresignGet returns a time-limited download URL. Local-disk storage returns
	// an empty URL so callers stream the object through the gateway instead.
	PresignGet(ctx context.Context, key string, expiry time.Duration) (string, error)
	Health(ctx context.Context) error
}

type R2Options struct {
	AccountID       string
	AccessKeyID     string
	SecretAccessKey string
	Bucket          string
}

type Options struct {
	LocalPath string
	R2        R2Options
}

// New selects Cloudflare R2 when every R2 setting is present; otherwise it falls
// back to local disk and emits a structured warning.
func New(ctx context.Context, opts Options, logger *slog.Logger) (Storage, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if opts.R2.AccountID != "" && opts.R2.AccessKeyID != "" && opts.R2.SecretAccessKey != "" && opts.R2.Bucket != "" {
		store, err := NewR2(ctx, opts.R2)
		if err != nil {
			return nil, err
		}
		logger.Info("storage.mode=r2", "bucket", opts.R2.Bucket)
		return store, nil
	}
	logger.Warn("storage.mode=local_fallback",
		"reason", "one or more R2_* environment variables are missing",
		"path", opts.LocalPath,
	)
	return NewLocal(opts.LocalPath)
}
