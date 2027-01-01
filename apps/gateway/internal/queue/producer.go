package queue

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/redis/go-redis/v9"
)

const (
	StreamName          = "docsift:jobs"
	ConsumerGroup       = "docsift-workers"
	payloadField        = "payload"
	defaultStreamMaxLen = 10000
)

type Job struct {
	JobID                string   `json:"job_id"`
	StorageKey           string   `json:"storage_key"`
	Profile              string   `json:"profile"`
	MimeType             string   `json:"mime_type"`
	ScanURLs             []string `json:"scan_urls"`
	DeleteRawImmediately bool     `json:"delete_raw_immediately"`
}

type Producer struct {
	rdb    redis.Cmdable
	maxLen int64
}

func NewProducer(rdb redis.Cmdable) *Producer {
	return &Producer{rdb: rdb, maxLen: defaultStreamMaxLen}
}

// Enqueue appends one metadata-only JSON job entry to the docsift:jobs stream.
func (p *Producer) Enqueue(ctx context.Context, job Job) error {
	if p == nil || p.rdb == nil {
		return errors.New("queue is not configured")
	}
	if job.ScanURLs == nil {
		job.ScanURLs = []string{}
	}
	payload, err := json.Marshal(job)
	if err != nil {
		return err
	}
	maxLen := p.maxLen
	if maxLen <= 0 {
		maxLen = defaultStreamMaxLen
	}
	return p.rdb.XAdd(ctx, &redis.XAddArgs{
		Stream: StreamName,
		MaxLen: maxLen,
		Approx: true,
		Values: map[string]any{payloadField: string(payload)},
	}).Err()
}
