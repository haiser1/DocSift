// Package ratelimit implements a Redis-backed fixed-window rate limiter.
package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

var windowScript = redis.NewScript(`
local current = redis.call("INCR", KEYS[1])
if current == 1 then
  redis.call("PEXPIRE", KEYS[1], ARGV[1])
end
local ttl = redis.call("PTTL", KEYS[1])
if ttl < 0 then
  ttl = tonumber(ARGV[1])
end
return {current, ttl}
`)

type Result struct {
	Allowed    bool
	Count      int64
	Limit      int
	Remaining  int
	RetryAfter time.Duration
}

type Limiter struct {
	rdb    redis.Cmdable
	prefix string
}

func New(rdb redis.Cmdable) *Limiter {
	return &Limiter{rdb: rdb, prefix: "ratelimit:"}
}

// Allow increments the counter for key within a fixed window of the given duration.
func (l *Limiter) Allow(ctx context.Context, key string, limit int, window time.Duration) (Result, error) {
	if key == "" {
		return Result{}, errors.New("rate limit key is empty")
	}
	if limit <= 0 {
		return Result{}, errors.New("rate limit must be positive")
	}
	if window < time.Millisecond {
		return Result{}, errors.New("rate limit window must be at least 1ms")
	}

	raw, err := windowScript.Run(ctx, l.rdb, []string{l.prefix + key}, window.Milliseconds()).Slice()
	if err != nil {
		return Result{}, fmt.Errorf("rate limit script: %w", err)
	}
	if len(raw) != 2 {
		return Result{}, errors.New("unexpected rate limit response length")
	}
	count, err := toInt64(raw[0])
	if err != nil {
		return Result{}, err
	}
	ttlMs, err := toInt64(raw[1])
	if err != nil {
		return Result{}, err
	}

	retryAfter := time.Duration(ttlMs) * time.Millisecond
	if retryAfter < 0 {
		retryAfter = window
	}
	remaining := limit - int(count)
	if remaining < 0 {
		remaining = 0
	}
	return Result{
		Allowed:    int(count) <= limit,
		Count:      count,
		Limit:      limit,
		Remaining:  remaining,
		RetryAfter: retryAfter,
	}, nil
}

func toInt64(v any) (int64, error) {
	switch n := v.(type) {
	case int64:
		return n, nil
	case int:
		return int64(n), nil
	case string:
		return strconv.ParseInt(n, 10, 64)
	case []byte:
		return strconv.ParseInt(string(n), 10, 64)
	default:
		return 0, fmt.Errorf("unexpected rate limit value type %T", v)
	}
}
