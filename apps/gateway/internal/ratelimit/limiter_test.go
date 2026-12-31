package ratelimit

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func newTestLimiter(t *testing.T) (*Limiter, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return New(client), mr
}

func TestAllowFixedWindow(t *testing.T) {
	limiter, mr := newTestLimiter(t)
	ctx := context.Background()

	for i := 1; i <= 2; i++ {
		res, err := limiter.Allow(ctx, "auth:abc", 2, time.Minute)
		if err != nil {
			t.Fatalf("Allow() call %d error = %v", i, err)
		}
		if !res.Allowed || res.Count != int64(i) || res.Limit != 2 {
			t.Errorf("Allow() call %d = %+v", i, res)
		}
		if res.Remaining != 2-i {
			t.Errorf("call %d remaining = %d, want %d", i, res.Remaining, 2-i)
		}
	}

	res, err := limiter.Allow(ctx, "auth:abc", 2, time.Minute)
	if err != nil {
		t.Fatalf("Allow() over limit error = %v", err)
	}
	if res.Allowed || res.Count != 3 || res.Remaining != 0 {
		t.Errorf("Allow() over limit = %+v", res)
	}
	if res.RetryAfter <= 0 || res.RetryAfter > time.Minute {
		t.Errorf("RetryAfter = %v, want (0, 1m]", res.RetryAfter)
	}

	other, err := limiter.Allow(ctx, "auth:other", 2, time.Minute)
	if err != nil || !other.Allowed || other.Count != 1 {
		t.Errorf("other key result = %+v err=%v", other, err)
	}

	mr.FastForward(61 * time.Second)
	reset, err := limiter.Allow(ctx, "auth:abc", 2, time.Minute)
	if err != nil || !reset.Allowed || reset.Count != 1 {
		t.Errorf("after window result = %+v err=%v", reset, err)
	}
}

func TestAllowValidation(t *testing.T) {
	limiter, _ := newTestLimiter(t)
	ctx := context.Background()

	if _, err := limiter.Allow(ctx, "", 1, time.Minute); err == nil {
		t.Error("expected error for empty key")
	}
	if _, err := limiter.Allow(ctx, "k", 0, time.Minute); err == nil {
		t.Error("expected error for zero limit")
	}
	if _, err := limiter.Allow(ctx, "k", 1, 0); err == nil {
		t.Error("expected error for zero window")
	}
}

func TestAllowRedisError(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	_ = client.Close()
	limiter := New(client)
	if _, err := limiter.Allow(context.Background(), "k", 1, time.Minute); err == nil {
		t.Error("expected error when Redis is unavailable")
	}
}
