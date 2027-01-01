package queue

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestProducerEnqueuesMetadataOnlyJSON(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })

	producer := NewProducer(client)
	in := Job{
		JobID:                "job-1",
		StorageKey:           "raw/abc.pdf",
		Profile:              "strict",
		MimeType:             "application/pdf",
		DeleteRawImmediately: true,
	}
	if err := producer.Enqueue(context.Background(), in); err != nil {
		t.Fatalf("Enqueue() error = %v", err)
	}

	entries, err := client.XRange(context.Background(), StreamName, "-", "+").Result()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("stream entries = %d, want 1", len(entries))
	}
	if len(entries[0].Values) != 1 {
		t.Fatalf("stream values = %v, want one payload field", entries[0].Values)
	}
	payload, ok := entries[0].Values["payload"].(string)
	if !ok {
		t.Fatalf("payload type = %T, want string", entries[0].Values["payload"])
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(payload), &decoded); err != nil {
		t.Fatalf("payload is not JSON: %v", err)
	}
	wantKeys := []string{"job_id", "storage_key", "profile", "mime_type", "scan_urls", "delete_raw_immediately"}
	if len(decoded) != len(wantKeys) {
		t.Errorf("payload keys = %v, want exactly %v", decoded, wantKeys)
	}
	for _, key := range wantKeys {
		if _, ok := decoded[key]; !ok {
			t.Errorf("payload missing key %q", key)
		}
	}
	if decoded["job_id"] != in.JobID || decoded["storage_key"] != in.StorageKey || decoded["profile"] != in.Profile ||
		decoded["mime_type"] != in.MimeType || decoded["delete_raw_immediately"] != in.DeleteRawImmediately {
		t.Errorf("payload values = %v", decoded)
	}
	urls, ok := decoded["scan_urls"].([]any)
	if !ok || len(urls) != 0 {
		t.Errorf("scan_urls = %#v, want empty array", decoded["scan_urls"])
	}
}

func TestProducerTrimsStreamToMaxLen(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })

	producer := NewProducer(client)
	producer.maxLen = 2
	for _, id := range []string{"job-1", "job-2", "job-3", "job-4"} {
		if err := producer.Enqueue(context.Background(), Job{JobID: id}); err != nil {
			t.Fatalf("Enqueue(%s) error = %v", id, err)
		}
	}
	entries, err := client.XRange(context.Background(), StreamName, "-", "+").Result()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("stream entries = %d, want 2", len(entries))
	}
	for i, want := range []string{"job-3", "job-4"} {
		var decoded Job
		payload, _ := entries[i].Values["payload"].(string)
		if err := json.Unmarshal([]byte(payload), &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.JobID != want {
			t.Errorf("entry %d job_id = %q, want %q", i, decoded.JobID, want)
		}
	}
}

func TestProducerErrors(t *testing.T) {
	if err := NewProducer(nil).Enqueue(context.Background(), Job{}); err == nil {
		t.Error("nil producer: expected error")
	}
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := NewProducer(client).Enqueue(ctx, Job{JobID: "job-1"}); err == nil {
		t.Error("canceled context: expected error")
	}
}
