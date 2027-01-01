package storage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/docsift/gateway/internal/model"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestLocalPutGetDeleteAndPermissions(t *testing.T) {
	root := filepath.Join(t.TempDir(), "store")
	store, err := NewLocal(root)
	if err != nil {
		t.Fatalf("NewLocal() error = %v", err)
	}
	ctx := context.Background()
	key := "uploads/abc.pdf"
	body := []byte("hello pdf")

	if err := store.Put(ctx, key, bytes.NewReader(body), int64(len(body)), "application/pdf"); err != nil {
		t.Fatalf("Put() error = %v", err)
	}

	rootInfo, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	if rootInfo.Mode().Perm() != 0o700 {
		t.Errorf("root mode = %o, want 700", rootInfo.Mode().Perm())
	}
	fileInfo, err := os.Stat(filepath.Join(root, filepath.FromSlash(key)))
	if err != nil {
		t.Fatal(err)
	}
	if fileInfo.Mode().Perm() != 0o600 {
		t.Errorf("object mode = %o, want 600", fileInfo.Mode().Perm())
	}
	dirInfo, err := os.Stat(filepath.Dir(filepath.Join(root, filepath.FromSlash(key))))
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Errorf("object dir mode = %o, want 700", dirInfo.Mode().Perm())
	}

	rc, err := store.Get(ctx, key)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Errorf("Get() body = %q, want %q", got, body)
	}

	if url, err := store.PresignGet(ctx, key, time.Hour); err != nil || url != "" {
		t.Errorf("PresignGet() = (%q, %v), want (\"\", nil)", url, err)
	}
	if err := store.Health(ctx); err != nil {
		t.Errorf("Health() error = %v", err)
	}
	if store.Backend() != "local" {
		t.Errorf("Backend() = %q, want local", store.Backend())
	}

	if err := store.Delete(ctx, key); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if _, err := store.Get(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get() after delete error = %v, want ErrNotFound", err)
	}
	if err := store.Delete(ctx, key); err != nil {
		t.Errorf("second Delete() error = %v, want nil", err)
	}
}

func TestLocalPutSizeMismatch(t *testing.T) {
	store, err := NewLocal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	err = store.Put(ctx, "uploads/mismatch.pdf", strings.NewReader("abc"), 10, "")
	if err == nil {
		t.Fatal("Put() expected size mismatch error")
	}
	if _, err := store.Get(ctx, "uploads/mismatch.pdf"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get() after failed Put error = %v, want ErrNotFound", err)
	}
}

func TestLocalRejectsPathTraversal(t *testing.T) {
	store, err := NewLocal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	badKeys := []string{
		"", "..", ".", "../escape.txt", "a/../../escape.txt",
		"/etc/passwd", `a\b`, "uploads/..", "uploads/./../x",
	}
	for _, key := range badKeys {
		if err := store.Put(ctx, key, strings.NewReader("x"), 1, ""); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("Put(%q) error = %v, want ErrInvalidKey", key, err)
		}
		if _, err := store.Get(ctx, key); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("Get(%q) error = %v, want ErrInvalidKey", key, err)
		}
		if err := store.Delete(ctx, key); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("Delete(%q) error = %v, want ErrInvalidKey", key, err)
		}
		if _, err := store.PresignGet(ctx, key, time.Minute); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("PresignGet(%q) error = %v, want ErrInvalidKey", key, err)
		}
	}
}

func TestStorageFactorySelection(t *testing.T) {
	ctx := context.Background()
	logger := testLogger()

	local, err := New(ctx, Options{LocalPath: filepath.Join(t.TempDir(), "local")}, logger)
	if err != nil {
		t.Fatalf("New() local fallback error = %v", err)
	}
	if local.Backend() != "local" {
		t.Errorf("Backend() = %q, want local", local.Backend())
	}

	r2, err := New(ctx, Options{
		LocalPath: filepath.Join(t.TempDir(), "unused"),
		R2: R2Options{
			AccountID:       "acct",
			AccessKeyID:     "key",
			SecretAccessKey: "secret",
			Bucket:          "bucket",
		},
	}, logger)
	if err != nil {
		t.Fatalf("New() r2 error = %v", err)
	}
	if r2.Backend() != "r2" {
		t.Errorf("Backend() = %q, want r2", r2.Backend())
	}

	partial, err := New(ctx, Options{
		LocalPath: filepath.Join(t.TempDir(), "partial"),
		R2:        R2Options{AccountID: "acct", AccessKeyID: "key", SecretAccessKey: "secret"},
	}, logger)
	if err != nil {
		t.Fatalf("New() partial R2 error = %v", err)
	}
	if partial.Backend() != "local" {
		t.Errorf("Backend() with missing bucket = %q, want local", partial.Backend())
	}
}

type fakeStorage struct {
	deleted map[string]bool
	fail    map[string]error
}

func (f *fakeStorage) Backend() string { return "local" }
func (f *fakeStorage) Put(context.Context, string, io.Reader, int64, string) error {
	return nil
}
func (f *fakeStorage) Get(context.Context, string) (io.ReadCloser, error) { return nil, ErrNotFound }
func (f *fakeStorage) Delete(_ context.Context, key string) error {
	if err := f.fail[key]; err != nil {
		return err
	}
	f.deleted[key] = true
	return nil
}
func (f *fakeStorage) PresignGet(context.Context, string, time.Duration) (string, error) {
	return "", nil
}
func (f *fakeStorage) Health(context.Context) error { return nil }

type fakeExpiredRepo struct {
	jobs      []model.ExpiredJob
	listErr   error
	marked    map[string]bool
	lastLimit int
}

func (f *fakeExpiredRepo) ListExpiredJobs(_ context.Context, limit int) ([]model.ExpiredJob, error) {
	f.lastLimit = limit
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.jobs, nil
}

func (f *fakeExpiredRepo) MarkJobDeleted(_ context.Context, id string) error {
	f.marked[id] = true
	return nil
}

func TestSweeperPurgesObjectsAndMarksJobsDeleted(t *testing.T) {
	store := &fakeStorage{
		deleted: map[string]bool{},
		fail: map[string]error{
			"artifacts/bad-clean": errors.New("disk full"),
			"uploads/missing":     ErrNotFound,
		},
	}
	repository := &fakeExpiredRepo{
		marked: map[string]bool{},
		jobs: []model.ExpiredJob{
			{ID: "job-1", RawObjectKey: "uploads/1", CleanObjectKey: "artifacts/1", XRayObjectKey: "xray/1", MarkdownObjectKey: "markdown/1", ReportObjectKey: "reports/1"},
			{ID: "job-2", RawObjectKey: "uploads/missing"},
			{ID: "job-3", RawObjectKey: "uploads/3", CleanObjectKey: "artifacts/bad-clean"},
			{ID: "job-4"},
		},
	}
	sweeper := NewSweeper(store, repository, time.Minute, testLogger())

	if got := sweeper.SweepOnce(context.Background()); got != 3 {
		t.Fatalf("SweepOnce() = %d, want 3", got)
	}
	for _, id := range []string{"job-1", "job-2", "job-4"} {
		if !repository.marked[id] {
			t.Errorf("job %s was not marked deleted", id)
		}
	}
	if repository.marked["job-3"] {
		t.Error("job-3 was marked deleted despite a failed object delete")
	}
	for _, key := range []string{"uploads/1", "artifacts/1", "xray/1", "markdown/1", "reports/1", "uploads/3"} {
		if !store.deleted[key] {
			t.Errorf("object %q was not deleted", key)
		}
	}
	if repository.lastLimit != 100 {
		t.Errorf("ListExpiredJobs limit = %d, want 100", repository.lastLimit)
	}
}

func TestSweeperHandlesListError(t *testing.T) {
	repository := &fakeExpiredRepo{marked: map[string]bool{}, listErr: errors.New("db down")}
	sweeper := NewSweeper(&fakeStorage{deleted: map[string]bool{}}, repository, time.Minute, testLogger())
	if got := sweeper.SweepOnce(context.Background()); got != 0 {
		t.Errorf("SweepOnce() = %d, want 0", got)
	}
	if len(repository.marked) != 0 {
		t.Error("no jobs should be marked when listing fails")
	}
}
