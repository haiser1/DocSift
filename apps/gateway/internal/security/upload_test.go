package security

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestInspectUpload(t *testing.T) {
	png := append([]byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}, []byte("rest")...)
	jpeg := []byte{0xFF, 0xD8, 0xFF, 0xE0, 0x00}
	webp := append([]byte("RIFF\x00\x00\x00\x00WEBP"), []byte("vp8 ")...)

	tests := []struct {
		name     string
		data     []byte
		maxPages int
		wantMIME string
		wantExt  string
		wantErr  error
	}{
		{"png", png, 3, "image/png", "png", nil},
		{"jpeg", jpeg, 3, "image/jpeg", "jpg", nil},
		{"webp", webp, 3, "image/webp", "webp", nil},
		{"pdf one page", readFixture(t, "one-page.pdf"), 3, "application/pdf", "pdf", nil},
		{"pdf object stream", readFixture(t, "two-page-objstm.pdf"), 3, "application/pdf", "pdf", nil},
		{"pdf decoy tokens in content", readFixture(t, "one-page-decoy-tokens.pdf"), 3, "application/pdf", "pdf", nil},
		{"empty", nil, 3, "", "", ErrUnsupportedFileType},
		{"text", []byte("not a document"), 3, "", "", ErrUnsupportedFileType},
		{"fake pdf extension content", []byte("PK\x03\x04zip"), 3, "", "", ErrUnsupportedFileType},
		{"malformed pdf header", []byte("%PDF-x.y\n"), 3, "", "", ErrInvalidPDF},
		{"malformed pdf body", []byte("%PDF-1.7\nno page objects\n"), 3, "", "", ErrInvalidPDF},
		{"pdf too many pages", readFixture(t, "four-pages.pdf"), 3, "", "", ErrPDFTooManyPages},
		{"pdf declared bomb", []byte("%PDF-1.7\n1 0 obj << /Type /Pages /Count 10001 >> endobj"), 3, "", "", ErrPDFBomb},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			info, err := InspectUpload(tc.data, tc.maxPages)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if info.MimeType != tc.wantMIME || info.Extension != tc.wantExt {
				t.Errorf("info = %+v, want mime=%q ext=%q", info, tc.wantMIME, tc.wantExt)
			}
		})
	}
}

func TestInspectUploadPDFPageCount(t *testing.T) {
	for _, tc := range []struct {
		fixture string
		want    int
	}{
		{"one-page.pdf", 1},
		{"one-page-decoy-tokens.pdf", 1},
		{"two-page-objstm.pdf", 2},
		{"four-pages.pdf", 4},
	} {
		info, err := InspectUpload(readFixture(t, tc.fixture), 10)
		if err != nil {
			t.Fatalf("%s: %v", tc.fixture, err)
		}
		if info.PageCount == nil || *info.PageCount != tc.want {
			t.Errorf("%s: PageCount = %v, want %d", tc.fixture, info.PageCount, tc.want)
		}
	}
}

func TestInspectUploadPDFObjectStreamPageLimit(t *testing.T) {
	data := readFixture(t, "two-page-objstm.pdf")
	if bytes.Contains(data, []byte("/Type /Page")) || bytes.Contains(data, []byte("/Count")) {
		t.Fatal("fixture must hide page tree tokens in object streams")
	}
	if _, err := InspectUpload(data, 1); !errors.Is(err, ErrPDFTooManyPages) {
		t.Fatalf("err = %v, want %v", err, ErrPDFTooManyPages)
	}
}

func TestInspectUploadIgnoresDecoyPageTokens(t *testing.T) {
	data := readFixture(t, "one-page-decoy-tokens.pdf")
	if !bytes.Contains(data, []byte("/Type /Page")) || !bytes.Contains(data, []byte("/Count 99")) {
		t.Fatal("fixture must include decoy page tokens")
	}
	info, err := InspectUpload(data, 1)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if info.PageCount == nil || *info.PageCount != 1 {
		t.Errorf("PageCount = %v, want 1", info.PageCount)
	}
}

func TestSanitizeFilename(t *testing.T) {
	long := strings.Repeat("a", 300)
	tests := []struct {
		in, want string
	}{
		{"invoice.pdf", "invoice.pdf"},
		{"../../etc/passwd", "passwd"},
		{`C:\Users\alice\secret.pdf`, "secret.pdf"},
		{"bad\x00name\n.pdf", "badname.pdf"},
		{"  ", "document"},
		{"..", "document"},
		{"", "document"},
		{long, strings.Repeat("a", maxFilenameRunes)},
	}
	for _, tc := range tests {
		if got := SanitizeFilename(tc.in); got != tc.want {
			t.Errorf("SanitizeFilename(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if bytes.Contains([]byte(SanitizeFilename("a/b")), []byte("/")) {
		t.Error("sanitized filename still contains path separator")
	}
}
