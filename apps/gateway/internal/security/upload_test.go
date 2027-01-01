package security

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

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
		{"pdf", []byte("%PDF-1.7\n1 0 obj << /Type /Page >> endobj\n%%EOF"), 3, "application/pdf", "pdf", nil},
		{"pdf two pages", []byte("%PDF-1.4\n/Type /Page\n/Type/Page\n"), 3, "application/pdf", "pdf", nil},
		{"empty", nil, 3, "", "", ErrUnsupportedFileType},
		{"text", []byte("not a document"), 3, "", "", ErrUnsupportedFileType},
		{"fake pdf extension content", []byte("PK\x03\x04zip"), 3, "", "", ErrUnsupportedFileType},
		{"malformed pdf header", []byte("%PDF-x.y\n"), 3, "", "", ErrInvalidPDF},
		{"pdf too many pages", []byte("%PDF-1.7\n/Type /Page\n/Type /Page\n/Type /Page\n/Type /Page\n"), 3, "", "", ErrPDFTooManyPages},
		{"pdf declared too many pages", []byte("%PDF-1.7\n1 0 obj << /Type /Pages /Count 10 >> endobj"), 3, "", "", ErrPDFTooManyPages},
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
	info, err := InspectUpload([]byte("%PDF-1.7\n/Type /Page\n/Type /Page\n"), 5)
	if err != nil {
		t.Fatal(err)
	}
	if info.PageCount == nil || *info.PageCount != 2 {
		t.Errorf("PageCount = %v, want 2", info.PageCount)
	}
	info, err = InspectUpload([]byte("%PDF-1.7\nno page objects\n"), 5)
	if err != nil {
		t.Fatal(err)
	}
	if info.PageCount != nil {
		t.Errorf("PageCount = %v, want nil", *info.PageCount)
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
