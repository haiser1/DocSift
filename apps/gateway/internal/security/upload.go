package security

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	pdfapi "github.com/pdfcpu/pdfcpu/pkg/api"
	pdfmodel "github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
)

var (
	ErrUnsupportedFileType = errors.New("unsupported file type")
	ErrInvalidPDF          = errors.New("invalid PDF")
	ErrPDFTooManyPages     = errors.New("PDF page limit exceeded")
	ErrPDFBomb             = errors.New("PDF bomb detected")
)

const (
	maxPDFDeclaredPages = 10000
	maxFilenameRunes    = 255
	pdfParseTimeout     = 5 * time.Second
)

var (
	pdfHeaderPattern = regexp.MustCompile(`^%PDF-[0-9]+\.[0-9]+`)
	pdfCountPattern  = regexp.MustCompile(`/Count\s+([0-9]+)`)
)

var (
	pngSignature = []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}
	webpRIFF     = []byte("RIFF")
	webpTag      = []byte("WEBP")
	pdfPrefix    = []byte("%PDF-")
)

type UploadInfo struct {
	MimeType  string
	Extension string
	PageCount *int
}

// InspectUpload detects PDF/PNG/JPEG/WebP from magic bytes and applies basic PDF safety checks.
func InspectUpload(data []byte, maxPDFPages int) (UploadInfo, error) {
	if len(data) == 0 {
		return UploadInfo{}, ErrUnsupportedFileType
	}
	if bytes.HasPrefix(data, pdfPrefix) {
		head := data
		if len(head) > 64 {
			head = head[:64]
		}
		if !pdfHeaderPattern.Match(head) {
			return UploadInfo{}, ErrInvalidPDF
		}
		maxDeclared := 0
		for _, match := range pdfCountPattern.FindAllSubmatch(data, -1) {
			n, err := strconv.Atoi(string(match[1]))
			if err != nil {
				continue
			}
			if n > maxDeclared {
				maxDeclared = n
			}
		}
		if maxDeclared > maxPDFDeclaredPages {
			return UploadInfo{}, ErrPDFBomb
		}
		conf := pdfmodel.NewStatelessConfiguration()
		conf.Limits.MaxInputBytes = int64(len(data))
		ctx, cancel := context.WithTimeout(context.Background(), pdfParseTimeout)
		defer cancel()
		pageCount, err := pdfapi.PageCount(ctx, bytes.NewReader(data), conf)
		if err != nil {
			return UploadInfo{}, fmt.Errorf("%w: %v", ErrInvalidPDF, err)
		}
		if maxPDFPages > 0 && pageCount > maxPDFPages {
			return UploadInfo{}, ErrPDFTooManyPages
		}
		info := UploadInfo{MimeType: "application/pdf", Extension: "pdf", PageCount: &pageCount}
		return info, nil
	}
	if bytes.HasPrefix(data, pngSignature) {
		return UploadInfo{MimeType: "image/png", Extension: "png"}, nil
	}
	if len(data) >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF {
		return UploadInfo{MimeType: "image/jpeg", Extension: "jpg"}, nil
	}
	if len(data) >= 12 && bytes.Equal(data[:4], webpRIFF) && bytes.Equal(data[8:12], webpTag) {
		return UploadInfo{MimeType: "image/webp", Extension: "webp"}, nil
	}
	return UploadInfo{}, ErrUnsupportedFileType
}

// SanitizeFilename strips path segments and control characters from an uploaded filename.
func SanitizeFilename(raw string) string {
	name := strings.TrimSpace(raw)
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	var b strings.Builder
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	name = strings.TrimSpace(b.String())
	if name == "" || name == "." || name == ".." {
		return "document"
	}
	if utf8.RuneCountInString(name) > maxFilenameRunes {
		runes := []rune(name)
		name = string(runes[:maxFilenameRunes])
	}
	return name
}
