package security

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/google/uuid"
)

// NewObjectKey returns a random storage key under prefix. It never incorporates a
// user-supplied filename; ext is only an optional validated extension hint.
func NewObjectKey(prefix, ext string) (string, error) {
	if !isSafeSegment(prefix) {
		return "", errors.New("invalid object key prefix")
	}
	ext = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(ext), "."))
	if ext != "" && (!isSafeSegment(ext) || len(ext) > 10) {
		return "", errors.New("invalid object key extension")
	}
	key := prefix + "/" + uuid.NewString()
	if ext != "" {
		key += "." + ext
	}
	return key, nil
}

// HashClientIP hashes a client IP so raw addresses are not stored in Redis or job rows.
func HashClientIP(ip string) string {
	sum := sha256.Sum256([]byte(ip))
	return hex.EncodeToString(sum[:])
}

func isSafeSegment(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_') {
			return false
		}
	}
	return true
}
