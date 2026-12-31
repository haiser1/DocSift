package security

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

const (
	APIKeyScheme       = "ds_live"
	apiKeyPrefixLength = 8
	apiKeySecretLength = 43 // 43 base62 chars ~= 256 bits
	base62Alphabet     = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

// GenerateAPIKey returns the full plaintext key (shown once), its 8-char prefix, and its SHA-256 hash.
func GenerateAPIKey() (full, prefix, hash string, err error) {
	prefix, err = randomBase62(apiKeyPrefixLength)
	if err != nil {
		return "", "", "", err
	}
	secret, err := randomBase62(apiKeySecretLength)
	if err != nil {
		return "", "", "", err
	}
	full = APIKeyScheme + "_" + prefix + "_" + secret
	return full, prefix, HashToken(full), nil
}

// HashToken returns the lowercase hex SHA-256 digest of a token or API key.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// LooksLikeAPIKey performs a cheap format check before hitting the database.
func LooksLikeAPIKey(raw string) bool {
	rest, ok := strings.CutPrefix(raw, APIKeyScheme+"_")
	if !ok {
		return false
	}
	prefix, secret, ok := strings.Cut(rest, "_")
	if !ok || len(prefix) != apiKeyPrefixLength || len(secret) != apiKeySecretLength {
		return false
	}
	return isBase62(prefix) && isBase62(secret)
}

func isBase62(s string) bool {
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if !((ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')) {
			return false
		}
	}
	return true
}

func randomBase62(n int) (string, error) {
	if n <= 0 {
		return "", errors.New("length must be positive")
	}
	const rejectionLimit = 248 // 62 * 4, largest multiple of 62 <= 256
	out := make([]byte, 0, n)
	buf := make([]byte, 64)
	for len(out) < n {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if b >= rejectionLimit {
				continue
			}
			out = append(out, base62Alphabet[int(b)%len(base62Alphabet)])
			if len(out) == n {
				break
			}
		}
	}
	return string(out), nil
}
