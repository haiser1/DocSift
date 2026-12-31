package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const (
	AccessCookieName     = "ds_access"
	RefreshCookieName    = "ds_refresh"
	OAuthStateCookieName = "ds_oauth_state"
	RefreshCookiePath    = "/v1/auth"
	OAuthStateCookiePath = "/v1/auth/google"
)

var ErrInvalidOAuthState = errors.New("invalid oauth state")

type OAuthState struct {
	State     string `json:"state"`
	Verifier  string `json:"verifier"`
	ExpiresAt int64  `json:"exp"`
}

func GenerateState() (string, error) {
	return GenerateOpaqueToken()
}

// GenerateOpaqueToken returns 32 random bytes encoded as unpadded base64url.
func GenerateOpaqueToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// GeneratePKCE returns a verifier and its S256 challenge per RFC 7636.
func GeneratePKCE() (verifier, challenge string, err error) {
	verifier, err = GenerateOpaqueToken()
	if err != nil {
		return "", "", err
	}
	return verifier, PKCEChallenge(verifier), nil
}

func PKCEChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// SignOAuthState signs the JSON state payload with HMAC-SHA256 for the state cookie.
func SignOAuthState(state OAuthState, secret []byte) (string, error) {
	payload, err := json.Marshal(state)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	return encoded + "." + oauthStateMAC(encoded, secret), nil
}

func VerifyOAuthState(value string, secret []byte, now time.Time) (OAuthState, error) {
	encoded, sig, ok := strings.Cut(value, ".")
	if !ok || encoded == "" || sig == "" || strings.Contains(sig, ".") {
		return OAuthState{}, ErrInvalidOAuthState
	}
	gotSig, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil {
		return OAuthState{}, ErrInvalidOAuthState
	}
	wantSig, err := base64.RawURLEncoding.DecodeString(oauthStateMAC(encoded, secret))
	if err != nil || !hmac.Equal(gotSig, wantSig) {
		return OAuthState{}, ErrInvalidOAuthState
	}
	payload, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return OAuthState{}, ErrInvalidOAuthState
	}
	var state OAuthState
	if err := json.Unmarshal(payload, &state); err != nil {
		return OAuthState{}, ErrInvalidOAuthState
	}
	if state.State == "" || state.Verifier == "" || now.Unix() >= state.ExpiresAt {
		return OAuthState{}, ErrInvalidOAuthState
	}
	return state, nil
}

func oauthStateMAC(encoded string, secret []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(encoded))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
