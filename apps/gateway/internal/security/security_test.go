package security

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestGenerateAPIKey(t *testing.T) {
	pattern := regexp.MustCompile(`^ds_live_[0-9A-Za-z]{8}_[0-9A-Za-z]{43}$`)
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		full, prefix, hash, err := GenerateAPIKey()
		if err != nil {
			t.Fatalf("GenerateAPIKey() error = %v", err)
		}
		if !pattern.MatchString(full) {
			t.Fatalf("key %q does not match expected format", full)
		}
		if !strings.HasPrefix(full, APIKeyScheme+"_"+prefix+"_") || len(prefix) != 8 {
			t.Errorf("prefix %q not embedded in key %q", prefix, full)
		}
		if hash != HashToken(full) {
			t.Errorf("hash for key %q mismatch", full)
		}
		if !LooksLikeAPIKey(full) {
			t.Errorf("LooksLikeAPIKey(%q) = false", full)
		}
		if seen[full] {
			t.Fatalf("duplicate generated key %q", full)
		}
		seen[full] = true
	}
}

func TestLooksLikeAPIKeyRejectsMalformed(t *testing.T) {
	valid, _, _, err := GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	cases := []string{
		"",
		"ds_live_short",
		"ds_live_abcdefgh_tooshort",
		strings.Replace(valid, "ds_live_", "ds_test_", 1),
		valid + "x",
		valid[:len(valid)-1] + "!",
		"ds_live_abcd_efgh_" + strings.Repeat("A", 43),
	}
	for _, raw := range cases {
		if LooksLikeAPIKey(raw) {
			t.Errorf("LooksLikeAPIKey(%q) = true, want false", raw)
		}
	}
}

func TestHashTokenKnownVector(t *testing.T) {
	got := HashToken("abc")
	want := "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if got != want {
		t.Errorf("HashToken(abc) = %q, want %q", got, want)
	}
}

func TestTokenManagerRoundTrip(t *testing.T) {
	secret := []byte(strings.Repeat("k", 32))
	m := NewTokenManager(secret, 15*time.Minute)
	now := time.Now().UTC().Truncate(time.Second)

	raw, err := m.IssueAccess("user-1", "a@example.com", "Alice", now)
	if err != nil {
		t.Fatalf("IssueAccess() error = %v", err)
	}
	claims, err := m.ParseAccess(raw)
	if err != nil {
		t.Fatalf("ParseAccess() error = %v", err)
	}
	if claims.Subject != "user-1" || claims.Email != "a@example.com" || claims.Name != "Alice" {
		t.Errorf("unexpected claims: %+v", claims)
	}
	if claims.Issuer != TokenIssuer || claims.ID == "" || claims.ExpiresAt == nil {
		t.Errorf("missing registered claims: %+v", claims.RegisteredClaims)
	}
	if got := claims.ExpiresAt.Sub(claims.IssuedAt.Time); got != 15*time.Minute {
		t.Errorf("token lifetime = %v, want 15m", got)
	}
}

func TestTokenManagerRejectsInvalid(t *testing.T) {
	secret := []byte(strings.Repeat("k", 32))
	m := NewTokenManager(secret, 15*time.Minute)

	expired, err := m.IssueAccess("user-1", "a@example.com", "Alice", time.Now().Add(-2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.ParseAccess(expired); err == nil {
		t.Error("expected expired token to be rejected")
	}

	valid, err := m.IssueAccess("user-1", "a@example.com", "Alice", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	other := NewTokenManager([]byte(strings.Repeat("x", 32)), 15*time.Minute)
	if _, err := other.ParseAccess(valid); err == nil {
		t.Error("expected wrong-secret token to be rejected")
	}
	if _, err := m.ParseAccess(valid + "tamper"); err == nil {
		t.Error("expected tampered token to be rejected")
	}
	if _, err := m.ParseAccess(""); err == nil {
		t.Error("expected empty token to be rejected")
	}
}

func TestPKCEChallengeVector(t *testing.T) {
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	want := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if got := PKCEChallenge(verifier); got != want {
		t.Errorf("PKCEChallenge() = %q, want %q", got, want)
	}
	verifier2, challenge, err := GeneratePKCE()
	if err != nil {
		t.Fatalf("GeneratePKCE() error = %v", err)
	}
	if len(verifier2) != 43 || challenge != PKCEChallenge(verifier2) {
		t.Errorf("GeneratePKCE() returned verifier=%q challenge=%q", verifier2, challenge)
	}
}

func TestOAuthStateSigning(t *testing.T) {
	secret := []byte(strings.Repeat("s", 32))
	now := time.Now()
	state := OAuthState{State: "state-abc", Verifier: "verifier-xyz", ExpiresAt: now.Add(10 * time.Minute).Unix()}

	signed, err := SignOAuthState(state, secret)
	if err != nil {
		t.Fatalf("SignOAuthState() error = %v", err)
	}
	got, err := VerifyOAuthState(signed, secret, now)
	if err != nil {
		t.Fatalf("VerifyOAuthState() error = %v", err)
	}
	if got != state {
		t.Errorf("VerifyOAuthState() = %+v, want %+v", got, state)
	}

	if _, err := VerifyOAuthState(signed, []byte(strings.Repeat("z", 32)), now); err == nil {
		t.Error("expected wrong secret to be rejected")
	}
	if _, err := VerifyOAuthState(signed, secret, now.Add(11*time.Minute)); err == nil {
		t.Error("expected expired state to be rejected")
	}
	tampered := "x" + signed
	if _, err := VerifyOAuthState(tampered, secret, now); err == nil {
		t.Error("expected tampered state to be rejected")
	}
	for _, bad := range []string{"", "nodot", ".", "a.b.c", "!!!.!!!"} {
		if _, err := VerifyOAuthState(bad, secret, now); err == nil {
			t.Errorf("VerifyOAuthState(%q) expected error", bad)
		}
	}
}

func TestNewObjectKey(t *testing.T) {
	key, err := NewObjectKey("uploads", ".PDF")
	if err != nil {
		t.Fatalf("NewObjectKey() error = %v", err)
	}
	if !regexp.MustCompile(`^uploads/[0-9a-f-]{36}\.pdf$`).MatchString(key) {
		t.Errorf("NewObjectKey() = %q", key)
	}

	key2, err := NewObjectKey("artifacts", "")
	if err != nil {
		t.Fatalf("NewObjectKey() error = %v", err)
	}
	if !regexp.MustCompile(`^artifacts/[0-9a-f-]{36}$`).MatchString(key2) {
		t.Errorf("NewObjectKey() = %q", key2)
	}

	bad := []struct{ prefix, ext string }{
		{"", "pdf"},
		{"../uploads", "pdf"},
		{"uploads/sub", "pdf"},
		{"uploads", "../../x"},
		{"uploads", "verylongextensionx"},
		{"uploads", "p df"},
	}
	for _, tc := range bad {
		if _, err := NewObjectKey(tc.prefix, tc.ext); err == nil {
			t.Errorf("NewObjectKey(%q, %q) expected error", tc.prefix, tc.ext)
		}
	}
}

func TestHashClientIP(t *testing.T) {
	a := HashClientIP("203.0.113.7")
	b := HashClientIP("203.0.113.7")
	c := HashClientIP("203.0.113.8")
	if a != b || a == c || len(a) != 64 {
		t.Errorf("HashClientIP unexpected results: %q %q %q", a, b, c)
	}
}
