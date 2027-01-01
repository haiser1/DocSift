package config

import (
	"strings"
	"testing"
	"time"
)

var envKeys = []string{
	"ENV", "PORT", "DATABASE_URL", "REDIS_URL", "PUBLIC_BASE_URL", "WEB_BASE_URL",
	"JWT_SECRET", "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "GOOGLE_REDIRECT_URL",
	"COOKIE_SECURE", "DEFAULT_TTL_HOURS", "TTL_SWEEP_INTERVAL", "AUTH_RATE_LIMIT_RPM", "DEMO_RATE_LIMIT_RPM",
	"LOCAL_STORAGE_PATH", "R2_ACCOUNT_ID", "R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY", "R2_BUCKET_NAME",
}

func clearEnv(t *testing.T) {
	t.Helper()
	for _, k := range envKeys {
		t.Setenv(k, "")
	}
}

func TestLoadDefaults(t *testing.T) {
	clearEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.DefaultTTLHours != 24 {
		t.Errorf("DefaultTTLHours = %d, want 24", cfg.DefaultTTLHours)
	}
	if cfg.TTLSweepInterval != 15*time.Minute {
		t.Errorf("TTLSweepInterval = %v, want 15m", cfg.TTLSweepInterval)
	}
	if cfg.DemoRateLimitRPM != 10 {
		t.Errorf("DemoRateLimitRPM = %d, want 10", cfg.DemoRateLimitRPM)
	}
	if cfg.UseR2() {
		t.Error("UseR2() = true with empty R2 env, want false")
	}
	if len(cfg.JWTSecret) != 32 || !cfg.JWTEphemeral {
		t.Errorf("ephemeral JWT secret len = %d ephemeral=%v, want 32/true", len(cfg.JWTSecret), cfg.JWTEphemeral)
	}
	if cfg.GoogleRedirectURL != "http://localhost:8080/v1/auth/google/callback" {
		t.Errorf("GoogleRedirectURL = %q", cfg.GoogleRedirectURL)
	}
	if cfg.OAuthConfigured() {
		t.Error("OAuthConfigured() = true with empty credentials")
	}
}

func TestLimitersClampAndValidation(t *testing.T) {
	clearEnv(t)

	for _, raw := range []string{"0", "169", "-1", "abc"} {
		t.Setenv("DEFAULT_TTL_HOURS", raw)
		if _, err := Load(); err == nil {
			t.Errorf("DEFAULT_TTL_HOURS=%q: expected error", raw)
		}
	}
	t.Setenv("DEFAULT_TTL_HOURS", "168")
	cfg, err := Load()
	if err != nil || cfg.DefaultTTLHours != 168 {
		t.Fatalf("DEFAULT_TTL_HOURS=168: cfg=%+v err=%v", cfg.DefaultTTLHours, err)
	}

	for _, raw := range []string{"0", "-1", "10001", "abc"} {
		t.Setenv("DEMO_RATE_LIMIT_RPM", raw)
		if _, err := Load(); err == nil {
			t.Errorf("DEMO_RATE_LIMIT_RPM=%q: expected error", raw)
		}
	}
	t.Setenv("DEMO_RATE_LIMIT_RPM", "25")
	cfg, err = Load()
	if err != nil || cfg.DemoRateLimitRPM != 25 {
		t.Fatalf("DEMO_RATE_LIMIT_RPM=25: cfg=%+v err=%v", cfg.DemoRateLimitRPM, err)
	}
}

func TestJWTSecretRules(t *testing.T) {
	clearEnv(t)
	t.Setenv("JWT_SECRET", "short")
	if _, err := Load(); err == nil {
		t.Error("expected error for short JWT_SECRET")
	}

	clearEnv(t)
	t.Setenv("ENV", "production")
	if _, err := Load(); err == nil {
		t.Error("expected error for missing JWT_SECRET in production")
	}

	clearEnv(t)
	t.Setenv("JWT_SECRET", strings.Repeat("a", 32))
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.JWTEphemeral {
		t.Error("JWTEphemeral = true with explicit secret")
	}
}

func TestR2Selection(t *testing.T) {
	clearEnv(t)
	t.Setenv("R2_ACCOUNT_ID", "acct")
	t.Setenv("R2_ACCESS_KEY_ID", "key")
	t.Setenv("R2_SECRET_ACCESS_KEY", "secret")
	t.Setenv("R2_BUCKET_NAME", "bucket")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.UseR2() {
		t.Error("UseR2() = false with all R2 vars set")
	}
	if got := cfg.R2Endpoint(); got != "https://acct.r2.cloudflarestorage.com" {
		t.Errorf("R2Endpoint() = %q", got)
	}

	t.Setenv("R2_BUCKET_NAME", "")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.UseR2() {
		t.Error("UseR2() = true with one R2 var missing")
	}
}

func TestCookieSecureAndTrailingSlashes(t *testing.T) {
	clearEnv(t)
	t.Setenv("PUBLIC_BASE_URL", "https://docsift.example.com/")
	t.Setenv("WEB_BASE_URL", "https://app.docsift.example.com/")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.CookieSecure {
		t.Error("CookieSecure = false for https PUBLIC_BASE_URL")
	}
	if cfg.PublicBaseURL != "https://docsift.example.com" || cfg.WebBaseURL != "https://app.docsift.example.com" {
		t.Errorf("base URLs not trimmed: %q %q", cfg.PublicBaseURL, cfg.WebBaseURL)
	}
	if cfg.GoogleRedirectURL != "https://docsift.example.com/v1/auth/google/callback" {
		t.Errorf("GoogleRedirectURL = %q", cfg.GoogleRedirectURL)
	}

	t.Setenv("COOKIE_SECURE", "false")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.CookieSecure {
		t.Error("CookieSecure override to false ignored")
	}
}
