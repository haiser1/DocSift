package config

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultTTLHours = 24
	MinTTLHours     = 1
	MaxTTLHours     = 168
)

type Config struct {
	Env             string
	Port            string
	DatabaseURL     string
	RedisURL        string
	PublicBaseURL   string
	WebBaseURL      string
	JWTSecret       []byte
	JWTEphemeral    bool
	AccessTokenTTL  time.Duration
	RefreshTokenTTL time.Duration

	GoogleClientID     string
	GoogleClientSecret string
	GoogleRedirectURL  string
	CookieSecure       bool

	DefaultTTLHours  int
	TTLSweepInterval time.Duration
	AuthRateLimitRPM int
	DemoRateLimitRPM int

	LocalStoragePath  string
	R2AccountID       string
	R2AccessKeyID     string
	R2SecretAccessKey string
	R2BucketName      string
}

// UseR2 is true only when every Cloudflare R2 setting is populated.
func (c Config) UseR2() bool {
	return c.R2AccountID != "" && c.R2AccessKeyID != "" && c.R2SecretAccessKey != "" && c.R2BucketName != ""
}

// R2Endpoint returns the S3-compatible Cloudflare R2 endpoint.
func (c Config) R2Endpoint() string {
	return "https://" + c.R2AccountID + ".r2.cloudflarestorage.com"
}

// OAuthConfigured reports whether Google OAuth credentials were provided.
func (c Config) OAuthConfigured() bool {
	return c.GoogleClientID != "" && c.GoogleClientSecret != ""
}

func Load() (Config, error) {
	cfg := Config{
		Env:                envOr("ENV", "development"),
		Port:               envOr("PORT", "8080"),
		DatabaseURL:        envOr("DATABASE_URL", "postgres://docsift:docsift@localhost:5432/docsift?sslmode=disable"),
		RedisURL:           envOr("REDIS_URL", "redis://localhost:6379/0"),
		PublicBaseURL:      strings.TrimRight(envOr("PUBLIC_BASE_URL", "http://localhost:8080"), "/"),
		WebBaseURL:         strings.TrimRight(envOr("WEB_BASE_URL", "http://localhost:3000"), "/"),
		AccessTokenTTL:     15 * time.Minute,
		RefreshTokenTTL:    7 * 24 * time.Hour,
		GoogleClientID:     strings.TrimSpace(os.Getenv("GOOGLE_CLIENT_ID")),
		GoogleClientSecret: strings.TrimSpace(os.Getenv("GOOGLE_CLIENT_SECRET")),
		LocalStoragePath:   envOr("LOCAL_STORAGE_PATH", "/data/docsift-storage"),
		R2AccountID:        strings.TrimSpace(os.Getenv("R2_ACCOUNT_ID")),
		R2AccessKeyID:      strings.TrimSpace(os.Getenv("R2_ACCESS_KEY_ID")),
		R2SecretAccessKey:  strings.TrimSpace(os.Getenv("R2_SECRET_ACCESS_KEY")),
		R2BucketName:       strings.TrimSpace(os.Getenv("R2_BUCKET_NAME")),
	}

	if err := validateBaseURL("PUBLIC_BASE_URL", cfg.PublicBaseURL); err != nil {
		return Config{}, err
	}
	if err := validateBaseURL("WEB_BASE_URL", cfg.WebBaseURL); err != nil {
		return Config{}, err
	}
	if cfg.PublicBaseURL == "" {
		cfg.PublicBaseURL = "http://localhost:8080"
	}
	if cfg.WebBaseURL == "" {
		cfg.WebBaseURL = "http://localhost:3000"
	}

	cfg.GoogleRedirectURL = strings.TrimSpace(os.Getenv("GOOGLE_REDIRECT_URL"))
	if cfg.GoogleRedirectURL == "" {
		cfg.GoogleRedirectURL = cfg.PublicBaseURL + "/v1/auth/google/callback"
	} else if err := validateBaseURL("GOOGLE_REDIRECT_URL", cfg.GoogleRedirectURL); err != nil {
		return Config{}, err
	}

	secret := strings.TrimSpace(os.Getenv("JWT_SECRET"))
	switch {
	case secret != "" && len(secret) < 32:
		return Config{}, errors.New("JWT_SECRET must be at least 32 characters")
	case secret != "":
		cfg.JWTSecret = []byte(secret)
	case cfg.Env == "production":
		return Config{}, errors.New("JWT_SECRET is required when ENV=production")
	default:
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return Config{}, fmt.Errorf("generate ephemeral JWT secret: %w", err)
		}
		cfg.JWTSecret = buf
		cfg.JWTEphemeral = true
	}

	secure, err := envBool("COOKIE_SECURE", strings.HasPrefix(cfg.PublicBaseURL, "https://"))
	if err != nil {
		return Config{}, err
	}
	cfg.CookieSecure = secure

	ttl, err := envInt("DEFAULT_TTL_HOURS", DefaultTTLHours)
	if err != nil {
		return Config{}, err
	}
	if ttl < MinTTLHours || ttl > MaxTTLHours {
		return Config{}, fmt.Errorf("DEFAULT_TTL_HOURS must be between %d and %d", MinTTLHours, MaxTTLHours)
	}
	cfg.DefaultTTLHours = ttl

	sweep, err := envDuration("TTL_SWEEP_INTERVAL", 15*time.Minute)
	if err != nil {
		return Config{}, err
	}
	if sweep <= 0 {
		return Config{}, errors.New("TTL_SWEEP_INTERVAL must be positive")
	}
	cfg.TTLSweepInterval = sweep

	authRPM, err := envInt("AUTH_RATE_LIMIT_RPM", 30)
	if err != nil {
		return Config{}, err
	}
	if authRPM < 1 || authRPM > 10000 {
		return Config{}, errors.New("AUTH_RATE_LIMIT_RPM must be between 1 and 10000")
	}
	cfg.AuthRateLimitRPM = authRPM

	demoRPM, err := envInt("DEMO_RATE_LIMIT_RPM", 10)
	if err != nil {
		return Config{}, err
	}
	if demoRPM < 1 || demoRPM > 10000 {
		return Config{}, errors.New("DEMO_RATE_LIMIT_RPM must be between 1 and 10000")
	}
	cfg.DemoRateLimitRPM = demoRPM

	return cfg, nil
}

func validateBaseURL(name, raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s must be an absolute http(s) URL", name)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%s must not contain a query or fragment", name)
	}
	return nil
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer", key)
	}
	return v, nil
}

func envBool(key string, fallback bool) (bool, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("%s must be true or false", key)
	}
	return v, nil
}

func envDuration(key string, fallback time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	v, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("%s must be a duration such as 15m", key)
	}
	return v, nil
}
