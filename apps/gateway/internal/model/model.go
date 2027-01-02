package model

import (
	"encoding/json"
	"time"
)

type User struct {
	ID          string    `json:"id"`
	GoogleSub   string    `json:"-"`
	Email       string    `json:"email"`
	Name        string    `json:"name"`
	AvatarURL   string    `json:"avatar_url"`
	CreatedAt   time.Time `json:"created_at"`
	LastLoginAt time.Time `json:"last_login_at"`
}

type GoogleIdentity struct {
	Sub           string
	Email         string
	EmailVerified bool
	Name          string
	Picture       string
}

type APIKey struct {
	ID           string     `json:"id"`
	UserID       string     `json:"-"`
	Name         string     `json:"name"`
	KeyPrefix    string     `json:"key_prefix"`
	KeyHash      string     `json:"-"`
	Scopes       []string   `json:"scopes"`
	RateLimitRPM int        `json:"rate_limit_rpm"`
	LastUsedAt   *time.Time `json:"last_used_at"`
	ExpiresAt    *time.Time `json:"expires_at"`
	RevokedAt    *time.Time `json:"revoked_at"`
	CreatedAt    time.Time  `json:"created_at"`
}

type APIKeyCreate struct {
	UserID       string
	Name         string
	KeyPrefix    string
	KeyHash      string
	RateLimitRPM int
	ExpiresAt    time.Time
}

type APIKeyPrincipal struct {
	APIKeyID     string
	APIKeyName   string
	KeyPrefix    string
	Scopes       []string
	RateLimitRPM int
	User         User
}

type JobCreate struct {
	UserID            *string
	APIKeyID          *string
	ClientIPHash      *string
	FilenameSanitized string
	MimeType          string
	FileSizeBytes     int64
	PageCount         *int
	Profile           string
	StorageBackend    string
	RawObjectKey      *string
	DemoTokenHash     *string
	TTLHours          int
	ExpiresAt         time.Time
}

type Job struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
}

type ExpiredJob struct {
	ID                string
	RawObjectKey      string
	CleanObjectKey    string
	XRayObjectKey     string
	MarkdownObjectKey string
	ReportObjectKey   string
}

type JobRecord struct {
	ID              string          `json:"id"`
	Filename        string          `json:"filename"`
	MimeType        string          `json:"mime_type"`
	FileSizeBytes   int64           `json:"file_size_bytes"`
	PageCount       *int            `json:"page_count"`
	Profile         string          `json:"profile"`
	Status          string          `json:"status"`
	Verdict         *string         `json:"verdict"`
	RiskScore       *float64        `json:"risk_score"`
	LayersTriggered []string        `json:"layers_triggered"`
	StorageBackend  string          `json:"storage_backend"`
	TTLHours        int             `json:"ttl_hours"`
	ExpiresAt       time.Time       `json:"expires_at"`
	DeletedAt       *time.Time      `json:"deleted_at"`
	CreatedAt       time.Time       `json:"created_at"`
	CompletedAt     *time.Time      `json:"completed_at"`
	ErrorCode       *string         `json:"error_code"`
	RawObjectKey    *string         `json:"-"`
	CleanObjectKey  *string         `json:"-"`
	XRayObjectKey   *string         `json:"-"`
	MarkdownKey     *string         `json:"-"`
	ReportObjectKey *string         `json:"-"`
	Metrics         json.RawMessage `json:"metrics,omitempty"`
	Findings        []Finding       `json:"findings,omitempty"`
}

type Finding struct {
	ID          string    `json:"id"`
	JobID       string    `json:"job_id"`
	Page        *int      `json:"page"`
	FindingType string    `json:"finding_type"`
	Layer       string    `json:"layer"`
	Severity    string    `json:"severity"`
	RegionHint  *string   `json:"region_hint"`
	Excerpt     *string   `json:"excerpt"`
	ActionTaken string    `json:"action_taken"`
	CreatedAt   time.Time `json:"created_at"`
}
