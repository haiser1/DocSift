package handlers

import (
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/docsift/gateway/internal/config"
	"github.com/docsift/gateway/internal/http/httpx"
	"github.com/docsift/gateway/internal/http/middleware"
	"github.com/docsift/gateway/internal/model"
	"github.com/docsift/gateway/internal/repo"
	"github.com/docsift/gateway/internal/security"
)

type AuthStore interface {
	UpsertUser(ctx context.Context, identity model.GoogleIdentity) (model.User, error)
	GetUserByID(ctx context.Context, userID string) (model.User, error)
	CreateRefreshToken(ctx context.Context, userID, tokenHash string, expiresAt time.Time) error
	RotateRefreshToken(ctx context.Context, oldHash, newHash string, newExpiry time.Time) (model.User, error)
	RevokeRefreshToken(ctx context.Context, tokenHash string) error
}

type Auth struct {
	Store         AuthStore
	Tokens        *security.TokenManager
	Provider      OAuthProvider
	StateSecret   []byte
	WebBaseURL    string
	CookieSecure  bool
	AccessTTL     time.Duration
	RefreshTTL    time.Duration
	OAuthStateTTL time.Duration
	Now           func() time.Time
	Logger        *slog.Logger
}

func NewAuth(cfg config.Config, store AuthStore, tokens *security.TokenManager, provider OAuthProvider, logger *slog.Logger) *Auth {
	if logger == nil {
		logger = slog.Default()
	}
	return &Auth{
		Store:         store,
		Tokens:        tokens,
		Provider:      provider,
		StateSecret:   cfg.JWTSecret,
		WebBaseURL:    strings.TrimRight(cfg.WebBaseURL, "/"),
		CookieSecure:  cfg.CookieSecure,
		AccessTTL:     cfg.AccessTokenTTL,
		RefreshTTL:    cfg.RefreshTokenTTL,
		OAuthStateTTL: 10 * time.Minute,
		Now:           time.Now,
		Logger:        logger,
	}
}

func (a *Auth) Login(w http.ResponseWriter, r *http.Request) {
	if a.Provider == nil || !a.Provider.Configured() {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "oauth_not_configured", "Google OAuth is not configured")
		return
	}
	state, err := security.GenerateState()
	if err != nil {
		a.Logger.Error("auth.login_state_failed", "error", err)
		httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	verifier, challenge, err := security.GeneratePKCE()
	if err != nil {
		a.Logger.Error("auth.login_pkce_failed", "error", err)
		httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	signed, err := security.SignOAuthState(security.OAuthState{
		State:     state,
		Verifier:  verifier,
		ExpiresAt: a.now().Add(a.stateTTL()).Unix(),
	}, a.StateSecret)
	if err != nil {
		a.Logger.Error("auth.login_state_sign_failed", "error", err)
		httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     security.OAuthStateCookieName,
		Value:    signed,
		Path:     security.OAuthStateCookiePath,
		MaxAge:   int(a.stateTTL().Seconds()),
		HttpOnly: true,
		Secure:   a.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, a.Provider.AuthCodeURL(state, challenge), http.StatusFound)
}

func (a *Auth) Callback(w http.ResponseWriter, r *http.Request) {
	if a.Provider == nil || !a.Provider.Configured() {
		httpx.WriteError(w, r, http.StatusServiceUnavailable, "oauth_not_configured", "Google OAuth is not configured")
		return
	}
	// Clear before any redirect is written; headers set after WriteHeader are ignored.
	a.clearCookie(w, security.OAuthStateCookieName, security.OAuthStateCookiePath)

	cookie, err := r.Cookie(security.OAuthStateCookieName)
	if err != nil || cookie.Value == "" {
		a.redirectError(w, r, "oauth_state_invalid")
		return
	}
	state, err := security.VerifyOAuthState(cookie.Value, a.StateSecret, a.now())
	if err != nil {
		a.redirectError(w, r, "oauth_state_invalid")
		return
	}
	query := r.URL.Query()
	if subtle.ConstantTimeCompare([]byte(state.State), []byte(query.Get("state"))) != 1 {
		a.redirectError(w, r, "oauth_state_invalid")
		return
	}
	if query.Get("error") != "" {
		a.redirectError(w, r, "oauth_denied")
		return
	}
	code := query.Get("code")
	if code == "" {
		a.redirectError(w, r, "oauth_failed")
		return
	}

	rawIDToken, err := a.Provider.Exchange(r.Context(), code, state.Verifier)
	if err != nil {
		a.Logger.Warn("auth.oauth_exchange_failed", "error", err)
		a.redirectError(w, r, "oauth_failed")
		return
	}
	identity, err := a.Provider.VerifyIDToken(r.Context(), rawIDToken)
	if err != nil {
		a.Logger.Warn("auth.oauth_verify_failed", "error", err)
		a.redirectError(w, r, "oauth_failed")
		return
	}
	if identity.Email == "" || !identity.EmailVerified {
		a.redirectError(w, r, "oauth_email_unverified")
		return
	}
	if identity.Name == "" {
		identity.Name = identity.Email
		if i := strings.IndexByte(identity.Email, '@'); i > 0 {
			identity.Name = identity.Email[:i]
		}
	}
	user, err := a.Store.UpsertUser(r.Context(), identity)
	if err != nil {
		a.Logger.Error("auth.upsert_user_failed", "error", err)
		a.redirectError(w, r, "oauth_failed")
		return
	}
	if err := a.issueSession(w, r, user); err != nil {
		a.Logger.Error("auth.issue_session_failed", "error", err)
		a.redirectError(w, r, "oauth_failed")
		return
	}
	http.Redirect(w, r, a.webURL("/settings/api-keys?auth=success"), http.StatusFound)
}

func (a *Auth) Refresh(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(security.RefreshCookieName)
	if err != nil || cookie.Value == "" {
		httpx.WriteError(w, r, http.StatusUnauthorized, "invalid_refresh_token", "missing refresh token")
		return
	}
	newRefresh, err := security.GenerateOpaqueToken()
	if err != nil {
		a.Logger.Error("auth.refresh_token_gen_failed", "error", err)
		httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	user, err := a.Store.RotateRefreshToken(
		r.Context(),
		security.HashToken(cookie.Value),
		security.HashToken(newRefresh),
		a.now().Add(a.refreshTTL()),
	)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			a.clearAuthCookies(w)
			httpx.WriteError(w, r, http.StatusUnauthorized, "invalid_refresh_token", "refresh token is invalid, expired, or revoked")
			return
		}
		a.Logger.Error("auth.refresh_failed", "error", err)
		httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	accessToken, err := a.Tokens.IssueAccess(user.ID, user.Email, user.Name, a.now())
	if err != nil {
		a.Logger.Error("auth.refresh_access_sign_failed", "error", err)
		httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	a.setAccessCookie(w, accessToken)
	a.setRefreshCookie(w, newRefresh)
	httpx.WriteJSON(w, http.StatusOK, user)
}

func (a *Auth) Logout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(security.RefreshCookieName); err == nil && cookie.Value != "" {
		if err := a.Store.RevokeRefreshToken(r.Context(), security.HashToken(cookie.Value)); err != nil {
			a.Logger.Error("auth.logout_revoke_failed", "error", err)
			httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
	}
	a.clearAuthCookies(w)
	w.WriteHeader(http.StatusNoContent)
}

func (a *Auth) Me(w http.ResponseWriter, r *http.Request) {
	principal, ok := middleware.UserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	user, err := a.Store.GetUserByID(r.Context(), principal.ID)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			httpx.WriteError(w, r, http.StatusUnauthorized, "unauthorized", "user no longer exists")
			return
		}
		a.Logger.Error("auth.me_failed", "error", err)
		httpx.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, user)
}

func (a *Auth) issueSession(w http.ResponseWriter, r *http.Request, user model.User) error {
	accessToken, err := a.Tokens.IssueAccess(user.ID, user.Email, user.Name, a.now())
	if err != nil {
		return err
	}
	refreshToken, err := security.GenerateOpaqueToken()
	if err != nil {
		return err
	}
	expiresAt := a.now().Add(a.refreshTTL())
	if err := a.Store.CreateRefreshToken(r.Context(), user.ID, security.HashToken(refreshToken), expiresAt); err != nil {
		return err
	}
	a.setAccessCookie(w, accessToken)
	a.setRefreshCookie(w, refreshToken)
	return nil
}

func (a *Auth) setAccessCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     security.AccessCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   int(a.accessTTL().Seconds()),
		HttpOnly: true,
		Secure:   a.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (a *Auth) setRefreshCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     security.RefreshCookieName,
		Value:    token,
		Path:     security.RefreshCookiePath,
		MaxAge:   int(a.refreshTTL().Seconds()),
		HttpOnly: true,
		Secure:   a.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (a *Auth) clearCookie(w http.ResponseWriter, name, path string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     path,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		Secure:   a.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (a *Auth) clearAuthCookies(w http.ResponseWriter) {
	a.clearCookie(w, security.AccessCookieName, "/")
	a.clearCookie(w, security.RefreshCookieName, security.RefreshCookiePath)
}

func (a *Auth) redirectError(w http.ResponseWriter, r *http.Request, reason string) {
	http.Redirect(w, r, a.webURL("/settings/api-keys?auth=error&reason="+url.QueryEscape(reason)), http.StatusFound)
}

func (a *Auth) webURL(path string) string {
	return strings.TrimRight(a.WebBaseURL, "/") + path
}

func (a *Auth) now() time.Time {
	if a.Now != nil {
		return a.Now().UTC()
	}
	return time.Now().UTC()
}

func (a *Auth) accessTTL() time.Duration {
	if a.AccessTTL > 0 {
		return a.AccessTTL
	}
	return 15 * time.Minute
}

func (a *Auth) refreshTTL() time.Duration {
	if a.RefreshTTL > 0 {
		return a.RefreshTTL
	}
	return 7 * 24 * time.Hour
}

func (a *Auth) stateTTL() time.Duration {
	if a.OAuthStateTTL > 0 {
		return a.OAuthStateTTL
	}
	return 10 * time.Minute
}
