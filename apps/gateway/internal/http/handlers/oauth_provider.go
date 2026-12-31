package handlers

import (
	"context"
	"errors"

	"github.com/docsift/gateway/internal/model"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"google.golang.org/api/idtoken"
)

var ErrNoIDToken = errors.New("google response missing id_token")

// OAuthProvider isolates Google OAuth so auth handlers can be tested without network calls.
type OAuthProvider interface {
	Configured() bool
	AuthCodeURL(state, codeChallenge string) string
	Exchange(ctx context.Context, code, verifier string) (idToken string, err error)
	VerifyIDToken(ctx context.Context, rawIDToken string) (model.GoogleIdentity, error)
}

type GoogleOAuth struct {
	clientID     string
	clientSecret string
	oauth        *oauth2.Config
}

func NewGoogleOAuth(clientID, clientSecret, redirectURL string) *GoogleOAuth {
	return &GoogleOAuth{
		clientID:     clientID,
		clientSecret: clientSecret,
		oauth: &oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  redirectURL,
			Scopes:       []string{"openid", "email", "profile"},
			Endpoint:     google.Endpoint,
		},
	}
}

func (g *GoogleOAuth) Configured() bool {
	return g.clientID != "" && g.clientSecret != ""
}

func (g *GoogleOAuth) AuthCodeURL(state, codeChallenge string) string {
	return g.oauth.AuthCodeURL(state,
		oauth2.SetAuthURLParam("code_challenge", codeChallenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
		oauth2.SetAuthURLParam("prompt", "select_account"),
	)
}

func (g *GoogleOAuth) Exchange(ctx context.Context, code, verifier string) (string, error) {
	token, err := g.oauth.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return "", err
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok || raw == "" {
		return "", ErrNoIDToken
	}
	return raw, nil
}

func (g *GoogleOAuth) VerifyIDToken(ctx context.Context, rawIDToken string) (model.GoogleIdentity, error) {
	payload, err := idtoken.Validate(ctx, rawIDToken, g.clientID)
	if err != nil {
		return model.GoogleIdentity{}, err
	}
	claims := payload.Claims
	identity := model.GoogleIdentity{}
	identity.Sub, _ = claims["sub"].(string)
	identity.Email, _ = claims["email"].(string)
	identity.Name, _ = claims["name"].(string)
	identity.Picture, _ = claims["picture"].(string)
	identity.EmailVerified, _ = claims["email_verified"].(bool)
	if identity.Sub == "" {
		return model.GoogleIdentity{}, errors.New("google id_token missing sub")
	}
	return identity, nil
}
