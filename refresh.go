package id

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Refresh exchanges a refresh token. Callers must serialize refreshes and
// atomically replace the stored token when the provider rotates it.
// Any returned ID token is not verified and must not be used for authentication.
func (c *Client) Refresh(ctx context.Context, refreshToken string) (*oauth2.Token, error) {
	if refreshToken == "" {
		return nil, ErrInvalid
	}

	ctx = oidc.ClientContext(ctx, c.http)

	token, err := c.config.TokenSource(ctx, &oauth2.Token{RefreshToken: refreshToken}).Token()
	if err != nil {
		return nil, providerError(ctx, err)
	}

	if token == nil || token.AccessToken == "" || !strings.EqualFold(token.TokenType, "Bearer") {
		return nil, ErrUnavailable
	}

	return token, nil
}

// RefreshVerified refreshes a token and verifies any returned ID token against
// the original authenticated identity. A provider may omit the new ID token.
// Serialize refreshes and atomically replace rotated tokens. On any error, end
// the application session: the provider may already have rotated the token.
func (c *Client) RefreshVerified(ctx context.Context, refreshToken string, original Identity) (Result, error) {
	if !original.validFor(c.issuer, c.config.ClientID) {
		return Result{}, ErrInvalid
	}

	token, err := c.Refresh(ctx, refreshToken)
	if err != nil {
		return Result{}, err
	}

	rawValue := token.Extra("id_token")
	if rawValue == nil {
		return Result{Token: token}, nil
	}

	idToken, err := c.verifyIDToken(oidc.ClientContext(ctx, c.http), rawValue, token)
	if err != nil || !matchesOriginalIdentity(idToken, original) || !validRefreshedClaims(idToken, original) {
		return Result{}, ErrInvalid
	}

	return Result{Token: token, IDToken: idToken}, nil
}

func matchesOriginalIdentity(token *oidc.IDToken, original Identity) bool {
	return token.Issuer == original.Issuer && token.Subject == original.Subject &&
		sameAudience(token.Audience, original.Audience)
}

func validRefreshedClaims(idToken *oidc.IDToken, original Identity) bool {
	var claims struct {
		AuthorizedParty json.RawMessage `json:"azp"`
		AuthTime        json.RawMessage `json:"auth_time"`
		Nonce           json.RawMessage `json:"nonce"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return false
	}

	return validOptionalString(claims.AuthorizedParty, original.AuthorizedParty, false) &&
		validOptionalString(claims.Nonce, original.Nonce, true) &&
		validOptionalAuthTime(claims.AuthTime, original.AuthTime)
}

func validOptionalString(raw json.RawMessage, expected string, allowMissing bool) bool {
	if len(raw) == 0 {
		return allowMissing || expected == ""
	}

	var value string

	return string(raw) != jsonNull && json.Unmarshal(raw, &value) == nil && value != "" && value == expected
}

func validOptionalAuthTime(raw json.RawMessage, expected *int64) bool {
	if len(raw) == 0 {
		return true
	}

	var value int64

	return string(raw) != jsonNull && json.Unmarshal(raw, &value) == nil && expected != nil && value == *expected
}
