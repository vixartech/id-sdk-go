package id

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const jsonNull = "null"

// Introspection is the provider's response. The caller must enforce its own
// client, audience and scope policy in addition to checking Active.
type Introspection struct {
	Active    bool     `json:"active"`
	Subject   string   `json:"sub"`
	ClientID  string   `json:"client_id"`
	Audience  Audience `json:"aud"`
	Scope     string   `json:"scope"`
	TokenType string   `json:"token_type"`
	ExpiresAt int64    `json:"exp"`
}

// Audience accepts the string or string-array forms allowed in OAuth responses.
type Audience []string

// UnmarshalJSON decodes a token audience.
func (a *Audience) UnmarshalJSON(data []byte) error {
	if string(data) == jsonNull {
		*a = nil

		return nil
	}

	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = Audience{single}

		return nil
	}

	var multiple []string
	if err := json.Unmarshal(data, &multiple); err != nil {
		return fmt.Errorf("decode audience: %w", err)
	}

	*a = multiple

	return nil
}

// Inspect queries the standard introspection endpoint using confidential client credentials.
func (c *Client) Inspect(ctx context.Context, token string) (Introspection, error) {
	var result Introspection
	if c.config.ClientSecret == "" || token == "" || c.introspectionURL == "" {
		return result, errInvalid
	}

	response, err := c.postToken(ctx, c.introspectionURL, token)
	if err != nil {
		return result, err
	}

	if err := json.Unmarshal(response, &result); err != nil {
		return Introspection{}, ErrUnavailable
	}

	return result, nil
}

// Revoke asks the provider to revoke a token. It does not end the app's session.
func (c *Client) Revoke(ctx context.Context, token string) error {
	if token == "" || c.revocationURL == "" {
		return errInvalid
	}

	_, err := c.postToken(ctx, c.revocationURL, token)

	return err
}

// Refresh exchanges a refresh token. Callers must serialize refreshes and
// atomically replace the stored token when the provider rotates it.
// Any returned ID token is not verified and must not be used for authentication.
func (c *Client) Refresh(ctx context.Context, refreshToken string) (*oauth2.Token, error) {
	if refreshToken == "" {
		return nil, errInvalid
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
	if !c.validOriginalIdentity(original) {
		return Result{}, errInvalid
	}

	token, err := c.Refresh(ctx, refreshToken)
	if err != nil {
		return Result{}, err
	}

	rawValue := token.Extra("id_token")
	if rawValue == nil {
		return Result{Token: token}, nil
	}

	raw, ok := rawValue.(string)
	if !ok || raw == "" {
		return Result{}, errInvalid
	}

	idToken, err := c.verifyRefreshToken(ctx, raw, token, original)
	if err != nil {
		return Result{}, err
	}

	return Result{Token: token, IDToken: idToken}, nil
}

func (c *Client) verifyRefreshToken(
	ctx context.Context, raw string, token *oauth2.Token, original Identity,
) (*oidc.IDToken, error) {
	//nolint:contextcheck // Cached key sets must not retain request contexts.
	idToken, err := c.currentVerifier().Verify(oidc.ClientContext(ctx, c.http), raw)
	if err != nil || !matchesOriginalIdentity(idToken, original) {
		return nil, errInvalid
	}

	if !validRefreshedClaims(idToken, original) {
		return nil, errInvalid
	}

	if idToken.AccessTokenHash != "" && idToken.VerifyAccessToken(token.AccessToken) != nil {
		return nil, errInvalid
	}

	return idToken, nil
}

func matchesOriginalIdentity(token *oidc.IDToken, original Identity) bool {
	return token.Issuer == original.Issuer && token.Subject == original.Subject &&
		!token.IssuedAt.IsZero() && !token.IssuedAt.After(time.Now()) &&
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

func (c *Client) validOriginalIdentity(original Identity) bool {
	return original.Issuer == c.issuer && original.Subject != "" &&
		slices.Contains(original.Audience, c.config.ClientID) &&
		(original.AuthorizedParty == "" || original.AuthorizedParty == c.config.ClientID) &&
		(len(original.Audience) == 1 || original.AuthorizedParty == c.config.ClientID)
}

func sameAudience(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)

	return slices.Equal(a, b)
}

// UserInfo obtains the current profile associated with an access token. Before
// using its claims, callers must compare Subject with the subject established
// by the verified login. Prefer UserInfoVerified when that identity is available.
func (c *Client) UserInfo(ctx context.Context, token string) (*oidc.UserInfo, error) {
	if token == "" || c.userinfoURL == "" {
		return nil, errInvalid
	}

	client, transport := c.userInfoHTTPClient()
	ctx = oidc.ClientContext(ctx, client)

	info, err := c.provider.UserInfo(ctx, oauth2.StaticTokenSource(&oauth2.Token{AccessToken: token, TokenType: "Bearer"}))
	if err != nil {
		return nil, userInfoError(ctx, err, int(transport.status.Load()))
	}

	if info.Subject == "" {
		return nil, errInvalid
	}

	if transport.signed.Load() && !c.validSignedUserInfo(ctx, info, transport.signedBody) {
		return nil, errInvalid
	}

	return info, nil
}

func (c *Client) userInfoHTTPClient() (*http.Client, *userinfoTransport) {
	client := *c.http

	transport := &userinfoTransport{base: client.Transport, endpoint: c.userinfoURL}
	if transport.base == nil {
		transport.base = http.DefaultTransport
	}

	client.Transport = transport

	return &client, transport
}

func userInfoError(ctx context.Context, err error, status int) error {
	if status != 0 && status != http.StatusOK {
		return StatusError{StatusCode: status}
	}

	return providerError(ctx, err)
}

func (c *Client) validSignedUserInfo(ctx context.Context, info *oidc.UserInfo, body string) bool {
	//nolint:contextcheck // Cached key sets must not retain request contexts.
	if _, err := c.currentUserInfoKeys().VerifySignature(ctx, body); err != nil {
		return false
	}

	var claims struct {
		Issuer   string   `json:"iss"`
		Audience Audience `json:"aud"`
	}
	if err := info.Claims(&claims); err != nil {
		return false
	}

	return claims.Issuer == c.issuer && slices.Contains(claims.Audience, c.config.ClientID)
}

// UserInfoVerified returns profile claims only if their subject matches the
// original verified identity stored in trusted server-side session storage.
func (c *Client) UserInfoVerified(ctx context.Context, token string, original Identity) (*oidc.UserInfo, error) {
	if !c.validOriginalIdentity(original) {
		return nil, errInvalid
	}

	info, err := c.UserInfo(ctx, token)
	if err != nil {
		return nil, err
	}

	if info.Subject != original.Subject {
		return nil, errInvalid
	}

	return info, nil
}
