package id

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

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
	if string(data) == "null" {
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
		return err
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
	idToken, err := c.currentVerifier().Verify(oidc.ClientContext(ctx, c.http), raw)
	if err != nil || idToken.Issuer != original.Issuer || idToken.Subject != original.Subject ||
		idToken.IssuedAt.IsZero() || idToken.IssuedAt.After(time.Now()) ||
		!sameAudience(idToken.Audience, original.Audience) {
		return Result{}, errInvalid
	}
	var claims struct {
		AuthorizedParty json.RawMessage `json:"azp"`
		AuthTime        json.RawMessage `json:"auth_time"`
		Nonce           json.RawMessage `json:"nonce"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return Result{}, errInvalid
	}
	var azp, nonce string
	if len(claims.AuthorizedParty) > 0 && (string(claims.AuthorizedParty) == "null" || json.Unmarshal(claims.AuthorizedParty, &azp) != nil || azp == "") {
		return Result{}, errInvalid
	}
	if azp != original.AuthorizedParty {
		return Result{}, errInvalid
	}
	if len(claims.Nonce) > 0 && (string(claims.Nonce) == "null" || json.Unmarshal(claims.Nonce, &nonce) != nil || nonce != original.Nonce || nonce == "") {
		return Result{}, errInvalid
	}
	if len(claims.AuthTime) > 0 {
		var authTime int64
		if string(claims.AuthTime) == "null" || json.Unmarshal(claims.AuthTime, &authTime) != nil || original.AuthTime == nil || authTime != *original.AuthTime {
			return Result{}, errInvalid
		}
	}
	if idToken.AccessTokenHash != "" && idToken.VerifyAccessToken(token.AccessToken) != nil {
		return Result{}, errInvalid
	}
	return Result{Token: token, IDToken: idToken}, nil
}

func (c *Client) validOriginalIdentity(original Identity) bool {
	return original.Issuer == c.issuer && original.Subject != "" && contains(original.Audience, c.config.ClientID) &&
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
	client := *c.http
	transport := &userinfoTransport{base: client.Transport, endpoint: c.userinfoURL}
	if transport.base == nil {
		transport.base = http.DefaultTransport
	}
	client.Transport = transport
	ctx = oidc.ClientContext(ctx, &client)
	info, err := c.provider.UserInfo(ctx, oauth2.StaticTokenSource(&oauth2.Token{AccessToken: token, TokenType: "Bearer"}))
	if err != nil {
		status := int(transport.status.Load())
		if status != 0 && status != http.StatusOK {
			return nil, StatusError{StatusCode: status}
		}
		return nil, providerError(ctx, err)
	}
	if info.Subject == "" {
		return nil, errInvalid
	}
	if transport.signed.Load() {
		if _, err := c.currentUserInfoKeys().VerifySignature(ctx, transport.signedBody); err != nil {
			return nil, errInvalid
		}
		var claims struct {
			Issuer   string   `json:"iss"`
			Audience Audience `json:"aud"`
		}
		if err := info.Claims(&claims); err != nil || claims.Issuer != c.issuer || !contains(claims.Audience, c.config.ClientID) {
			return nil, errInvalid
		}
	}
	return info, nil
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
