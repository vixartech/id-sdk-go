package id

import (
	"context"
	"net/http"
	"slices"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// UserInfo obtains the current profile associated with an access token. Before
// using its claims, callers must compare Subject with the subject established
// by the verified login. Prefer UserInfoVerified when that identity is available.
func (c *Client) UserInfo(ctx context.Context, token string) (*oidc.UserInfo, error) {
	if token == "" || c.userinfoURL == "" {
		return nil, ErrInvalid
	}

	client, transport := c.userInfoHTTPClient()
	ctx = oidc.ClientContext(ctx, client)

	info, err := c.provider.UserInfo(ctx, oauth2.StaticTokenSource(&oauth2.Token{AccessToken: token, TokenType: "Bearer"}))
	if err != nil {
		return nil, userInfoError(ctx, err, int(transport.status.Load()))
	}

	if info.Subject == "" {
		return nil, ErrInvalid
	}

	if transport.signed.Load() && !c.validSignedUserInfo(ctx, info, transport.signedBody) {
		return nil, ErrInvalid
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
	if !original.validFor(c.issuer, c.config.ClientID) {
		return nil, ErrInvalid
	}

	info, err := c.UserInfo(ctx, token)
	if err != nil {
		return nil, err
	}

	if info.Subject != original.Subject {
		return nil, ErrInvalid
	}

	return info, nil
}
