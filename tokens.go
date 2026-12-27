package id

import (
	"context"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Revoke asks the provider to revoke a token. It does not end the app's session.
func (c *Client) Revoke(ctx context.Context, token string) error {
	if token == "" || c.revocationURL == "" {
		return ErrInvalid
	}

	_, err := c.postToken(ctx, c.revocationURL, token)

	return err
}

func (c *Client) verifyIDToken(ctx context.Context, value any, access *oauth2.Token) (*oidc.IDToken, error) {
	raw, ok := value.(string)
	if !ok || raw == "" || !strings.EqualFold(access.TokenType, "Bearer") {
		return nil, ErrInvalid
	}

	//nolint:contextcheck // Cached key sets must not retain request contexts.
	token, err := c.currentVerifier().Verify(ctx, raw)
	if err != nil || !validToken(token, access.AccessToken) {
		return nil, ErrInvalid
	}

	return token, nil
}

func validToken(token *oidc.IDToken, accessToken string) bool {
	return token.Subject != "" && !token.IssuedAt.IsZero() && !token.IssuedAt.After(time.Now()) &&
		(token.AccessTokenHash == "" || token.VerifyAccessToken(accessToken) == nil)
}
