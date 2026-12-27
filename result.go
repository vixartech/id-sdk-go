package id

import (
	"slices"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Result contains the provider's OAuth token and verified ID token.
type Result struct {
	Token   *oauth2.Token
	IDToken *oidc.IDToken
}

// Identity extracts the original identity from a successfully verified login.
func (r Result) Identity() (Identity, error) {
	if r.IDToken == nil || r.IDToken.Issuer == "" || r.IDToken.Subject == "" || len(r.IDToken.Audience) == 0 {
		return Identity{}, ErrInvalid
	}

	var claims struct {
		AuthorizedParty string `json:"azp"`
		AuthTime        *int64 `json:"auth_time"`
	}
	if err := r.IDToken.Claims(&claims); err != nil {
		return Identity{}, ErrInvalid
	}

	return Identity{
		Issuer: r.IDToken.Issuer, Subject: r.IDToken.Subject,
		Audience: slices.Clone(r.IDToken.Audience), AuthorizedParty: claims.AuthorizedParty,
		Nonce: r.IDToken.Nonce, AuthTime: claims.AuthTime,
	}, nil
}
