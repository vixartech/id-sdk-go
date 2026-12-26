package id

import "slices"

// Identity is the identity established by the original authentication. Store it
// in trusted server-side session storage alongside the refresh token. It must
// never be populated from untrusted input or an unverified ID token.
type Identity struct {
	Issuer          string   `json:"issuer"`
	Subject         string   `json:"subject"`
	Audience        []string `json:"audience"`
	AuthorizedParty string   `json:"authorized_party,omitempty"`
	Nonce           string   `json:"nonce,omitempty"`
	AuthTime        *int64   `json:"auth_time,omitempty"`
}

// Identity extracts the original identity from a successfully verified login.
func (r Result) Identity() (Identity, error) {
	if r.IDToken == nil || r.IDToken.Issuer == "" || r.IDToken.Subject == "" || len(r.IDToken.Audience) == 0 {
		return Identity{}, errInvalid
	}

	var claims struct {
		AuthorizedParty string `json:"azp"`
		AuthTime        *int64 `json:"auth_time"`
	}
	if err := r.IDToken.Claims(&claims); err != nil {
		return Identity{}, errInvalid
	}

	return Identity{
		Issuer: r.IDToken.Issuer, Subject: r.IDToken.Subject,
		Audience: slices.Clone(r.IDToken.Audience), AuthorizedParty: claims.AuthorizedParty,
		Nonce: r.IDToken.Nonce, AuthTime: claims.AuthTime,
	}, nil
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
