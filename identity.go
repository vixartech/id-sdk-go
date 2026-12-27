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

func (original Identity) validFor(issuer, clientID string) bool {
	return original.Issuer == issuer && original.Subject != "" &&
		slices.Contains(original.Audience, clientID) &&
		(original.AuthorizedParty == "" || original.AuthorizedParty == clientID) &&
		(len(original.Audience) == 1 || original.AuthorizedParty == clientID)
}

func sameAudience(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)

	return slices.Equal(a, b)
}
