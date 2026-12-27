package id

import (
	"slices"

	"golang.org/x/oauth2"
)

type issuerMetadata struct {
	CodeChallengeMethods []string `json:"code_challenge_methods_supported"`
	JWKSURI              string   `json:"jwks_uri"`
	IntrospectionURL     string   `json:"introspection_endpoint"`
	RevocationURL        string   `json:"revocation_endpoint"`
	UserInfoURL          string   `json:"userinfo_endpoint"`
}

func (metadata issuerMetadata) valid(endpoint oauth2.Endpoint) bool {
	return validAuthorizationURL(endpoint.AuthURL) && parseEndpoint(endpoint.TokenURL) != nil &&
		parseEndpoint(metadata.JWKSURI) != nil && slices.Contains(metadata.CodeChallengeMethods, "S256") &&
		validOptionalEndpoint(metadata.IntrospectionURL) && validOptionalEndpoint(metadata.RevocationURL) &&
		validOptionalEndpoint(metadata.UserInfoURL)
}

func validOptionalEndpoint(endpoint string) bool {
	return endpoint == "" || parseEndpoint(endpoint) != nil
}
