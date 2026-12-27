package id

import (
	"net/http"
	"slices"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Config configures a public or confidential OpenID Connect client.
// A client secret must only be used in a trusted server environment.
type Config struct {
	Issuer   string
	ClientID string
	//nolint:gosec // The public configuration intentionally accepts a confidential client secret.
	ClientSecret string
	RedirectURI  string
	Scopes       []string
	HTTPClient   *http.Client
	// CacheTTL limits signing-key caching and LazyClient discovery caching. Zero uses five minutes.
	CacheTTL time.Duration
	// MaxTokenResponseBytes bounds token endpoint responses. Zero uses 64 KiB.
	MaxTokenResponseBytes int64
}

func (cfg Config) valid() bool {
	return cfg.ClientID != "" && validIssuerURL(cfg.Issuer) &&
		validRedirectURL(cfg.RedirectURI) && cfg.MaxTokenResponseBytes >= 0 && cfg.CacheTTL >= 0
}

func (cfg Config) oauthConfig(endpoint oauth2.Endpoint) oauth2.Config {
	endpoint.AuthStyle = oauth2.AuthStyleInHeader
	if cfg.ClientSecret == "" {
		endpoint.AuthStyle = oauth2.AuthStyleInParams
	}

	scopes := []string{oidc.ScopeOpenID}
	for _, scope := range cfg.Scopes {
		if !slices.Contains(scopes, scope) {
			scopes = append(scopes, scope)
		}
	}

	return oauth2.Config{
		ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret,
		RedirectURL: cfg.RedirectURI, Endpoint: endpoint, Scopes: scopes,
	}
}

func (cfg Config) cacheTTL() time.Duration {
	if cfg.CacheTTL == 0 {
		return defaultCacheTTL
	}

	return cfg.CacheTTL
}
