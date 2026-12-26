// Package id provides a small OpenID Connect client for Vixar ID.
package id

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	defaultCacheTTL    = 5 * time.Minute
	defaultHTTPTimeout = 10 * time.Second
	defaultTokenLimit  = 64 * 1024
)

var (
	// ErrInvalid indicates invalid configuration, a callback or token claims.
	ErrInvalid = errors.New("invalid OpenID Connect configuration or callback")
	// ErrUnavailable indicates that the provider could not be contacted or returned an invalid response.
	ErrUnavailable = errors.New("identity provider unavailable")
	errInvalid     = ErrInvalid
)

// StatusError reports a provider response without exposing its body or credentials.
type StatusError struct {
	StatusCode int
}

// Error returns the provider's HTTP status.
func (e StatusError) Error() string {
	return fmt.Sprintf("identity provider returned status %d", e.StatusCode)
}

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

// Client exchanges authorization codes and verifies ID tokens.
type Client struct {
	issuer           string
	config           oauth2.Config
	provider         *oidc.Provider
	verifier         *oidc.IDTokenVerifier
	verifierMu       sync.Mutex
	verifierExpires  time.Time
	cacheTTL         time.Duration
	http             *http.Client
	introspectionURL string
	revocationURL    string
	userinfoURL      string
	jwksURL          string
	userinfoKeys     *oidc.RemoteKeySet
	userinfoKeysEnd  time.Time
}

// Result contains the provider's OAuth token and verified ID token.
type Result struct {
	Token   *oauth2.Token
	IDToken *oidc.IDToken
}

type issuerMetadata struct {
	CodeChallengeMethods []string `json:"code_challenge_methods_supported"`
	JWKSURI              string   `json:"jwks_uri"`
	IntrospectionURL     string   `json:"introspection_endpoint"`
	RevocationURL        string   `json:"revocation_endpoint"`
	UserInfoURL          string   `json:"userinfo_endpoint"`
}

// New discovers the configured trusted issuer.
func New(ctx context.Context, cfg Config) (*Client, error) {
	if !validConfig(cfg) {
		return nil, errInvalid
	}

	client := prepareHTTPClient(cfg.HTTPClient)
	ctx = oidc.ClientContext(ctx, client)

	provider, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, providerError(ctx, err)
	}

	var metadata issuerMetadata
	if err := provider.Claims(&metadata); err != nil {
		return nil, fmt.Errorf("parse issuer metadata: %w", err)
	}

	endpoint := provider.Endpoint()
	if !validIssuerMetadata(metadata, endpoint) {
		return nil, errInvalid
	}

	configureTokenTransport(client, endpoint.TokenURL, cfg.MaxTokenResponseBytes)

	return &Client{
		issuer: cfg.Issuer, config: oauthConfig(cfg, endpoint),
		provider: provider, cacheTTL: cacheTTL(cfg.CacheTTL), http: client,
		introspectionURL: metadata.IntrospectionURL, revocationURL: metadata.RevocationURL,
		userinfoURL: metadata.UserInfoURL, jwksURL: metadata.JWKSURI,
	}, nil
}

func prepareHTTPClient(configured *http.Client) *http.Client {
	client := &http.Client{Timeout: defaultHTTPTimeout}
	if configured != nil {
		*client = *configured
	}

	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	return client
}

func validIssuerMetadata(metadata issuerMetadata, endpoint oauth2.Endpoint) bool {
	return validAuthorizationURL(endpoint.AuthURL) && parseEndpoint(endpoint.TokenURL) != nil &&
		parseEndpoint(metadata.JWKSURI) != nil && slices.Contains(metadata.CodeChallengeMethods, "S256") &&
		validOptionalEndpoint(metadata.IntrospectionURL) && validOptionalEndpoint(metadata.RevocationURL) &&
		validOptionalEndpoint(metadata.UserInfoURL)
}

func validOptionalEndpoint(endpoint string) bool {
	return endpoint == "" || parseEndpoint(endpoint) != nil
}

func configureTokenTransport(client *http.Client, endpoint string, limit int64) {
	if limit == 0 {
		limit = defaultTokenLimit
	}

	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}

	client.Transport = tokenLimitTransport{base: base, endpoint: endpoint, limit: limit}
}

func oauthConfig(cfg Config, endpoint oauth2.Endpoint) oauth2.Config {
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

func cacheTTL(ttl time.Duration) time.Duration {
	if ttl == 0 {
		return defaultCacheTTL
	}

	return ttl
}

func (c *Client) currentVerifier() *oidc.IDTokenVerifier {
	c.verifierMu.Lock()
	defer c.verifierMu.Unlock()

	now := time.Now()
	if c.verifier == nil || !now.Before(c.verifierExpires) {
		// The key set retains this context; do not retain an individual request's values.
		ctx := oidc.ClientContext(context.Background(), c.http)
		c.verifier = c.provider.VerifierContext(ctx, &oidc.Config{ClientID: c.config.ClientID})
		c.verifierExpires = now.Add(c.cacheTTL)
	}

	return c.verifier
}

func (c *Client) currentUserInfoKeys() *oidc.RemoteKeySet {
	c.verifierMu.Lock()
	defer c.verifierMu.Unlock()

	now := time.Now()
	if c.userinfoKeys == nil || !now.Before(c.userinfoKeysEnd) {
		ctx := oidc.ClientContext(context.Background(), c.http)
		c.userinfoKeys = oidc.NewRemoteKeySet(ctx, c.jwksURL)
		c.userinfoKeysEnd = now.Add(c.cacheTTL)
	}

	return c.userinfoKeys
}
