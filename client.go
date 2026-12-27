// Package id provides a small OpenID Connect client for Vixar ID.
package id

import (
	"context"
	"errors"
	"fmt"
	"net/http"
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
)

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

// New discovers the configured trusted issuer.
func New(ctx context.Context, cfg Config) (*Client, error) {
	if !cfg.valid() {
		return nil, ErrInvalid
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
	if !metadata.valid(endpoint) {
		return nil, ErrInvalid
	}

	configureTokenTransport(client, endpoint.TokenURL, cfg.MaxTokenResponseBytes)

	return &Client{
		issuer: cfg.Issuer, config: cfg.oauthConfig(endpoint),
		provider: provider, cacheTTL: cfg.cacheTTL(), http: client,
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
