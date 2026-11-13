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

const defaultCacheTTL = 5 * time.Minute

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
	Issuer       string
	ClientID     string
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

// Transaction must be stored securely, bound to the browser and consumed once.
type Transaction struct {
	State        string
	Nonce        string
	CodeVerifier string
}

// Result contains the provider's OAuth token and verified ID token.
type Result struct {
	Token   *oauth2.Token
	IDToken *oidc.IDToken
}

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
	return Identity{Issuer: r.IDToken.Issuer, Subject: r.IDToken.Subject,
		Audience: slices.Clone(r.IDToken.Audience), AuthorizedParty: claims.AuthorizedParty,
		Nonce: r.IDToken.Nonce, AuthTime: claims.AuthTime}, nil
}

// New discovers the configured trusted issuer.
func New(ctx context.Context, cfg Config) (*Client, error) {
	if cfg.ClientID == "" || !validURL(cfg.Issuer, false) || !validRedirectURL(cfg.RedirectURI) || cfg.MaxTokenResponseBytes < 0 || cfg.CacheTTL < 0 {
		return nil, errInvalid
	}
	client := &http.Client{Timeout: 10 * time.Second}
	if cfg.HTTPClient != nil {
		*client = *cfg.HTTPClient
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	ctx = oidc.ClientContext(ctx, client)
	provider, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, providerError(ctx, err)
	}
	var metadata struct {
		CodeChallengeMethods []string `json:"code_challenge_methods_supported"`
		JWKSURI              string   `json:"jwks_uri"`
		IntrospectionURL     string   `json:"introspection_endpoint"`
		RevocationURL        string   `json:"revocation_endpoint"`
		UserInfoURL          string   `json:"userinfo_endpoint"`
	}
	if err := provider.Claims(&metadata); err != nil {
		return nil, fmt.Errorf("parse issuer metadata: %w", err)
	}
	endpoint := provider.Endpoint()
	if !validAuthorizationURL(endpoint.AuthURL) || !validURL(endpoint.TokenURL, true) ||
		!validURL(metadata.JWKSURI, true) || !contains(metadata.CodeChallengeMethods, "S256") {
		return nil, errInvalid
	}
	if (metadata.IntrospectionURL != "" && !validURL(metadata.IntrospectionURL, true)) ||
		(metadata.RevocationURL != "" && !validURL(metadata.RevocationURL, true)) ||
		(metadata.UserInfoURL != "" && !validURL(metadata.UserInfoURL, true)) {
		return nil, errInvalid
	}
	limit := cfg.MaxTokenResponseBytes
	if limit == 0 {
		limit = 65536
	}
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	client.Transport = tokenLimitTransport{base: base, endpoint: endpoint.TokenURL, limit: limit}
	endpoint.AuthStyle = oauth2.AuthStyleInHeader
	if cfg.ClientSecret == "" {
		endpoint.AuthStyle = oauth2.AuthStyleInParams
	}
	scopes := []string{oidc.ScopeOpenID}
	for _, scope := range cfg.Scopes {
		if !contains(scopes, scope) {
			scopes = append(scopes, scope)
		}
	}
	return &Client{
		issuer: cfg.Issuer,
		config: oauth2.Config{ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret,
			RedirectURL: cfg.RedirectURI, Endpoint: endpoint, Scopes: scopes},
		provider: provider, cacheTTL: cacheTTL(cfg.CacheTTL), http: client,
		introspectionURL: metadata.IntrospectionURL, revocationURL: metadata.RevocationURL, userinfoURL: metadata.UserInfoURL,
		jwksURL: metadata.JWKSURI,
	}, nil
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
