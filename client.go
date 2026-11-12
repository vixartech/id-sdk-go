// Package id provides a small OpenID Connect client for Vixar ID.
package id

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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

// Introspection is the provider's response. The caller must enforce its own
// client, audience and scope policy in addition to checking Active.
type Introspection struct {
	Active    bool     `json:"active"`
	Subject   string   `json:"sub"`
	ClientID  string   `json:"client_id"`
	Audience  Audience `json:"aud"`
	Scope     string   `json:"scope"`
	TokenType string   `json:"token_type"`
	ExpiresAt int64    `json:"exp"`
}

// Audience accepts the string or string-array forms allowed in OAuth responses.
type Audience []string

// UnmarshalJSON decodes a token audience.
func (a *Audience) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*a = nil
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = Audience{single}
		return nil
	}
	var multiple []string
	if err := json.Unmarshal(data, &multiple); err != nil {
		return err
	}
	*a = multiple
	return nil
}

// Inspect queries the standard introspection endpoint using confidential client credentials.
func (c *Client) Inspect(ctx context.Context, token string) (Introspection, error) {
	var result Introspection
	if c.config.ClientSecret == "" || token == "" || c.introspectionURL == "" {
		return result, errInvalid
	}
	response, err := c.postToken(ctx, c.introspectionURL, token)
	if err != nil {
		return result, err
	}
	if err := json.Unmarshal(response, &result); err != nil {
		return Introspection{}, ErrUnavailable
	}
	return result, nil
}

// Revoke asks the provider to revoke a token. It does not end the app's session.
func (c *Client) Revoke(ctx context.Context, token string) error {
	if token == "" || c.revocationURL == "" {
		return errInvalid
	}
	_, err := c.postToken(ctx, c.revocationURL, token)
	return err
}

// Refresh exchanges a refresh token. Callers must serialize refreshes and
// atomically replace the stored token when the provider rotates it.
// Any returned ID token is not verified and must not be used for authentication.
func (c *Client) Refresh(ctx context.Context, refreshToken string) (*oauth2.Token, error) {
	if refreshToken == "" {
		return nil, errInvalid
	}
	ctx = oidc.ClientContext(ctx, c.http)
	token, err := c.config.TokenSource(ctx, &oauth2.Token{RefreshToken: refreshToken}).Token()
	if err != nil {
		return nil, providerError(ctx, err)
	}
	if token == nil || token.AccessToken == "" || !strings.EqualFold(token.TokenType, "Bearer") {
		return nil, ErrUnavailable
	}
	return token, nil
}

// RefreshVerified refreshes a token and verifies any returned ID token against
// the original authenticated identity. A provider may omit the new ID token.
// Serialize refreshes and atomically replace rotated tokens. On any error, end
// the application session: the provider may already have rotated the token.
func (c *Client) RefreshVerified(ctx context.Context, refreshToken string, original Identity) (Result, error) {
	if !c.validOriginalIdentity(original) {
		return Result{}, errInvalid
	}
	token, err := c.Refresh(ctx, refreshToken)
	if err != nil {
		return Result{}, err
	}
	rawValue := token.Extra("id_token")
	if rawValue == nil {
		return Result{Token: token}, nil
	}
	raw, ok := rawValue.(string)
	if !ok || raw == "" {
		return Result{}, errInvalid
	}
	idToken, err := c.currentVerifier().Verify(oidc.ClientContext(ctx, c.http), raw)
	if err != nil || idToken.Issuer != original.Issuer || idToken.Subject != original.Subject ||
		idToken.IssuedAt.IsZero() || idToken.IssuedAt.After(time.Now()) ||
		!sameAudience(idToken.Audience, original.Audience) {
		return Result{}, errInvalid
	}
	var claims struct {
		AuthorizedParty json.RawMessage `json:"azp"`
		AuthTime        json.RawMessage `json:"auth_time"`
		Nonce           json.RawMessage `json:"nonce"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return Result{}, errInvalid
	}
	var azp, nonce string
	if len(claims.AuthorizedParty) > 0 && (string(claims.AuthorizedParty) == "null" || json.Unmarshal(claims.AuthorizedParty, &azp) != nil || azp == "") {
		return Result{}, errInvalid
	}
	if azp != original.AuthorizedParty {
		return Result{}, errInvalid
	}
	if len(claims.Nonce) > 0 && (string(claims.Nonce) == "null" || json.Unmarshal(claims.Nonce, &nonce) != nil || nonce != original.Nonce || nonce == "") {
		return Result{}, errInvalid
	}
	if len(claims.AuthTime) > 0 {
		var authTime int64
		if string(claims.AuthTime) == "null" || json.Unmarshal(claims.AuthTime, &authTime) != nil || original.AuthTime == nil || authTime != *original.AuthTime {
			return Result{}, errInvalid
		}
	}
	if idToken.AccessTokenHash != "" && idToken.VerifyAccessToken(token.AccessToken) != nil {
		return Result{}, errInvalid
	}
	return Result{Token: token, IDToken: idToken}, nil
}

func (c *Client) validOriginalIdentity(original Identity) bool {
	return original.Issuer == c.issuer && original.Subject != "" && contains(original.Audience, c.config.ClientID) &&
		(original.AuthorizedParty == "" || original.AuthorizedParty == c.config.ClientID) &&
		(len(original.Audience) == 1 || original.AuthorizedParty == c.config.ClientID)
}

func sameAudience(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

// UserInfo obtains the current profile associated with an access token. Before
// using its claims, callers must compare Subject with the subject established
// by the verified login. Prefer UserInfoVerified when that identity is available.
func (c *Client) UserInfo(ctx context.Context, token string) (*oidc.UserInfo, error) {
	if token == "" || c.userinfoURL == "" {
		return nil, errInvalid
	}
	client := *c.http
	transport := &userinfoTransport{base: client.Transport, endpoint: c.userinfoURL}
	if transport.base == nil {
		transport.base = http.DefaultTransport
	}
	client.Transport = transport
	ctx = oidc.ClientContext(ctx, &client)
	info, err := c.provider.UserInfo(ctx, oauth2.StaticTokenSource(&oauth2.Token{AccessToken: token, TokenType: "Bearer"}))
	if err != nil {
		status := int(transport.status.Load())
		if status != 0 && status != http.StatusOK {
			return nil, StatusError{StatusCode: status}
		}
		return nil, providerError(ctx, err)
	}
	if info.Subject == "" {
		return nil, errInvalid
	}
	if transport.signed.Load() {
		if _, err := c.currentUserInfoKeys().VerifySignature(ctx, transport.signedBody); err != nil {
			return nil, errInvalid
		}
		var claims struct {
			Issuer   string   `json:"iss"`
			Audience Audience `json:"aud"`
		}
		if err := info.Claims(&claims); err != nil || claims.Issuer != c.issuer || !contains(claims.Audience, c.config.ClientID) {
			return nil, errInvalid
		}
	}
	return info, nil
}

// UserInfoVerified returns profile claims only if their subject matches the
// original verified identity stored in trusted server-side session storage.
func (c *Client) UserInfoVerified(ctx context.Context, token string, original Identity) (*oidc.UserInfo, error) {
	if !c.validOriginalIdentity(original) {
		return nil, errInvalid
	}
	info, err := c.UserInfo(ctx, token)
	if err != nil {
		return nil, err
	}
	if info.Subject != original.Subject {
		return nil, errInvalid
	}
	return info, nil
}

type userinfoTransport struct {
	base       http.RoundTripper
	endpoint   string
	status     atomic.Int32
	signed     atomic.Bool
	signedBody string
}

type tokenLimitTransport struct {
	base     http.RoundTripper
	endpoint string
	limit    int64
}

func (transport tokenLimitTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := transport.base.RoundTrip(request)
	if err == nil && request.URL.String() == transport.endpoint {
		response.Body = http.MaxBytesReader(nil, response.Body, transport.limit)
	}
	return response, err
}

func (transport *userinfoTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := transport.base.RoundTrip(request)
	if err == nil && request.URL.String() == transport.endpoint {
		transport.status.Store(int32(response.StatusCode))
		mediaType, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
		transport.signed.Store(mediaType == "application/jwt")
		response.Body = http.MaxBytesReader(nil, response.Body, 65536)
		if transport.signed.Load() {
			body, readErr := io.ReadAll(response.Body)
			closeErr := response.Body.Close()
			if readErr != nil {
				return nil, readErr
			}
			if closeErr != nil {
				return nil, closeErr
			}
			transport.signedBody = string(body)
			response.Body = io.NopCloser(bytes.NewReader(body))
		}
	}
	return response, err
}

func (c *Client) postToken(ctx context.Context, endpoint, token string) ([]byte, error) {
	values := url.Values{"token": {token}}
	if c.config.ClientSecret == "" {
		values.Set("client_id", c.config.ClientID)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(values.Encode()))
	if err != nil {
		return nil, errors.New("create token request failed")
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if c.config.ClientSecret != "" {
		request.SetBasicAuth(url.QueryEscape(c.config.ClientID), url.QueryEscape(c.config.ClientSecret))
	}
	response, err := c.http.Do(request)
	if err != nil {
		return nil, providerError(ctx, err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return nil, StatusError{StatusCode: response.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 65537))
	if err != nil || len(body) > 65536 {
		return nil, ErrUnavailable
	}
	return body, nil
}

// Start creates an authorization URL and a browser-bound one-use transaction.
func (c *Client) Start() (string, Transaction, error) {
	state, err := randomValue()
	if err != nil {
		return "", Transaction{}, err
	}
	nonce, err := randomValue()
	if err != nil {
		return "", Transaction{}, err
	}
	transaction := Transaction{State: state, Nonce: nonce, CodeVerifier: oauth2.GenerateVerifier()}
	location, err := c.AuthorizationURL(transaction)
	return location, transaction, err
}

// AuthorizationURL constructs a request for an already-created transaction.
// Store the transaction securely, bind it to the initiating browser, and use it once.
func (c *Client) AuthorizationURL(transaction Transaction) (string, error) {
	if !validProof(transaction.State) || !validProof(transaction.Nonce) || !validProof(transaction.CodeVerifier) {
		return "", errInvalid
	}
	return c.config.AuthCodeURL(transaction.State, oauth2.S256ChallengeOption(transaction.CodeVerifier),
		oauth2.SetAuthURLParam("nonce", transaction.Nonce)), nil
}

// Complete validates a callback and its transaction, then exchanges and verifies the ID token.
// The caller must consume the transaction once before invoking this method.
func (c *Client) Complete(ctx context.Context, callback *url.URL, transaction Transaction) (Result, error) {
	if callback == nil || !validProof(transaction.State) || !validProof(transaction.Nonce) || !validProof(transaction.CodeVerifier) {
		return Result{}, errInvalid
	}
	expected, _ := url.Parse(c.config.RedirectURL)
	if callback.Scheme != expected.Scheme || callback.Host != expected.Host || callback.EscapedPath() != expected.EscapedPath() ||
		callback.Fragment != "" || callback.User != nil {
		return Result{}, errInvalid
	}
	query, err := url.ParseQuery(callback.RawQuery)
	if err != nil || !retainsQuery(query, expected.Query()) || len(query["state"]) != 1 || len(query["code"]) != 1 || len(query["error"]) != 0 ||
		query.Get("code") == "" || subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(transaction.State)) != 1 {
		return Result{}, errInvalid
	}
	return c.ExchangeCode(ctx, query.Get("code"), transaction.CodeVerifier, transaction.Nonce)
}

// ExchangeCode exchanges a code after the caller has independently verified
// the callback state and consumed the browser-bound login attempt. Prefer
// Complete when the application has the full callback and transaction.
func (c *Client) ExchangeCode(ctx context.Context, code, codeVerifier, nonce string) (Result, error) {
	if code == "" || !validProof(codeVerifier) || !validProof(nonce) {
		return Result{}, errInvalid
	}
	ctx = oidc.ClientContext(ctx, c.http)
	token, err := c.config.Exchange(ctx, code, oauth2.VerifierOption(codeVerifier))
	if err != nil {
		return Result{}, providerError(ctx, err)
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok || raw == "" || !strings.EqualFold(token.TokenType, "Bearer") {
		return Result{}, errInvalid
	}
	idToken, err := c.currentVerifier().Verify(ctx, raw)
	if err != nil || idToken.Nonce != nonce || idToken.Subject == "" ||
		idToken.IssuedAt.IsZero() || idToken.IssuedAt.After(time.Now()) {
		return Result{}, errInvalid
	}
	var extra struct {
		AuthorizedParty string `json:"azp"`
	}
	if err := idToken.Claims(&extra); err != nil ||
		(len(idToken.Audience) > 1 && extra.AuthorizedParty != c.config.ClientID) ||
		(extra.AuthorizedParty != "" && extra.AuthorizedParty != c.config.ClientID) {
		return Result{}, errInvalid
	}
	if idToken.AccessTokenHash != "" {
		if err := idToken.VerifyAccessToken(token.AccessToken); err != nil {
			return Result{}, errInvalid
		}
	}
	return Result{Token: token, IDToken: idToken}, nil
}

func randomValue() (string, error) {
	var value [32]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", fmt.Errorf("generate login transaction: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(value[:]), nil
}

func providerError(ctx context.Context, err error) error {
	var response *oauth2.RetrieveError
	if errors.As(err, &response) && response.Response != nil {
		return StatusError{StatusCode: response.Response.StatusCode}
	}
	if ctx.Err() != nil {
		return errors.Join(ErrUnavailable, ctx.Err())
	}
	return ErrUnavailable
}

func contains(values []string, value string) bool {
	for _, item := range values {
		if item == value {
			return true
		}
	}
	return false
}

func validProof(value string) bool {
	if len(value) < 43 || len(value) > 128 {
		return false
	}
	for _, r := range value {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~", r) {
			return false
		}
	}
	return true
}

func validURL(raw string, allowQuery bool) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || (!allowQuery && u.RawQuery != "") {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	return u.Scheme == "http" && (host == "localhost" || (ip != nil && ip.IsLoopback()))
}

func validRedirectURL(raw string) bool {
	return validURL(raw, true) && !queryConflicts(raw, []string{"code", "state", "error", "error_description", "error_uri", "iss", "session_state"})
}

func validAuthorizationURL(raw string) bool {
	return validURL(raw, true) && !queryConflicts(raw, []string{"client_id", "redirect_uri", "response_type", "scope", "state", "nonce", "code_challenge", "code_challenge_method"})
}

func queryConflicts(raw string, reserved []string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return true
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return true
	}
	for _, key := range reserved {
		if _, ok := query[key]; ok {
			return true
		}
	}
	return false
}

func retainsQuery(actual, expected url.Values) bool {
	for key, values := range expected {
		if !slices.Equal(actual[key], values) {
			return false
		}
	}
	return true
}
