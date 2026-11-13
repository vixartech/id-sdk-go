package id

import (
	"context"
	"crypto/subtle"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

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
