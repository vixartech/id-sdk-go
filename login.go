package id

import (
	"context"
	"crypto/subtle"
	"net/url"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Transaction must be stored securely, bound to the browser and consumed once.
type Transaction struct {
	State        string
	Nonce        string
	CodeVerifier string
}

// Start creates an authorization URL and a browser-bound one-use transaction.
func (c *Client) Start() (string, Transaction, error) {
	transaction := Transaction{
		State:        oauth2.GenerateVerifier(),
		Nonce:        oauth2.GenerateVerifier(),
		CodeVerifier: oauth2.GenerateVerifier(),
	}
	location, err := c.AuthorizationURL(transaction)

	return location, transaction, err
}

// AuthorizationURL constructs a request for an already-created transaction.
// Store the transaction securely, bind it to the initiating browser, and use it once.
func (c *Client) AuthorizationURL(transaction Transaction) (string, error) {
	if !validLoginTransaction(transaction) {
		return "", errInvalid
	}

	return c.config.AuthCodeURL(transaction.State, oauth2.S256ChallengeOption(transaction.CodeVerifier),
		oauth2.SetAuthURLParam("nonce", transaction.Nonce)), nil
}

// Complete validates a callback and its transaction, then exchanges and verifies the ID token.
// The caller must consume the transaction once before invoking this method.
func (c *Client) Complete(ctx context.Context, callback *url.URL, transaction Transaction) (Result, error) {
	if !validLoginTransaction(transaction) || callback == nil {
		return Result{}, errInvalid
	}

	expected, err := url.Parse(c.config.RedirectURL)
	if err != nil || !sameCallback(callback, expected) {
		return Result{}, errInvalid
	}

	query, err := url.ParseQuery(callback.RawQuery)
	if err != nil || !validCallbackQuery(query, expected.Query(), transaction.State) {
		return Result{}, errInvalid
	}

	return c.ExchangeCode(ctx, query.Get("code"), transaction.CodeVerifier, transaction.Nonce)
}

func validLoginTransaction(transaction Transaction) bool {
	return validProof(transaction.State) && validProof(transaction.Nonce) && validProof(transaction.CodeVerifier)
}

func sameCallback(actual, expected *url.URL) bool {
	return actual.Scheme == expected.Scheme && actual.Host == expected.Host &&
		actual.EscapedPath() == expected.EscapedPath() && actual.Fragment == "" && actual.User == nil
}

func validCallbackQuery(actual, expected url.Values, state string) bool {
	return retainsQuery(actual, expected) && len(actual["state"]) == 1 && len(actual["code"]) == 1 &&
		len(actual["error"]) == 0 && actual.Get("code") != "" &&
		subtle.ConstantTimeCompare([]byte(actual.Get("state")), []byte(state)) == 1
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

	idToken, err := c.verifyIDToken(ctx, token.Extra("id_token"), token)
	if err != nil || !c.validLoginClaims(idToken, nonce) {
		return Result{}, errInvalid
	}

	return Result{Token: token, IDToken: idToken}, nil
}

func (c *Client) validLoginClaims(token *oidc.IDToken, nonce string) bool {
	if token.Nonce != nonce {
		return false
	}

	var extra struct {
		AuthorizedParty string `json:"azp"`
	}
	if err := token.Claims(&extra); err != nil {
		return false
	}

	if len(token.Audience) > 1 && extra.AuthorizedParty != c.config.ClientID {
		return false
	}

	return extra.AuthorizedParty == "" || extra.AuthorizedParty == c.config.ClientID
}
