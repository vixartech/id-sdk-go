package id

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"

	"golang.org/x/oauth2"
)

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

func parseEndpoint(raw string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || !secureEndpoint(u) {
		return nil
	}

	return u
}

func secureEndpoint(u *url.URL) bool {
	if u.Scheme == "https" {
		return true
	}

	host := u.Hostname()

	return u.Scheme == "http" && (host == "localhost" || net.ParseIP(host).IsLoopback())
}

func validIssuerURL(raw string) bool {
	u := parseEndpoint(raw)

	return u != nil && u.RawQuery == ""
}

func validRedirectURL(raw string) bool {
	return validEndpointQuery(raw, []string{
		"code", "state", "error", "error_description", "error_uri", "iss", "session_state",
	})
}

func validAuthorizationURL(raw string) bool {
	return validEndpointQuery(raw, []string{
		"client_id", "redirect_uri", "response_type", "scope", "state", "nonce",
		"code_challenge", "code_challenge_method",
	})
}

func validEndpointQuery(raw string, reserved []string) bool {
	u := parseEndpoint(raw)
	if u == nil {
		return false
	}

	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return false
	}

	return !slices.ContainsFunc(reserved, query.Has)
}

func retainsQuery(actual, expected url.Values) bool {
	for key, values := range expected {
		if !slices.Equal(actual[key], values) {
			return false
		}
	}

	return true
}

func validConfig(cfg Config) bool {
	return cfg.ClientID != "" && validIssuerURL(cfg.Issuer) &&
		validRedirectURL(cfg.RedirectURI) && cfg.MaxTokenResponseBytes >= 0 && cfg.CacheTTL >= 0
}
