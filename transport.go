package id

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
)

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

	if err != nil {
		return nil, fmt.Errorf("send HTTP request: %w", err)
	}

	return response, nil
}

func (transport *userinfoTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := transport.base.RoundTrip(request)
	if err != nil {
		return nil, fmt.Errorf("send HTTP request: %w", err)
	}

	if request.URL.String() != transport.endpoint {
		return response, nil
	}

	if !transport.recordStatus(response) {
		return nil, ErrUnavailable
	}

	// Malformed parameters must not turn a signed response into plain JSON.
	mediaType, _, _ := strings.Cut(response.Header.Get("Content-Type"), ";")
	transport.signed.Store(strings.EqualFold(strings.TrimSpace(mediaType), "application/jwt"))

	response.Body = http.MaxBytesReader(nil, response.Body, defaultTokenLimit)
	if transport.signed.Load() {
		if err := transport.captureSignedResponse(response); err != nil {
			return nil, err
		}
	}

	return response, nil
}

func (transport *userinfoTransport) recordStatus(response *http.Response) bool {
	if response.StatusCode < 100 || response.StatusCode > 999 {
		_ = response.Body.Close()

		return false
	}

	transport.status.Store(int32(response.StatusCode))

	return true
}

func (transport *userinfoTransport) captureSignedResponse(response *http.Response) error {
	body, readErr := io.ReadAll(response.Body)
	closeErr := response.Body.Close()

	if readErr != nil {
		return fmt.Errorf("read userinfo response: %w", readErr)
	}

	if closeErr != nil {
		return fmt.Errorf("close userinfo response: %w", closeErr)
	}

	transport.signedBody = string(body)
	response.Body = io.NopCloser(bytes.NewReader(body))

	return nil
}

func (c *Client) postToken(ctx context.Context, endpoint, token string) ([]byte, error) {
	request, err := c.tokenRequest(ctx, endpoint, token)
	if err != nil {
		return nil, err
	}

	//nolint:gosec // Endpoints come from an explicitly trusted issuer and are validated at discovery.
	response, err := c.http.Do(request)
	if err != nil {
		return nil, providerError(ctx, err)
	}

	defer func() { _ = response.Body.Close() }()

	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return nil, StatusError{StatusCode: response.StatusCode}
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, defaultTokenLimit+1))
	if err != nil || len(body) > defaultTokenLimit {
		return nil, ErrUnavailable
	}

	return body, nil
}

func (c *Client) tokenRequest(ctx context.Context, endpoint, token string) (*http.Request, error) {
	values := url.Values{"token": {token}}
	if c.config.ClientSecret == "" {
		values.Set("client_id", c.config.ClientID)
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(values.Encode()))
	if err != nil {
		return nil, ErrUnavailable
	}

	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	if c.config.ClientSecret != "" {
		request.SetBasicAuth(url.QueryEscape(c.config.ClientID), url.QueryEscape(c.config.ClientSecret))
	}

	return request, nil
}
