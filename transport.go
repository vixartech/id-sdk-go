package id

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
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
