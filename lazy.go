package id

import (
	"context"
	"slices"
	"time"
)

// LazyClient defers issuer discovery until an authenticated operation needs it.
// Failed discovery is not cached, so later requests can recover after an outage.
type LazyClient struct {
	config    Config
	gate      chan struct{}
	client    *Client
	expiresAt time.Time
}

// NewLazyClient validates configuration without contacting the issuer.
func NewLazyClient(cfg Config) (*LazyClient, error) {
	if cfg.ClientID == "" || !validURL(cfg.Issuer, false) || !validRedirectURL(cfg.RedirectURI) || cfg.MaxTokenResponseBytes < 0 || cfg.CacheTTL < 0 {
		return nil, ErrInvalid
	}
	cfg.Scopes = slices.Clone(cfg.Scopes)
	if cfg.HTTPClient != nil {
		copy := *cfg.HTTPClient
		cfg.HTTPClient = &copy
	}
	return &LazyClient{config: cfg, gate: make(chan struct{}, 1)}, nil
}

// Client returns the shared discovered client, or retries discovery after a failure.
func (l *LazyClient) Client(ctx context.Context) (*Client, error) {
	if l == nil || l.gate == nil {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case l.gate <- struct{}{}:
	}
	defer func() { <-l.gate }()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if l.client != nil && time.Now().Before(l.expiresAt) {
		return l.client, nil
	}
	client, err := New(ctx, l.config)
	if err != nil {
		return nil, err
	}
	l.client = client
	l.expiresAt = time.Now().Add(cacheTTL(l.config.CacheTTL))
	return client, nil
}
