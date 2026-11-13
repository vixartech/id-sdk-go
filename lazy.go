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
	if !validConfig(cfg) {
		return nil, ErrInvalid
	}

	cfg.Scopes = slices.Clone(cfg.Scopes)
	if cfg.HTTPClient != nil {
		clientCopy := *cfg.HTTPClient
		cfg.HTTPClient = &clientCopy
	}

	return &LazyClient{config: cfg, gate: make(chan struct{}, 1)}, nil
}

// Client returns the shared discovered client, or retries discovery after a failure.
//
//nolint:gocyclo,cyclop // Cancellation and discovery share a single concurrency gate.
func (l *LazyClient) Client(ctx context.Context) (*Client, error) {
	if l == nil || l.gate == nil {
		return nil, ErrInvalid
	}

	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve the exact context error for existing callers.
	}

	select {
	case <-ctx.Done():
		return nil, ctx.Err() //nolint:wrapcheck // Preserve the exact context error for existing callers.
	case l.gate <- struct{}{}:
	}

	defer func() { <-l.gate }()

	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve the exact context error for existing callers.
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
