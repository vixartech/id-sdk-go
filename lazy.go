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
func (l *LazyClient) Client(ctx context.Context) (*Client, error) {
	if l == nil || l.gate == nil {
		return nil, ErrInvalid
	}

	if err := l.acquire(ctx); err != nil {
		return nil, err
	}

	defer func() { <-l.gate }()

	// Acquiring the gate and cancellation can happen at the same time.
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve the exact context error for callers.
	}

	if l.client != nil && time.Now().Before(l.expiresAt) {
		return l.client, nil
	}

	return l.discover(ctx)
}

func (l *LazyClient) discover(ctx context.Context) (*Client, error) {
	client, err := New(ctx, l.config)
	if err != nil {
		return nil, err
	}

	l.client = client
	l.expiresAt = time.Now().Add(cacheTTL(l.config.CacheTTL))

	return client, nil
}

func (l *LazyClient) acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err //nolint:wrapcheck // Preserve the exact context error for callers.
	}

	// Most calls reuse cached discovery without waiting for another request.
	select {
	case l.gate <- struct{}{}:
		return nil
	default:
	}

	select {
	case <-ctx.Done():
		return ctx.Err() //nolint:wrapcheck // Preserve the exact context error for callers.
	case l.gate <- struct{}{}:
		return nil
	}
}
