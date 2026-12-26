package id_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	id "github.com/vixartech/id-sdk-go"
)

func newLazyClient(t *testing.T, ttl time.Duration, unavailable func() bool) *id.LazyClient {
	t.Helper()

	var issuer string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if unavailable() {
			w.WriteHeader(http.StatusServiceUnavailable)

			return
		}

		w.Header().Set("Content-Type", "application/json")
		writeJSON(t, w, map[string]any{
			"issuer":                           issuer,
			"authorization_endpoint":           issuer + "/auth",
			"token_endpoint":                   issuer + "/token",
			"jwks_uri":                         issuer + "/jwks",
			"code_challenge_methods_supported": []string{"S256"},
		})
	}))
	t.Cleanup(server.Close)

	issuer = server.URL

	client, err := id.NewLazyClient(id.Config{
		Issuer:      issuer,
		ClientID:    testClientID,
		RedirectURI: issuer + "/callback",
		CacheTTL:    ttl,
	})
	if err != nil {
		t.Fatal(err)
	}

	return client
}

func discover(t *testing.T, client *id.LazyClient) *id.Client {
	t.Helper()

	discovered, err := client.Client(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	return discovered
}

func TestLazyClientRecoversWithoutContactingIssuerAtConstruction(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32

	client := newLazyClient(t, 0, func() bool { return calls.Add(1) == 1 })
	if calls.Load() != 0 {
		t.Fatal("construction contacted issuer")
	}

	if _, err := client.Client(t.Context()); err == nil {
		t.Fatal("expected the initial issuer outage")
	}

	first := discover(t, client)
	second := discover(t, client)

	if first != second || calls.Load() != 2 {
		t.Fatal("successful discovery was not reused")
	}
}

func TestLazyClientRejectsCanceledRequestEvenWithCachedDiscovery(t *testing.T) {
	t.Parallel()

	client := newLazyClient(t, 0, func() bool { return false })
	discover(t, client)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if _, err := client.Client(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context: %v", err)
	}
}

func TestLazyClientWaitingForDiscoveryRespectsCancellation(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})
	release := make(chan struct{})
	client := newLazyClient(t, 0, func() bool {
		close(started)
		<-release

		return true
	})

	done := make(chan error, 1)

	go func() {
		_, err := client.Client(t.Context())
		done <- err
	}()

	<-started

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()

	_, err := client.Client(ctx)

	close(release)

	if firstErr := <-done; firstErr == nil {
		t.Fatal("expected discovery failure")
	}

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting caller did not respect cancellation: %v", err)
	}
}

func TestLazyClientRefreshesExpiredDiscoveryAndFailsClosed(t *testing.T) {
	t.Parallel()

	var (
		calls       atomic.Int32
		unavailable atomic.Bool
	)

	client := newLazyClient(t, time.Nanosecond, func() bool {
		calls.Add(1)

		return unavailable.Load()
	})

	first := discover(t, client)

	second := discover(t, client)
	if first == second || calls.Load() != 2 {
		t.Fatal("discovery did not refresh")
	}

	unavailable.Store(true)

	if _, err := client.Client(t.Context()); err == nil {
		t.Fatal("used expired discovery during outage")
	}

	unavailable.Store(false)
	discover(t, client)
}

func TestLazyClientSharesDiscoveryWithConcurrentCallers(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32

	client := newLazyClient(t, 0, func() bool {
		calls.Add(1)

		return false
	})

	results := concurrentDiscovery(t, client)
	if results[0] == nil || calls.Load() != 1 {
		t.Fatalf("expected one successful discovery, got %d calls", calls.Load())
	}

	for _, result := range results[1:] {
		if result != results[0] {
			t.Fatal("discovery returned different clients")
		}
	}
}

func concurrentDiscovery(t *testing.T, client *id.LazyClient) []*id.Client {
	t.Helper()

	const callers = 16

	var group sync.WaitGroup

	start := make(chan struct{})

	results := make([]*id.Client, callers)
	for i := range results {
		group.Go(func() {
			<-start

			discovered, err := client.Client(t.Context())
			if err != nil {
				t.Errorf("discovery: %v", err)
			}

			results[i] = discovered
		})
	}

	close(start)
	group.Wait()

	return results
}
