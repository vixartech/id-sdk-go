package id_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	id "github.com/vixartech/id-sdk-go"
)

//nolint:gocyclo,cyclop,maintidx // Exercises outage, retry, reuse and cancellation on one client.
func TestLazyClientRecoversWithoutContactingIssuerAtConstruction(t *testing.T) {
	t.Parallel()

	var (
		calls  atomic.Int32
		issuer string
	)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)

			return
		}

		w.Header().Set("Content-Type", "application/json")
		writeJSON(t, w, map[string]any{
			"issuer": issuer, "authorization_endpoint": issuer + "/auth", "token_endpoint": issuer + "/token",
			"jwks_uri": issuer + "/jwks", "code_challenge_methods_supported": []string{"S256"},
		})
	}))
	defer server.Close()

	issuer = server.URL

	client, err := id.NewLazyClient(id.Config{Issuer: issuer, ClientID: "app", RedirectURI: issuer + "/callback"})
	if err != nil || calls.Load() != 0 {
		t.Fatalf("construction contacted issuer or failed: %v", err)
	}

	if _, discoveryErr := client.Client(context.Background()); discoveryErr == nil {
		t.Fatal("expected the initial issuer outage")
	}

	first, err := client.Client(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	second, err := client.Client(context.Background())
	if err != nil || first != second || calls.Load() != 2 {
		t.Fatalf("successful discovery was not reused: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	//nolint:err113 // Preserve exact context error identity for existing callers.
	if _, err := client.Client(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context: %v", err)
	}
}

//nolint:maintidx // Coordinates an in-flight request and waiting caller.
func TestLazyClientWaitingForDiscoveryRespectsCancellation(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})
	release := make(chan struct{})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()

	client, err := id.NewLazyClient(id.Config{
		Issuer:      server.URL,
		ClientID:    "app",
		RedirectURI: server.URL + "/callback",
	})
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})

	go func() {
		defer close(done)

		_, discoveryErr := client.Client(context.Background())
		if discoveryErr == nil {
			t.Error("expected discovery failure")
		}
	}()

	<-started

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	_, err = client.Client(ctx)

	close(release)
	<-done

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting caller did not respect cancellation: %v", err)
	}
}

//nolint:gocyclo,cyclop,maintidx // Exercises expiry, outage and recovery on one client.
func TestLazyClientRefreshesExpiredDiscoveryAndFailsClosed(t *testing.T) {
	t.Parallel()

	var (
		calls       atomic.Int32
		unavailable atomic.Bool
		issuer      string
	)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)

		if unavailable.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)

			return
		}

		writeJSON(t, w, map[string]any{
			"issuer": issuer, "authorization_endpoint": issuer + "/auth", "token_endpoint": issuer + "/token",
			"jwks_uri": issuer + "/jwks", "code_challenge_methods_supported": []string{"S256"},
		})
	}))
	defer server.Close()

	issuer = server.URL

	client, err := id.NewLazyClient(id.Config{
		Issuer:      issuer,
		ClientID:    "app",
		RedirectURI: issuer + "/callback",
		CacheTTL:    time.Nanosecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	first, err := client.Client(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	second, err := client.Client(context.Background())
	if err != nil || first == second || calls.Load() != 2 {
		t.Fatalf("discovery did not refresh: %v", err)
	}

	unavailable.Store(true)

	if _, err := client.Client(context.Background()); err == nil {
		t.Fatal("used expired discovery during outage")
	}

	unavailable.Store(false)

	if _, err := client.Client(context.Background()); err != nil {
		t.Fatalf("discovery did not recover: %v", err)
	}
}
