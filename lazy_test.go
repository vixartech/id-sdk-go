package id_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"testing/synctest"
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

	for _, tc := range []struct {
		name        string
		outages     int32
		expectedErr error
	}{
		{"first request fails", 1, id.ErrUnavailable},
		{"repeated outage", 2, id.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var calls atomic.Int32

			client := newLazyClient(t, 0, func() bool { return calls.Add(1) <= tc.outages })
			assertDiscoveryCalls(t, &calls, 0)

			for range tc.outages {
				assertDiscoveryError(t, client, tc.expectedErr)
			}

			first := discover(t, client)

			second := discover(t, client)
			assertDiscoveryCalls(t, &calls, tc.outages+1)

			if first != second {
				t.Fatal("successful discovery was not reused")
			}
		})
	}
}

func TestLazyClientRejectsCanceledRequestEvenWithCachedDiscovery(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name        string
		ttl         time.Duration
		expectedErr error
	}{
		{"default lifetime", 0, context.Canceled},
		{"explicit lifetime", time.Hour, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			client := newLazyClient(t, tc.ttl, func() bool { return false })
			cached := discover(t, client)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()

			if _, err := client.Client(ctx); !errors.Is(err, tc.expectedErr) {
				t.Fatalf("canceled context: %v", err)
			}

			if discover(t, client) != cached {
				t.Fatal("cancellation invalidated cached discovery")
			}
		})
	}
}

func TestLazyClientWaitingForDiscoveryRespectsCancellation(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name        string
		timeout     time.Duration
		expectedErr error
	}{
		{"deadline during discovery", 50 * time.Millisecond, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			client, release, done := pendingDiscovery(t)

			ctx, cancel := context.WithTimeout(t.Context(), tc.timeout)
			defer cancel()

			_, err := client.Client(ctx)

			close(release)

			if firstErr := <-done; !errors.Is(firstErr, id.ErrUnavailable) {
				t.Fatalf("initial discovery error %v, expected issuer outage", firstErr)
			}

			if !errors.Is(err, tc.expectedErr) {
				t.Fatalf("waiting caller: %v", err)
			}
		})
	}
}

func pendingDiscovery(t *testing.T) (*id.LazyClient, chan<- struct{}, <-chan error) {
	t.Helper()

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

	return client, release, done
}

func TestLazyClientRefreshesExpiredDiscoveryAndFailsClosed(t *testing.T) {
	t.Parallel()

	for _, tc := range []expiryCase{
		{"nanosecond lifetime", time.Nanosecond, time.Nanosecond, id.ErrUnavailable},
		{"default lifetime", 0, 5 * time.Minute, id.ErrUnavailable},
		{"explicit lifetime", time.Minute, time.Minute, id.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, tc.check)
		})
	}
}

type expiryCase struct {
	name          string
	ttl, lifetime time.Duration
	expectedErr   error
}

func (tc expiryCase) check(t *testing.T) {
	t.Helper()
	client, files := discoveryFiles(t, tc.ttl)
	first := discover(t, client)
	metadata := files[discoveryPath]
	delete(files, discoveryPath)

	time.Sleep(tc.lifetime - time.Nanosecond)

	if discover(t, client) != first {
		t.Fatal("discovery expired before its lifetime")
	}

	files[discoveryPath] = metadata

	time.Sleep(time.Nanosecond)

	second := discover(t, client)
	if second == first {
		t.Fatal("discovery did not refresh at expiry")
	}

	delete(files, discoveryPath)
	time.Sleep(tc.lifetime)

	assertDiscoveryError(t, client, tc.expectedErr)

	files[discoveryPath] = metadata

	if discover(t, client) == second {
		t.Fatal("discovery was not refreshed after recovery")
	}
}

func assertDiscoveryError(t *testing.T, client *id.LazyClient, expectedErr error) {
	t.Helper()

	actual, err := client.Client(t.Context())
	if actual != nil || !errors.Is(err, expectedErr) {
		t.Fatalf("discovery client present=%t error=%v, expected no client and %v", actual != nil, err, expectedErr)
	}
}

const discoveryPath = ".well-known/openid-configuration"

// File transport keeps HTTP discovery inside the virtual clock used for cache expiry.
func discoveryFiles(t *testing.T, ttl time.Duration) (*id.LazyClient, fstest.MapFS) {
	t.Helper()
	issuer := testIssuer{t: t, url: "https://id.example.org"}
	metadata := httptest.NewRecorder()
	issuer.discovery(metadata, nil)
	files := fstest.MapFS{discoveryPath: {Data: metadata.Body.Bytes()}}

	client, err := id.NewLazyClient(id.Config{
		Issuer: issuer.url, ClientID: testClientID, RedirectURI: issuer.url + "/callback", CacheTTL: ttl,
		HTTPClient: &http.Client{Transport: http.NewFileTransportFS(files)},
	})
	if err != nil {
		t.Fatal(err)
	}

	return client, files
}

func TestLazyClientSharesDiscoveryWithConcurrentCallers(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		callers int
	}{
		{"pair", 2},
		{"concurrent group", 16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var calls atomic.Int32

			client := newLazyClient(t, 0, func() bool {
				calls.Add(1)

				return false
			})

			results := concurrentDiscovery(t, client, tc.callers)
			assertDiscoveryCalls(t, &calls, 1)
			assertSharedClient(t, results)
		})
	}
}

func concurrentDiscovery(t *testing.T, client *id.LazyClient, callers int) []*id.Client {
	t.Helper()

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

func assertSharedClient(t *testing.T, results []*id.Client) {
	t.Helper()

	if results[0] == nil {
		t.Fatal("discovery returned no client")
	}

	for _, result := range results[1:] {
		if result != results[0] {
			t.Fatal("discovery returned different clients")
		}
	}
}

func assertDiscoveryCalls(t *testing.T, calls *atomic.Int32, expected int32) {
	t.Helper()

	if actual := calls.Load(); actual != expected {
		t.Fatalf("discovery calls %d, expected %d", actual, expected)
	}
}
