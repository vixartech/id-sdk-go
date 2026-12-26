//go:build integration

package id_test

import (
	"context"
	"net/url"
	"os"
	"testing"
	"time"

	id "github.com/vixartech/id-sdk-go"
)

func TestLiveDiscovery(t *testing.T) {
	t.Parallel()

	issuer := os.Getenv("VIXAR_ID_LIVE_DISCOVERY")
	if issuer == "" {
		t.Skip("set VIXAR_ID_LIVE_DISCOVERY to opt in to a read-only discovery check")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	client, err := id.New(ctx, id.Config{
		Issuer:      issuer,
		ClientID:    "discovery-check",
		RedirectURI: "https://example.com/callback",
	})
	if err != nil {
		t.Fatal(err)
	}

	location, _, err := client.Start()
	if err != nil {
		t.Fatal(err)
	}

	authorize, err := url.Parse(location)
	if err != nil || authorize.Query().Get("code_challenge_method") != "S256" {
		t.Fatal("authorization URL does not contain PKCE S256")
	}
}
