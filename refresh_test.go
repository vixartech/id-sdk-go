package id_test

import (
	"errors"
	"testing"
	"time"

	id "github.com/vixartech/id-sdk-go"
)

func TestVerifiedRefresh(t *testing.T) {
	t.Parallel()

	l := startLogin(t)

	ctx := t.Context()
	restored := l.identity(t)
	client := l.client

	withoutID, err := client.RefreshVerified(ctx, "old", restored)
	if err != nil || withoutID.IDToken != nil || withoutID.Token.RefreshToken != "new" {
		t.Fatalf("refresh without ID token: %+v %v", withoutID, err)
	}

	l.issuer.refreshClaims = map[string]any{"nonce": l.issuer.nonce}

	verified, err := client.RefreshVerified(ctx, "old", restored)
	if err != nil || verified.IDToken == nil || verified.IDToken.Subject != testSubject {
		t.Fatalf("verified refresh: %+v %v", verified, err)
	}
}

func TestRejectedRefresh(t *testing.T) {
	t.Parallel()

	l := startLogin(t)

	ctx := t.Context()
	restored := l.identity(t)
	client := l.client

	for _, claims := range invalidRefreshClaims() {
		l.issuer.refreshClaims = claims
		if _, refreshErr := client.RefreshVerified(ctx, "old", restored); !errors.Is(refreshErr, id.ErrInvalid) {
			t.Fatalf("accepted invalid refreshed claims %v: %v", claims, refreshErr)
		}
	}

	l.issuer.refreshClaims = map[string]any{}
	l.issuer.badSignature = true

	if _, refreshErr := client.RefreshVerified(ctx, "old", restored); !errors.Is(refreshErr, id.ErrInvalid) {
		t.Fatalf("accepted invalid refreshed signature: %v", refreshErr)
	}
}

func TestMultipleAudiences(t *testing.T) {
	t.Parallel()

	l := startLogin(t)

	ctx := t.Context()
	client := l.client

	when := time.Now().Add(-time.Minute).Unix()
	l.issuer.overrides = map[string]any{"aud": []string{testClientID, "other"}, "azp": testClientID, "auth_time": when}

	multiIdentity := l.identity(t)

	l.issuer.refreshClaims = map[string]any{"aud": []string{"other", testClientID}, "azp": testClientID, "auth_time": when}

	if _, refreshErr := client.RefreshVerified(ctx, "old", multiIdentity); refreshErr != nil {
		t.Fatalf("valid reordered audience and auth_time: %v", refreshErr)
	}

	l.issuer.refreshClaims["auth_time"] = when + 1

	if _, refreshErr := client.RefreshVerified(ctx, "old", multiIdentity); !errors.Is(refreshErr, id.ErrInvalid) {
		t.Fatalf("accepted changed auth_time: %v", refreshErr)
	}
}

func TestRefresh(t *testing.T) {
	t.Parallel()

	l := startLogin(t)

	ctx := t.Context()
	confidential := l.issuer.client(t, id.Config{ClientSecret: "secret"})

	refreshed, err := confidential.Refresh(ctx, "old")
	if err != nil || refreshed.AccessToken != "renewed" || refreshed.RefreshToken != "new" {
		t.Fatalf("refresh: %+v %v", refreshed, err)
	}
}

func invalidRefreshClaims() []map[string]any {
	return []map[string]any{
		{"sub": "other"},
		{"iss": "https://other.example"},
		{"aud": []string{testClientID, "other"}},
		{"nonce": "other"},
		{"nonce": ""},
		{"nonce": nil},
		{"azp": testClientID},
		{"azp": ""},
		{"azp": nil},
		{"auth_time": time.Now().Unix()},
		{"auth_time": nil},
		{"iat": time.Now().Add(time.Hour).Unix()},
		{"exp": time.Now().Add(-time.Minute).Unix()},
		{"at_hash": "wrong"},
	}
}
