package id_test

import (
	"errors"
	"testing"
	"time"

	id "github.com/vixartech/id-sdk-go"
)

func TestRejectedToken(t *testing.T) {
	t.Parallel()

	l := startLogin(t)

	ctx := t.Context()
	client := l.client
	callback := l.callback
	transaction := l.transaction

	for _, claims := range []map[string]any{
		{"aud": "other-app"},
		{"iss": "https://other.example"},
		{"exp": time.Now().Add(-time.Minute).Unix()},
		{"sub": ""},
		{"iat": time.Now().Add(time.Hour).Unix()},
		{"azp": "other-app"},
		{"aud": []string{testClientID, "another"}},
		{"at_hash": "wrong"},
	} {
		l.issuer.overrides = claims

		if _, completeErr := client.Complete(ctx, callback, transaction); completeErr == nil {
			t.Fatal("accepted invalid identity token claims")
		}
	}

	l.issuer.overrides = nil
	l.issuer.badSignature = true

	if _, completeErr := client.Complete(ctx, callback, transaction); completeErr == nil {
		t.Fatal("accepted incorrect signature")
	}
}

func TestOversizedToken(t *testing.T) {
	t.Parallel()

	l := startLogin(t)

	l.issuer.oversized = true

	_, checkErr := l.client.Complete(t.Context(), l.callback, l.transaction)
	if !errors.Is(checkErr, id.ErrUnavailable) {
		t.Fatalf("oversized token response: %v", checkErr)
	}
}
