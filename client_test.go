package id_test

import (
	"testing"
	"time"

	id "github.com/vixartech/id-sdk-go"
)

func TestSigningKeyExpiry(t *testing.T) {
	t.Parallel()

	l := startLogin(t)

	ctx := t.Context()
	callback := l.callback
	transaction := l.transaction

	rotating := l.issuer.client(t, id.Config{CacheTTL: time.Nanosecond})
	for _, state := range []int32{1, 2} {
		l.issuer.jwksState.Store(0)

		if _, completeErr := rotating.Complete(ctx, callback, transaction); completeErr != nil {
			t.Fatalf("populate signing key cache: %v", completeErr)
		}

		l.issuer.jwksState.Store(state)

		if _, completeErr := rotating.Complete(ctx, callback, transaction); completeErr == nil {
			t.Fatalf("accepted cached key after expiry with JWKS state %d", state)
		}
	}
}
