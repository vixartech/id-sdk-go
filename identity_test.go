package id_test

import (
	"errors"
	"testing"

	id "github.com/vixartech/id-sdk-go"
)

func TestWrongIssuer(t *testing.T) {
	t.Parallel()

	l := startLogin(t)

	ctx := t.Context()
	confidential := l.issuer.client(t, id.Config{ClientSecret: "secret"})
	restored := l.identity(t)

	wrongIdentity := restored

	wrongIdentity.Issuer = "https://other.example"
	if _, checkErr := confidential.UserInfoVerified(ctx, "access", wrongIdentity); !errors.Is(checkErr, id.ErrInvalid) {
		t.Fatalf("accepted identity from another issuer: %v", checkErr)
	}

	if _, checkErr := confidential.RefreshVerified(ctx, "old", wrongIdentity); !errors.Is(checkErr, id.ErrInvalid) {
		t.Fatalf("accepted refresh identity from another issuer: %v", checkErr)
	}
}
