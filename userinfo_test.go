package id_test

import (
	"errors"
	"net/http"
	"testing"
	"time"

	id "github.com/vixartech/id-sdk-go"
)

func TestUserInfo(t *testing.T) {
	t.Parallel()

	l := startLogin(t)

	ctx := t.Context()
	confidential := l.issuer.client(t, id.Config{ClientSecret: "secret"})
	restored := l.identity(t)

	profile, err := confidential.UserInfo(ctx, "access")
	if err != nil || profile.Subject != testSubject {
		t.Fatalf("userinfo: %+v %v", profile, err)
	}

	profile, err = confidential.UserInfoVerified(ctx, "access", restored)
	if err != nil || profile.Subject != testSubject {
		t.Fatalf("verified userinfo: %+v %v", profile, err)
	}

	l.issuer.userInfoSubject = "other"

	if _, checkErr := confidential.UserInfoVerified(ctx, "access", restored); !errors.Is(checkErr, id.ErrInvalid) {
		t.Fatalf("accepted userinfo for another subject: %v", checkErr)
	}

	l.issuer.userInfoSubject = ""

	if _, checkErr := confidential.UserInfo(ctx, "access"); !errors.Is(checkErr, id.ErrInvalid) {
		t.Fatalf("accepted userinfo without subject: %v", checkErr)
	}
}

func TestSignedUserInfo(t *testing.T) {
	t.Parallel()

	l := startLogin(t)

	ctx := t.Context()
	confidential := l.issuer.client(t, id.Config{ClientSecret: "secret"})
	restored := l.identity(t)

	l.issuer.userInfoSigned = map[string]any{}

	if _, checkErr := confidential.UserInfoVerified(ctx, "access", restored); checkErr != nil {
		t.Fatalf("valid signed userinfo: %v", checkErr)
	}

	for _, claims := range []map[string]any{
		{"iss": "https://other.example"},
		{"aud": "other"},
		{"iss": nil},
		{"aud": nil},
	} {
		l.issuer.userInfoSigned = claims
		if _, checkErr := confidential.UserInfoVerified(ctx, "access", restored); !errors.Is(checkErr, id.ErrInvalid) {
			t.Fatalf("accepted signed userinfo claims %v: %v", claims, checkErr)
		}
	}

	l.issuer.userInfoSigned = map[string]any{}
	l.issuer.badSignature = true

	if _, checkErr := confidential.UserInfoVerified(ctx, "access", restored); checkErr == nil {
		t.Fatal("accepted signed userinfo with invalid signature")
	}
}

func TestMalformedSignedUserInfoType(t *testing.T) {
	t.Parallel()

	l := startLogin(t)

	client := l.issuer.client(t, id.Config{ClientSecret: "secret"})
	identity := l.identity(t)

	l.issuer.userInfoType = "application/jwt; charset="

	if _, err := client.UserInfoVerified(t.Context(), "access", identity); !errors.Is(err, id.ErrInvalid) {
		t.Fatalf("malformed JWT response: got %v, expected ErrInvalid", err)
	}
}

func TestUserInfoKeyExpiry(t *testing.T) {
	t.Parallel()

	l := startLogin(t)

	ctx := t.Context()
	restored := l.identity(t)

	l.issuer.userInfoSigned = map[string]any{}

	signedRotation := l.issuer.client(t, id.Config{CacheTTL: time.Nanosecond})
	if _, checkErr := signedRotation.UserInfoVerified(ctx, "access", restored); checkErr != nil {
		t.Fatalf("populate signed userinfo key cache: %v", checkErr)
	}

	for _, state := range []int32{1, 2} {
		l.issuer.jwksState.Store(state)

		if _, checkErr := signedRotation.UserInfoVerified(ctx, "access", restored); checkErr == nil {
			t.Fatalf("accepted signed userinfo cached key after expiry with JWKS state %d", state)
		}
	}
}

func TestUserInfoStatus(t *testing.T) {
	t.Parallel()

	l := startLogin(t)

	ctx := t.Context()
	confidential := l.issuer.client(t, id.Config{ClientSecret: "secret"})

	_, err := confidential.UserInfo(ctx, "invalid")

	var status id.StatusError
	if !errors.As(err, &status) || status.StatusCode != http.StatusUnauthorized {
		t.Fatalf("userinfo invalid token status: %v", err)
	}
}
