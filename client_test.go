package id_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	id "github.com/vixartech/id-sdk-go"
)

type login struct {
	issuer      *testIssuer
	client      *id.Client
	callback    *url.URL
	transaction id.Transaction
}

func startLogin(t *testing.T, key *rsa.PrivateKey) login {
	t.Helper()

	s := newIssuer(t, key)
	client := s.client(t, id.Config{})

	location, transaction, err := client.Start()
	if err != nil {
		t.Fatal(err)
	}

	authorize := parseURL(t, location)

	s.nonce, s.challenge = authorize.Query().Get("nonce"), authorize.Query().Get("code_challenge")
	if authorize.Query().Get("code_challenge_method") != "S256" || s.nonce != transaction.Nonce {
		t.Fatal("incorrect authorization request")
	}

	callback := parseURL(t, fmt.Sprintf("%s/callback?code=code&state=%s", s.url, transaction.State))

	return login{s, client, callback, transaction}
}

func (s *testIssuer) client(t *testing.T, cfg id.Config) *id.Client {
	t.Helper()

	cfg.Issuer = s.url
	cfg.ClientID = testClientID

	if cfg.RedirectURI == "" {
		cfg.RedirectURI = s.url + "/callback"
	}

	client, err := id.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}

	return client
}

func (l login) identity(t *testing.T) id.Identity {
	t.Helper()

	result, err := l.client.Complete(t.Context(), l.callback, l.transaction)
	if err != nil || result.IDToken.Subject != testSubject {
		t.Fatalf("valid callback: %v", err)
	}

	identity, err := result.Identity()
	if err != nil {
		t.Fatal(err)
	}

	stored, err := json.Marshal(identity)
	if err != nil {
		t.Fatal(err)
	}

	var restored id.Identity
	if decodeErr := json.Unmarshal(stored, &restored); decodeErr != nil {
		t.Fatal(decodeErr)
	}

	return restored
}

func TestLogin(t *testing.T) {
	t.Parallel()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name  string
		check func(*testing.T, login)
	}{
		{"Callback", checkCallback},
		{"Proof", checkProof},
		{"AuthorizationQuery", checkAuthorizationQuery},
		{"CallbackQuery", checkCallbackQuery},
		{"ReservedQuery", checkReservedQuery},
		{"VerifiedRefresh", checkVerifiedRefresh},
		{"RejectedRefresh", checkRejectedRefresh},
		{"MultipleAudiences", checkMultipleAudiences},
		{"SigningKeyExpiry", checkSigningKeyExpiry},
		{"RejectedToken", checkRejectedToken},
		{"OversizedToken", checkOversizedToken},
		{"Introspection", checkIntrospection},
		{"UserInfo", checkUserInfo},
		{"SignedUserInfo", checkSignedUserInfo},
		{"MalformedSignedUserInfoType", checkMalformedSignedUserInfoType},
		{"UserInfoKeyExpiry", checkUserInfoKeyExpiry},
		{"WrongIssuer", checkWrongIssuer},
		{"UserInfoStatus", checkUserInfoStatus},
		{"Refresh", checkRefresh},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			tt.check(t, startLogin(t, key))
		})
	}
}

func checkCallback(t *testing.T, l login) {
	t.Helper()

	ctx := t.Context()
	client := l.client
	callback := l.callback
	transaction := l.transaction

	wrong := transaction
	wrong.State = strings.Repeat("x", 43)

	if _, completeErr := client.Complete(ctx, callback, wrong); !errors.Is(completeErr, id.ErrInvalid) {
		t.Fatal("accepted incorrect state")
	}

	duplicate := *callback
	duplicate.RawQuery += "&state=" + url.QueryEscape(transaction.State)

	if _, completeErr := client.Complete(ctx, &duplicate, transaction); !errors.Is(completeErr, id.ErrInvalid) {
		t.Fatal("accepted duplicate state")
	}

	wrongCallback := *callback
	wrongCallback.Path = "/other"

	if _, completeErr := client.Complete(ctx, &wrongCallback, transaction); !errors.Is(completeErr, id.ErrInvalid) {
		t.Fatal("accepted a different callback path")
	}
}

func checkProof(t *testing.T, l login) {
	t.Helper()

	ctx := t.Context()
	client := l.client
	callback := l.callback
	transaction := l.transaction

	wrong := transaction
	wrong.Nonce = strings.Repeat("x", 43)

	if _, completeErr := client.Complete(ctx, callback, wrong); completeErr == nil {
		t.Fatal("accepted incorrect nonce")
	}

	wrong = transaction
	wrong.CodeVerifier = strings.Repeat("x", 43)
	_, err := client.Complete(ctx, callback, wrong)

	var tokenStatus id.StatusError
	if !errors.As(err, &tokenStatus) || tokenStatus.StatusCode != http.StatusBadRequest {
		t.Fatalf("incorrect PKCE verifier status: %v", err)
	}
}

func checkAuthorizationQuery(t *testing.T, l login) {
	t.Helper()

	issuer := l.issuer.url
	transaction := l.transaction

	l.issuer.authorizationQuery = "?tenant=blue&hint=a%2Bb"
	redirectURI := issuer + "/callback?route=reader&tag=a%2Bb"
	queryClient := l.issuer.client(t, id.Config{RedirectURI: redirectURI})

	queryURL, err := queryClient.AuthorizationURL(transaction)
	if err != nil {
		t.Fatal(err)
	}

	queryAuth, err := url.Parse(queryURL)
	if err != nil ||
		queryAuth.Query().Get("tenant") != "blue" ||
		queryAuth.Query().Get("hint") != "a+b" ||
		queryAuth.Query().Get("redirect_uri") != redirectURI {
		t.Fatalf("authorization endpoint query not preserved: %v", err)
	}
}

func checkCallbackQuery(t *testing.T, l login) {
	t.Helper()

	ctx := t.Context()
	issuer := l.issuer.url
	transaction := l.transaction

	l.issuer.authorizationQuery = "?tenant=blue&hint=a%2Bb"
	redirectURI := issuer + "/callback?route=reader&tag=a%2Bb"
	queryClient := l.issuer.client(t, id.Config{RedirectURI: redirectURI})

	response := "code=code&state=" + transaction.State
	for _, raw := range []string{
		issuer + "/callback?route=other&tag=a%2Bb&" + response,
		issuer + "/callback?route=reader&" + response,
		redirectURI + "&route=other&" + response,
	} {
		candidate := parseURL(t, raw)

		if _, completeErr := queryClient.Complete(ctx, candidate, transaction); !errors.Is(completeErr, id.ErrInvalid) {
			t.Fatalf("accepted altered callback query: %v", completeErr)
		}
	}

	queryCallback := parseURL(t, redirectURI+"&"+response)

	if _, completeErr := queryClient.Complete(ctx, queryCallback, transaction); completeErr != nil {
		t.Fatalf("valid callback query: %v", completeErr)
	}
}

func checkReservedQuery(t *testing.T, l login) {
	t.Helper()

	ctx := t.Context()
	issuer := l.issuer.url

	l.issuer.authorizationQuery = "?state=unexpected"

	if _, configErr := id.New(ctx, id.Config{
		Issuer:      issuer,
		ClientID:    testClientID,
		RedirectURI: issuer + "/callback?route=reader&tag=a%2Bb",
	}); !errors.Is(configErr, id.ErrInvalid) {
		t.Fatalf("accepted conflicting authorization query: %v", configErr)
	}

	if _, lazyErr := id.NewLazyClient(id.Config{
		Issuer:      issuer,
		ClientID:    testClientID,
		RedirectURI: issuer + "/callback?code=reserved",
	}); !errors.Is(lazyErr, id.ErrInvalid) {
		t.Fatalf("accepted reserved callback query: %v", lazyErr)
	}
}

func checkVerifiedRefresh(t *testing.T, l login) {
	t.Helper()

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

func checkRejectedRefresh(t *testing.T, l login) {
	t.Helper()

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

func checkMultipleAudiences(t *testing.T, l login) {
	t.Helper()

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

func checkSigningKeyExpiry(t *testing.T, l login) {
	t.Helper()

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

func checkRejectedToken(t *testing.T, l login) {
	t.Helper()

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

func checkOversizedToken(t *testing.T, l login) {
	t.Helper()

	l.issuer.oversized = true

	_, checkErr := l.client.Complete(t.Context(), l.callback, l.transaction)
	if !errors.Is(checkErr, id.ErrUnavailable) {
		t.Fatalf("oversized token response: %v", checkErr)
	}
}

func checkIntrospection(t *testing.T, l login) {
	t.Helper()

	ctx := t.Context()
	confidential := l.issuer.client(t, id.Config{ClientSecret: "secret"})

	info, err := confidential.Inspect(ctx, "access")
	if err != nil || !info.Active || info.ClientID != testClientID ||
		len(info.Audience) != 1 || info.Audience[0] != "api" {
		t.Fatalf("introspection: %+v %v", info, err)
	}

	if checkErr := confidential.Revoke(ctx, "access"); checkErr != nil {
		t.Fatal(checkErr)
	}
}

func checkUserInfo(t *testing.T, l login) {
	t.Helper()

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

func checkMalformedSignedUserInfoType(t *testing.T, l login) {
	t.Helper()

	client := l.issuer.client(t, id.Config{ClientSecret: "secret"})
	identity := l.identity(t)

	l.issuer.userInfoType = "application/jwt; charset="

	if _, err := client.UserInfoVerified(t.Context(), "access", identity); !errors.Is(err, id.ErrInvalid) {
		t.Fatalf("malformed JWT response: got %v, expected ErrInvalid", err)
	}
}

func checkSignedUserInfo(t *testing.T, l login) {
	t.Helper()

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

func checkUserInfoKeyExpiry(t *testing.T, l login) {
	t.Helper()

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

func checkWrongIssuer(t *testing.T, l login) {
	t.Helper()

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

func checkUserInfoStatus(t *testing.T, l login) {
	t.Helper()

	ctx := t.Context()
	confidential := l.issuer.client(t, id.Config{ClientSecret: "secret"})

	_, err := confidential.UserInfo(ctx, "invalid")

	var status id.StatusError
	if !errors.As(err, &status) || status.StatusCode != http.StatusUnauthorized {
		t.Fatalf("userinfo invalid token status: %v", err)
	}
}

func checkRefresh(t *testing.T, l login) {
	t.Helper()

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

func parseURL(t *testing.T, value string) *url.URL {
	t.Helper()

	parsed, err := url.Parse(value)
	if err != nil {
		t.Fatal(err)
	}

	return parsed
}
