package id_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	id "github.com/vixartech/id-sdk-go"
)

//nolint:gocognit,maintidx,gocyclo,funlen,cyclop // OAuth cases share a deliberately stateful test issuer.
func TestLogin(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	var (
		issuer, nonce, challenge string
		authorizationQuery       string
	)

	const testSubject = "user"

	userInfoSubject := testSubject

	var userInfoSigned map[string]any

	badSignature := false
	oversized := false

	var (
		jwksState     atomic.Int32
		overrides     map[string]any
		refreshClaims map[string]any
	)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			writeJSON(t, w, map[string]any{
				"issuer":                 issuer,
				"authorization_endpoint": issuer + "/authorize" + authorizationQuery,
				"token_endpoint":         issuer + "/token",
				"jwks_uri":               issuer + "/jwks", "response_types_supported": []string{"code"},
				"introspection_endpoint": issuer + "/introspect", "revocation_endpoint": issuer + "/revoke",
				"userinfo_endpoint":                issuer + "/userinfo",
				"code_challenge_methods_supported": []string{"S256"}, "id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/jwks":
			if jwksState.Load() == 1 {
				writeBytes(t, w, []byte(`{"keys":[]}`))

				return
			}

			if jwksState.Load() == 2 {
				w.WriteHeader(http.StatusServiceUnavailable)

				return
			}

			encode := base64.RawURLEncoding.EncodeToString
			writeJSON(t, w, map[string]any{"keys": []any{map[string]any{
				"kty": "RSA", "kid": "test", "alg": "RS256", "use": "sig", "n": encode(key.N.Bytes()),
				"e": encode(big.NewInt(int64(key.E)).Bytes()),
			}}})
		case "/token":
			parseTestForm(t, r)

			if oversized {
				writeBytes(t, w, []byte(strings.Repeat("x", 65537)))

				return
			}

			if r.Form.Get("grant_type") == "refresh_token" {
				if r.Form.Get("refresh_token") != "old" {
					w.WriteHeader(http.StatusBadRequest)

					return
				}

				response := map[string]any{
					"access_token":  "renewed",
					"token_type":    "Bearer",
					"refresh_token": "new",
					"expires_in":    300,
				}

				if refreshClaims != nil {
					now := time.Now().Unix()

					claims := map[string]any{"iss": issuer, "sub": testSubject, "aud": "app", "iat": now, "exp": now + 300}
					maps.Copy(claims, refreshClaims)

					response["id_token"] = signedToken(t, key, claims, badSignature)
				}

				writeJSON(t, w, response)

				return
			}

			digest := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(digest[:]) != challenge {
				w.WriteHeader(http.StatusBadRequest)
				writeBytes(t, w, []byte(`{"error":"invalid_grant"}`))

				return
			}

			now := time.Now().Unix()

			claims := map[string]any{
				"iss":   issuer,
				"sub":   testSubject,
				"aud":   "app",
				"iat":   now,
				"exp":   now + 300,
				"nonce": nonce,
			}
			maps.Copy(claims, overrides)

			raw := signedToken(t, key, claims, badSignature)
			writeJSON(t, w, map[string]any{
				"access_token": "access",
				"token_type":   "Bearer",
				"expires_in":   300,
				"id_token":     raw,
			})
		case "/introspect":
			clientID, secret, ok := r.BasicAuth()
			if !ok || clientID != "app" || secret != "secret" {
				w.WriteHeader(http.StatusUnauthorized)

				return
			}

			parseTestForm(t, r)
			writeJSON(t, w, map[string]any{
				"active":    r.Form.Get("token") == "access",
				"sub":       testSubject,
				"client_id": "app",
				"aud":       "api",
			})
		case "/revoke":
			writeBytes(t, w, []byte(`{}`))
		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer access" {
				w.WriteHeader(http.StatusUnauthorized)

				return
			}

			if userInfoSigned != nil {
				claims := map[string]any{"sub": userInfoSubject, "iss": issuer, "aud": "app"}
				maps.Copy(claims, userInfoSigned)

				w.Header().Set("Content-Type", "application/jwt")
				writeBytes(t, w, []byte(signedToken(t, key, claims, badSignature)))

				return
			}

			writeJSON(t, w, map[string]any{"sub": userInfoSubject, "preferred_username": "reader"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	issuer = server.URL

	client, err := id.New(ctx, id.Config{
		Issuer:      issuer,
		ClientID:    "app",
		RedirectURI: issuer + "/callback",
	})
	if err != nil {
		t.Fatal(err)
	}

	location, transaction, err := client.Start()
	if err != nil {
		t.Fatal(err)
	}

	authorize, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}

	nonce, challenge = authorize.Query().Get("nonce"), authorize.Query().Get("code_challenge")
	if authorize.Query().Get("code_challenge_method") != "S256" || nonce != transaction.Nonce {
		t.Fatal("incorrect authorization request")
	}

	callback, err := url.Parse(fmt.Sprintf("%s/callback?code=code&state=%s", issuer, transaction.State))
	if err != nil {
		t.Fatal(err)
	}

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

	wrong = transaction

	wrong.Nonce = strings.Repeat("x", 43)
	if _, completeErr := client.Complete(ctx, callback, wrong); completeErr == nil {
		t.Fatal("accepted incorrect nonce")
	}

	wrong = transaction
	wrong.CodeVerifier = strings.Repeat("x", 43)
	_, err = client.Complete(ctx, callback, wrong)

	var tokenStatus id.StatusError
	if !errors.As(err, &tokenStatus) || tokenStatus.StatusCode != http.StatusBadRequest {
		t.Fatalf("incorrect PKCE verifier status: %v", err)
	}

	result, err := client.Complete(ctx, callback, transaction)
	if err != nil || result.IDToken.Subject != testSubject {
		t.Fatalf("valid callback: %v", err)
	}

	authorizationQuery = "?tenant=blue&hint=a%2Bb"
	redirectURI := issuer + "/callback?route=reader&tag=a%2Bb"

	queryClient, err := id.New(ctx, id.Config{
		Issuer:      issuer,
		ClientID:    "app",
		RedirectURI: redirectURI,
	})
	if err != nil {
		t.Fatal(err)
	}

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

	response := "code=code&state=" + transaction.State
	for _, raw := range []string{
		issuer + "/callback?route=other&tag=a%2Bb&" + response,
		issuer + "/callback?route=reader&" + response,
		redirectURI + "&route=other&" + response,
	} {
		candidate, parseErr := url.Parse(raw)
		if parseErr != nil {
			t.Fatal(parseErr)
		}

		if _, completeErr := queryClient.Complete(ctx, candidate, transaction); !errors.Is(completeErr, id.ErrInvalid) {
			t.Fatalf("accepted altered callback query: %v", completeErr)
		}
	}

	queryCallback, parseErr := url.Parse(redirectURI + "&" + response)
	if parseErr != nil {
		t.Fatal(parseErr)
	}

	if _, completeErr := queryClient.Complete(ctx, queryCallback, transaction); completeErr != nil {
		t.Fatalf("valid callback query: %v", completeErr)
	}

	authorizationQuery = "?state=unexpected"

	if _, configErr := id.New(ctx, id.Config{
		Issuer:      issuer,
		ClientID:    "app",
		RedirectURI: redirectURI,
	}); !errors.Is(configErr, id.ErrInvalid) {
		t.Fatalf("accepted conflicting authorization query: %v", configErr)
	}

	if _, lazyErr := id.NewLazyClient(id.Config{
		Issuer:      issuer,
		ClientID:    "app",
		RedirectURI: issuer + "/callback?code=reserved",
	}); !errors.Is(lazyErr, id.ErrInvalid) {
		t.Fatalf("accepted reserved callback query: %v", lazyErr)
	}

	authorizationQuery = ""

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

	withoutID, err := client.RefreshVerified(ctx, "old", restored)
	if err != nil || withoutID.IDToken != nil || withoutID.Token.RefreshToken != "new" {
		t.Fatalf("refresh without ID token: %+v %v", withoutID, err)
	}

	refreshClaims = map[string]any{"nonce": nonce}

	verified, err := client.RefreshVerified(ctx, "old", restored)
	if err != nil || verified.IDToken == nil || verified.IDToken.Subject != testSubject {
		t.Fatalf("verified refresh: %+v %v", verified, err)
	}

	for _, claims := range []map[string]any{
		{"sub": "other"},
		{"iss": "https://other.example"},
		{"aud": []string{"app", "other"}},
		{"nonce": "other"},
		{"nonce": ""},
		{"nonce": nil},
		{"azp": "app"},
		{"azp": ""},
		{"azp": nil},
		{"auth_time": time.Now().Unix()},
		{"auth_time": nil},
		{"iat": time.Now().Add(time.Hour).Unix()},
		{"exp": time.Now().Add(-time.Minute).Unix()},
		{"at_hash": "wrong"},
	} {
		refreshClaims = claims
		if _, refreshErr := client.RefreshVerified(ctx, "old", restored); !errors.Is(refreshErr, id.ErrInvalid) {
			t.Fatalf("accepted invalid refreshed claims %v: %v", claims, refreshErr)
		}
	}

	refreshClaims = map[string]any{}
	badSignature = true

	if _, refreshErr := client.RefreshVerified(ctx, "old", restored); !errors.Is(refreshErr, id.ErrInvalid) {
		t.Fatalf("accepted invalid refreshed signature: %v", refreshErr)
	}

	badSignature = false
	refreshClaims = nil
	when := time.Now().Add(-time.Minute).Unix()
	overrides = map[string]any{"aud": []string{"app", "other"}, "azp": "app", "auth_time": when}

	multi, err := client.Complete(ctx, callback, transaction)
	if err != nil {
		t.Fatal(err)
	}

	multiIdentity, err := multi.Identity()
	if err != nil {
		t.Fatal(err)
	}

	refreshClaims = map[string]any{"aud": []string{"other", "app"}, "azp": "app", "auth_time": when}

	if _, refreshErr := client.RefreshVerified(ctx, "old", multiIdentity); refreshErr != nil {
		t.Fatalf("valid reordered audience and auth_time: %v", refreshErr)
	}

	refreshClaims["auth_time"] = when + 1

	if _, refreshErr := client.RefreshVerified(ctx, "old", multiIdentity); !errors.Is(refreshErr, id.ErrInvalid) {
		t.Fatalf("accepted changed auth_time: %v", refreshErr)
	}

	refreshClaims = nil
	overrides = nil

	rotating, err := id.New(ctx, id.Config{
		Issuer:      issuer,
		ClientID:    "app",
		RedirectURI: issuer + "/callback",
		CacheTTL:    time.Nanosecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, state := range []int32{1, 2} {
		jwksState.Store(0)

		if _, completeErr := rotating.Complete(ctx, callback, transaction); completeErr != nil {
			t.Fatalf("populate signing key cache: %v", completeErr)
		}

		jwksState.Store(state)

		if _, completeErr := rotating.Complete(ctx, callback, transaction); completeErr == nil {
			t.Fatalf("accepted cached key after expiry with JWKS state %d", state)
		}
	}

	jwksState.Store(0)

	for _, claims := range []map[string]any{
		{"aud": "other-app"},
		{"iss": "https://other.example"},
		{"exp": time.Now().Add(-time.Minute).Unix()},
		{"sub": ""},
		{"iat": time.Now().Add(time.Hour).Unix()},
		{"azp": "other-app"},
		{"aud": []string{"app", "another"}},
		{"at_hash": "wrong"},
	} {
		overrides = claims

		if _, completeErr := client.Complete(ctx, callback, transaction); completeErr == nil {
			t.Fatal("accepted invalid identity token claims")
		}
	}

	overrides = nil
	badSignature = true

	if _, completeErr := client.Complete(ctx, callback, transaction); completeErr == nil {
		t.Fatal("accepted incorrect signature")
	}

	badSignature = false
	oversized = true

	if _, checkErr := client.Complete(ctx, callback, transaction); !errors.Is(checkErr, id.ErrUnavailable) {
		t.Fatalf("oversized token response: %v", checkErr)
	}

	oversized = false

	confidential, err := id.New(ctx, id.Config{
		Issuer:       issuer,
		ClientID:     "app",
		ClientSecret: "secret",
		RedirectURI:  issuer + "/callback",
	})
	if err != nil {
		t.Fatal(err)
	}

	info, err := confidential.Inspect(ctx, "access")
	if err != nil || !info.Active || info.ClientID != "app" || len(info.Audience) != 1 || info.Audience[0] != "api" {
		t.Fatalf("introspection: %+v %v", info, err)
	}

	if checkErr := confidential.Revoke(ctx, "access"); checkErr != nil {
		t.Fatal(checkErr)
	}

	profile, err := confidential.UserInfo(ctx, "access")
	if err != nil || profile.Subject != testSubject {
		t.Fatalf("userinfo: %+v %v", profile, err)
	}

	profile, err = confidential.UserInfoVerified(ctx, "access", restored)
	if err != nil || profile.Subject != testSubject {
		t.Fatalf("verified userinfo: %+v %v", profile, err)
	}

	userInfoSubject = "other"

	if _, checkErr := confidential.UserInfoVerified(ctx, "access", restored); !errors.Is(checkErr, id.ErrInvalid) {
		t.Fatalf("accepted userinfo for another subject: %v", checkErr)
	}

	userInfoSubject = ""

	if _, checkErr := confidential.UserInfo(ctx, "access"); !errors.Is(checkErr, id.ErrInvalid) {
		t.Fatalf("accepted userinfo without subject: %v", checkErr)
	}

	userInfoSubject = "user"
	userInfoSigned = map[string]any{}

	if _, checkErr := confidential.UserInfoVerified(ctx, "access", restored); checkErr != nil {
		t.Fatalf("valid signed userinfo: %v", checkErr)
	}

	signedRotation, err := id.New(ctx, id.Config{
		Issuer:      issuer,
		ClientID:    "app",
		RedirectURI: issuer + "/callback",
		CacheTTL:    time.Nanosecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, checkErr := signedRotation.UserInfoVerified(ctx, "access", restored); checkErr != nil {
		t.Fatalf("populate signed userinfo key cache: %v", checkErr)
	}

	for _, state := range []int32{1, 2} {
		jwksState.Store(state)

		if _, checkErr := signedRotation.UserInfoVerified(ctx, "access", restored); checkErr == nil {
			t.Fatalf("accepted signed userinfo cached key after expiry with JWKS state %d", state)
		}
	}

	jwksState.Store(0)

	for _, claims := range []map[string]any{
		{"iss": "https://other.example"},
		{"aud": "other"},
		{"iss": nil},
		{"aud": nil},
	} {
		userInfoSigned = claims
		if _, checkErr := confidential.UserInfoVerified(ctx, "access", restored); !errors.Is(checkErr, id.ErrInvalid) {
			t.Fatalf("accepted signed userinfo claims %v: %v", claims, checkErr)
		}
	}

	userInfoSigned = map[string]any{}
	badSignature = true

	if _, checkErr := confidential.UserInfoVerified(ctx, "access", restored); checkErr == nil {
		t.Fatal("accepted signed userinfo with invalid signature")
	}

	badSignature = false
	userInfoSigned = nil
	wrongIdentity := restored

	wrongIdentity.Issuer = "https://other.example"
	if _, checkErr := confidential.UserInfoVerified(ctx, "access", wrongIdentity); !errors.Is(checkErr, id.ErrInvalid) {
		t.Fatalf("accepted identity from another issuer: %v", checkErr)
	}

	if _, checkErr := confidential.RefreshVerified(ctx, "old", wrongIdentity); !errors.Is(checkErr, id.ErrInvalid) {
		t.Fatalf("accepted refresh identity from another issuer: %v", checkErr)
	}

	_, err = confidential.UserInfo(ctx, "invalid")

	var status id.StatusError
	if !errors.As(err, &status) || status.StatusCode != http.StatusUnauthorized {
		t.Fatalf("userinfo invalid token status: %v", err)
	}

	refreshed, err := confidential.Refresh(ctx, "old")
	if err != nil || refreshed.AccessToken != "renewed" || refreshed.RefreshToken != "new" {
		t.Fatalf("refresh: %+v %v", refreshed, err)
	}
}

func signedToken(t *testing.T, key *rsa.PrivateKey, claims map[string]any, corrupt bool) string {
	t.Helper()

	encode := func(value any) string {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}

		return base64.RawURLEncoding.EncodeToString(raw)
	}
	value := encode(map[string]string{"alg": "RS256", "kid": "test"}) + "." + encode(claims)
	hash := sha256.Sum256([]byte(value))

	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if err != nil {
		t.Fatal(err)
	}

	if corrupt {
		signature[0] ^= 1
	}

	return value + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func writeJSON(t *testing.T, w http.ResponseWriter, value any) {
	t.Helper()

	if err := json.NewEncoder(w).Encode(value); err != nil {
		t.Errorf("write JSON response: %v", err)
	}
}

func writeBytes(t *testing.T, w http.ResponseWriter, value []byte) {
	t.Helper()

	if _, err := w.Write(value); err != nil {
		t.Errorf("write response: %v", err)
	}
}

func parseTestForm(t *testing.T, r *http.Request) {
	t.Helper()

	if err := r.ParseForm(); err != nil {
		t.Errorf("parse request form: %v", err)
	}
}
