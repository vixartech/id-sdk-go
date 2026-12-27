package id_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	id "github.com/vixartech/id-sdk-go"
)

const (
	testSubject  = "user"
	testClientID = "app"
)

var issuerKey = sync.OnceValues(func() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
})

type testIssuer struct {
	t                  *testing.T
	key                *rsa.PrivateKey
	url                string
	authorizationQuery string
	nonce              string
	challenge          string
	overrides          map[string]any
	refreshClaims      map[string]any
	userInfoSubject    string
	userInfoType       string
	userInfoSigned     map[string]any
	jwksState          atomic.Int32
	badSignature       bool
	oversized          bool
}

func newIssuer(t *testing.T, key *rsa.PrivateKey) *testIssuer {
	t.Helper()

	s := &testIssuer{t: t, key: key, userInfoSubject: testSubject}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", s.discovery)
	mux.HandleFunc("/jwks", s.keys)
	mux.HandleFunc("/token", s.token)
	mux.HandleFunc("/introspect", s.introspection)
	mux.HandleFunc("/revoke", func(w http.ResponseWriter, _ *http.Request) { writeBytes(t, w, []byte("{}")) })
	mux.HandleFunc("/userinfo", s.userInfo)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	s.url = server.URL

	return s
}

func (s *testIssuer) discovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(s.t, w, map[string]any{
		"issuer":                                s.url,
		"authorization_endpoint":                s.url + "/authorize" + s.authorizationQuery,
		"token_endpoint":                        s.url + "/token",
		"jwks_uri":                              s.url + "/jwks",
		"response_types_supported":              []string{"code"},
		"introspection_endpoint":                s.url + "/introspect",
		"revocation_endpoint":                   s.url + "/revoke",
		"userinfo_endpoint":                     s.url + "/userinfo",
		"code_challenge_methods_supported":      []string{"S256"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
	})
}

func (s *testIssuer) keys(w http.ResponseWriter, _ *http.Request) {
	if s.jwksState.Load() == 1 {
		writeBytes(s.t, w, []byte(`{"keys":[]}`))

		return
	}

	if s.jwksState.Load() == 2 {
		w.WriteHeader(http.StatusServiceUnavailable)

		return
	}

	encode := base64.RawURLEncoding.EncodeToString
	writeJSON(s.t, w, map[string]any{"keys": []any{map[string]any{
		"kty": "RSA", "kid": "test", "alg": "RS256", "use": "sig", "n": encode(s.key.N.Bytes()),
		"e": encode(big.NewInt(int64(s.key.E)).Bytes()),
	}}})
}

func (s *testIssuer) claims() map[string]any {
	now := time.Now().Unix()

	return map[string]any{
		"iss": s.url,
		"sub": testSubject,
		"aud": testClientID,
		"iat": now,
		"exp": now + 300,
	}
}

func (s *testIssuer) token(w http.ResponseWriter, r *http.Request) {
	parseTestForm(s.t, r)

	if s.oversized {
		writeBytes(s.t, w, []byte(strings.Repeat("x", 65537)))

		return
	}

	if r.Form.Get("grant_type") == "refresh_token" {
		s.refresh(w, r)

		return
	}

	digest := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(digest[:]) != s.challenge {
		w.WriteHeader(http.StatusBadRequest)
		writeBytes(s.t, w, []byte(`{"error":"invalid_grant"}`))

		return
	}

	claims := s.claims()
	claims["nonce"] = s.nonce
	maps.Copy(claims, s.overrides)

	raw := signedToken(s.t, s.key, claims, s.badSignature)
	writeJSON(s.t, w, map[string]any{
		"access_token": "access",
		"token_type":   "Bearer",
		"expires_in":   300,
		"id_token":     raw,
	})
}

func (s *testIssuer) refresh(w http.ResponseWriter, r *http.Request) {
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

	if s.refreshClaims != nil {
		claims := s.claims()
		maps.Copy(claims, s.refreshClaims)

		response["id_token"] = signedToken(s.t, s.key, claims, s.badSignature)
	}

	writeJSON(s.t, w, response)
}

func (s *testIssuer) introspection(w http.ResponseWriter, r *http.Request) {
	clientID, secret, ok := r.BasicAuth()
	if !ok || clientID != testClientID || secret != "secret" {
		w.WriteHeader(http.StatusUnauthorized)

		return
	}

	parseTestForm(s.t, r)
	writeJSON(s.t, w, map[string]any{
		"active":    r.Form.Get("token") == "access",
		"sub":       testSubject,
		"client_id": testClientID,
		"aud":       "api",
	})
}

func (s *testIssuer) userInfo(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer access" {
		w.WriteHeader(http.StatusUnauthorized)

		return
	}

	if s.userInfoSigned != nil {
		claims := map[string]any{"sub": s.userInfoSubject, "iss": s.url, "aud": testClientID}
		maps.Copy(claims, s.userInfoSigned)

		w.Header().Set("Content-Type", "application/jwt")
		writeBytes(s.t, w, []byte(signedToken(s.t, s.key, claims, s.badSignature)))

		return
	}

	if s.userInfoType != "" {
		w.Header().Set("Content-Type", s.userInfoType)
	}

	writeJSON(s.t, w, map[string]any{"sub": s.userInfoSubject, "preferred_username": "reader"})
}

func signedToken(t *testing.T, key *rsa.PrivateKey, claims map[string]any, corrupt bool) string {
	t.Helper()

	encode := func(value any) string {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Error(err)

			return ""
		}

		return base64.RawURLEncoding.EncodeToString(raw)
	}
	value := encode(map[string]string{"alg": "RS256", "kid": "test"}) + "." + encode(claims)
	hash := sha256.Sum256([]byte(value))

	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if err != nil {
		t.Error(err)

		return ""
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

type login struct {
	issuer      *testIssuer
	client      *id.Client
	callback    *url.URL
	transaction id.Transaction
}

func startLogin(t *testing.T) login {
	t.Helper()

	key, err := issuerKey()
	if err != nil {
		t.Fatal(err)
	}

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

func parseURL(t *testing.T, value string) *url.URL {
	t.Helper()

	parsed, err := url.Parse(value)
	if err != nil {
		t.Fatal(err)
	}

	return parsed
}
