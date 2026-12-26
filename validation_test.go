package id_test

import (
	"errors"
	"testing"

	id "github.com/vixartech/id-sdk-go"
)

type endpointCase struct {
	name        string
	issuer      string
	redirect    string
	expectedErr error
}

func (tt endpointCase) check(t *testing.T) {
	t.Helper()

	client, err := id.NewLazyClient(id.Config{
		Issuer:      tt.issuer,
		ClientID:    testClientID,
		RedirectURI: tt.redirect,
	})
	if !errors.Is(err, tt.expectedErr) {
		t.Fatalf("validation error = %v, want %v", err, tt.expectedErr)
	}

	if (client == nil) != (tt.expectedErr != nil) {
		t.Fatal("client must only be returned for valid endpoints")
	}
}

func TestLazyClientValidatesEndpointsBeforeDiscovery(t *testing.T) {
	t.Parallel()

	const (
		issuer   = "https://issuer.example"
		redirect = "https://app.example/callback"
	)

	for _, tt := range []endpointCase{
		{"HTTPS", issuer, redirect, nil},
		{"FixedQuery", issuer, redirect + "?tenant=blue&tag=a%2Bb", nil},
		{"IssuerQuery", issuer + "?tenant=blue", redirect, id.ErrInvalid},
		{"ReservedQuery", issuer, redirect + "?%73tate=abc", id.ErrInvalid},
		{"MalformedQuery", issuer, redirect + "?tag=%zz", id.ErrInvalid},
		{"RepeatedQuery", issuer, redirect + "?tag=a&tag=b", nil},
		{"Credentials", "https://user:pass@issuer.example", redirect, id.ErrInvalid},
		{"Fragment", issuer, redirect + "#fragment", id.ErrInvalid},
		{"MalformedIssuer", "https://%zz", redirect, id.ErrInvalid},
		{"Relative", issuer, "/callback", id.ErrInvalid},
		{"PlainHTTP", "http://issuer.example", redirect, id.ErrInvalid},
		{"Localhost", "http://localhost:9000", redirect, nil},
		{"LoopbackIPv4", issuer, "http://127.0.0.1:8080/callback", nil},
		{"LoopbackIPv6", issuer, "http://[::1]:8080/callback", nil},
		{"PrivateIP", issuer, "http://192.168.0.1/callback", id.ErrInvalid},
		{"OtherScheme", "ftp://localhost", redirect, id.ErrInvalid},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			tt.check(t)
		})
	}
}
