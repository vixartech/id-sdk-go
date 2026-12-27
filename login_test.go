package id_test

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	id "github.com/vixartech/id-sdk-go"
)

func TestCallback(t *testing.T) {
	t.Parallel()

	l := startLogin(t)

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

func TestProof(t *testing.T) {
	t.Parallel()

	l := startLogin(t)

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

func TestAuthorizationQuery(t *testing.T) {
	t.Parallel()

	l := startLogin(t)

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

func TestCallbackQuery(t *testing.T) {
	t.Parallel()

	l := startLogin(t)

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

func TestReservedQuery(t *testing.T) {
	t.Parallel()

	l := startLogin(t)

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
