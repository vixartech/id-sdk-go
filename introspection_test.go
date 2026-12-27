package id_test

import (
	"testing"

	id "github.com/vixartech/id-sdk-go"
)

func TestIntrospection(t *testing.T) {
	t.Parallel()

	l := startLogin(t)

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
