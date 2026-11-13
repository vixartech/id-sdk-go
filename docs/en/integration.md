# Vixar ID Go SDK

## Contents

- [Configure the client and start a login](#start-sign-in)
- [Handle the callback](#handle-the-callback)
- [Refresh and profile verification](#refresh-and-profile-verification)


An independent OpenID Connect client for public and confidential applications.
Version 1.0.0 is being prepared and has not been published yet; the currently published preview is `v0.1.0-alpha.5`. It uses `go-oidc` for ID-token verification and
`golang.org/x/oauth2` for OAuth and PKCE; it does not import private Vixar code.
The module targets Go 1.25 and newer; use a currently supported, patched Go
toolchain when building production services.

After version 1.0.0 is released, install it with:

```sh
go get github.com/vixartech/id-sdk-go@v1.0.0
```

## Start sign-in

Configure the client and start a login:

```go
client, err := id.New(ctx, id.Config{
    Issuer: "https://YOUR-ISSUER",
    ClientID: "YOUR-CLIENT-ID",
    ClientSecret: "YOUR-SERVER-SECRET", // omit for a public client
    RedirectURI: "https://YOUR-APP/auth/callback",
})
if err != nil { /* handle error */ }

location, transaction, err := client.Start()
if err != nil { /* handle error */ }
// Store transaction securely and bind it to this browser, with a short expiry.
// Redirect the browser to location.
```

## Handle the callback

On the callback, securely retrieve and consume the saved transaction exactly
once, then call `client.Complete(ctx, request.URL, transaction)`. Supply an
absolute callback URL reconstructed from trusted configuration rather than
untrusted forwarded headers. The result contains the verified ID token and
the OAuth token. Create an application session and protect tokens as secrets.

Authorization endpoint query parameters are retained. A registered callback
URL may also contain fixed query parameters; those values must be present and
unchanged in the callback. OAuth response parameter names cannot be used as
fixed callback parameters.

For a service whose public endpoints must start while ID is unavailable,
`NewLazyClient(config)` validates configuration without network access. Call
its `Client(ctx)` when authentication is needed; failed discovery is retried
on a later call. Configure bounded HTTP timeouts and cancellation.

Signing keys are cached for at most five minutes by default. `Config.CacheTTL`
changes this duration; negative values are invalid. `LazyClient` also refreshes
issuer discovery after that interval and does not fall back to expired metadata
when discovery fails. A client returned by `New` keeps its original discovery
metadata, so use `LazyClient` and request its client for each operation when
endpoint changes must be picked up automatically. In-flight operations can
finish using the client and keys they already acquired.

## Refresh and profile verification

The preview also exposes token introspection, UserInfo, refresh and revocation. The
resource server must enforce its own client, audience, scope, expiry and access
policy after introspection. UserInfo, introspection and revocation were exercised against an isolated Vixar ID instance. Refresh depends on provider policy; new Vixar ID clients do not currently receive refresh tokens.

Before using a `UserInfo` response, compare its subject with the subject from
the original verified ID token. `UserInfoVerified(ctx, accessToken, identity)`
performs this check using the trusted `Identity` saved after the original
login. Reject a mismatch; never use a profile returned for another subject.
`UserInfoVerified` is available from `v0.1.0-alpha.3`. This version also checks
issuer and audience on signed UserInfo responses; alpha.1 and alpha.2 callers
must check those claims themselves before using a signed response. From
alpha.4, `CacheTTL` also bounds signing-key caching for signed UserInfo.

`StatusError` exposes HTTP status codes from provider responses without exposing
response bodies. `ErrUnavailable` identifies transport failures or invalid
provider responses; request cancellation remains available through `errors.Is`.
Applications must map these errors to their own access and availability policy.

Refreshes for one token must be serialized; persist a rotated refresh token
atomically. A refresh response's ID token is not verified by `Refresh` and must
not be used to establish identity.

The `RefreshVerified` method verifies any ID token returned during
refresh against the original authentication. After a successful `Complete`,
call `result.Identity()` and store the resulting value in trusted server-side
session storage with the refresh token. Pass that same original identity to
`RefreshVerified(ctx, refreshToken, identity)` for every refresh, even across
process restarts. Never accept the identity from a browser or an unverified
token. The returned `Result.IDToken` is nil if the provider omits an ID token.
If refresh fails, end the session and require login: the provider may already
have rotated the refresh token even if the response could not be validated.
This API is available from `v0.1.0-alpha.2`.

This preview does not provide browser/session storage, global logout,
Vixar-specific central sessions or HTTP middleware. Do not use an ID token as
an API bearer token.

The default tests use an isolated test issuer. To check only live discovery and
local authorization URL generation, opt in with
`VIXAR_ID_LIVE_DISCOVERY=https://id.vixar.cc go test -run TestLiveDiscovery`.
This does not authenticate a user or exercise a token exchange.
