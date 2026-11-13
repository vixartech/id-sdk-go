# SDK design

The SDK is a library, not a service. Its public API (`Client`, `Config`, `Transaction`, and `Result`) is independent of web frameworks. The application owns HTTP handlers, one-use transaction storage, its session, and access policy.

`login.go` starts and completes sign-in; `tokens.go` handles tokens and profiles; `validation.go` validates input. `transport.go` isolates HTTP exchange details. Provider discovery and OIDC verification use the maintained `go-oidc` and `oauth2` packages.

The SDK's incoming boundary is its public methods and types. Its outgoing boundary is an HTTP client that an application can provide through `Config.HTTPClient`; no private Vixar code is required. Extra layers and interfaces without multiple real implementations would add indirection to this small library.
