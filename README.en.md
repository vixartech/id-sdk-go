# Vixar ID Go SDK

A Go OpenID Connect client for Vixar ID. Connect an app to a shared account without depending on a web framework or private Vixar packages.

## Get started

- [Create a client and implement sign-in](docs/en/integration.md)
- [Use the original verified identity for refresh and UserInfo](docs/en/integration.md#refresh-and-profile-verification)
- [SDK design](docs/en/architecture.md)
- [Configure an app in Vixar ID](https://cc.vixar.cc/1A6o9)

## Requirements

Go 1.25 or newer and a registered public or confidential OAuth client. See the [integration guide](docs/en/integration.md) for version 1.0.0 requirements and examples.

## Development checks

Run the checks with Go and Make. The targets install golangci-lint and govulncheck in `.bin`.

Use `make go/format` to apply formatting and sort imports. The checks leave source files unchanged.

```sh
make check
make go/test/cover
make go/vuln
```

Licensed under [Apache-2.0](LICENSE).
