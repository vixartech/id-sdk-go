# Vixar ID Go SDK

A Go OpenID Connect client for Vixar ID. Connect an app to a shared account without depending on a web framework or private Vixar packages.

## Get started

- [Create a client and implement sign-in](docs/en/integration.md)
- [Use the original verified identity for refresh and UserInfo](docs/en/integration.md#refresh-and-profile-verification)
- [SDK design](docs/en/architecture.md)
- [Configure an app in Vixar ID](https://id.vixar.cc/docs)

## Requirements

Go 1.25 or newer and a registered public or confidential OAuth client. Version 1.0.0 is being prepared; the currently published module is a preview. See the [integration guide](docs/en/integration.md) for its version and security constraints.

## Development checks

Initialize the public Platform submodule and run the shared checks from the repository root:

```sh
git submodule update --init --recursive
make go/lint go/test go/test/race go/test/cover go/vuln
```

Lint and vulnerability checks default to Go 1.26.11 to match the shared linter; set `GOTOOLCHAIN` explicitly to override it.

Licensed under [Apache-2.0](LICENSE).
