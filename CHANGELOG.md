# Changelog

All notable changes to OIDCKit are documented here. Versions follow [Semantic Versioning](https://semver.org).

## [Unreleased]

## [0.1.0] – 2026-12-20

### Added
- `LiveOIDCProvider`: discovery (cached 24 hours), JWKS (reloaded on an unknown `kid`), token exchange with
  `client_secret_basic` or `client_secret_post`, configurable scopes and extra authorization parameters.
- `OIDCTokenValidator`: asymmetric algorithms only, `iss`, `aud`/`azp`, `exp`/`iat` with 60 s leeway, `nonce`, `sub`.
- `OIDCFlowCookie` with an app-defined `Extra`, `OIDCUsedStates` against replays, PKCE helpers.
- `TokenCipher` (AES-GCM) and `TokenKeyLoader`.
- `OIDCKitTesting`: `FakeOIDCProvider`, `FakeOIDCTransport`, `TestClock`, `OIDCTestKeys`.
