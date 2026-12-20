# OIDCKit

OpenID Connect sign-in for [Vapor](https://vapor.codes) apps, extracted from
[WatchSwifty](https://github.com/PaddXy95/watchswifty): one provider, Authorization Code Flow with PKCE (S256),
discovery and JWKS caching, token exchange and strict ID token validation, a sealed flow cookie and AES-GCM sealing of
secrets at rest.

OIDCKit stops at a verified identity (`issuer`, `subject`, optional profile claims). Users, sessions, pages and what an
app does with the identity stay in the app.

## Installation

```swift
.package(url: "https://github.com/PaddXy95/OIDCKit.git", from: "0.1.0"),
```

Add the product `OIDCKit` to the app target and `OIDCKitTesting` to its test target.

## License

MIT, see [LICENSE](LICENSE).
