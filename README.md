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

## Usage

An app builds two routes around a `LiveOIDCProvider` (one per configuration, so its discovery and key caches are
reused) and a `TokenCipher` with its server key:

```swift
import OIDCKit

let config = OIDCConfig(issuer: "https://id.example.com", clientID: "myapp", clientSecret: secret,
                        redirectURL: URL(string: "https://myapp.example.com/auth/callback")!)
let provider = LiveOIDCProvider(config: config, transport: VaporOIDCTransport(client: app.client), logger: app.logger)
let used = OIDCUsedStates()

// GET /auth/start
app.get("auth", "start") { req async throws -> Response in
    let verifier = PKCE.randomToken()
    let flow = OIDCFlowCookie(state: PKCE.randomToken(), nonce: PKCE.randomToken(), verifier: verifier,
                              startedAt: .now, extra: OIDCNoExtra())
    let url = try await provider.authorizationURL(state: flow.state, nonce: flow.nonce,
                                                  codeChallenge: PKCE.challenge(for: verifier))
    let response = req.redirect(to: url.absoluteString)
    response.cookies["myapp_oidc"] = try flow.cookie(cipher, path: "/auth", secure: true)
    return response
}

// GET /auth/callback
app.get("auth", "callback") { req async throws -> Response in
    guard let flow = OIDCFlowCookie<OIDCNoExtra>.open(req.cookies["myapp_oidc"]?.string, cipher: cipher, now: .now),
          req.query["state"] == flow.state, await used.consume(flow.state),
          let code: String = req.query["code"] else { throw Abort(.badRequest) }
    let identity = try await provider.exchange(code: code, codeVerifier: flow.verifier, nonce: flow.nonce)
    // Find or create the account for identity.issuer + identity.subject, start a session …
    let response = req.redirect(to: "/")
    response.cookies["myapp_oidc"] = OIDCFlowCookie<OIDCNoExtra>.expired(path: "/auth")
    return response
}
```

`OIDCError` tells the cases apart that an app shows differently: `.unreachable` (try again later), `.denied`, and
`.failed` / `.misconfigured` / `.symmetricSigning` / `.unknownKey` (log `logDescription`, show a generic message).
`logDescription` never contains a code or token.

`TokenKeyLoader.load(key:file:defaultFile:logger:)` finds the server key: a Base64 value (e.g. `TOKEN_KEY`), a file
(e.g. `TOKEN_KEY_FILE`), or a generated file with mode 0600.

## Testing

`OIDCKitTesting` has `FakeOIDCProvider` (returns `oidcIdentity()` or a configured error and checks nonce and PKCE
verifier like a real provider), `FakeOIDCTransport` and `TestClock` for testing `LiveOIDCProvider`-level behavior, and
`OIDCTestKeys` / `TestIDToken` for signing ID tokens.

## Not included

Users, sessions, pages, routes, storing settings, linking accounts and UI texts stay in the app.

## License

MIT, see [LICENSE](LICENSE).
