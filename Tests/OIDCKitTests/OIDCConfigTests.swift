import Foundation
import OIDCKit
import Testing

@Suite("OIDCConfig")
struct OIDCConfigTests {
    func config(_ redirect: String = "http://localhost:8080/auth/callback", issuer: String = "https://id.example.test") -> OIDCConfig {
        OIDCConfig(issuer: issuer, clientID: "client", clientSecret: "secret", redirectURL: URL(string: redirect)!)
    }

    @Test func canonicalOriginKeepsPortAndLowercases() {
        #expect(config("HTTP://LocalHost:8080/auth/callback").canonicalOrigin == "http://localhost:8080")
    }

    @Test func canonicalOriginWithoutPort() {
        #expect(config("https://rezepte.example.org/auth/callback").canonicalOrigin == "https://rezepte.example.org")
    }

    @Test func matchesIssuerIgnoresTrailingSlash() {
        let c = config(issuer: "https://id.example.test/")
        #expect(c.matchesIssuer("https://id.example.test"))
        #expect(!c.matchesIssuer(nil))
        #expect(!c.matchesIssuer("https://other.example.test"))
    }

    @Test func defaults() {
        #expect(config().scopes == ["openid", "profile", "email"])
        #expect(config().extraAuthorizationParameters.isEmpty)
        #expect(config().displayName == "SSO")
    }

    @Test func normalizedOriginTrimsAndLowercases() {
        #expect(normalizedOrigin(" HTTPS://Example.org// ") == "https://example.org")
    }

    @Test func identityRoundTripsThroughJSON() throws {
        let identity = OIDCIdentity(issuer: "https://id.example.test", subject: "s1", preferredUsername: "anna",
                                    email: nil, name: "Anna")
        let decoded = try JSONDecoder().decode(OIDCIdentity.self, from: try JSONEncoder().encode(identity))
        #expect(decoded == identity)
    }

    @Test func errorLogDescriptions() {
        #expect(OIDCError.unreachable.logDescription == "Provider unreachable")
        #expect(OIDCError.failed(logReason: "bad nonce").logDescription == "bad nonce")
        #expect(OIDCError.unknownKey(kid: nil).logDescription.contains("–"))
    }
}
