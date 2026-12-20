public import Foundation
import NIOConcurrencyHelpers
public import OIDCKit

/// OIDC provider stand-in: returns `identity` (or throws `error`) and remembers what the app sent.
public final class FakeOIDCProvider: OIDCProvider, @unchecked Sendable {
    /// One recorded call of `exchange`.
    public struct Exchange: Sendable {
        public let code: String
        public let codeVerifier: String
        public let nonce: String
    }

    private struct State {
        var identity: OIDCIdentity? = oidcIdentity()
        var error: OIDCError?
        var startError: OIDCError?
        var issuer = OIDCTestKeys.issuer
        /// The `state` of the last `authorizationURL` call.
    public var lastState: String?
        /// The nonce of the last `authorizationURL` call.
    public var lastNonce: String?
        /// The PKCE challenge of the last `authorizationURL` call.
    public var lastChallenge: String?
        /// Every `exchange` call.
    public var exchanges: [Exchange] = []
    }

    private let state = NIOLockedValueBox(State())

    /// Creates a fake that returns `oidcIdentity()`.
    public init() {}

    /// Returned by `exchange`; `nil` makes it fail.
    public var identity: OIDCIdentity? {
        get { state.withLockedValue { $0.identity } }
        set { state.withLockedValue { $0.identity = newValue } }
    }
    /// Thrown by `exchange`.
    public var error: OIDCError? {
        get { state.withLockedValue { $0.error } }
        set { state.withLockedValue { $0.error = newValue } }
    }
    /// Thrown by `authorizationURL`.
    public var startError: OIDCError? {
        get { state.withLockedValue { $0.startError } }
        set { state.withLockedValue { $0.startError = newValue } }
    }
    /// Returned by `discoveredIssuer` and `check`.
    public var issuer: String {
        get { state.withLockedValue { $0.issuer } }
        set { state.withLockedValue { $0.issuer = newValue } }
    }
    /// The `state` of the last `authorizationURL` call.
    public var lastState: String? { state.withLockedValue { $0.lastState } }
    /// The nonce of the last `authorizationURL` call.
    public var lastNonce: String? { state.withLockedValue { $0.lastNonce } }
    /// The PKCE challenge of the last `authorizationURL` call.
    public var lastChallenge: String? { state.withLockedValue { $0.lastChallenge } }
    /// Every `exchange` call.
    public var exchanges: [Exchange] { state.withLockedValue { $0.exchanges } }

    /// Records the values and returns a URL at the test provider.
    public func authorizationURL(state: String, nonce: String, codeChallenge: String) async throws -> URL {
        if let error = startError { throw error }
        self.state.withLockedValue {
            $0.lastState = state
            $0.lastNonce = nonce
            $0.lastChallenge = codeChallenge
        }
        return URL(string: "https://id.example.test/authorize?state=\(state)")!
    }

    /// Checks nonce and PKCE verifier against the last start, like a provider, and returns `identity`.
    public func exchange(code: String, codeVerifier: String, nonce: String) async throws -> OIDCIdentity {
        let (identity, error, expectedNonce, challenge) = state.withLockedValue { s in
            s.exchanges.append(Exchange(code: code, codeVerifier: codeVerifier, nonce: nonce))
            return (s.identity, s.error, s.lastNonce, s.lastChallenge)
        }
        if let error { throw error }
        // What the real provider checks: the nonce and PKCE verifier belong to this login.
        guard nonce == expectedNonce, PKCE.challenge(for: codeVerifier) == challenge, let identity else {
            throw OIDCError.failed(logReason: "fake: nonce/verifier mismatch")
        }
        return identity
    }

    /// Returns `issuer`.
    public func discoveredIssuer() async throws -> String { issuer }

    /// Returns `issuer` with one key, or throws `startError`.
    public func check() async throws -> OIDCCheck {
        if let error = startError { throw error }
        return OIDCCheck(issuer: issuer, keyCount: 1)
    }
}

/// Identity from the test provider (`https://id.example.test`).
/// - Parameters:
///   - subject: `sub`.
///   - username: `preferred_username`.
///   - email: `email`.
///   - name: `name`.
///   - issuer: `iss`.
/// - Returns: The identity.
public func oidcIdentity(_ subject: String = "sub-1", username: String? = "anna", email: String? = "anna@example.org",
                  name: String? = "Anna Beispiel", issuer: String = OIDCTestKeys.issuer) -> OIDCIdentity {
    OIDCIdentity(issuer: issuer, subject: subject, preferredUsername: username, email: email, name: name)
}
