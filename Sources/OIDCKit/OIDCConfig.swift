public import Foundation

/// The one OpenID Connect provider an app signs in with.
public struct OIDCConfig: Sendable, Equatable {
    /// The issuer, as the discovery document states it (a trailing slash is tolerated for the discovery URL).
    public var issuer: String
    /// The client ID at the provider.
    public var clientID: String
    /// The secret of the confidential client.
    public var clientSecret: String
    /// Where the provider sends the browser back; its origin is the canonical address of every flow.
    public var redirectURL: URL
    /// Shown in buttons and messages.
    public var displayName: String
    /// The requested scopes; must contain `openid`.
    public var scopes: [String]
    /// Further parameters for the authorization request (e.g. `prompt=login`); they never replace a parameter the
    /// flow sets itself.
    public var extraAuthorizationParameters: [String: String]

    /// Creates a provider config.
    /// - Parameters:
    ///   - issuer: The issuer.
    ///   - clientID: The client ID.
    ///   - clientSecret: The client secret.
    ///   - redirectURL: The callback URL registered at the provider.
    ///   - displayName: The name shown to users (default „SSO“).
    ///   - scopes: The scopes (default `openid profile email`).
    ///   - extraAuthorizationParameters: Further authorization parameters (default none).
    public init(issuer: String, clientID: String, clientSecret: String, redirectURL: URL, displayName: String = "SSO",
                scopes: [String] = ["openid", "profile", "email"], extraAuthorizationParameters: [String: String] = [:]) {
        self.issuer = issuer
        self.clientID = clientID
        self.clientSecret = clientSecret
        self.redirectURL = redirectURL
        self.displayName = displayName
        self.scopes = scopes
        self.extraAuthorizationParameters = extraAuthorizationParameters
    }

    /// `scheme://host[:port]` of the redirect URL, normalized with `normalizedOrigin`.
    public var canonicalOrigin: String {
        var components = URLComponents()
        components.scheme = redirectURL.scheme
        components.host = redirectURL.host
        components.port = redirectURL.port
        return normalizedOrigin(components.string ?? "")
    }

    /// True when `stored` is this issuer, ignoring trailing slashes on either side.
    /// - Parameter stored: The issuer stored on an account, if any.
    /// - Returns: `true` when both match; `false` for `nil`.
    public func matchesIssuer(_ stored: String?) -> Bool {
        guard let stored else { return false }
        return Self.trimmed(stored) == Self.trimmed(issuer)
    }

    /// Removes trailing slashes from an issuer.
    /// - Parameter issuer: The issuer.
    /// - Returns: The issuer without trailing slashes.
    public static func trimmed(_ issuer: String) -> String {
        var value = issuer
        while value.hasSuffix("/") { value.removeLast() }
        return value
    }
}

/// An origin as compared in CSRF checks: surrounding spaces removed, lower case, no trailing slash.
/// - Parameter origin: The origin, e.g. from an `Origin` header.
/// - Returns: The normalized origin.
public func normalizedOrigin(_ origin: String) -> String {
    var value = origin.trimmingCharacters(in: .whitespaces).lowercased()
    while value.hasSuffix("/") { value.removeLast() }
    return value
}
