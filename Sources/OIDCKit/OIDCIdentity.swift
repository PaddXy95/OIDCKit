/// The part of a verified ID token an app uses.
public struct OIDCIdentity: Codable, Sendable, Equatable {
    /// `iss` of the ID token.
    public var issuer: String
    /// `sub`: the provider's stable user ID.
    public var subject: String
    /// `preferred_username`, if sent.
    public var preferredUsername: String?
    /// `email`, if sent.
    public var email: String?
    /// `name`, if sent.
    public var name: String?

    /// Creates an identity.
    /// - Parameters:
    ///   - issuer: The issuer.
    ///   - subject: The subject.
    ///   - preferredUsername: The preferred username, if any.
    ///   - email: The e-mail address, if any.
    ///   - name: The display name, if any.
    public init(issuer: String, subject: String, preferredUsername: String? = nil, email: String? = nil, name: String? = nil) {
        self.issuer = issuer
        self.subject = subject
        self.preferredUsername = preferredUsername
        self.email = email
        self.name = name
    }
}

/// Why an OIDC sign-in failed. `logReason` is for the log only and never contains a code or token; the texts shown to
/// users come from the app.
public enum OIDCError: Error, Equatable {
    /// The provider could not be reached (network error, timeout or HTTP 5xx).
    case unreachable
    /// The provider answered the authorization request with `access_denied`.
    case denied
    /// The sign-in failed a check (provider error, token exchange, ID token validation).
    case failed(logReason: String)
    /// The provider signs ID tokens with HS* (e.g. Authentik without a signing key) – rejected.
    case symmetricSigning
    /// The provider setup does not fit (discovery, issuer, endpoints, keys or signing algorithms).
    case misconfigured(logReason: String)
    /// The token names a key the current JWKS does not contain (the provider may have rotated keys).
    case unknownKey(kid: String?)

    /// Text for the log.
    public var logDescription: String {
        switch self {
        case .unreachable: "Provider unreachable"
        case .denied: "Provider denied the sign-in"
        case .failed(let reason): reason
        case .symmetricSigning:
            "The provider signs ID tokens symmetrically (HS*) – choose an asymmetric signing key at the provider (Authentik: pick a signing key for the provider)."
        case .misconfigured(let reason): reason
        case .unknownKey(let kid): "Unknown key in the ID token (kid \(kid ?? "–"))"
        }
    }
}
