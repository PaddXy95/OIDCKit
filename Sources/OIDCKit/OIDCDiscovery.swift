/// The fields of `.well-known/openid-configuration` OIDCKit needs.
public struct OIDCDiscovery: Decodable, Sendable {
    /// `issuer`.
    public let issuer: String
    /// `authorization_endpoint`.
    public let authorizationEndpoint: String
    /// `token_endpoint`.
    public let tokenEndpoint: String
    /// `jwks_uri`.
    public let jwksURI: String
    /// `token_endpoint_auth_methods_supported`, if announced.
    public let tokenEndpointAuthMethodsSupported: [String]?
    /// `id_token_signing_alg_values_supported`, if announced.
    public let idTokenSigningAlgValuesSupported: [String]?

    /// The snake_case keys of the discovery document.
    enum CodingKeys: String, CodingKey {
        case issuer
        case authorizationEndpoint = "authorization_endpoint"
        case tokenEndpoint = "token_endpoint"
        case jwksURI = "jwks_uri"
        case tokenEndpointAuthMethodsSupported = "token_endpoint_auth_methods_supported"
        case idTokenSigningAlgValuesSupported = "id_token_signing_alg_values_supported"
    }
}

/// Result of a connection test: discovery and keys loaded afresh.
public struct OIDCCheck: Equatable, Sendable {
    /// The issuer exactly as the discovery states it.
    public let issuer: String
    /// The number of usable signing keys.
    public let keyCount: Int

    /// Creates a check result.
    /// - Parameters:
    ///   - issuer: The discovered issuer.
    ///   - keyCount: The number of usable signing keys.
    public init(issuer: String, keyCount: Int) {
        self.issuer = issuer
        self.keyCount = keyCount
    }
}
