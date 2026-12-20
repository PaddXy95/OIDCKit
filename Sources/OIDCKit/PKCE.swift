public import Foundation
import Crypto

/// PKCE (RFC 7636) helpers and the random values of a sign-in flow.
public enum PKCE {
    /// The S256 challenge of a verifier: Base64URL of its SHA-256, without padding.
    /// - Parameter verifier: The code verifier.
    /// - Returns: The challenge sent in the authorization request.
    public static func challenge(for verifier: String) -> String {
        base64URL(Data(SHA256.hash(data: Data(verifier.utf8))))
    }

    /// 32 random bytes from the system's secure generator, Base64URL (43 characters); used for `state`, `nonce` and
    /// the PKCE verifier.
    /// - Returns: A new random token.
    public static func randomToken() -> String {
        var generator = SystemRandomNumberGenerator()
        return base64URL(Data((0..<32).map { _ in UInt8.random(in: .min ... .max, using: &generator) }))
    }
}

/// Encodes data as Base64URL without padding (RFC 4648 §5).
/// - Parameter data: The bytes to encode.
/// - Returns: The encoded text.
public func base64URL(_ data: Data) -> String {
    data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
}

/// Decodes Base64URL with or without padding (JWT segments, tokens).
/// - Parameter text: The Base64URL text.
/// - Returns: The decoded bytes, or `nil` for invalid input.
public func base64URLDecoded(_ text: some StringProtocol) -> Data? {
    var value = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    while value.count % 4 != 0 { value += "=" }
    return Data(base64Encoded: value)
}
