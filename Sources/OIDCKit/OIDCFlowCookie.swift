public import Foundation
public import Vapor

/// State between the start of a sign-in and the provider's callback, kept in a short-lived sealed cookie instead of a
/// session, so anonymous starts leave no server-side rows. `Extra` carries what the app needs on top (e.g. why the
/// flow was started, which user started it); use `OIDCNoExtra` when there is nothing.
public struct OIDCFlowCookie<Extra: Codable & Sendable>: Codable, Sendable {
    /// Ten minutes, counted from the start or from parking an identity.
    public static var lifetime: TimeInterval { 600 }

    /// The random `state` sent to the provider.
    public var state: String
    /// The random nonce the ID token must carry.
    public var nonce: String
    /// The PKCE code verifier.
    public var verifier: String
    /// When the flow started.
    public var startedAt: Date
    /// The validated path to return to after signing in, if any.
    public var returnTo: String?
    /// A verified identity parked while the app asks the user something (e.g. to confirm a new account).
    public var pending: OIDCIdentity?
    /// When `pending` was parked; restarts the lifetime.
    public var pendingAt: Date?
    /// The app's own part.
    public var extra: Extra
    /// The `Extra` type the cookie was sealed with; a cookie only opens as the same type, so the flows an app tells
    /// apart by type (e.g. login and linking) cannot stand in for each other.
    let extraType: String

    /// Creates the state of a new flow.
    /// - Parameters:
    ///   - state: The random `state` value.
    ///   - nonce: The random nonce.
    ///   - verifier: The PKCE code verifier.
    ///   - startedAt: The start time.
    ///   - returnTo: The validated return path, if any.
    ///   - extra: The app's own part.
    public init(state: String, nonce: String, verifier: String, startedAt: Date, returnTo: String? = nil, extra: Extra) {
        self.state = state
        self.nonce = nonce
        self.verifier = verifier
        self.startedAt = startedAt
        self.returnTo = returnTo
        self.extra = extra
        self.extraType = Self.extraTypeName
    }

    /// The name sealed into the cookie for `Extra`.
    static var extraTypeName: String { String(reflecting: Extra.self) }

    /// Encodes the flow as JSON and seals it.
    /// - Parameter cipher: The server's token cipher.
    /// - Returns: The sealed cookie value.
    /// - Throws: Encoding or encryption errors.
    public func seal(_ cipher: TokenCipher) throws -> String {
        try cipher.seal(String(decoding: try JSONEncoder().encode(self), as: UTF8.self))
    }

    /// The cookie's content; `nil` when missing, not sealed with this key, tampered with, of another `Extra` type, or
    /// older than `lifetime` (counted from the start, or from parking the identity).
    /// - Parameters:
    ///   - value: The cookie value, if any.
    ///   - cipher: The server's token cipher.
    ///   - now: The reference time; a start more than a minute in the future is rejected too.
    /// - Returns: The flow state, or `nil`.
    public static func open(_ value: String?, cipher: TokenCipher, now: Date) -> OIDCFlowCookie? {
        guard let json = cipher.open(value),
              let cookie = try? JSONDecoder().decode(OIDCFlowCookie.self, from: Data(json.utf8)) else { return nil }
        guard cookie.extraType == extraTypeName else { return nil }
        let reference = max(cookie.startedAt, cookie.pendingAt ?? cookie.startedAt)
        guard now.timeIntervalSince(reference) <= lifetime, reference <= now.addingTimeInterval(60) else { return nil }
        return cookie
    }

    /// The `Set-Cookie` value: sealed, HttpOnly, SameSite=Lax, max age `lifetime`.
    /// - Parameters:
    ///   - cipher: The server's token cipher.
    ///   - path: The cookie path, e.g. `/auth`.
    ///   - secure: Whether to set the `Secure` flag (the redirect URL uses HTTPS).
    /// - Returns: The cookie value; the app chooses the cookie's name when setting it.
    /// - Throws: Encoding or encryption errors.
    public func cookie(_ cipher: TokenCipher, path: String, secure: Bool) throws -> HTTPCookies.Value {
        HTTPCookies.Value(string: try seal(cipher), expires: nil, maxAge: Int(Self.lifetime), domain: nil, path: path,
                          isSecure: secure, isHTTPOnly: true, sameSite: .lax)
    }

    /// A cookie value that deletes the flow cookie.
    /// - Parameter path: The path the cookie was set with.
    /// - Returns: An empty, expired cookie value.
    public static func expired(path: String) -> HTTPCookies.Value {
        HTTPCookies.Value(string: "", expires: Date(timeIntervalSince1970: 0), maxAge: 0, domain: nil, path: path,
                          isSecure: false, isHTTPOnly: true, sameSite: .lax)
    }
}

/// The `Extra` of a flow cookie for apps that store nothing of their own.
public struct OIDCNoExtra: Codable, Sendable, Equatable {
    /// Creates the empty value.
    public init() {}
}

/// Makes a flow cookie single-use: the cookie itself is stateless, so used `state` values are remembered for its
/// lifetime (in memory; enough for one process).
public actor OIDCUsedStates {
    private var seen: [String: Date] = [:]

    /// Creates an empty store.
    public init() {}

    /// True the first time a state is presented within ten minutes.
    /// - Parameters:
    ///   - state: The flow's `state` value.
    ///   - now: The reference time; older entries are dropped.
    /// - Returns: `true` when the state was not seen before; `false` for a replay.
    public func consume(_ state: String, now: Date = .now) -> Bool {
        seen = seen.filter { now.timeIntervalSince($0.value) <= 600 }
        guard seen[state] == nil else { return false }
        seen[state] = now
        return true
    }
}
