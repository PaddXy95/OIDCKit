public import Foundation
import NIOConcurrencyHelpers
public import OIDCKit

/// HTTP stand-in for `LiveOIDCProvider`: fixed answers per URL, records every request.
public final class FakeOIDCTransport: OIDCTransport, @unchecked Sendable {
    /// One recorded request.
    public struct Request: Sendable {
        public let method: String
        public let url: String
        public let fields: [String: String]
        public let basicAuth: (user: String, password: String)?
    }

    /// A fixed answer for one URL.
    public enum Answer: Sendable {
        case response(status: UInt, body: Data)
        case unreachable
    }

    private struct State {
        var answers: [String: Answer] = [:]
        var requests: [Request] = []
    }

    private let state = NIOLockedValueBox(State())

    /// Creates a transport without answers (every URL answers 404).
    public init() {}

    /// All requests so far.
    public var requests: [Request] { state.withLockedValue { $0.requests } }

    /// The requests to one URL.
    public func requests(to url: String) -> [Request] { requests.filter { $0.url == url } }

    /// Answers `url` with `status` and the JSON body.
    public func set(_ url: String, status: UInt = 200, json: String) {
        state.withLockedValue { $0.answers[url] = .response(status: status, body: Data(json.utf8)) }
    }

    /// Makes `url` fail like a network error.
    public func setUnreachable(_ url: String) {
        state.withLockedValue { $0.answers[url] = .unreachable }
    }

    /// Records the GET and returns the fixed answer.
    public func get(_ url: URL) async throws -> (status: UInt, body: Data) {
        try answer(Request(method: "GET", url: url.absoluteString, fields: [:], basicAuth: nil))
    }

    /// Records the POST and returns the fixed answer.
    public func postForm(_ url: URL, fields: [String: String], basicAuth: (user: String, password: String)?) async throws -> (status: UInt, body: Data) {
        try answer(Request(method: "POST", url: url.absoluteString, fields: fields, basicAuth: basicAuth))
    }

    private func answer(_ request: Request) throws -> (status: UInt, body: Data) {
        let answer = state.withLockedValue { state -> Answer? in
            state.requests.append(request)
            return state.answers[request.url]
        }
        switch answer {
        case .response(let status, let body): return (status, body)
        case .unreachable: throw OIDCError.unreachable
        case nil: return (404, Data(#"{"error":"not_found"}"#.utf8))
        }
    }

    /// Discovery for `issuer` with the usual endpoints below `https://id.example.test`.
    public static func discovery(issuer: String = OIDCTestKeys.issuer, authMethods: [String]? = nil, algs: [String] = ["ES256"]) -> String {
        var fields = [
            #""issuer":"\#(issuer)""#,
            #""authorization_endpoint":"https://id.example.test/authorize?tenant=home""#,
            #""token_endpoint":"https://id.example.test/token""#,
            #""jwks_uri":"https://id.example.test/jwks""#,
            #""id_token_signing_alg_values_supported":[\#(algs.map { "\"\($0)\"" }.joined(separator: ","))]"#,
        ]
        if let authMethods {
            fields.append(#""token_endpoint_auth_methods_supported":[\#(authMethods.map { "\"\($0)\"" }.joined(separator: ","))]"#)
        }
        return "{" + fields.joined(separator: ",") + "}"
    }

    /// The discovery URL of `OIDCTestKeys.issuer`.
    public static let discoveryURL = "https://id.example.test/.well-known/openid-configuration"
    /// The token endpoint of `discovery()`.
    public static let tokenURL = "https://id.example.test/token"
    /// The JWKS URL of `discovery()`.
    public static let jwksURL = "https://id.example.test/jwks"
}

/// A settable clock for time-dependent caches.
public final class TestClock: @unchecked Sendable {
    private let value: NIOLockedValueBox<Date>

    /// Creates a clock at `start`.
    public init(_ start: Date = Date(timeIntervalSince1970: 1_800_000_000)) {
        value = NIOLockedValueBox(start)
    }

    /// The current time; settable.
    public var now: Date {
        get { value.withLockedValue { $0 } }
        set { value.withLockedValue { $0 = newValue } }
    }

    /// Moves the clock forward.
    public func advance(_ seconds: TimeInterval) { now = now.addingTimeInterval(seconds) }
}
