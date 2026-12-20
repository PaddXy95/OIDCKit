import Crypto
import Foundation
import OIDCKit
import Testing
import Vapor

@Suite("OIDCFlowCookie")
struct OIDCFlowCookieTests {
    struct Intent: Codable, Sendable, Equatable { var kind: String }
    struct Other: Codable, Sendable { var x: String }
    typealias Cookie = OIDCFlowCookie<Intent>

    let cipher = TokenCipher(key: SymmetricKey(size: .bits256))
    let now = Date(timeIntervalSince1970: 1_800_000_000)

    private var cookie: Cookie {
        Cookie(state: "st", nonce: "no", verifier: "ve", startedAt: now, returnTo: "/api/authorize?x=1", extra: Intent(kind: "login"))
    }

    @Test func roundTrip() throws {
        let sealed = try cookie.seal(cipher)
        let opened = try #require(Cookie.open(sealed, cipher: cipher, now: now.addingTimeInterval(599)))
        #expect(opened.state == "st")
        #expect(opened.nonce == "no")
        #expect(opened.verifier == "ve")
        #expect(opened.extra == Intent(kind: "login"))
        #expect(opened.returnTo == "/api/authorize?x=1")
        #expect(!sealed.contains("st\""))
    }

    @Test func extraRoundTrips() throws {
        var linking = cookie
        linking.extra = Intent(kind: "link")
        let opened = try #require(Cookie.open(try linking.seal(cipher), cipher: cipher, now: now))
        #expect(opened.extra.kind == "link")
    }

    @Test func noExtraRoundTrips() throws {
        let plain = OIDCFlowCookie(state: "s", nonce: "n", verifier: "v", startedAt: now, extra: OIDCNoExtra())
        #expect(OIDCFlowCookie<OIDCNoExtra>.open(try plain.seal(cipher), cipher: cipher, now: now)?.state == "s")
    }

    @Test func cookieOfOtherExtraTypeIsNil() throws {
        let sealed = try cookie.seal(cipher)
        #expect(OIDCFlowCookie<Other>.open(sealed, cipher: cipher, now: now) == nil)
    }

    @Test func cookieOfOtherExtraTypeIsNilEvenIfItWouldDecode() throws {
        struct Lenient: Codable, Sendable { var kind: String? }
        let sealed = try cookie.seal(cipher)
        #expect(OIDCFlowCookie<OIDCNoExtra>.open(sealed, cipher: cipher, now: now) == nil)
        #expect(OIDCFlowCookie<Lenient>.open(sealed, cipher: cipher, now: now) == nil)
    }

    @Test func tamperedCookieRejected() throws {
        var sealed = try cookie.seal(cipher)
        let last = sealed.removeLast()
        sealed.append(last == "A" ? "B" : "A")
        #expect(Cookie.open(sealed, cipher: cipher, now: now) == nil)
    }

    @Test func plaintextCookieRejected() throws {
        let json = String(decoding: try JSONEncoder().encode(cookie), as: UTF8.self)
        #expect(Cookie.open(json, cipher: cipher, now: now) == nil)
    }

    @Test func oldCookieRejected() throws {
        let sealed = try cookie.seal(cipher)
        #expect(Cookie.open(sealed, cipher: cipher, now: now.addingTimeInterval(601)) == nil)
    }

    @Test func startFarInFutureRejected() throws {
        var future = cookie
        future.startedAt = now.addingTimeInterval(120)
        #expect(Cookie.open(try future.seal(cipher), cipher: cipher, now: now) == nil)
    }

    @Test func parkedIdentityExtendsTheWindow() throws {
        var parked = cookie
        parked.pending = OIDCIdentity(issuer: "i", subject: "s")
        parked.pendingAt = now.addingTimeInterval(500)
        let sealed = try parked.seal(cipher)
        #expect(Cookie.open(sealed, cipher: cipher, now: now.addingTimeInterval(1000)) != nil)
        #expect(Cookie.open(sealed, cipher: cipher, now: now.addingTimeInterval(1101)) == nil)
    }

    @Test func otherKeyRejected() throws {
        let sealed = try cookie.seal(cipher)
        let other = TokenCipher(key: SymmetricKey(size: .bits256))
        #expect(Cookie.open(sealed, cipher: other, now: now) == nil)
        #expect(Cookie.open(nil, cipher: cipher, now: now) == nil)
    }

    @Test func cookieAttributes() throws {
        let value = try cookie.cookie(cipher, path: "/auth", secure: true)
        #expect(value.path == "/auth")
        #expect(value.isHTTPOnly)
        #expect(value.isSecure)
        #expect(value.maxAge == 600)
        #expect(value.sameSite == .lax)
        #expect(try !cookie.cookie(cipher, path: "/auth", secure: false).isSecure)
    }

    @Test func expiredCookieDeletes() {
        let value = Cookie.expired(path: "/auth")
        #expect(value.path == "/auth")
        #expect(value.maxAge == 0)
        #expect(value.string.isEmpty)
    }

    @Test func usedStateConsumedOnce() async {
        let used = OIDCUsedStates()
        #expect(await used.consume("s", now: now))
        #expect(!(await used.consume("s", now: now.addingTimeInterval(10))))
        #expect(await used.consume("t", now: now.addingTimeInterval(10)))
        #expect(await used.consume("s", now: now.addingTimeInterval(601)))
    }
}
