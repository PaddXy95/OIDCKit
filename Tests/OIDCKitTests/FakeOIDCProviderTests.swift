import Foundation
import OIDCKit
import OIDCKitTesting
import Testing

@Suite("FakeOIDCProvider")
struct FakeOIDCProviderTests {
    @Test func fakeRecordsTheFlowAndReturnsIdentity() async throws {
        let fake = FakeOIDCProvider()
        let url = try await fake.authorizationURL(state: "s", nonce: "n", codeChallenge: PKCE.challenge(for: "v"))
        #expect(fake.lastState == "s")
        #expect(fake.lastNonce == "n")
        #expect(fake.lastChallenge == PKCE.challenge(for: "v"))
        #expect(url.host == "id.example.test")
        #expect(try await fake.exchange(code: "code", codeVerifier: "v", nonce: "n") == oidcIdentity())
        #expect(fake.exchanges.count == 1)
    }

    @Test func fakeRejectsWrongVerifier() async throws {
        let fake = FakeOIDCProvider()
        _ = try await fake.authorizationURL(state: "s", nonce: "n", codeChallenge: PKCE.challenge(for: "v"))
        await #expect(throws: OIDCError.self) { _ = try await fake.exchange(code: "code", codeVerifier: "other", nonce: "n") }
    }

    @Test func fakeThrowsConfiguredError() async throws {
        let fake = FakeOIDCProvider()
        fake.error = .denied
        _ = try await fake.authorizationURL(state: "s", nonce: "n", codeChallenge: PKCE.challenge(for: "v"))
        await #expect(throws: OIDCError.denied) { _ = try await fake.exchange(code: "code", codeVerifier: "v", nonce: "n") }
    }

    @Test func fakeCheckAndIssuer() async throws {
        let fake = FakeOIDCProvider()
        #expect(try await fake.check() == OIDCCheck(issuer: OIDCTestKeys.issuer, keyCount: 1))
        fake.startError = .unreachable
        await #expect(throws: OIDCError.unreachable) { _ = try await fake.check() }
        #expect(try await fake.discoveredIssuer() == OIDCTestKeys.issuer)
    }
}
