import Foundation
import OIDCKit
import Testing

@Suite("PKCE")
struct PKCETests {
    @Test func rfc7636AppendixBVector() {
        #expect(PKCE.challenge(for: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
                == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
    }

    @Test func randomTokenIs43Base64URLCharsAndUnique() {
        let a = PKCE.randomToken()
        let b = PKCE.randomToken()
        #expect(a.count == 43)
        #expect(a != b)
        #expect(a.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" })
    }

    @Test func base64URLRoundTripWithoutPadding() {
        let data = Data([0xfb, 0xff, 0x00, 0x01])
        #expect(!base64URL(data).contains("="))
        #expect(!base64URL(data).contains("+") && !base64URL(data).contains("/"))
        #expect(base64URLDecoded(base64URL(data)) == data)
    }

    @Test func invalidBase64URLIsNil() {
        #expect(base64URLDecoded("!!!") == nil)
    }
}
