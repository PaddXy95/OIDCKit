import Crypto
import Foundation
import Logging
import OIDCKit
import Testing

@Suite("TokenCipher")
struct TokenCipherTests {
    let cipher = TokenCipher(key: SymmetricKey(size: .bits256))
    let logger = Logger(label: "test")

    func tempDirectory() throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("oidckit-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    func bytes(_ key: SymmetricKey) -> Data { key.withUnsafeBytes { Data($0) } }

    @Test func sealOpenRoundTrip() throws {
        let sealed = try cipher.seal("eyJsecret-token-abcd")
        #expect(sealed.hasPrefix("enc:v1:"))
        #expect(!sealed.contains("secret"))
        #expect(try cipher.seal("eyJsecret-token-abcd") != sealed)
        #expect(cipher.open(sealed) == "eyJsecret-token-abcd")
    }

    @Test func openWithWrongKeyIsNil() throws {
        let sealed = try cipher.seal("x-token")
        #expect(TokenCipher(key: SymmetricKey(size: .bits256)).open(sealed) == nil)
        #expect(cipher.open("enc:v1:broken") == nil)
    }

    @Test func unprefixedValueIsNil() {
        #expect(cipher.open("plain-token") == nil)
    }

    @Test func emptyAndNilAreNil() {
        #expect(cipher.open("") == nil)
        #expect(cipher.open(nil) == nil)
    }

    @Test func keyFromEnvironmentValue() throws {
        let raw = Data(repeating: 7, count: 32)
        let key = try TokenKeyLoader.load(key: raw.base64EncodedString(), file: nil, defaultFile: nil, logger: logger)
        #expect(bytes(key) == raw)
    }

    @Test func keyWithTrailingNewlineAccepted() throws {
        let raw = Data(repeating: 3, count: 32)
        let key = try TokenKeyLoader.load(key: raw.base64EncodedString() + "\n", file: nil, defaultFile: nil, logger: logger)
        #expect(bytes(key) == raw)
    }

    @Test func wrongLengthNamesTheSource() {
        do {
            _ = try TokenKeyLoader.load(key: "c2hvcnQ=", file: nil, defaultFile: nil, logger: logger)
            Issue.record("expected TokenKeyError")
        } catch let error as TokenKeyError {
            #expect(error.message.contains("TOKEN_KEY"))
        } catch {
            Issue.record("unexpected error \(error)")
        }
    }

    @Test func keyFromFile() throws {
        let dir = try tempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let raw = Data(repeating: 9, count: 32)
        let file = dir.appendingPathComponent("secret")
        try Data((raw.base64EncodedString() + "\n").utf8).write(to: file)
        let key = try TokenKeyLoader.load(key: nil, file: file.path, defaultFile: nil, logger: logger)
        #expect(bytes(key) == raw)
        #expect(throws: TokenKeyError.self) {
            try TokenKeyLoader.load(key: nil, file: dir.appendingPathComponent("missing").path, defaultFile: nil, logger: logger)
        }
    }

    @Test func generatedKeyFileIsReused() throws {
        let dir = try tempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let keyFile = dir.appendingPathComponent("token.key").path
        let first = try TokenKeyLoader.load(key: nil, file: nil, defaultFile: keyFile, logger: logger)
        let second = try TokenKeyLoader.load(key: nil, file: nil, defaultFile: keyFile, logger: logger)
        #expect(bytes(first) == bytes(second))
    }

    @Test func generatedKeyFileHasMode0600() throws {
        let dir = try tempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let keyFile = dir.appendingPathComponent("token.key").path
        _ = try TokenKeyLoader.load(key: nil, file: nil, defaultFile: keyFile, logger: logger)
        let permissions = try FileManager.default.attributesOfItem(atPath: keyFile)[.posixPermissions] as? Int
        #expect(permissions == 0o600)
    }

    @Test func unreadableDefaultFileThrowsAndIsKept() throws {
        let dir = try tempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let keyFile = dir.appendingPathComponent("token.key")
        let binary = Data([0xff, 0xfe, 0x00, 0x80] + Array(repeating: UInt8(0xc3), count: 28))
        try binary.write(to: keyFile)
        #expect(throws: TokenKeyError.self) {
            try TokenKeyLoader.load(key: nil, file: nil, defaultFile: keyFile.path, logger: logger)
        }
        #expect(try Data(contentsOf: keyFile) == binary)
    }

    @Test func noSourceGivesRandomKey() throws {
        let first = try TokenKeyLoader.load(key: nil, file: nil, defaultFile: nil, logger: logger)
        let second = try TokenKeyLoader.load(key: nil, file: nil, defaultFile: nil, logger: logger)
        #expect(bytes(first).count == 32)
        #expect(bytes(first) != bytes(second))
    }
}
