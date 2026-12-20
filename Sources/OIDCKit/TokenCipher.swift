public import Crypto
import Foundation
public import Logging

/// Seals secrets at rest and the flow cookie with AES-GCM under a server key.
/// Stored form: `enc:v1:` + Base64(nonce | ciphertext | tag).
public struct TokenCipher: Sendable {
    /// The prefix of every sealed value.
    public static let prefix = "enc:v1:"
    /// The 256-bit server key.
    public let key: SymmetricKey

    /// Creates a cipher.
    /// - Parameter key: The 256-bit server key (see `TokenKeyLoader`).
    public init(key: SymmetricKey) {
        self.key = key
    }

    /// Encrypts a value; every call uses a fresh nonce.
    /// - Parameter value: The plain value.
    /// - Returns: `enc:v1:` followed by the Base64 of nonce, ciphertext and tag.
    /// - Throws: `TokenKeyError` when the sealed box has no combined form, or a CryptoKit error.
    public func seal(_ value: String) throws -> String {
        guard let combined = try AES.GCM.seal(Data(value.utf8), using: key).combined else {
            throw TokenKeyError(message: "The value could not be encrypted.")
        }
        return Self.prefix + combined.base64EncodedString()
    }

    /// Decrypts a sealed value.
    /// - Parameter stored: The stored value, if any.
    /// - Returns: The plain value; `nil` for a missing or empty value, a value without the prefix, or one this key
    ///   cannot decrypt.
    public func open(_ stored: String?) -> String? {
        guard let stored, stored.hasPrefix(Self.prefix),
              let data = Data(base64Encoded: String(stored.dropFirst(Self.prefix.count))),
              let box = try? AES.GCM.SealedBox(combined: data),
              let plain = try? AES.GCM.open(box, using: key) else { return nil }
        return String(data: plain, encoding: .utf8).flatMap { $0.isEmpty ? nil : $0 }
    }
}

/// Why the server key could not be loaded or a value not sealed.
public struct TokenKeyError: Error, Equatable, CustomStringConvertible {
    /// What went wrong, naming the key's source.
    public let message: String

    /// Creates an error.
    /// - Parameter message: What went wrong.
    public init(message: String) {
        self.message = message
    }

    /// The message.
    public var description: String { message }
}

/// Finds the server key: `key` (Base64, 32 bytes, e.g. `TOKEN_KEY`), else the file `file` (e.g. `TOKEN_KEY_FILE`),
/// else `defaultFile` (read, or created with mode 0600 on first start), else a random key (tests).
public enum TokenKeyLoader {
    /// Loads the server key from the first source that is set, in the order above.
    /// - Parameters:
    ///   - key: The key as Base64, if set.
    ///   - file: The path of a file holding the key as Base64, if set.
    ///   - defaultFile: Where the generated key lives when neither is set; `nil` gives a random, unsaved key.
    ///   - logger: Logs a notice when a key file is generated.
    /// - Returns: The server key.
    /// - Throws: `TokenKeyError` when a key is not 32 bytes of Base64, a key file cannot be read (an existing
    ///   `defaultFile` is never replaced), or `defaultFile` cannot be created.
    public static func load(key: String?, file: String?, defaultFile: String?, logger: Logger) throws -> SymmetricKey {
        if let key {
            return try decode(key, source: "TOKEN_KEY")
        }
        if let file {
            guard let contents = FileManager.default.contents(atPath: file), let text = String(data: contents, encoding: .utf8) else {
                throw TokenKeyError(message: "TOKEN_KEY_FILE: cannot read \(file).")
            }
            return try decode(text, source: "TOKEN_KEY_FILE")
        }
        guard let defaultFile else {
            return SymmetricKey(size: .bits256)
        }
        if FileManager.default.fileExists(atPath: defaultFile) {
            // Never overwrite an existing key file: every secret sealed with it would become unreadable.
            guard let contents = FileManager.default.contents(atPath: defaultFile),
                  let text = String(data: contents, encoding: .utf8) else {
                throw TokenKeyError(message: "\(defaultFile): cannot read the key file (expected 32 bytes as Base64).")
            }
            return try decode(text, source: defaultFile)
        }
        let generated = SymmetricKey(size: .bits256)
        let encoded = generated.withUnsafeBytes { Data($0) }.base64EncodedString() + "\n"
        guard FileManager.default.createFile(atPath: defaultFile, contents: Data(encoded.utf8),
                                             attributes: [.posixPermissions: 0o600]) else {
            throw TokenKeyError(message: "Cannot create the key file \(defaultFile); set TOKEN_KEY instead.")
        }
        logger.notice("TOKEN_KEY not set: generated a server key in \(defaultFile). Set TOKEN_KEY for better protection.")
        return generated
    }

    /// Decodes a Base64 key of exactly 32 bytes; surrounding whitespace is ignored.
    /// - Parameters:
    ///   - text: The Base64 text.
    ///   - source: Where the text came from, named in the error.
    /// - Returns: The key.
    /// - Throws: `TokenKeyError` for invalid Base64 or a wrong length.
    private static func decode(_ text: String, source: String) throws -> SymmetricKey {
        guard let data = Data(base64Encoded: text.trimmingCharacters(in: .whitespacesAndNewlines)), data.count == 32 else {
            throw TokenKeyError(message: "\(source): expected 32 bytes as Base64 (e.g. openssl rand -base64 32).")
        }
        return SymmetricKey(data: data)
    }
}
