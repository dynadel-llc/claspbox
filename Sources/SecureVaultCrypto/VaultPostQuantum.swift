import Foundation
import CryptoKit

// Format 3 (post-quantum) primitives. See docs/POST_QUANTUM_VAULT_V3_PLAN.md.
//
// Claspbox requires iOS, macOS (Mac Catalyst) and visionOS 26, the first releases with
// CryptoKit's ML-DSA, ML-KEM and X-Wing. Format 3 is the only vault and registry format.

public enum VaultCryptoSuite {
    /// Version of vault configurations, access registries and iCloud checkpoints.
    public static let formatVersion = 3
    /// Exact-match suite identifier stored in every vault configuration.
    public static let v3 = "SV3-MLDSA87+ED25519/XWING768"

    public static let ed25519PublicKeySize = 32
    public static let ed25519SignatureSize = 64
    public static let mldsa87PublicKeySize = 2592
    public static let mldsa87SignatureSize = 4627
    public static let seedSize = 32
}

// MARK: - Hybrid signatures (Ed25519 + ML-DSA-87)

/// A composite signature: both halves sign the same domain-separated message.
/// Encoded as `{"ed25519": hex, "mldsa87": hex}`.
public struct HybridSignature: Codable, Equatable, Sendable {
    public var ed25519: Data
    public var mldsa87: Data

    public init(ed25519: Data, mldsa87: Data) {
        self.ed25519 = ed25519
        self.mldsa87 = mldsa87
    }

    private enum CodingKeys: String, CodingKey { case ed25519, mldsa87 }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        guard let classical = HybridHex.decode(try c.decode(String.self, forKey: .ed25519)),
              classical.count == VaultCryptoSuite.ed25519SignatureSize,
              let pq = HybridHex.decode(try c.decode(String.self, forKey: .mldsa87)),
              pq.count == VaultCryptoSuite.mldsa87SignatureSize else {
            throw VaultCryptoError.invalid("Invalid signature encoding.")
        }
        ed25519 = classical
        mldsa87 = pq
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(HybridHex.encode(ed25519), forKey: .ed25519)
        try c.encode(HybridHex.encode(mldsa87), forKey: .mldsa87)
    }
}

/// Public half of a hybrid signing identity.
public struct HybridVerifyingKey: Equatable, Sendable {
    public let ed25519: Data
    public let mldsa87: Data

    public init(ed25519: Data, mldsa87: Data) throws {
        guard ed25519.count == VaultCryptoSuite.ed25519PublicKeySize,
              (try? Curve25519.Signing.PublicKey(rawRepresentation: ed25519)) != nil,
              mldsa87.count == VaultCryptoSuite.mldsa87PublicKeySize,
              (try? MLDSA87.PublicKey(rawRepresentation: mldsa87)) != nil else {
            throw VaultCryptoError.invalid("Invalid signing public key.")
        }
        self.ed25519 = ed25519
        self.mldsa87 = mldsa87
    }

    /// Verifies both halves of `signature` over `message` for `purpose`.
    public func verify(_ signature: HybridSignature, for message: Data, purpose: String) throws {
        let bound = try HybridDomain.message(message, purpose: purpose)
        guard let classical = try? Curve25519.Signing.PublicKey(rawRepresentation: ed25519),
              classical.isValidSignature(signature.ed25519, for: bound) else {
            throw VaultCryptoError.invalid("Signature verification failed.")
        }
        try verifyPostQuantum(signature.mldsa87, for: message, purpose: purpose)
    }

    /// Verifies a standalone ML-DSA-87 signature from `HybridSigningKey.postQuantumSignature`,
    /// for protocols that keep an existing Ed25519 signature and add this half beside it.
    public func verifyPostQuantum(_ signature: Data, for message: Data, purpose: String) throws {
        let bound = try HybridDomain.message(message, purpose: purpose)
        guard signature.count == VaultCryptoSuite.mldsa87SignatureSize,
              let key = try? MLDSA87.PublicKey(rawRepresentation: mldsa87),
              key.isValidSignature(signature, for: bound, context: try HybridDomain.context(purpose)) else {
            throw VaultCryptoError.invalid("Signature verification failed.")
        }
    }
}

/// Private hybrid signing identity, stored as an Ed25519 raw key plus a 32-byte ML-DSA-87 seed.
public struct HybridSigningKey: Sendable {
    public let ed25519RawRepresentation: Data
    public let mldsa87Seed: Data
    public let verifyingKey: HybridVerifyingKey

    public static func generate() throws -> HybridSigningKey {
        let pq = try MLDSA87.PrivateKey()
        return try HybridSigningKey(ed25519RawRepresentation: Curve25519.Signing.PrivateKey().rawRepresentation,
                                    mldsa87Seed: pq.seedRepresentation, mldsa87PublicKey: pq.publicKey.rawRepresentation)
    }

    /// The ML-DSA-87 public key for a stored seed.
    public static func postQuantumPublicKey(seed: Data) throws -> Data {
        guard seed.count == VaultCryptoSuite.seedSize else { throw VaultCryptoError.invalid("Invalid post-quantum signing key.") }
        return try MLDSA87.PrivateKey(seedRepresentation: seed, publicKey: nil).publicKey.rawRepresentation
    }

    /// Restores an identity from stored material. The seed is re-derived and must match
    /// `mldsa87PublicKey`, detecting a corrupted or swapped seed.
    public init(ed25519RawRepresentation: Data, mldsa87Seed: Data, mldsa87PublicKey: Data) throws {
        guard ed25519RawRepresentation.count == 32,
              let classical = try? Curve25519.Signing.PrivateKey(rawRepresentation: ed25519RawRepresentation) else {
            throw VaultCryptoError.invalid("Invalid signing key.")
        }
        guard mldsa87Seed.count == VaultCryptoSuite.seedSize,
              let expected = try? MLDSA87.PublicKey(rawRepresentation: mldsa87PublicKey),
              let derived = try? MLDSA87.PrivateKey(seedRepresentation: mldsa87Seed, publicKey: expected),
              derived.publicKey.rawRepresentation == mldsa87PublicKey else {
            throw VaultCryptoError.invalid("Post-quantum signing key does not match its public key.")
        }
        self.ed25519RawRepresentation = ed25519RawRepresentation
        self.mldsa87Seed = mldsa87Seed
        self.verifyingKey = try HybridVerifyingKey(ed25519: classical.publicKey.rawRepresentation, mldsa87: mldsa87PublicKey)
    }

    /// Signs with Ed25519 and ML-DSA-87 over the same domain-separated message.
    public func signature(for message: Data, purpose: String) throws -> HybridSignature {
        let bound = try HybridDomain.message(message, purpose: purpose)
        let classical = try Curve25519.Signing.PrivateKey(rawRepresentation: ed25519RawRepresentation)
        return HybridSignature(ed25519: try classical.signature(for: bound),
                               mldsa87: try postQuantumSignature(for: message, purpose: purpose))
    }

    /// The ML-DSA-87 half alone, over the same domain-separated message as `signature(for:purpose:)`.
    public func postQuantumSignature(for message: Data, purpose: String) throws -> Data {
        let bound = try HybridDomain.message(message, purpose: purpose)
        let pq = try MLDSA87.PrivateKey(seedRepresentation: mldsa87Seed,
                                        publicKey: MLDSA87.PublicKey(rawRepresentation: verifyingKey.mldsa87))
        return try pq.signature(for: bound, context: try HybridDomain.context(purpose))
    }
}

enum HybridDomain {
    static func validate(_ purpose: String) throws {
        guard !purpose.isEmpty, purpose.utf8.count <= 200,
              !purpose.utf8.contains(0), purpose.unicodeScalars.allSatisfy({ $0.isASCII && $0.value >= 0x20 }) else {
            throw VaultCryptoError.invalid("Invalid signature purpose.")
        }
    }

    /// `SecureVault.v3/sig/<purpose> 0x00 <message>`; the NUL separator keeps purposes prefix-free.
    static func message(_ message: Data, purpose: String) throws -> Data {
        try validate(purpose)
        var bound = Data("SecureVault.v3/sig/\(purpose)".utf8)
        bound.append(0)
        bound.append(message)
        return bound
    }

    /// ML-DSA context string (FIPS 204 allows at most 255 bytes).
    static func context(_ purpose: String) throws -> Data {
        try validate(purpose)
        return Data("SecureVault.v3/\(purpose)".utf8)
    }
}

enum HybridHex {
    static func encode(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

    static func decode(_ text: String) -> Data? {
        let utf8 = Array(text.utf8)
        guard utf8.count % 2 == 0 else { return nil }
        var out = Data(capacity: utf8.count / 2)
        var index = 0
        while index < utf8.count {
            guard let hi = nibble(utf8[index]), let lo = nibble(utf8[index + 1]) else { return nil }
            out.append(hi << 4 | lo)
            index += 2
        }
        return out
    }

    private static func nibble(_ c: UInt8) -> UInt8? {
        switch c {
        case 0x30...0x39: return c - 0x30
        case 0x61...0x66: return c - 0x61 + 10
        default: return nil   // lowercase only: one canonical encoding
        }
    }
}

// MARK: - Format 3 vault configuration derivation

/// A configuration's format fields derive from the vault's data key, so any unlock path that
/// holds the key (password, master catalog, recovery, restore) can re-derive and check them,
/// and rekeying needs no extra stored secret. Password and recovery wrappers are separate.
public enum VaultFormat3 {
    public static let bindingSize = 32

    static func derive(_ dataKey: SymmetricKey, vaultID: String, label: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: dataKey, salt: Data(vaultID.utf8),
                               info: Data("SecureVault.v3.\(label)".utf8), outputByteCount: 32)
    }

    /// The vault's X-Wing seed. Never stored; re-derived whenever the vault is unlocked.
    public static func kemSeed(dataKey: SymmetricKey, vaultID: String) -> Data {
        derive(dataKey, vaultID: vaultID, label: "kem-seed").withUnsafeBytes { Data($0) }
    }

    /// The vault's X-Wing public key.
    public static func kemPublicKey(dataKey: SymmetricKey, vaultID: String) throws -> Data {
        var seed = kemSeed(dataKey: dataKey, vaultID: vaultID)
        defer { VaultCrypto.zeroize(&seed) }
        return try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: nil).publicKey.rawRepresentation
    }

    /// The format fields a vault configuration stores, derived from its data key.
    public struct Fields: Equatable, Sendable {
        public let version: Int
        public let suite: String
        public let kemPublicKey: Data
        public let binding: Data
    }

    public static func fields(dataKey: SymmetricKey, vaultID: String) throws -> Fields {
        let version = VaultCryptoSuite.formatVersion, suite = VaultCryptoSuite.v3
        let publicKey = try kemPublicKey(dataKey: dataKey, vaultID: vaultID)
        return Fields(version: version, suite: suite, kemPublicKey: publicKey,
                      binding: binding(dataKey: dataKey, vaultID: vaultID, version: version, suite: suite, kemPublicKey: publicKey))
    }

    /// True when stored fields have the format 3 shape, checkable without the data key.
    public static func hasValidShape(version: Int, suite: String, kemPublicKey: Data, binding: Data) -> Bool {
        version == VaultCryptoSuite.formatVersion && suite == VaultCryptoSuite.v3
            && kemPublicKey.count == VaultKEM.publicKeySize && binding.count == bindingSize
    }

    /// Checks stored fields against the data key: valid shape, valid binding, and a public key
    /// equal to the one derived from the key.
    public static func authenticate(version: Int, suite: String, kemPublicKey: Data, binding: Data,
                                    dataKey: SymmetricKey, vaultID: String) throws {
        guard hasValidShape(version: version, suite: suite, kemPublicKey: kemPublicKey, binding: binding),
              isValidBinding(binding, dataKey: dataKey, vaultID: vaultID, version: version, suite: suite, kemPublicKey: kemPublicKey),
              try Self.kemPublicKey(dataKey: dataKey, vaultID: vaultID) == kemPublicKey else {
            throw VaultCryptoError.invalid("This vault's configuration failed authentication.")
        }
    }

    /// HMAC-SHA256 under a data-key-derived key over length-prefixed
    /// `"SecureVault.v3/config" | vaultID | version | suite | kemPublicKey`.
    public static func binding(dataKey: SymmetricKey, vaultID: String, version: Int, suite: String, kemPublicKey: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: bindingMessage(vaultID: vaultID, version: version, suite: suite, kemPublicKey: kemPublicKey),
                                             using: derive(dataKey, vaultID: vaultID, label: "config-binding")))
    }

    public static func isValidBinding(_ binding: Data, dataKey: SymmetricKey, vaultID: String, version: Int,
                                      suite: String, kemPublicKey: Data) -> Bool {
        guard binding.count == bindingSize else { return false }
        return HMAC<SHA256>.isValidAuthenticationCode(
            binding,
            authenticating: bindingMessage(vaultID: vaultID, version: version, suite: suite, kemPublicKey: kemPublicKey),
            using: derive(dataKey, vaultID: vaultID, label: "config-binding"))
    }

    static func bindingMessage(vaultID: String, version: Int, suite: String, kemPublicKey: Data) -> Data {
        var message = Data()
        for field in [Data("SecureVault.v3/config".utf8), Data(vaultID.utf8), VaultCrypto.integer(UInt64(max(version, 0))),
                      Data(suite.utf8), kemPublicKey] {
            message.append(VaultCrypto.integer(UInt64(field.count)))
            message.append(field)
        }
        return message
    }

    /// Opens an item sealed to the vault's KEM public key using the data-key-derived seed.
    public static func openKEM(_ box: VaultKEM.SealedBox, dataKey: SymmetricKey, vaultID: String, kemPublicKey: Data,
                               purpose: String, aad: Data) throws -> Data {
        var seed = kemSeed(dataKey: dataKey, vaultID: vaultID)
        defer { VaultCrypto.zeroize(&seed) }
        return try VaultKEM.open(box, seed: seed, expectedPublicKey: kemPublicKey, purpose: purpose, aad: aad)
    }
}

// MARK: - Vault KEM (HPKE with X-Wing: ML-KEM-768 + X25519)

/// Public-key encryption to a vault, using HPKE `XWingMLKEM768X25519_SHA256_AES_GCM_256`.
public enum VaultKEM {
    public static let publicKeySize = 1216
    public static let encapsulatedKeySize = 1120
    public static let seedSize = 32
    /// HPKE AES-256-GCM tag.
    public static let tagSize = 16

    public struct KeyPair: Sendable, Equatable {
        public let seed: Data
        public let publicKey: Data
    }

    /// `encapsulatedKey (1120 bytes) || ciphertext`.
    public struct SealedBox: Sendable, Equatable {
        public let encapsulatedKey: Data
        public let ciphertext: Data

        public init(combined: Data) throws {
            guard combined.count >= VaultKEM.encapsulatedKeySize + VaultKEM.tagSize else {
                throw VaultCryptoError.invalid("Encrypted item is incomplete.")
            }
            let start = combined.startIndex
            encapsulatedKey = Data(combined[start..<(start + VaultKEM.encapsulatedKeySize)])
            ciphertext = Data(combined[(start + VaultKEM.encapsulatedKeySize)...])
        }

        init(encapsulatedKey: Data, ciphertext: Data) {
            self.encapsulatedKey = encapsulatedKey
            self.ciphertext = ciphertext
        }

        public var combined: Data { encapsulatedKey + ciphertext }
    }

    /// HPKE info string: `SecureVault.v3/kem/<purpose>`.
    static func info(_ purpose: String) throws -> Data {
        try HybridDomain.validate(purpose)
        return Data("SecureVault.v3/kem/\(purpose)".utf8)
    }

    static func validateSizes(seed: Data?, publicKey: Data) throws {
        guard publicKey.count == publicKeySize, seed.map({ $0.count == seedSize }) ?? true else {
            throw VaultCryptoError.invalid("Invalid post-quantum encryption key.")
        }
    }

    public static func generate() throws -> KeyPair {
        let key = try XWingMLKEM768X25519.PrivateKey.generate()
        return KeyPair(seed: key.seedRepresentation, publicKey: key.publicKey.rawRepresentation)
    }

    public static func seal(_ plaintext: Data, to publicKey: Data, purpose: String, aad: Data) throws -> SealedBox {
        try validateSizes(seed: nil, publicKey: publicKey)
        let recipient = try XWingMLKEM768X25519.PublicKey(rawRepresentation: publicKey)
        var sender = try HPKE.Sender(recipientKey: recipient, ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256,
                                     info: info(purpose))
        let ciphertext = try sender.seal(plaintext, authenticating: aad)
        guard sender.encapsulatedKey.count == encapsulatedKeySize else { throw VaultCryptoError.invalid("Encryption failed.") }
        return SealedBox(encapsulatedKey: sender.encapsulatedKey, ciphertext: ciphertext)
    }

    /// Opens `box` with the recipient's stored seed. `expectedPublicKey` detects a seed that
    /// does not belong to the vault's published key.
    public static func open(_ box: SealedBox, seed: Data, expectedPublicKey: Data, purpose: String, aad: Data) throws -> Data {
        try validateSizes(seed: seed, publicKey: expectedPublicKey)
        guard let publicKey = try? XWingMLKEM768X25519.PublicKey(rawRepresentation: expectedPublicKey),
              let privateKey = try? XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: publicKey),
              privateKey.publicKey.rawRepresentation == expectedPublicKey else {
            throw VaultCryptoError.invalid("Post-quantum encryption key does not match its public key.")
        }
        do {
            var recipient = try HPKE.Recipient(privateKey: privateKey, ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256,
                                               info: info(purpose), encapsulatedKey: box.encapsulatedKey)
            return try recipient.open(box.ciphertext, authenticating: aad)
        } catch let error as VaultCryptoError {
            throw error
        } catch {
            throw VaultCryptoError.invalid("Unable to decrypt the item.")
        }
    }
}
