import XCTest
import CryptoKit
@testable import SecureVaultCrypto

final class VaultPostQuantumTests: XCTestCase {
    private let message = Data("checkpoint index bytes".utf8)
    private let purpose = "checkpoint"

    private func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private func flip(_ data: Data, at index: Int = 0) -> Data {
        var copy = data
        copy[copy.startIndex + index] ^= 0x01
        return copy
    }

    // MARK: Regression vectors (pin seed handling; not independent known-answer tests)

    func testSeedDerivationRegressionVectors() throws {
        let seed = Data((0..<32).map { UInt8($0) })
        let mldsa = try MLDSA87.PrivateKey(seedRepresentation: seed, publicKey: nil)
        XCTAssertEqual(sha256Hex(mldsa.publicKey.rawRepresentation),
                       "91dc389cfaa01470b7f66eee45a4ae9026d154817c754dfe22298b3fa241ffcd")
        let xwing = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: nil)
        XCTAssertEqual(sha256Hex(xwing.publicKey.rawRepresentation),
                       "c9a3565ffde4f72b51661be391ee13e46378d7f06dd5c8bf5af9d2cfb5b8336b")
    }

    // MARK: Hybrid signatures

    func testHybridRoundTripAndSizes() throws {
        let key = try HybridSigningKey.generate()
        XCTAssertEqual(key.mldsa87Seed.count, 32)
        XCTAssertEqual(key.verifyingKey.mldsa87.count, VaultCryptoSuite.mldsa87PublicKeySize)

        let signature = try key.signature(for: message, purpose: purpose)
        XCTAssertEqual(signature.ed25519.count, 64)
        XCTAssertEqual(signature.mldsa87.count, VaultCryptoSuite.mldsa87SignatureSize)
        XCTAssertNoThrow(try key.verifyingKey.verify(signature, for: message, purpose: purpose))

        let decoded = try JSONDecoder().decode(HybridSignature.self, from: JSONEncoder().encode(signature))
        XCTAssertEqual(decoded, signature)
    }

    func testHybridRejectsTampering() throws {
        let key = try HybridSigningKey.generate()
        let signature = try key.signature(for: message, purpose: purpose)
        let verifier = key.verifyingKey

        XCTAssertThrowsError(try verifier.verify(signature, for: flip(message), purpose: purpose))
        XCTAssertThrowsError(try verifier.verify(signature, for: message, purpose: "unit"))
        XCTAssertThrowsError(try verifier.verify(signature, for: message, purpose: purpose + "2"))
        XCTAssertThrowsError(try verifier.verify(HybridSignature(ed25519: flip(signature.ed25519), mldsa87: signature.mldsa87),
                                                 for: message, purpose: purpose))
        XCTAssertThrowsError(try verifier.verify(HybridSignature(ed25519: signature.ed25519, mldsa87: flip(signature.mldsa87, at: 100)),
                                                 for: message, purpose: purpose))

        let other = try HybridSigningKey.generate()
        XCTAssertThrowsError(try other.verifyingKey.verify(signature, for: message, purpose: purpose))
        // Mixing halves from two identities must fail.
        let mixed = try HybridVerifyingKey(ed25519: verifier.ed25519, mldsa87: other.verifyingKey.mldsa87)
        XCTAssertThrowsError(try mixed.verify(signature, for: message, purpose: purpose))
    }

    // MARK: Key restoration

    func testRestoreValidatesSeedAgainstPublicKey() throws {
        let key = try HybridSigningKey.generate()
        let restored = try HybridSigningKey(ed25519RawRepresentation: key.ed25519RawRepresentation, mldsa87Seed: key.mldsa87Seed,
                                            mldsa87PublicKey: key.verifyingKey.mldsa87)
        XCTAssertEqual(restored.verifyingKey, key.verifyingKey)
        let signature = try restored.signature(for: message, purpose: purpose)
        XCTAssertNoThrow(try key.verifyingKey.verify(signature, for: message, purpose: purpose))

        let other = try HybridSigningKey.generate()
        XCTAssertThrowsError(try HybridSigningKey(ed25519RawRepresentation: key.ed25519RawRepresentation, mldsa87Seed: other.mldsa87Seed,
                                                  mldsa87PublicKey: key.verifyingKey.mldsa87))
        XCTAssertThrowsError(try HybridSigningKey(ed25519RawRepresentation: key.ed25519RawRepresentation, mldsa87Seed: Data(count: 31),
                                                  mldsa87PublicKey: key.verifyingKey.mldsa87))
        XCTAssertThrowsError(try HybridSigningKey(ed25519RawRepresentation: Data(count: 31), mldsa87Seed: key.mldsa87Seed, mldsa87PublicKey: key.verifyingKey.mldsa87))
    }

    func testVerifyingKeyValidatesSizes() throws {
        let classical = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
        let pq = try HybridSigningKey.generate().verifyingKey.mldsa87
        XCTAssertNoThrow(try HybridVerifyingKey(ed25519: classical, mldsa87: pq))
        XCTAssertThrowsError(try HybridVerifyingKey(ed25519: Data(count: 31), mldsa87: pq))
        XCTAssertThrowsError(try HybridVerifyingKey(ed25519: classical, mldsa87: Data(count: 2591)))
    }

    // MARK: Domain and encoding

    func testPurposeValidation() throws {
        let key = try HybridSigningKey.generate()
        for bad in ["", "a\u{0}b", "tab\there", "é", String(repeating: "x", count: 201)] {
            XCTAssertThrowsError(try key.signature(for: message, purpose: bad), "purpose \(bad.debugDescription)")
        }
        XCTAssertNoThrow(try key.signature(for: message, purpose: "vault-unit/\(UUID().uuidString)"))
    }

    func testSignatureDecodingRejectsNonCanonicalHex() throws {
        let key = try HybridSigningKey.generate()
        let signature = try key.signature(for: message, purpose: purpose)
        let good = HybridHex.encode(signature.ed25519)
        for bad in [good.uppercased(), String(good.dropLast()), String(good.dropLast(2)), "zz" + good.dropFirst(2)] {
            let json = Data("{\"ed25519\":\"\(bad)\",\"mldsa87\":\"\(HybridHex.encode(signature.mldsa87))\"}".utf8)
            XCTAssertThrowsError(try JSONDecoder().decode(HybridSignature.self, from: json))
        }
        let missingPQ = Data("{\"ed25519\":\"\(good)\"}".utf8)
        XCTAssertThrowsError(try JSONDecoder().decode(HybridSignature.self, from: missingPQ), "Both halves are required.")
        let shortPQ = Data("{\"ed25519\":\"\(good)\",\"mldsa87\":\"00\"}".utf8)
        XCTAssertThrowsError(try JSONDecoder().decode(HybridSignature.self, from: shortPQ))
    }

    // MARK: KEM

    func testKEMRoundTripAndSizes() throws {
        let pair = try VaultKEM.generate()
        XCTAssertEqual(pair.seed.count, VaultKEM.seedSize)
        XCTAssertEqual(pair.publicKey.count, VaultKEM.publicKeySize)
        let aad = Data("SecureVault.v3/\(UUID().uuidString)/inbox".utf8)
        let plaintext = Data("shared photo".utf8)

        let box = try VaultKEM.seal(plaintext, to: pair.publicKey, purpose: "inbox", aad: aad)
        XCTAssertEqual(box.encapsulatedKey.count, VaultKEM.encapsulatedKeySize)
        XCTAssertEqual(box.ciphertext.count, plaintext.count + VaultKEM.tagSize)

        let reparsed = try VaultKEM.SealedBox(combined: box.combined)
        XCTAssertEqual(reparsed, box)
        XCTAssertEqual(try VaultKEM.open(reparsed, seed: pair.seed, expectedPublicKey: pair.publicKey, purpose: "inbox", aad: aad), plaintext)

        let empty = try VaultKEM.seal(Data(), to: pair.publicKey, purpose: "inbox", aad: aad)
        XCTAssertEqual(try VaultKEM.open(empty, seed: pair.seed, expectedPublicKey: pair.publicKey, purpose: "inbox", aad: aad), Data())
    }

    func testKEMRejectsTamperingAndWrongContext() throws {
        let pair = try VaultKEM.generate()
        let aad = Data("aad".utf8)
        let box = try VaultKEM.seal(Data("secret".utf8), to: pair.publicKey, purpose: "inbox", aad: aad)
        func open(_ box: VaultKEM.SealedBox, seed: Data? = nil, publicKey: Data? = nil,
                  purpose: String = "inbox", aad: Data = Data("aad".utf8)) throws -> Data {
            try VaultKEM.open(box, seed: seed ?? pair.seed, expectedPublicKey: publicKey ?? pair.publicKey, purpose: purpose, aad: aad)
        }

        XCTAssertThrowsError(try open(box, aad: Data("other".utf8)))
        XCTAssertThrowsError(try open(box, purpose: "share"))
        XCTAssertThrowsError(try open(VaultKEM.SealedBox(combined: flip(box.combined, at: 10))))
        XCTAssertThrowsError(try open(VaultKEM.SealedBox(combined: flip(box.combined, at: VaultKEM.encapsulatedKeySize))))
        XCTAssertThrowsError(try VaultKEM.SealedBox(combined: box.combined.prefix(VaultKEM.encapsulatedKeySize + 15)))

        let other = try VaultKEM.generate()
        XCTAssertThrowsError(try open(box, seed: other.seed), "seed must match the expected public key")
        XCTAssertThrowsError(try open(box, seed: other.seed, publicKey: other.publicKey), "wrong recipient")
    }

    // MARK: Format 3 derivation

    func testFormat3DerivationIsDeterministicAndKeyBound() throws {
        let id = UUID().uuidString
        let key = SymmetricKey(data: try VaultCrypto.random(32))
        let pk = try VaultFormat3.kemPublicKey(dataKey: key, vaultID: id)
        XCTAssertEqual(pk.count, VaultKEM.publicKeySize)
        XCTAssertEqual(try VaultFormat3.kemPublicKey(dataKey: key, vaultID: id), pk, "Two devices must derive identical keys.")
        XCTAssertNotEqual(try VaultFormat3.kemPublicKey(dataKey: key, vaultID: UUID().uuidString), pk)
        XCTAssertNotEqual(try VaultFormat3.kemPublicKey(dataKey: SymmetricKey(data: try VaultCrypto.random(32)), vaultID: id), pk)

        let aad = Data("SecureVault.v3/\(id)/inbox".utf8)
        let box = try VaultKEM.seal(Data("x".utf8), to: pk, purpose: "inbox", aad: aad)
        XCTAssertEqual(try VaultFormat3.openKEM(box, dataKey: key, vaultID: id, kemPublicKey: pk, purpose: "inbox", aad: aad), Data("x".utf8))
    }

    func testFormat3BindingAuthenticatesEveryField() throws {
        let id = UUID().uuidString
        let key = SymmetricKey(data: try VaultCrypto.random(32))
        let pk = try VaultCrypto.random(VaultKEM.publicKeySize)
        let suite = VaultCryptoSuite.v3
        let binding = VaultFormat3.binding(dataKey: key, vaultID: id, version: 3, suite: suite, kemPublicKey: pk)
        XCTAssertEqual(binding.count, VaultFormat3.bindingSize)
        XCTAssertEqual(binding, VaultFormat3.binding(dataKey: key, vaultID: id, version: 3, suite: suite, kemPublicKey: pk))
        XCTAssertTrue(VaultFormat3.isValidBinding(binding, dataKey: key, vaultID: id, version: 3, suite: suite, kemPublicKey: pk))

        XCTAssertFalse(VaultFormat3.isValidBinding(binding, dataKey: SymmetricKey(data: try VaultCrypto.random(32)), vaultID: id, version: 3, suite: suite, kemPublicKey: pk))
        XCTAssertFalse(VaultFormat3.isValidBinding(binding, dataKey: key, vaultID: UUID().uuidString, version: 3, suite: suite, kemPublicKey: pk))
        XCTAssertFalse(VaultFormat3.isValidBinding(binding, dataKey: key, vaultID: id, version: 1, suite: suite, kemPublicKey: pk))
        XCTAssertFalse(VaultFormat3.isValidBinding(binding, dataKey: key, vaultID: id, version: 3, suite: suite + "x", kemPublicKey: pk))
        XCTAssertFalse(VaultFormat3.isValidBinding(binding, dataKey: key, vaultID: id, version: 3, suite: suite, kemPublicKey: flip(pk, at: 500)))
        XCTAssertFalse(VaultFormat3.isValidBinding(binding.prefix(31), dataKey: key, vaultID: id, version: 3, suite: suite, kemPublicKey: pk))
    }

    func testStandalonePostQuantumHalf() throws {
        let key = try HybridSigningKey.generate()
        let body = Data("checkpoint body".utf8)
        let signature = try key.postQuantumSignature(for: body, purpose: "cloud-unit")
        XCTAssertEqual(signature.count, VaultCryptoSuite.mldsa87SignatureSize)
        XCTAssertNoThrow(try key.verifyingKey.verifyPostQuantum(signature, for: body, purpose: "cloud-unit"))
        XCTAssertThrowsError(try key.verifyingKey.verifyPostQuantum(signature, for: body, purpose: "cloud-snapshot"))
        XCTAssertThrowsError(try key.verifyingKey.verifyPostQuantum(signature, for: Data("other".utf8), purpose: "cloud-unit"))
        var tampered = signature; tampered[100] ^= 1
        XCTAssertThrowsError(try key.verifyingKey.verifyPostQuantum(tampered, for: body, purpose: "cloud-unit"))
        XCTAssertThrowsError(try key.verifyingKey.verifyPostQuantum(signature.prefix(64), for: body, purpose: "cloud-unit"))
    }

}
