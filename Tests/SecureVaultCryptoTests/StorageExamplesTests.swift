import CryptoKit
import Foundation
import XCTest
import SecureVaultCrypto

/// Synthetic records from FILE_FORMATS.md. No app container, network or Keychain access.
final class StorageExamplesTests: XCTestCase {
    private let library = "11111111-2222-4333-8444-555555555555"
    private let item = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0003"

    func testCatalogAndCloudUnit() throws {
        // A small in-memory catalog excerpt and its registry unit. No real vault data.
        let key = SymmetricKey(size: .bits256)
        let aad = Data("SecureVault.access.v1/\(library)/catalog".utf8)
        let catalog = Data("[]".utf8)
        let encrypted = try VaultCrypto.seal(catalog, key: key, aad: aad)
        XCTAssertEqual(try VaultCrypto.open(encrypted, key: key, aad: aad), catalog)
        let registry = try JSONEncoder().encode(["catalog": encrypted])
        let digest = SHA256.hash(data: registry).map { String(format: "%02x", $0) }.joined()
        let path = ".private-access-v1.json"
        let record = "\(path):\(digest):\(registry.count)"
        let signer = try HybridSigningKey.generate()
        let classical = try Curve25519.Signing.PrivateKey(rawRepresentation: signer.ed25519RawRepresentation)
        for (purpose, suffix) in [("cloud-unit", "/" + path), ("cloud-snapshot", "")] {
            let message = Data("SecureVault.\(purpose).v1/\(library)\(suffix)\n\(record)".utf8)
            let ed = try classical.signature(for: message)
            let pq = try signer.postQuantumSignature(for: message, purpose: purpose)
            XCTAssertEqual(ed.count, 64)
            XCTAssertEqual(pq.count, 4627)
            XCTAssertTrue(classical.publicKey.isValidSignature(ed, for: message))
            try signer.verifyingKey.verifyPostQuantum(pq, for: message, purpose: purpose)
        }
    }

    func testInboxKeyAndManifest() throws {
        let recipient = try VaultKEM.generate()
        let batch = UUID().uuidString
        let aad = Data(batch.utf8)
        let bytes = try VaultCrypto.random(32)
        let sealed = try VaultKEM.seal(bytes, to: recipient.publicKey, purpose: "share-inbox", aad: aad)
        XCTAssertEqual(sealed.combined.count, 1168)
        let json = try JSONSerialization.data(withJSONObject: [
            "id": batch, "created": 0, "items": [["id": item, "name": "hello.txt"]]
        ])
        let manifest = try VaultCrypto.seal(json, key: SymmetricKey(data: bytes), aad: aad)
        let opened = try VaultKEM.open(VaultKEM.SealedBox(combined: sealed.combined),
            seed: recipient.seed, expectedPublicKey: recipient.publicKey, purpose: "share-inbox", aad: aad)
        XCTAssertEqual(try VaultCrypto.open(manifest, key: SymmetricKey(data: opened), aad: aad), json)
    }

    func testThumbnailRecords() throws {
        let key = VaultCrypto.thumbnailKey(vaultKey: SymmetricKey(size: .bits256), itemID: item)
        let png = try XCTUnwrap(Data(base64Encoded:
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="))
        for path in ["image/384/png", "image/384/png/rotation-1", "pdf/384/png", "video/384/png"] {
            let aad = Data("SecureVault.thumbnail.v1/\(library)/\(item)/\(path)".utf8)
            let box = try VaultCrypto.seal(png, key: key, aad: aad)
            XCTAssertEqual(box.count, png.count + 28)
            XCTAssertEqual(try VaultCrypto.open(box, key: key, aad: aad), png)
        }
    }
}
