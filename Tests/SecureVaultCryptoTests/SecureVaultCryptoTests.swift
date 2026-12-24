import XCTest
import CryptoKit
@testable import SecureVaultCrypto

final class SecureVaultCryptoTests: XCTestCase {
    private func tempDir() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("SecureVaultCryptoTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }
        return url
    }

    func testPBKDF2DeterminismAndBounds() throws {
        let salt = Data((0..<32).map { UInt8($0) })
        let k1 = try VaultCrypto.passwordKey("test-password", salt: salt, rounds: 100_000)
        let k2 = try VaultCrypto.passwordKey("test-password", salt: salt, rounds: 100_000)
        XCTAssertEqual(k1.withUnsafeBytes { Data($0) }, k2.withUnsafeBytes { Data($0) })

        // Reject invalid parameters
        XCTAssertThrowsError(try VaultCrypto.passwordKey("", salt: salt, rounds: 100_000))
        XCTAssertThrowsError(try VaultCrypto.passwordKey("test-password", salt: Data(count: 16), rounds: 100_000))
        XCTAssertThrowsError(try VaultCrypto.passwordKey("test-password", salt: salt, rounds: 99_999))
        XCTAssertThrowsError(try VaultCrypto.passwordKey("test-password", salt: salt, rounds: 2_000_001))
    }

    func testSVFILE01EmptySingleAndMultiChunkRoundTrip() throws {
        let dir = try tempDir()
        let key = SymmetricKey(data: try VaultCrypto.random(32))
        let vaultID = UUID().uuidString

        let payloads: [(String, Data)] = [
            ("empty", Data()),
            ("small", Data("SecureVault format 1 test payload".utf8)),
            ("exact-chunk", Data(repeating: 0x42, count: VaultCrypto.chunkSize)),
            ("multi-chunk", Data((0..<(VaultCrypto.chunkSize * 2 + 1234)).map { UInt8($0 & 0xFF) })),
        ]

        for (label, payload) in payloads {
            let itemID = UUID().uuidString
            let plainURL = dir.appendingPathComponent("\(label).plain")
            let encURL = dir.appendingPathComponent("\(label).enc")
            let decURL = dir.appendingPathComponent("\(label).dec")
            try payload.write(to: plainURL)

            try VaultCrypto.transform(source: plainURL, destination: encURL, id: itemID, vaultID: vaultID, key: key, encrypt: true)
            let digest = try VaultCrypto.verify(source: encURL, id: itemID, vaultID: vaultID, key: key, expectedSize: UInt64(payload.count))
            XCTAssertEqual(digest, Data(SHA256.hash(data: payload)), "Digest mismatch for \(label)")

            try VaultCrypto.transform(source: encURL, destination: decURL, id: itemID, vaultID: vaultID, key: key, encrypt: false)
            XCTAssertEqual(try Data(contentsOf: decURL), payload, "Round-trip mismatch for \(label)")
        }
    }

    func testSVFILE01RejectsTamperingTruncationTrailingAndWrongIdentity() throws {
        let dir = try tempDir()
        let key = SymmetricKey(data: try VaultCrypto.random(32))
        let vaultID = UUID().uuidString
        let itemID = UUID().uuidString
        let payload = Data((0..<(VaultCrypto.chunkSize + 512)).map { UInt8(($0 * 7) & 0xFF) })

        let plainURL = dir.appendingPathComponent("source.bin")
        let encURL = dir.appendingPathComponent("source.enc")
        try payload.write(to: plainURL)
        try VaultCrypto.transform(source: plainURL, destination: encURL, id: itemID, vaultID: vaultID, key: key, encrypt: true)
        let original = try Data(contentsOf: encURL)

        // 1. Wrong vault ID
        XCTAssertThrowsError(try VaultCrypto.verify(source: encURL, id: itemID, vaultID: UUID().uuidString, key: key))

        // 2. Wrong item ID
        XCTAssertThrowsError(try VaultCrypto.verify(source: encURL, id: UUID().uuidString, vaultID: vaultID, key: key))

        // 3. Single bit flip in ciphertext
        var flipped = original
        flipped[32] ^= 0x01
        let flippedURL = dir.appendingPathComponent("flipped.enc")
        try flipped.write(to: flippedURL)
        XCTAssertThrowsError(try VaultCrypto.verify(source: flippedURL, id: itemID, vaultID: vaultID, key: key))

        // 4. Truncated EOF record
        let truncatedURL = dir.appendingPathComponent("truncated.enc")
        try original.dropLast(1).write(to: truncatedURL)
        XCTAssertThrowsError(try VaultCrypto.verify(source: truncatedURL, id: itemID, vaultID: vaultID, key: key))

        // 5. Trailing byte appended
        var trailing = original
        trailing.append(0x00)
        let trailingURL = dir.appendingPathComponent("trailing.enc")
        try trailing.write(to: trailingURL)
        XCTAssertThrowsError(try VaultCrypto.verify(source: trailingURL, id: itemID, vaultID: vaultID, key: key))

        // 6. Expected size mismatch
        XCTAssertThrowsError(try VaultCrypto.verify(source: encURL, id: itemID, vaultID: vaultID, key: key, expectedSize: UInt64(payload.count + 1)))
    }

    func testSVBACK04InspectVerifyDecryptWithPasswordAndRecoveryKey() throws {
        let dir = try tempDir()
        let vaultID = UUID().uuidString
        let fileID = UUID().uuidString
        let folderID = UUID().uuidString
        let password = "strong-vault-password"
        let salt = try VaultCrypto.random(32)
        let dataKeyRaw = try VaultCrypto.random(32)
        let recoveryRaw = try VaultCrypto.random(32)
        let recoveryHex = recoveryRaw.map { String(format: "%02x", $0) }.joined()
        let dataKey = SymmetricKey(data: dataKeyRaw)

        let pwKey = try VaultCrypto.passwordKey(password, salt: salt, rounds: 100_000)
        let config = try VaultBackupConfiguration(
            id: vaultID,
            createdAt: Date(timeIntervalSince1970: 1_795_305_600),
            password: VaultBackupEnvelope(
                salt: salt,
                rounds: 100_000,
                wrappedKey: try VaultCrypto.seal(dataKeyRaw, key: pwKey, aad: VaultCrypto.aad(vaultID: vaultID, purpose: "password"))
            ),
            recoveryWrappedKey: try VaultCrypto.seal(dataKeyRaw, key: SymmetricKey(data: recoveryRaw), aad: VaultCrypto.aad(vaultID: vaultID, purpose: "recovery")),
            dataKey: dataKey
        )

        let plainContent = Data("Verified backup content".utf8)
        let plainURL = dir.appendingPathComponent("doc.txt")
        let encURL = dir.appendingPathComponent("doc.enc")
        try plainContent.write(to: plainURL)
        try VaultCrypto.transform(source: plainURL, destination: encURL, id: fileID, vaultID: vaultID, key: dataKey, encrypt: true)

        let manifest = VaultBackupManifest(
            name: "Unit Test Vault",
            entries: [
                VaultBackupEntry(id: folderID, name: "Notes", isDirectory: true, size: 0, createdAt: config.createdAt),
                VaultBackupEntry(id: fileID, name: "doc.txt", parent: folderID, isDirectory: false, size: Int64(plainContent.count), createdAt: config.createdAt),
            ]
        )
        let library = VaultBackupLibrary(favorites: [fileID], recents: [], remembersRecents: true)
        let org = VaultBackupOrganization(groups: [
            VaultBackupOrganizationGroup(id: UUID().uuidString, name: "Audit", kind: .tag, itemIDs: [fileID]),
        ])

        let backupURL = dir.appendingPathComponent("vault.svback")
        try VaultBackupVerifier.writeBackup(
            to: backupURL,
            config: config,
            manifest: manifest,
            dataKey: dataKey,
            objects: [fileID: encURL],
            library: library,
            organization: org
        )

        // Inspect without credentials
        let inspection = try VaultBackupVerifier.inspect(backupURL: backupURL)
        XCTAssertEqual(inspection.formatMagic, "SVBACK04")
        XCTAssertEqual(inspection.configVersion, 3)
        XCTAssertEqual(inspection.suite, VaultCryptoSuite.v3)
        XCTAssertEqual(inspection.vaultID, vaultID)
        XCTAssertEqual(inspection.pbkdf2Rounds, 100_000)

        // Verify with password
        let pwReport = try VaultBackupVerifier.verify(backupURL: backupURL, credential: .password(password))
        XCTAssertEqual(pwReport.vaultName, "Unit Test Vault")
        XCTAssertEqual(pwReport.fileCount, 1)
        XCTAssertEqual(pwReport.tagsCount, 1)
        XCTAssertEqual(pwReport.favoritesCount, 1)

        // Wrong password fails
        XCTAssertThrowsError(try VaultBackupVerifier.verify(backupURL: backupURL, credential: .password("wrong-password")))

        // Verify & decrypt with recovery key
        let extractDir = dir.appendingPathComponent("extracted")
        let recReport = try VaultBackupVerifier.verify(backupURL: backupURL, credential: .recoveryKey(recoveryHex), extractTo: extractDir)
        XCTAssertEqual(recReport, pwReport)
        let extractedFile = extractDir.appendingPathComponent("Notes/doc.txt")
        XCTAssertEqual(try Data(contentsOf: extractedFile), plainContent)

        // Earlier envelopes are no longer read.
        for old in ["SVBACK01", "SVBACK02", "SVBACK03"] {
            var relabeled = try Data(contentsOf: backupURL)
            relabeled.replaceSubrange(0..<8, with: Data(old.utf8))
            let url = dir.appendingPathComponent("\(old).svback")
            try relabeled.write(to: url)
            XCTAssertThrowsError(try VaultBackupVerifier.inspect(backupURL: url), old)
        }
    }

    func testSVBACK04RejectsTamperedFormatFields() throws {
        let dir = try tempDir()
        let vaultID = UUID().uuidString, password = "strong-vault-password"
        let salt = try VaultCrypto.random(32), dataKeyRaw = try VaultCrypto.random(32)
        let dataKey = SymmetricKey(data: dataKeyRaw)
        let pwKey = try VaultCrypto.passwordKey(password, salt: salt, rounds: 100_000)
        let config = try VaultBackupConfiguration(
            id: vaultID, createdAt: Date(timeIntervalSince1970: 1_795_305_600),
            password: VaultBackupEnvelope(salt: salt, rounds: 100_000,
                                          wrappedKey: try VaultCrypto.seal(dataKeyRaw, key: pwKey, aad: VaultCrypto.aad(vaultID: vaultID, purpose: "password"))),
            recoveryWrappedKey: try VaultCrypto.seal(dataKeyRaw, key: SymmetricKey(data: try VaultCrypto.random(32)), aad: VaultCrypto.aad(vaultID: vaultID, purpose: "recovery")),
            dataKey: dataKey)
        let manifest = VaultBackupManifest(name: "Tamper", entries: [])
        let good = dir.appendingPathComponent("good.svback")
        try VaultBackupVerifier.writeBackup(to: good, config: config, manifest: manifest, dataKey: dataKey, objects: [:])
        XCTAssertNoThrow(try VaultBackupVerifier.verify(backupURL: good, credential: .password(password)))

        // Same-length edits keep the framing valid, so only the format checks can reject them.
        // Locate config.json, the first record, from the framing: magic, record count, then
        // name length, name, data length and data. JSONEncoder does not promise a key order,
        // so a second encoding of `config` need not match the stored bytes.
        let original = try Data(contentsOf: good)
        let name = Data("config.json".utf8)
        let nameStart = 8 + 8 + 8
        XCTAssertEqual(original.subdata(in: nameStart..<(nameStart + name.count)), name)
        let lengthStart = nameStart + name.count
        let length = Int(try VaultCrypto.number(original.subdata(in: lengthStart..<(lengthStart + 8))))
        let start = lengthStart + 8
        XCTAssertEqual(try JSONDecoder().decode(VaultBackupConfiguration.self, from: original.subdata(in: start..<(start + length))), config)
        func mutated(_ change: (inout VaultBackupConfiguration) -> Void) throws -> URL {
            var copy = config; change(&copy)
            let bytes = try JSONEncoder().encode(copy)
            XCTAssertEqual(bytes.count, length)
            var data = original; data.replaceSubrange(start..<(start + length), with: bytes)
            let url = dir.appendingPathComponent("\(UUID().uuidString).svback"); try data.write(to: url); return url
        }
        var flippedKey = config.kemPublicKey; flippedKey[7] ^= 1
        var flippedBinding = config.binding; flippedBinding[0] ^= 1
        for url in [try mutated { $0.kemPublicKey = flippedKey }, try mutated { $0.binding = flippedBinding }] {
            XCTAssertNoThrow(try VaultBackupVerifier.inspect(backupURL: url), "shape is still valid")
            XCTAssertThrowsError(try VaultBackupVerifier.verify(backupURL: url, credential: .password(password)))
        }
        for url in [try mutated { $0.version = 1 }, try mutated { $0.version = 2 }] {
            XCTAssertThrowsError(try VaultBackupVerifier.inspect(backupURL: url))
        }
        // The writer refuses a configuration whose fields do not match the data key.
        var forged = config; forged.binding = flippedBinding
        XCTAssertThrowsError(try VaultBackupVerifier.writeBackup(to: dir.appendingPathComponent("forged.svback"), config: forged,
                                                                manifest: manifest, dataKey: dataKey, objects: [:]))
    }

    func testGoldenVectorFixtureMatches() throws {
        let packageRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let vectorsURL = packageRoot.appendingPathComponent("vectors/golden_vectors.json")
        let backupURL = packageRoot.appendingPathComponent("vectors/sample.svback")
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: try Data(contentsOf: vectorsURL)) as? [String: Any])
        let password = try XCTUnwrap(json["password"] as? String)
        let recoveryKey = try XCTUnwrap(json["recovery_key_hex"] as? String)
        let fixture = try XCTUnwrap(json["backup_fixture"] as? [String: Any])
        let expectedFiles = try XCTUnwrap(fixture["files"] as? [[String: Any]])

        let pwReport = try VaultBackupVerifier.verify(backupURL: backupURL, credential: .password(password))
        let recReport = try VaultBackupVerifier.verify(backupURL: backupURL, credential: .recoveryKey(recoveryKey))
        XCTAssertEqual(pwReport, recReport)
        XCTAssertEqual(pwReport.fileCount, expectedFiles.count)
        for expected in expectedFiles {
            let id = try XCTUnwrap(expected["id"] as? String)
            let sha = try XCTUnwrap(expected["sha256"] as? String)
            let actual = try XCTUnwrap(pwReport.files.first { $0.id == id })
            XCTAssertEqual(actual.sha256Hex, sha)
        }
    }
}
