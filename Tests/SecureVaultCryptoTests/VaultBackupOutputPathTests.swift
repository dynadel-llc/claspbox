import XCTest
import CryptoKit
@testable import SecureVaultCrypto

/// Recovered files must never overwrite each other or anything already on disk, and both verifiers
/// must give every item the same path (see vectors/output_paths.json).
final class VaultBackupOutputPathTests: XCTestCase {
    private var vectorsURL: URL {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("vectors/output_paths.json")
    }

    private func tempDir() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("VaultBackupOutputPathTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }
        return url
    }

    private func entries(_ json: Any) throws -> [VaultBackupEntry] {
        try JSONDecoder().decode([VaultBackupEntry].self, from: JSONSerialization.data(withJSONObject: json))
    }

    func testOutputPathsMatchTheSharedVectors() throws {
        let doc = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: vectorsURL)) as? [String: Any])
        let paths = try VaultBackupVerifier.resolveRelativePaths(entries: entries(XCTUnwrap(doc["entries"])))
        let expected = try XCTUnwrap(doc["expected_paths"] as? [String: String])
        XCTAssertEqual(paths.count, expected.count)
        for (id, path) in expected {
            // Compare scalars: Swift's == would treat NFC and NFD spellings as equal.
            XCTAssertEqual(paths[id].map { Array($0.unicodeScalars) }, Array(path.unicodeScalars), id)
        }
        XCTAssertEqual(Set(paths.values.map { Array($0.unicodeScalars) }).count, paths.count, "Two entries share an output path")

        for case let rejected as [String: Any] in try XCTUnwrap(doc["rejected"] as? [Any]) {
            XCTAssertThrowsError(try VaultBackupVerifier.resolveRelativePaths(entries: entries(XCTUnwrap(rejected["entries"]))),
                                 rejected["reason"] as? String ?? "")
        }
    }

    /// A vault can hold two trashed files with the same name; recovery must keep both.
    func testRecoveryKeepsSameNamedTrashedFilesAndRefusesAFolderInUse() throws {
        let dir = try tempDir()
        let vaultID = UUID().uuidString
        let password = "collision-test-password"
        let salt = try VaultCrypto.random(32)
        let dataKeyRaw = try VaultCrypto.random(32)
        let dataKey = SymmetricKey(data: dataKeyRaw)
        let config = try VaultBackupConfiguration(
            id: vaultID,
            createdAt: Date(timeIntervalSinceReferenceDate: 800_000_000),
            password: VaultBackupEnvelope(
                salt: salt, rounds: 100_000,
                wrappedKey: try VaultCrypto.seal(dataKeyRaw, key: VaultCrypto.passwordKey(password, salt: salt, rounds: 100_000),
                                                 aad: VaultCrypto.aad(vaultID: vaultID, purpose: "password"))
            ),
            recoveryWrappedKey: try VaultCrypto.seal(dataKeyRaw, key: SymmetricKey(data: VaultCrypto.random(32)),
                                                     aad: VaultCrypto.aad(vaultID: vaultID, purpose: "recovery")),
            dataKey: dataKey
        )
        let contents = ["first notes, trashed on Monday", "second notes, trashed on Friday", "my own _Trash folder"]
        var entries: [VaultBackupEntry] = []
        var objects: [String: URL] = [:]
        let folderID = UUID().uuidString
        entries.append(VaultBackupEntry(id: folderID, name: "_Trash", isDirectory: true, size: 0, createdAt: Date(timeIntervalSinceReferenceDate: 1)))
        for (index, text) in contents.enumerated() {
            let id = UUID().uuidString
            let plain = dir.appendingPathComponent("\(id).txt"), sealed = dir.appendingPathComponent("\(id).enc")
            try Data(text.utf8).write(to: plain)
            try VaultCrypto.transform(source: plain, destination: sealed, id: id, vaultID: vaultID, key: dataKey, encrypt: true)
            objects[id] = sealed
            let inOwnFolder = index == 2
            entries.append(VaultBackupEntry(id: id, name: "notes.txt", parent: inOwnFolder ? folderID : nil, isDirectory: false,
                                            size: Int64(text.utf8.count), createdAt: Date(timeIntervalSinceReferenceDate: Double(10 + index)),
                                            trashedAt: inOwnFolder ? nil : Date(timeIntervalSinceReferenceDate: 900_000_000)))
        }
        let backup = dir.appendingPathComponent("collide.svback")
        try VaultBackupVerifier.writeBackup(to: backup, config: config, manifest: VaultBackupManifest(name: "Collisions", entries: entries),
                                            dataKey: dataKey, objects: objects)

        let out = dir.appendingPathComponent("restored")
        let report = try VaultBackupVerifier.verify(backupURL: backup, credential: .password(password), extractTo: out)
        XCTAssertEqual(Set(report.files.map(\.relativePath)), ["_Trash/notes.txt", "_Trash/notes (2).txt", "_Trash (2)/notes.txt"])
        XCTAssertEqual(try String(contentsOf: out.appendingPathComponent("_Trash/notes.txt"), encoding: .utf8), contents[0])
        XCTAssertEqual(try String(contentsOf: out.appendingPathComponent("_Trash/notes (2).txt"), encoding: .utf8), contents[1])
        XCTAssertEqual(try String(contentsOf: out.appendingPathComponent("_Trash (2)/notes.txt"), encoding: .utf8), contents[2])

        // A folder that already holds something is refused before anything is written.
        XCTAssertThrowsError(try VaultBackupVerifier.verify(backupURL: backup, credential: .password(password), extractTo: out))
        let other = dir.appendingPathComponent("in-use")
        try FileManager.default.createDirectory(at: other, withIntermediateDirectories: true)
        try Data("keep me".utf8).write(to: other.appendingPathComponent("unrelated.txt"))
        XCTAssertThrowsError(try VaultBackupVerifier.verify(backupURL: backup, credential: .password(password), extractTo: other))
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: other.path), ["unrelated.txt"])
        // An empty folder is fine.
        let empty = dir.appendingPathComponent("empty")
        try FileManager.default.createDirectory(at: empty, withIntermediateDirectories: true)
        XCTAssertEqual(try VaultBackupVerifier.verify(backupURL: backup, credential: .password(password), extractTo: empty).files.count, 3)
    }
}
