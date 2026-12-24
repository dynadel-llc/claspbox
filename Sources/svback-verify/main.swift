import Foundation
import CryptoKit
import SecureVaultCrypto

private func printUsage() {
    let text = """
    svback-verify — SecureVault cryptographic backup inspector, verifier, and decryptor

    USAGE:
      svback-verify inspect <backup.svback>
      svback-verify verify  <backup.svback> (--password <pw> | --recovery-key <64-hex>)
      svback-verify decrypt <backup.svback> --output <dir> (--password <pw> | --recovery-key <64-hex>)
      svback-verify generate-vectors --output <dir>

    NOTES:
      - Pass --password-env <VAR> or --recovery-key-env <VAR> to read credentials from environment variables.
      - This CLI links the exact SecureVaultCrypto library used by the SecureVault app.
    """
    FileHandle.standardError.write(Data((text + "\n").utf8))
}

private func hex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

private func keyHex(_ key: SymmetricKey) -> String {
    key.withUnsafeBytes { hex(Data($0)) }
}

private func credentialFromArgs(_ args: [String]) throws -> VaultBackupVerifier.Credential {
    var i = 0
    while i < args.count {
        switch args[i] {
        case "--password":
            guard i + 1 < args.count else { throw VaultCryptoError.invalid("Missing value for --password.") }
            return .password(args[i + 1])
        case "--password-env":
            guard i + 1 < args.count else { throw VaultCryptoError.invalid("Missing value for --password-env.") }
            guard let value = ProcessInfo.processInfo.environment[args[i + 1]], !value.isEmpty else {
                throw VaultCryptoError.invalid("Environment variable \(args[i + 1]) is empty or unset.")
            }
            return .password(value)
        case "--recovery-key":
            guard i + 1 < args.count else { throw VaultCryptoError.invalid("Missing value for --recovery-key.") }
            return .recoveryKey(args[i + 1])
        case "--recovery-key-env":
            guard i + 1 < args.count else { throw VaultCryptoError.invalid("Missing value for --recovery-key-env.") }
            guard let value = ProcessInfo.processInfo.environment[args[i + 1]], !value.isEmpty else {
                throw VaultCryptoError.invalid("Environment variable \(args[i + 1]) is empty or unset.")
            }
            return .recoveryKey(value)
        default:
            i += 1
        }
    }
    throw VaultCryptoError.invalid("Provide --password, --password-env, --recovery-key, or --recovery-key-env.")
}

private func flagValue(_ flag: String, in args: [String]) -> String? {
    guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else { return nil }
    return args[idx + 1]
}

private func generateVectors(outputDir: URL) throws {
    let fm = FileManager.default
    try fm.createDirectory(at: outputDir, withIntermediateDirectories: true)

    let vaultID = "11111111-2222-4333-8444-555555555555"
    let folderID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0001"
    let emptyID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0002"
    let helloID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0003"
    let multiID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0004"
    let trashedID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0005"
    let tagID = "bbbbbbbb-cccc-4ddd-8eee-ffffffff0001"
    let collectionID = "bbbbbbbb-cccc-4ddd-8eee-ffffffff0002"

    let password = "correct-horse-battery-staple-2026"
    let rounds = 100_000
    let salt = Data((0..<32).map { UInt8($0) })
    let vaultKeyData = Data((0..<32).map { UInt8(0xA0 ^ $0) })
    let recoveryKeyData = Data((0..<32).map { UInt8(0x55 ^ $0) })
    let vaultKey = SymmetricKey(data: vaultKeyData)
    let recoveryKeyHex = hex(recoveryKeyData)

    let derivedPasswordKey = try VaultCrypto.passwordKey(password, salt: salt, rounds: rounds)
    let derivedFileKey = VaultCrypto.fileKey(vaultKey: vaultKey, itemID: helloID)
    let derivedLibraryKey = VaultCrypto.libraryKey(vaultKey: vaultKey, vaultID: vaultID)
    let derivedOrgKey = VaultCrypto.organizationKey(vaultKey: vaultKey, vaultID: vaultID)
    let derivedThumbKey = VaultCrypto.thumbnailKey(vaultKey: vaultKey, itemID: helloID)

    let wrappedPasswordKey = try VaultCrypto.seal(
        vaultKeyData,
        key: derivedPasswordKey,
        aad: VaultCrypto.aad(vaultID: vaultID, purpose: "password")
    )
    let wrappedRecoveryKey = try VaultCrypto.seal(
        vaultKeyData,
        key: SymmetricKey(data: recoveryKeyData),
        aad: VaultCrypto.aad(vaultID: vaultID, purpose: "recovery")
    )

    let fixedDate = Date(timeIntervalSince1970: 1_795_305_600) // 2026-11-22T00:00:00Z
    let config = try VaultBackupConfiguration(
        id: vaultID,
        createdAt: fixedDate,
        password: VaultBackupEnvelope(salt: salt, rounds: rounds, wrappedKey: wrappedPasswordKey),
        recoveryWrappedKey: wrappedRecoveryKey,
        dataKey: vaultKey
    )

    let emptyPlain = Data()
    let helloPlain = Data("Hello, SecureVault! Independent cryptographic verification works.\n".utf8)
    // 140,000 bytes = 2 full 64 KiB chunks + 8,928-byte final chunk + empty EOF record
    let multiPlain = Data((0..<140_000).map { UInt8(($0 * 31 + 17) & 0xFF) })
    let trashedPlain = Data("Trashed note retained in backup until permanent deletion.\n".utf8)

    let stage = fm.temporaryDirectory.appendingPathComponent("sv-vectors-\(UUID().uuidString)")
    try fm.createDirectory(at: stage, withIntermediateDirectories: true)
    defer { try? fm.removeItem(at: stage) }

    func encryptSample(id: String, plain: Data) throws -> (url: URL, sha256: String, encryptedBytes: Data) {
        let plainURL = stage.appendingPathComponent("\(id).plain")
        let encURL = stage.appendingPathComponent("\(id).enc")
        try plain.write(to: plainURL)
        try VaultCrypto.transform(source: plainURL, destination: encURL, id: id, vaultID: vaultID, key: vaultKey, encrypt: true)
        let digest = hex(Data(SHA256.hash(data: plain)))
        return (encURL, digest, try Data(contentsOf: encURL))
    }

    let emptyObj = try encryptSample(id: emptyID, plain: emptyPlain)
    let helloObj = try encryptSample(id: helloID, plain: helloPlain)
    let multiObj = try encryptSample(id: multiID, plain: multiPlain)
    let trashedObj = try encryptSample(id: trashedID, plain: trashedPlain)

    let manifest = VaultBackupManifest(
        name: "Verification Sample Vault",
        entries: [
            VaultBackupEntry(id: folderID, name: "Documents", parent: nil, isDirectory: true, size: 0, createdAt: fixedDate),
            VaultBackupEntry(id: emptyID, name: "empty.txt", parent: folderID, isDirectory: false, size: Int64(emptyPlain.count), createdAt: fixedDate),
            VaultBackupEntry(id: helloID, name: "hello.txt", parent: folderID, isDirectory: false, size: Int64(helloPlain.count), createdAt: fixedDate),
            VaultBackupEntry(id: multiID, name: "multichunk.bin", parent: nil, isDirectory: false, size: Int64(multiPlain.count), createdAt: fixedDate),
            VaultBackupEntry(id: trashedID, name: "old-note.txt", parent: nil, isDirectory: false, size: Int64(trashedPlain.count), createdAt: fixedDate, trashedAt: fixedDate),
        ]
    )

    let library = VaultBackupLibrary(
        version: 1,
        favorites: [helloID],
        recents: [VaultBackupRecentOpen(id: helloID, openedAt: fixedDate)],
        remembersRecents: true
    )

    let organization = VaultBackupOrganization(
        version: 1,
        groups: [
            VaultBackupOrganizationGroup(id: tagID, name: "Verified", kind: .tag, itemIDs: [helloID, multiID]),
            VaultBackupOrganizationGroup(id: collectionID, name: "Test Vectors", kind: .collection, itemIDs: [emptyID, helloID]),
        ]
    )

    let backupURL = outputDir.appendingPathComponent("sample.svback")
    try? fm.removeItem(at: backupURL)
    try VaultBackupVerifier.writeBackup(
        to: backupURL,
        config: config,
        manifest: manifest,
        dataKey: vaultKey,
        objects: [
            emptyID: emptyObj.url,
            helloID: helloObj.url,
            multiID: multiObj.url,
            trashedID: trashedObj.url,
        ],
        library: library,
        organization: organization
    )

    let vectorDoc: [String: Any] = [
        "description": "Deterministic cryptographic test vectors generated by SecureVaultCrypto (Swift/CryptoKit/CommonCrypto).",
        "vault_id": vaultID,
        "password": password,
        "pbkdf2": [
            "algorithm": "PBKDF2-HMAC-SHA256",
            "rounds": rounds,
            "production_default_rounds": VaultCrypto.rounds,
            "salt_hex": hex(salt),
            "derived_key_hex": keyHex(derivedPasswordKey),
        ],
        "vault_data_key_hex": hex(vaultKeyData),
        "recovery_key_hex": recoveryKeyHex,
        "hkdf": [
            "algorithm": "HKDF-SHA256",
            "file_item_id": helloID,
            "file_key_hex": keyHex(derivedFileKey),
            "library_key_hex": keyHex(derivedLibraryKey),
            "organization_key_hex": keyHex(derivedOrgKey),
            "thumbnail_key_hex": keyHex(derivedThumbKey),
        ],
        "svfile01_samples": [
            [
                "name": "empty.txt",
                "id": emptyID,
                "plaintext_size": emptyPlain.count,
                "plaintext_sha256": emptyObj.sha256,
                "encrypted_hex": hex(emptyObj.encryptedBytes),
            ],
            [
                "name": "hello.txt",
                "id": helloID,
                "plaintext_size": helloPlain.count,
                "plaintext_utf8": String(decoding: helloPlain, as: UTF8.self),
                "plaintext_sha256": helloObj.sha256,
                "encrypted_hex": hex(helloObj.encryptedBytes),
            ],
        ],
        "backup_fixture": [
            "filename": "sample.svback",
            "format_magic": VaultBackupVerifier.magic,
            "config_version": config.version,
            "suite": config.suite,
            "kem_public_key_sha256": hex(Data(SHA256.hash(data: config.kemPublicKey))),
            "binding_hex": hex(config.binding),
            "vault_name": manifest.name,
            "file_count": 4,
            "folder_count": 1,
            "trashed_count": 1,
            "total_plaintext_bytes": emptyPlain.count + helloPlain.count + multiPlain.count + trashedPlain.count,
            "favorites_count": 1,
            "recents_count": 1,
            "tags_count": 1,
            "collections_count": 1,
            "files": [
                ["id": emptyID, "relative_path": "Documents/empty.txt", "size": emptyPlain.count, "is_trashed": false, "sha256": emptyObj.sha256],
                ["id": helloID, "relative_path": "Documents/hello.txt", "size": helloPlain.count, "is_trashed": false, "sha256": helloObj.sha256],
                ["id": multiID, "relative_path": "multichunk.bin", "size": multiPlain.count, "is_trashed": false, "sha256": multiObj.sha256],
                ["id": trashedID, "relative_path": "_Trash/old-note.txt", "size": trashedPlain.count, "is_trashed": true, "sha256": trashedObj.sha256],
            ],
        ],
    ]

    let jsonData = try JSONSerialization.data(withJSONObject: vectorDoc, options: [.prettyPrinted, .sortedKeys])
    let jsonURL = outputDir.appendingPathComponent("golden_vectors.json")
    try jsonData.write(to: jsonURL)
    print("Generated vectors in \(outputDir.path)")
    print("  - \(jsonURL.lastPathComponent)")
    print("  - \(backupURL.lastPathComponent)")
}

do {
    let args = Array(CommandLine.arguments.dropFirst())
    guard let command = args.first else {
        printUsage()
        exit(2)
    }

    switch command {
    case "inspect":
        guard args.count >= 2 else { throw VaultCryptoError.invalid("Missing backup path.") }
        let url = URL(fileURLWithPath: args[1])
        let info = try VaultBackupVerifier.inspect(backupURL: url)
        print("Format:       \(info.formatMagic)")
        print("Vault ID:     \(info.vaultID)")
        print("Config ver:   \(info.configVersion) (\(info.suite))")
        print("PBKDF2:       HMAC-SHA256, \(info.pbkdf2Rounds) rounds, salt=\(info.saltHex)")
        print("Entries:      \(info.entryCount)")
        for record in info.records {
            print("  - \(record.path) (\(record.size) bytes)")
        }

    case "verify":
        guard args.count >= 2 else { throw VaultCryptoError.invalid("Missing backup path.") }
        let url = URL(fileURLWithPath: args[1])
        let cred = try credentialFromArgs(Array(args.dropFirst(2)))
        let report = try VaultBackupVerifier.verify(backupURL: url, credential: cred)
        print("VERIFIED OK (\(report.formatMagic))")
        print("Vault:        \(report.vaultName) (\(report.vaultID))")
        print("Summary:      \(report.fileCount) files, \(report.folderCount) folders, \(report.trashedCount) trashed, \(report.totalPlaintextBytes) plaintext bytes")
        print("Metadata:     \(report.favoritesCount) favorites, \(report.recentsCount) recents, \(report.tagsCount) tags, \(report.collectionsCount) collections")
        for file in report.files {
            print("  [OK] \(file.sha256Hex)  \(file.size) B  \(file.relativePath)")
        }

    case "decrypt":
        guard args.count >= 2 else { throw VaultCryptoError.invalid("Missing backup path.") }
        let url = URL(fileURLWithPath: args[1])
        let tail = Array(args.dropFirst(2))
        guard let outputPath = flagValue("--output", in: tail) else {
            throw VaultCryptoError.invalid("Missing --output <dir>.")
        }
        let cred = try credentialFromArgs(tail)
        let outURL = URL(fileURLWithPath: outputPath)
        let report = try VaultBackupVerifier.verify(backupURL: url, credential: cred, extractTo: outURL)
        print("DECRYPTED & VERIFIED OK (\(report.formatMagic)) -> \(outURL.path)")
        print("Vault:        \(report.vaultName) (\(report.vaultID))")
        print("Extracted:    \(report.fileCount) files, \(report.totalPlaintextBytes) bytes")

    case "generate-vectors":
        guard let outputPath = flagValue("--output", in: Array(args.dropFirst())) else {
            throw VaultCryptoError.invalid("Missing --output <dir>.")
        }
        try generateVectors(outputDir: URL(fileURLWithPath: outputPath))

    case "-h", "--help", "help":
        printUsage()

    default:
        printUsage()
        exit(2)
    }
} catch {
    FileHandle.standardError.write(Data("Error: \(error.localizedDescription)\n".utf8))
    exit(1)
}
