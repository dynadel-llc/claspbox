import Foundation
import CryptoKit

// MARK: - Portable Backup Schema Types

public struct VaultBackupEnvelope: Codable, Sendable, Equatable {
    public var salt: Data
    public var rounds: Int
    public var wrappedKey: Data

    public init(salt: Data, rounds: Int, wrappedKey: Data) {
        self.salt = salt
        self.rounds = rounds
        self.wrappedKey = wrappedKey
    }
}

public struct VaultBackupConfiguration: Codable, Sendable, Equatable {
    public var version: Int
    public var id: String
    public var createdAt: Date
    public var password: VaultBackupEnvelope
    public var recoveryWrappedKey: Data
    public var suite: String
    public var kemPublicKey: Data
    public var binding: Data

    /// A format 3 configuration whose format fields are derived from `dataKey`.
    public init(id: String, createdAt: Date, password: VaultBackupEnvelope, recoveryWrappedKey: Data, dataKey: SymmetricKey) throws {
        let fields = try VaultFormat3.fields(dataKey: dataKey, vaultID: id)
        self.version = fields.version
        self.id = id
        self.createdAt = createdAt
        self.password = password
        self.recoveryWrappedKey = recoveryWrappedKey
        self.suite = fields.suite
        self.kemPublicKey = fields.kemPublicKey
        self.binding = fields.binding
    }
}

public struct VaultBackupEntry: Codable, Sendable, Equatable {
    public let id: String
    public var name: String
    public var parent: String?
    public let isDirectory: Bool
    public let size: Int64
    public let createdAt: Date
    public var trashedAt: Date?
    public var rotationQuarterTurns: Int?

    public init(
        id: String,
        name: String,
        parent: String? = nil,
        isDirectory: Bool,
        size: Int64,
        createdAt: Date,
        trashedAt: Date? = nil,
        rotationQuarterTurns: Int? = nil
    ) {
        self.id = id
        self.name = name
        self.parent = parent
        self.isDirectory = isDirectory
        self.size = size
        self.createdAt = createdAt
        self.trashedAt = trashedAt
        self.rotationQuarterTurns = rotationQuarterTurns
    }
}

public struct VaultBackupManifest: Codable, Sendable, Equatable {
    public var name: String
    public var entries: [VaultBackupEntry]
    public var pendingObjectDeletion: [String]?

    public init(name: String, entries: [VaultBackupEntry] = [], pendingObjectDeletion: [String]? = nil) {
        self.name = name
        self.entries = entries
        self.pendingObjectDeletion = pendingObjectDeletion
    }
}

public struct VaultBackupRecentOpen: Codable, Sendable, Equatable {
    public let id: String
    public let openedAt: Date

    public init(id: String, openedAt: Date) {
        self.id = id
        self.openedAt = openedAt
    }
}

public struct VaultBackupLibrary: Codable, Sendable, Equatable {
    public var version: Int
    public var favorites: [String]
    public var recents: [VaultBackupRecentOpen]
    public var remembersRecents: Bool

    public init(version: Int = 1, favorites: [String] = [], recents: [VaultBackupRecentOpen] = [], remembersRecents: Bool = true) {
        self.version = version
        self.favorites = favorites
        self.recents = recents
        self.remembersRecents = remembersRecents
    }
}

public enum VaultBackupGroupKind: String, Codable, Sendable, Equatable {
    case tag
    case collection
}

public struct VaultBackupOrganizationGroup: Codable, Sendable, Equatable {
    public let id: String
    public var name: String
    public let kind: VaultBackupGroupKind
    public var itemIDs: [String]

    public init(id: String, name: String, kind: VaultBackupGroupKind, itemIDs: [String]) {
        self.id = id
        self.name = name
        self.kind = kind
        self.itemIDs = itemIDs
    }
}

public struct VaultBackupOrganization: Codable, Sendable, Equatable {
    public var version: Int
    public var groups: [VaultBackupOrganizationGroup]

    public init(version: Int = 1, groups: [VaultBackupOrganizationGroup] = []) {
        self.version = version
        self.groups = groups
    }
}

// MARK: - Verification Reports

public struct VaultBackupInspection: Sendable, Equatable {
    public struct Record: Sendable, Equatable {
        public let path: String
        public let size: UInt64
    }

    public let formatMagic: String
    public let entryCount: UInt64
    public let vaultID: String
    public let configVersion: Int
    public let suite: String
    public let pbkdf2Rounds: Int
    public let saltHex: String
    public let records: [Record]
}

public struct VaultBackupFileVerification: Sendable, Equatable {
    public let id: String
    public let relativePath: String
    public let size: UInt64
    public let isTrashed: Bool
    public let sha256Hex: String
}

public struct VaultBackupVerificationReport: Sendable, Equatable {
    public let formatMagic: String
    public let vaultID: String
    public let vaultName: String
    public let fileCount: Int
    public let folderCount: Int
    public let trashedCount: Int
    public let totalPlaintextBytes: UInt64
    public let favoritesCount: Int
    public let recentsCount: Int
    public let tagsCount: Int
    public let collectionsCount: Int
    public let files: [VaultBackupFileVerification]
}

// MARK: - Portable Backup Verifier & Decryptor

/// Independent, UI-free verifier and decryptor for `SVBACK04` archives (format 3 vaults).
public enum VaultBackupVerifier {
    public static let magic = "SVBACK04"
    public static let libraryName = "library.v1.enc"
    public static let organizationName = "organization.v1.enc"
    public static let libraryLimit = 1024 * 1024
    public static let organizationLimit = 4 * 1024 * 1024

    public enum Credential: Sendable {
        case password(String)
        case recoveryKey(String)
    }

    private struct IndexedArchive {
        let formatMagic: String
        let entryCount: UInt64
        let entries: [(path: String, offset: UInt64, size: UInt64)]
        let map: [String: (offset: UInt64, size: UInt64)]
    }

    private static func parseIndex(handle input: FileHandle, fileSize archiveBytes: UInt64) throws -> IndexedArchive {
        guard archiveBytes >= 16 else {
            throw VaultCryptoError.invalid("Backup file is too small.")
        }
        try input.seek(toOffset: 0)
        let magicData = try VaultCrypto.exact(input, 8)
        guard String(data: magicData, encoding: .ascii) == magic else {
            throw VaultCryptoError.invalid("Not a supported SecureVault backup.")
        }

        let count = try VaultCrypto.number(VaultCrypto.exact(input, 8))
        guard count >= 2, count <= 100_004 else {
            throw VaultCryptoError.invalid("Invalid backup entry count.")
        }

        var seen = Set<String>()
        var entries: [(path: String, offset: UInt64, size: UInt64)] = []
        var map: [String: (offset: UInt64, size: UInt64)] = [:]

        for _ in 0..<count {
            let length = try VaultCrypto.number(VaultCrypto.exact(input, 8))
            guard length > 0, length < 100 else {
                throw VaultCryptoError.invalid("Invalid backup path.")
            }
            guard let path = String(data: try VaultCrypto.exact(input, Int(length)), encoding: .utf8) else {
                throw VaultCryptoError.invalid("Invalid backup path encoding.")
            }
            let objectID = path.hasPrefix("objects/") ? String(path.dropFirst(8)) : ""
            let isAllowed =
                path == "config.json" ||
                path == "manifest.enc" ||
                path == libraryName ||
                path == organizationName ||
                UUID(uuidString: objectID) != nil
            guard isAllowed, seen.insert(path).inserted else {
                throw VaultCryptoError.invalid("Unsafe or duplicate backup entry: \(path)")
            }

            let size = try VaultCrypto.number(VaultCrypto.exact(input, 8))
            let limit: UInt64 =
                path == "config.json" ? 16_384 :
                path == "manifest.enc" ? 33_554_460 :
                path == libraryName ? UInt64(libraryLimit + 28) :
                path == organizationName ? UInt64(organizationLimit + 28) :
                11 * 1024 * 1024 * 1024

            let offset = try input.offset()
            guard offset <= archiveBytes, size <= archiveBytes - offset else {
                throw VaultCryptoError.invalid("Backup entry exceeds file size.")
            }
            guard size <= limit else {
                throw VaultCryptoError.invalid("Backup entry exceeds format limit.")
            }
            entries.append((path: path, offset: offset, size: size))
            map[path] = (offset: offset, size: size)
            try input.seek(toOffset: offset + size)
        }

        guard (try input.read(upToCount: 1) ?? Data()).isEmpty else {
            throw VaultCryptoError.invalid("Trailing data after backup entries.")
        }

        return IndexedArchive(
            formatMagic: magic,
            entryCount: count,
            entries: entries,
            map: map
        )
    }

    private static func readEntry(_ path: String, from input: FileHandle, index: IndexedArchive) throws -> Data {
        guard let loc = index.map[path] else {
            throw VaultCryptoError.invalid("Backup is missing required metadata: \(path)")
        }
        try input.seek(toOffset: loc.offset)
        var data = Data()
        data.reserveCapacity(Int(loc.size))
        var remaining = Int(loc.size)
        while remaining > 0 {
            let chunk = min(remaining, VaultCrypto.chunkSize)
            data.append(try VaultCrypto.exact(input, chunk))
            remaining -= chunk
        }
        return data
    }

    private static func decodeConfig(_ bytes: Data) throws -> VaultBackupConfiguration {
        let config = try JSONDecoder().decode(VaultBackupConfiguration.self, from: bytes)
        guard VaultFormat3.hasValidShape(version: config.version, suite: config.suite,
                                         kemPublicKey: config.kemPublicKey, binding: config.binding),
              UUID(uuidString: config.id) != nil,
              config.password.salt.count == 32,
              (VaultCrypto.minRounds...VaultCrypto.maxRounds).contains(config.password.rounds) else {
            throw VaultCryptoError.invalid("Unsupported or damaged vault configuration.")
        }
        return config
    }

    /// Inspects the unencrypted envelope and `config.json` without credentials.
    public static func inspect(backupURL: URL) throws -> VaultBackupInspection {
        let values = try backupURL.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
        guard values.isRegularFile == true, values.isSymbolicLink != true, let fileSize = values.fileSize else {
            throw VaultCryptoError.invalid("Select a regular SecureVault backup file.")
        }
        let input = try FileHandle(forReadingFrom: backupURL)
        defer { try? input.close() }
        let index = try parseIndex(handle: input, fileSize: UInt64(fileSize))
        let config = try decodeConfig(readEntry("config.json", from: input, index: index))
        return VaultBackupInspection(
            formatMagic: index.formatMagic,
            entryCount: index.entryCount,
            vaultID: config.id,
            configVersion: config.version,
            suite: config.suite,
            pbkdf2Rounds: config.password.rounds,
            saltHex: config.password.salt.map { String(format: "%02x", $0) }.joined(),
            records: index.entries.map { .init(path: $0.path, size: $0.size) }
        )
    }

    static let trashFolder = "_Trash"

    static func isSafeName(_ name: String) -> Bool {
        !name.isEmpty && name != "." && name != ".." && !name.contains("/") && !name.contains("\\")
            && name.utf8.count <= 255
            && !name.unicodeScalars.contains { $0.properties.generalCategory == .control }
    }

    /// macOS and Windows treat names that differ only in case or Unicode form as the same file.
    static func nameKey(_ name: String) -> [UInt32] {
        name.precomposedStringWithCanonicalMapping.lowercased().unicodeScalars.map(\.value)
    }

    static func numbered(_ name: String, _ number: Int) -> String {
        guard let dot = name.lastIndex(of: "."), dot != name.startIndex else { return "\(name) (\(number))" }
        return "\(name[..<dot]) (\(number))\(name[dot...])"
    }

    /// Gives every entry its own output path. An item goes under `_Trash` when it or any folder above it is
    /// in Trash. Within each output folder, names are unique (ignoring case and Unicode form): the oldest item
    /// keeps its name and later ones get " (2)", " (3)" and so on, so no file can overwrite another. A folder of
    /// your own named `_Trash` becomes "_Trash (2)" when the backup has Trash items.
    static func resolveRelativePaths(entries: [VaultBackupEntry]) throws -> [String: String] {
        var byID: [String: VaultBackupEntry] = [:]
        for entry in entries {
            guard byID.updateValue(entry, forKey: entry.id) == nil else {
                throw VaultCryptoError.invalid("Manifest contains duplicate item IDs.")
            }
        }
        var chains: [String: [VaultBackupEntry]] = [:]
        for entry in entries {
            var chain: [VaultBackupEntry] = []
            var visited = Set<String>()
            var cursor: VaultBackupEntry? = entry
            while let current = cursor {
                guard visited.insert(current.id).inserted else {
                    throw VaultCryptoError.invalid("Manifest contains a folder cycle.")
                }
                guard isSafeName(current.name) else {
                    throw VaultCryptoError.invalid("Manifest contains an unsafe entry name.")
                }
                chain.append(current)
                if let parentID = current.parent {
                    guard let parent = byID[parentID], parent.isDirectory else {
                        throw VaultCryptoError.invalid("Manifest contains an invalid parent reference.")
                    }
                    cursor = parent
                } else {
                    cursor = nil
                }
            }
            chains[entry.id] = chain.reversed()
        }

        // Output nodes are scope + id: a live folder can also appear under _Trash above a trashed item.
        func scope(_ chain: [VaultBackupEntry]) -> String { chain.contains { $0.trashedAt != nil } ? "T" : "L" }
        var children: [String: [String: VaultBackupEntry]] = [:]
        var parentOf: [String: String] = [:]
        for entry in entries {
            let chain = chains[entry.id] ?? []
            let s = scope(chain)
            var parentKey = s
            for item in chain {
                let key = "\(s):\(item.id)"
                children[parentKey, default: [:]][key] = item
                parentOf[key] = parentKey
                parentKey = key
            }
        }

        var names: [String: String] = [:]
        for (parentKey, group) in children {
            var used: Set<[UInt32]> = parentKey == "L" && children["T"] != nil ? [nameKey(trashFolder)] : []
            let order = group.sorted { a, b in
                let ka = nameKey(a.value.name), kb = nameKey(b.value.name)
                if ka != kb { return ka.lexicographicallyPrecedes(kb) }
                let ta = a.value.createdAt.timeIntervalSinceReferenceDate, tb = b.value.createdAt.timeIntervalSinceReferenceDate
                if ta != tb { return ta < tb }
                return Array(a.value.id.unicodeScalars.map(\.value)).lexicographicallyPrecedes(b.value.id.unicodeScalars.map(\.value))
            }
            for (key, item) in order {
                var name = item.name
                var number = 1
                while used.contains(nameKey(name)) {
                    number += 1
                    name = numbered(item.name, number)
                }
                used.insert(nameKey(name))
                names[key] = name
            }
        }

        var paths: [String: String] = ["L": "", "T": trashFolder]
        func path(_ start: String) -> String {
            var pending: [String] = []
            var key = start
            while paths[key] == nil, let parent = parentOf[key] {
                pending.append(key)
                key = parent
            }
            for item in pending.reversed() {
                let parent = paths[parentOf[item] ?? ""] ?? ""
                paths[item] = parent.isEmpty ? names[item] ?? item : "\(parent)/\(names[item] ?? item)"
            }
            return paths[start] ?? start
        }

        var resolved: [String: String] = [:]
        for entry in entries {
            resolved[entry.id] = path("\(scope(chains[entry.id] ?? [])):\(entry.id)")
        }
        return resolved
    }

    /// Authenticates the backup envelope, data key, manifest, optional sidecars, and every `SVFILE01` object.
    /// When `extractTo` is provided, also writes decrypted files into that new directory.
    public static func verify(
        backupURL: URL,
        credential: Credential,
        extractTo destinationDirectory: URL? = nil
    ) throws -> VaultBackupVerificationReport {
        let values = try backupURL.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
        guard values.isRegularFile == true, values.isSymbolicLink != true, let fileSize = values.fileSize else {
            throw VaultCryptoError.invalid("Select a regular SecureVault backup file.")
        }
        if let destinationDirectory {
            var isDirectory: ObjCBool = false
            if FileManager.default.fileExists(atPath: destinationDirectory.path, isDirectory: &isDirectory) {
                let contents = isDirectory.boolValue ? (try? FileManager.default.contentsOfDirectory(atPath: destinationDirectory.path)) : nil
                guard contents?.isEmpty == true else {
                    throw VaultCryptoError.invalid("Choose a new or empty folder for the recovered files.")
                }
            }
        }
        let input = try FileHandle(forReadingFrom: backupURL)
        defer { try? input.close() }
        let index = try parseIndex(handle: input, fileSize: UInt64(fileSize))
        let config = try decodeConfig(readEntry("config.json", from: input, index: index))

        var rawKey: Data
        switch credential {
        case .password(let password):
            let wrapping = try VaultCrypto.passwordKey(password, salt: config.password.salt, rounds: config.password.rounds)
            rawKey = try VaultCrypto.open(config.password.wrappedKey, key: wrapping, aad: VaultCrypto.aad(vaultID: config.id, purpose: "password"))
        case .recoveryKey(let hex):
            var recoveryBytes = try VaultCrypto.parseRecoveryKey(hex)
            defer { VaultCrypto.zeroize(&recoveryBytes) }
            rawKey = try VaultCrypto.open(config.recoveryWrappedKey, key: SymmetricKey(data: recoveryBytes), aad: VaultCrypto.aad(vaultID: config.id, purpose: "recovery"))
        }
        defer { VaultCrypto.zeroize(&rawKey) }
        guard rawKey.count == 32 else {
            throw VaultCryptoError.invalid("Invalid data key length.")
        }
        let dataKey = SymmetricKey(data: rawKey)
        try VaultFormat3.authenticate(version: config.version, suite: config.suite, kemPublicKey: config.kemPublicKey,
                                      binding: config.binding, dataKey: dataKey, vaultID: config.id)

        let manifestBytes = try readEntry("manifest.enc", from: input, index: index)
        let manifestPlain = try VaultCrypto.open(manifestBytes, key: dataKey, aad: VaultCrypto.aad(vaultID: config.id, purpose: "manifest"))
        let manifest = try JSONDecoder().decode(VaultBackupManifest.self, from: manifestPlain)

        let hasLibrary = index.map[libraryName] != nil
        let hasOrganization = index.map[organizationName] != nil
        var library = VaultBackupLibrary()
        if hasLibrary {
            let libBytes = try readEntry(libraryName, from: input, index: index)
            let libPlain = try VaultCrypto.open(
                libBytes,
                key: VaultCrypto.libraryKey(vaultKey: dataKey, vaultID: config.id),
                aad: Data("SecureVault.library.v1/\(config.id)".utf8)
            )
            library = try JSONDecoder().decode(VaultBackupLibrary.self, from: libPlain)
            guard library.version == 1 else {
                throw VaultCryptoError.invalid("Unsupported library version.")
            }
        }

        var organization = VaultBackupOrganization()
        if hasOrganization {
            let orgBytes = try readEntry(organizationName, from: input, index: index)
            let orgPlain = try VaultCrypto.open(
                orgBytes,
                key: VaultCrypto.organizationKey(vaultKey: dataKey, vaultID: config.id),
                aad: Data("SecureVault.organization.v1/\(config.id)".utf8)
            )
            organization = try JSONDecoder().decode(VaultBackupOrganization.self, from: orgPlain)
            guard organization.version == 1 else {
                throw VaultCryptoError.invalid("Unsupported organization version.")
            }
        }

        let fileEntries = manifest.entries.filter { !$0.isDirectory }
        let folderEntries = manifest.entries.filter { $0.isDirectory }
        var expectedPaths = Set(["config.json", "manifest.enc"])
        if hasLibrary { expectedPaths.insert(libraryName) }
        if hasOrganization { expectedPaths.insert(organizationName) }
        for item in fileEntries {
            expectedPaths.insert("objects/\(item.id)")
        }
        guard expectedPaths == Set(index.map.keys) else {
            throw VaultCryptoError.invalid("Backup inventory does not match manifest.")
        }

        let relativePaths = try resolveRelativePaths(entries: manifest.entries)
        var totalBytes: UInt64 = 0
        var verifiedFiles: [VaultBackupFileVerification] = []

        if let destinationDirectory {
            let fm = FileManager.default
            try fm.createDirectory(at: destinationDirectory, withIntermediateDirectories: true)
            for folder in folderEntries {
                if let rel = relativePaths[folder.id] {
                    try fm.createDirectory(at: destinationDirectory.appendingPathComponent(rel), withIntermediateDirectories: true)
                }
            }
        }

        for item in fileEntries.sorted(by: { (relativePaths[$0.id] ?? $0.id) < (relativePaths[$1.id] ?? $1.id) }) {
            guard item.size >= 0 else {
                throw VaultCryptoError.invalid("Negative file size in manifest.")
            }
            let expectedSize = UInt64(item.size)
            let (sum, overflow) = totalBytes.addingReportingOverflow(expectedSize)
            guard !overflow else { throw VaultCryptoError.invalid("Total backup size overflow.") }
            totalBytes = sum

            guard let loc = index.map["objects/\(item.id)"] else {
                throw VaultCryptoError.invalid("Missing encrypted object for \(item.id).")
            }
            let digest = try VaultCrypto.verify(
                handle: input,
                startOffset: loc.offset,
                length: loc.size,
                id: item.id,
                vaultID: config.id,
                key: dataKey,
                expectedSize: expectedSize
            )
            let relPath = relativePaths[item.id] ?? item.id
            verifiedFiles.append(VaultBackupFileVerification(
                id: item.id,
                relativePath: relPath,
                size: expectedSize,
                isTrashed: item.trashedAt != nil,
                sha256Hex: digest.map { String(format: "%02x", $0) }.joined()
            ))

            if let destinationDirectory {
                let fm = FileManager.default
                let tempEncrypted = fm.temporaryDirectory.appendingPathComponent("svback-obj-\(UUID().uuidString)")
                defer { try? fm.removeItem(at: tempEncrypted) }
                try input.seek(toOffset: loc.offset)
                guard fm.createFile(atPath: tempEncrypted.path, contents: nil) else {
                    throw VaultCryptoError.invalid("Cannot stage object for extraction.")
                }
                let stageHandle = try FileHandle(forWritingTo: tempEncrypted)
                defer { try? stageHandle.close() }
                var remaining = loc.size
                while remaining > 0 {
                    let part = try VaultCrypto.exact(input, Int(min(remaining, UInt64(VaultCrypto.chunkSize))))
                    try stageHandle.write(contentsOf: part)
                    remaining -= UInt64(part.count)
                }
                try stageHandle.close()

                let outURL = destinationDirectory.appendingPathComponent(relPath)
                try fm.createDirectory(at: outURL.deletingLastPathComponent(), withIntermediateDirectories: true)
                try VaultCrypto.transform(
                    source: tempEncrypted,
                    destination: outURL,
                    id: item.id,
                    vaultID: config.id,
                    key: dataKey,
                    encrypt: false
                )
            }
        }

        return VaultBackupVerificationReport(
            formatMagic: index.formatMagic,
            vaultID: config.id,
            vaultName: manifest.name,
            fileCount: fileEntries.count,
            folderCount: folderEntries.count,
            trashedCount: manifest.entries.filter { $0.trashedAt != nil }.count,
            totalPlaintextBytes: totalBytes,
            favoritesCount: library.favorites.count,
            recentsCount: library.recents.count,
            tagsCount: organization.groups.filter { $0.kind == .tag }.count,
            collectionsCount: organization.groups.filter { $0.kind == .collection }.count,
            files: verifiedFiles
        )
    }

    /// Creates an `SVBACK04` archive from components.
    /// Useful for generating test vectors and cross-implementation verification fixtures.
    public static func writeBackup(
        to destination: URL,
        config: VaultBackupConfiguration,
        manifest: VaultBackupManifest,
        dataKey: SymmetricKey,
        objects: [String: URL],
        library: VaultBackupLibrary? = nil,
        organization: VaultBackupOrganization? = nil
    ) throws {
        try VaultFormat3.authenticate(version: config.version, suite: config.suite, kemPublicKey: config.kemPublicKey,
                                      binding: config.binding, dataKey: dataKey, vaultID: config.id)
        guard !FileManager.default.fileExists(atPath: destination.path),
              FileManager.default.createFile(atPath: destination.path, contents: nil) else {
            throw VaultCryptoError.invalid("Backup destination exists or cannot be created.")
        }
        var success = false
        defer { if !success { try? FileManager.default.removeItem(at: destination) } }

        let libraryBytes: Data? = try library.map {
            try VaultCrypto.seal(
                JSONEncoder().encode($0),
                key: VaultCrypto.libraryKey(vaultKey: dataKey, vaultID: config.id),
                aad: Data("SecureVault.library.v1/\(config.id)".utf8)
            )
        }
        let organizationBytes: Data? = try organization.map {
            try VaultCrypto.seal(
                JSONEncoder().encode($0),
                key: VaultCrypto.organizationKey(vaultKey: dataKey, vaultID: config.id),
                aad: Data("SecureVault.organization.v1/\(config.id)".utf8)
            )
        }

        let fileIDs = manifest.entries.filter { !$0.isDirectory }.map(\.id)
        var paths = ["config.json", "manifest.enc"]
        if libraryBytes != nil { paths.append(libraryName) }
        if organizationBytes != nil { paths.append(organizationName) }
        paths.append(contentsOf: fileIDs.map { "objects/\($0)" })

        let output = try FileHandle(forWritingTo: destination)
        defer { try? output.close() }

        try output.write(contentsOf: Data(magic.utf8) + VaultCrypto.integer(UInt64(paths.count)))

        func writeRecord(_ path: String, data: Data) throws {
            let name = Data(path.utf8)
            try output.write(contentsOf: VaultCrypto.integer(UInt64(name.count)) + name + VaultCrypto.integer(UInt64(data.count)) + data)
        }

        for path in paths {
            if path == "config.json" {
                try writeRecord(path, data: try JSONEncoder().encode(config))
            } else if path == "manifest.enc" {
                var portable = manifest
                portable.pendingObjectDeletion = nil
                let sealed = try VaultCrypto.seal(
                    JSONEncoder().encode(portable),
                    key: dataKey,
                    aad: VaultCrypto.aad(vaultID: config.id, purpose: "manifest")
                )
                try writeRecord(path, data: sealed)
            } else if path == libraryName, let libraryBytes {
                try writeRecord(path, data: libraryBytes)
            } else if path == organizationName, let organizationBytes {
                try writeRecord(path, data: organizationBytes)
            } else if path.hasPrefix("objects/") {
                let id = String(path.dropFirst(8))
                guard let url = objects[id] else {
                    throw VaultCryptoError.invalid("Missing object URL for \(id).")
                }
                let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
                let name = Data(path.utf8)
                try output.write(contentsOf: VaultCrypto.integer(UInt64(name.count)) + name + VaultCrypto.integer(UInt64(size)))
                let input = try FileHandle(forReadingFrom: url)
                defer { try? input.close() }
                var remaining = UInt64(size)
                while remaining > 0 {
                    let part = try VaultCrypto.exact(input, Int(min(remaining, UInt64(VaultCrypto.chunkSize))))
                    try output.write(contentsOf: part)
                    remaining -= UInt64(part.count)
                }
            }
        }
        try output.synchronize()
        success = true
    }
}
