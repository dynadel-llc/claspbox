import Foundation
import CryptoKit
import CommonCrypto
import Security

/// Errors thrown by `VaultCrypto` and `VaultBackupVerifier`.
public enum VaultCryptoError: LocalizedError, Equatable, Sendable {
    case invalid(String)

    public var errorDescription: String? {
        switch self {
        case .invalid(let message):
            return message
        }
    }
}

/// Version 1 cryptographic primitives for SecureVault.
///
/// Implements PBKDF2-HMAC-SHA256 password wrapping, HKDF-SHA256 subkey derivation,
/// AES-256-GCM authenticated encryption, and `SVFILE01` chunked file framing with
/// an independently authenticated EOF record.
public enum VaultCrypto {
    public static let rounds = 600_000
    public static let minRounds = 100_000
    public static let maxRounds = 2_000_000
    public static let chunkSize = 64 * 1024
    public static let maxFileSize: UInt64 = 10 * 1024 * 1024 * 1024
    public static let magic = Data("SVFILE01".utf8)

    public static func random(_ count: Int) throws -> Data {
        guard count > 0 else { return Data() }
        var data = Data(count: count)
        let status = data.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, count, $0.baseAddress!) }
        guard status == errSecSuccess else { throw VaultCryptoError.invalid("Secure random generation failed.") }
        return data
    }

    public static func zeroize(_ data: inout Data) {
        guard !data.isEmpty else { return }
        _ = data.withUnsafeMutableBytes { buf in
            memset_s(buf.baseAddress, buf.count, 0, buf.count)
        }
    }

    public static func passwordKey(_ password: String, salt: Data, rounds: Int) throws -> SymmetricKey {
        guard salt.count == 32, (minRounds...maxRounds).contains(rounds), !password.isEmpty else {
            throw VaultCryptoError.invalid("Invalid password parameters.")
        }
        var bytes = Array(password.utf8)
        defer {
            _ = bytes.withUnsafeMutableBufferPointer { buf in
                memset_s(buf.baseAddress, buf.count, 0, buf.count)
            }
        }
        var output = Data(count: 32)
        defer { zeroize(&output) }
        let status = output.withUnsafeMutableBytes { out in
            salt.withUnsafeBytes { saltBytes in
                bytes.withUnsafeBytes { passwordBytes in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passwordBytes.baseAddress!.assumingMemoryBound(to: Int8.self), bytes.count,
                        saltBytes.baseAddress!.assumingMemoryBound(to: UInt8.self), salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), UInt32(rounds),
                        out.baseAddress!.assumingMemoryBound(to: UInt8.self), 32
                    )
                }
            }
        }
        guard status == kCCSuccess else { throw VaultCryptoError.invalid("Password derivation failed.") }
        return SymmetricKey(data: output)
    }

    public static func parseRecoveryKey(_ text: String) throws -> Data {
        let hex = text.filter { !$0.isWhitespace && $0 != "-" }
        guard hex.count == 64 else {
            throw VaultCryptoError.invalid("Recovery key must contain 64 hexadecimal characters.")
        }
        var bytes = Data()
        bytes.reserveCapacity(32)
        var index = hex.startIndex
        while index < hex.endIndex {
            let end = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<end], radix: 16) else {
                throw VaultCryptoError.invalid("Invalid recovery key.")
            }
            bytes.append(byte)
            index = end
        }
        return bytes
    }

    public static func aad(vaultID: String, purpose: String) -> Data {
        Data("SecureVault.v1/\(vaultID)/\(purpose)".utf8)
    }

    public static func fileKey(vaultKey: SymmetricKey, itemID: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: vaultKey,
            salt: Data(itemID.utf8),
            info: Data("SecureVault.file.v1".utf8),
            outputByteCount: 32
        )
    }

    public static func libraryKey(vaultKey: SymmetricKey, vaultID: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: vaultKey,
            salt: Data(vaultID.utf8),
            info: Data("SecureVault.library.v1".utf8),
            outputByteCount: 32
        )
    }

    public static func organizationKey(vaultKey: SymmetricKey, vaultID: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: vaultKey,
            salt: Data(vaultID.utf8),
            info: Data("SecureVault.organization.v1".utf8),
            outputByteCount: 32
        )
    }

    public static func thumbnailKey(vaultKey: SymmetricKey, itemID: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: vaultKey,
            salt: Data(itemID.utf8),
            info: Data("SecureVault.thumbnail.v1".utf8),
            outputByteCount: 32
        )
    }

    public static func seal(_ data: Data, key: SymmetricKey, aad: Data) throws -> Data {
        guard let combined = try AES.GCM.seal(data, using: key, authenticating: aad).combined else {
            throw VaultCryptoError.invalid("Encryption failed.")
        }
        return combined
    }

    public static func open(_ data: Data, key: SymmetricKey, aad: Data) throws -> Data {
        try AES.GCM.open(AES.GCM.SealedBox(combined: data), using: key, authenticating: aad)
    }

    public static func integer(_ value: UInt64) -> Data {
        var big = value.bigEndian
        return withUnsafeBytes(of: &big) { Data($0) }
    }

    public static func number(_ data: Data) throws -> UInt64 {
        guard data.count == 8 else { throw VaultCryptoError.invalid("Truncated integer.") }
        return data.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
    }

    public static func exact(_ handle: FileHandle, _ count: Int) throws -> Data {
        guard count >= 0, count <= chunkSize + 4096 else { throw VaultCryptoError.invalid("Invalid read length.") }
        var data = Data()
        while data.count < count {
            guard let part = try handle.read(upToCount: count - data.count), !part.isEmpty else {
                throw VaultCryptoError.invalid("File is incomplete. No partial export was saved.")
            }
            data.append(part)
        }
        return data
    }

    /// A distinct per-file key, authenticated header, indexed chunks, and an authenticated
    /// zero-length final record bind every byte and EOF, including empty files.
    public static func transform(
        source: URL,
        destination: URL,
        id: String,
        vaultID: String,
        key: SymmetricKey,
        encrypt: Bool,
        check: () throws -> Void = {},
        progress: (@Sendable (Double) -> Void)? = nil
    ) throws {
        guard !FileManager.default.fileExists(atPath: destination.path) else {
            throw VaultCryptoError.invalid("Destination exists.")
        }
        #if os(iOS)
        let attributes: [FileAttributeKey: Any]? = [.protectionKey: FileProtectionType.complete]
        #else
        let attributes: [FileAttributeKey: Any]? = nil
        #endif
        guard FileManager.default.createFile(atPath: destination.path, contents: nil, attributes: attributes) else {
            throw VaultCryptoError.invalid("Cannot create output.")
        }
        var success = false
        defer { if !success { try? FileManager.default.removeItem(at: destination) } }
        let input = try FileHandle(forReadingFrom: source)
        defer { try? input.close() }
        let output = try FileHandle(forWritingTo: destination)
        defer { try? output.close() }
        let header: Data
        let size: UInt64
        if encrypt {
            size = try source.resourceValues(forKeys: [.fileSizeKey]).fileSize.map(UInt64.init) ?? 0
            header = magic + integer(size)
            try output.write(contentsOf: header)
        } else {
            header = try exact(input, 16)
            guard header.prefix(8) == magic else { throw VaultCryptoError.invalid("Unknown file format.") }
            size = try number(Data(header.suffix(8)))
        }
        guard size <= maxFileSize else { throw VaultCryptoError.invalid("File exceeds the 10 GB format limit.") }
        let aad = Data((vaultID + "/" + id).utf8) + header
        let perFileKey = fileKey(vaultKey: key, itemID: id)
        let chunks = (size + UInt64(chunkSize) - 1) / UInt64(chunkSize)
        var processed: UInt64 = 0
        for index in 0...chunks {
            let count = index == chunks ? 0 : Int(min(UInt64(chunkSize), size - processed))
            // Release Foundation/crypto temporaries per chunk rather than retaining
            // autoreleased objects until a multi-gigabyte actor operation returns.
            try autoreleasepool {
                try check()
                let associated = aad + integer(index)
                if encrypt {
                    let plain = try exact(input, count)
                    let sealed = try seal(plain, key: perFileKey, aad: associated)
                    try output.write(contentsOf: sealed)
                } else {
                    let sealed = try exact(input, count + 28)
                    let plain = try open(sealed, key: perFileKey, aad: associated)
                    guard plain.count == count else { throw VaultCryptoError.invalid("Invalid chunk length.") }
                    try output.write(contentsOf: plain)
                }
            }
            processed += UInt64(count)
            progress?(size == 0 ? 1 : Double(processed) / Double(size))
        }
        guard (try input.read(upToCount: 1) ?? Data()).isEmpty else {
            throw VaultCryptoError.invalid("Unexpected trailing data or source changed during import.")
        }
        try check()
        try output.synchronize()
        success = true
    }

    /// Authenticates every chunk and the final EOF record in memory without writing temporary plaintext to disk.
    @discardableResult
    public static func verify(
        source: URL,
        id: String,
        vaultID: String,
        key: SymmetricKey,
        expectedSize: UInt64? = nil,
        check: () throws -> Void = {},
        progress: (@Sendable (Double) -> Void)? = nil
    ) throws -> Data {
        let input = try FileHandle(forReadingFrom: source)
        defer { try? input.close() }
        return try verify(
            handle: input,
            startOffset: 0,
            length: nil,
            id: id,
            vaultID: vaultID,
            key: key,
            expectedSize: expectedSize,
            check: check,
            progress: progress
        )
    }

    /// Authenticates an `SVFILE01` stream located at a byte range within an open file handle.
    @discardableResult
    public static func verify(
        handle input: FileHandle,
        startOffset: UInt64,
        length: UInt64?,
        id: String,
        vaultID: String,
        key: SymmetricKey,
        expectedSize: UInt64? = nil,
        check: () throws -> Void = {},
        progress: (@Sendable (Double) -> Void)? = nil
    ) throws -> Data {
        var hash = SHA256()
        try readAuthenticatedFile(handle: input, startOffset: startOffset, length: length, id: id, vaultID: vaultID,
                                  key: key, expectedSize: expectedSize, check: check, progress: progress,
                                  header: { _ in }, chunk: { plain, _ in hash.update(data: plain) })
        return Data(hash.finalize())
    }

    /// Copies an authenticated object from an archive into a different vault's encryption domain.
    public static func reencrypt(
        handle input: FileHandle, startOffset: UInt64, length: UInt64, destination: URL,
        id: String, sourceVaultID: String, sourceKey: SymmetricKey, targetVaultID: String,
        targetKey: SymmetricKey, expectedSize: UInt64, check: () throws -> Void
    ) throws {
        guard !FileManager.default.fileExists(atPath: destination.path) else {
            throw VaultCryptoError.invalid("Destination exists.")
        }
        #if os(iOS)
        let attributes: [FileAttributeKey: Any]? = [.protectionKey: FileProtectionType.complete]
        #else
        let attributes: [FileAttributeKey: Any]? = nil
        #endif
        guard FileManager.default.createFile(atPath: destination.path, contents: nil, attributes: attributes) else {
            throw VaultCryptoError.invalid("Cannot create output.")
        }
        var success = false
        defer { if !success { try? FileManager.default.removeItem(at: destination) } }
        let output = try FileHandle(forWritingTo: destination)
        defer { try? output.close() }
        let targetFileKey = fileKey(vaultKey: targetKey, itemID: id)
        var targetAAD = Data((targetVaultID + "/" + id).utf8)
        try readAuthenticatedFile(handle: input, startOffset: startOffset, length: length, id: id, vaultID: sourceVaultID,
                                  key: sourceKey, expectedSize: expectedSize, check: check, progress: nil) { header in
            targetAAD.append(header)
            try output.write(contentsOf: header)
        } chunk: { plain, index in
            try output.write(contentsOf: seal(plain, key: targetFileKey, aad: targetAAD + integer(index)))
        }
        try output.synchronize()
        success = true
    }

    private static func readAuthenticatedFile(
        handle input: FileHandle, startOffset: UInt64, length: UInt64?, id: String, vaultID: String,
        key: SymmetricKey, expectedSize: UInt64?, check: () throws -> Void,
        progress: (@Sendable (Double) -> Void)?, header writeHeader: (Data) throws -> Void,
        chunk consume: (Data, UInt64) throws -> Void
    ) throws {
        try input.seek(toOffset: startOffset)
        let header = try exact(input, 16)
        guard header.prefix(8) == magic else { throw VaultCryptoError.invalid("Unknown file format.") }
        let size = try number(Data(header.suffix(8)))
        if let expectedSize, size != expectedSize {
            throw VaultCryptoError.invalid("Backup document size does not match its manifest.")
        }
        guard size <= maxFileSize else { throw VaultCryptoError.invalid("File exceeds the 10 GB format limit.") }
        try writeHeader(header)
        let aad = Data((vaultID + "/" + id).utf8) + header
        let perFileKey = fileKey(vaultKey: key, itemID: id)
        let chunks = (size + UInt64(chunkSize) - 1) / UInt64(chunkSize)
        var processed: UInt64 = 0
        for index in 0...chunks {
            let count = index == chunks ? 0 : Int(min(UInt64(chunkSize), size - processed))
            try autoreleasepool {
                try check()
                let associated = aad + integer(index)
                let sealed = try exact(input, count + 28)
                let plain = try open(sealed, key: perFileKey, aad: associated)
                guard plain.count == count else { throw VaultCryptoError.invalid("Invalid chunk length.") }
                try consume(plain, index)
            }
            processed += UInt64(count)
            progress?(size == 0 ? 1 : Double(processed) / Double(size))
        }
        if let length {
            let endOffset = try input.offset()
            guard endOffset == startOffset + length else {
                throw VaultCryptoError.invalid("Unexpected trailing data or length mismatch in encrypted object.")
            }
        } else {
            guard (try input.read(upToCount: 1) ?? Data()).isEmpty else {
                throw VaultCryptoError.invalid("Unexpected trailing data or source changed during import.")
            }
        }
        try check()
    }
}
