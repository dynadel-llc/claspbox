# Claspbox vault format 3 and SVBACK04 specification

See the [file map and annotated sample](FILE_FORMATS.md) for individual records, validation limits, the registry, sync, Share Sheet and caches.

This document specifies the on-disk and portable backup cryptographic formats implemented by `SecureVaultCrypto` and verified by `verifier/svback_verify.py`.

All multi-byte integers in binary formats are **unsigned 64-bit big-endian** (`uint64_be`). All strings are UTF-8 without null terminators. All AES-GCM sealed boxes use **256-bit keys**, **12-byte random nonces**, and **16-byte authentication tags** serialized in CryptoKit combined layout:

```text
combined_box = nonce (12 bytes) || ciphertext (N bytes) || gcm_tag (16 bytes)
```

Total sealed box length is always `N + 28` bytes.

---

## 1. Key Hierarchy

Each vault has a random 256-bit **vault data key** (`K_vault`), generated with `SecRandomCopyBytes`.

### 1.1 Password Wrapping (`config.json`)
- **KDF:** `PBKDF2-HMAC-SHA256`
  - Salt: 32 random bytes
  - Default iterations: `600,000`. The sample uses `100,000`. Readers accept `100,000 ... 2,000,000`.
  - Output: 32 bytes (`K_pw`)
- **Key Wrap:** `AES-256-GCM`
  - Key: `K_pw`
  - Plaintext: `K_vault` (32 bytes)
  - AAD: `SecureVault.v1/<vault UUID>/password`

### 1.2 Recovery Key Wrapping (`config.json`)
- **Recovery Secret:** 32 random bytes (`K_rec`), displayed to the user as 64 hexadecimal characters (readers strip whitespace and `-`).
- **Key Wrap:** `AES-256-GCM`
  - Key: `K_rec`
  - Plaintext: `K_vault` (32 bytes)
  - AAD: `SecureVault.v1/<vault UUID>/recovery`

Changing a vault password generates a fresh 32-byte salt and rewraps `K_vault`; existing encrypted documents do not need to be re-encrypted.

### 1.3 Derived Subkeys (`HKDF-SHA256`, RFC 5869)

All subkeys are 32 bytes derived from `IKM = K_vault`:

| Purpose | Salt (UTF-8) | Info (UTF-8) |
| --- | --- | --- |
| Per-file object (`SVFILE01`) | `<item UUID>` | `SecureVault.file.v1` |
| Favorites & Recents (`library.v1.enc`) | `<vault UUID>` | `SecureVault.library.v1` |
| Tags & Collections (`organization.v1.enc`) | `<vault UUID>` | `SecureVault.organization.v1` |
| Regenerable thumbnails (`thumbnails-v1/`) | `<item UUID>` | `SecureVault.thumbnail.v1` |

---

## 2. Vault Configuration (`config.json`)

Unencrypted JSON includes the vault identifier, creation time, password derivation parameters, wrapped keys, suite, public key and binding. No plaintext password, recovery secret, vault name, or document metadata is stored here.

```json
{
  "version": 3,
  "id": "<UUID>",
  "createdAt": 817084800,
  "password": {
    "salt": "<base64 32 bytes>",
    "rounds": 600000,
    "wrappedKey": "<base64 AES-GCM combined box>"
  },
  "recoveryWrappedKey": "<base64 AES-GCM combined box>",
  "suite": "SV3-MLDSA87+ED25519/XWING768",
  "kemPublicKey": "<base64 1,216 bytes>",
  "binding": "<base64 32 bytes>"
}
```

Format 3 is the only supported version. Version 1 and the reserved version 2 MUST be rejected, as must a configuration whose `suite` differs or whose field sizes are wrong.

### 2.1 Format 3 Fields

The suite identifier is fixed. The two values below are deterministic for a given vault ID and data key. With `HKDF3(label) = HKDF-SHA256(IKM = K_vault, salt = <vault UUID>, info = "SecureVault.v3." || label, L = 32)`:

- **`kemPublicKey`:** the X-Wing (ML-KEM-768 + X25519, `XWingMLKEM768X25519`) public key for the seed `HKDF3("kem-seed")`. The seed is never stored. It lets a writer seal data to the vault with HPKE `XWingMLKEM768X25519_SHA256_AES_GCM_256` without unlocking it.
- **`binding`:** `HMAC-SHA256(key = HKDF3("config-binding"), message)`, where `message` is the concatenation of `uint64_be(len(field)) || field` for each field in order: `"SecureVault.v3/config"`, `<vault UUID>`, `uint64_be(version)`, `suite`, the raw `kemPublicKey` bytes.

After unwrapping `K_vault`, readers MUST verify `binding` before trusting the manifest. The Swift implementation also re-derives `kemPublicKey` and requires an exact match; `verifier/svback_verify.py` checks the binding only, because it carries no ML-KEM implementation.

*Note:* JSON dates follow Swift `JSONEncoder`'s default encoding (seconds since Apple's reference date `2001-01-01T00:00:00Z`).

---

## 3. Encrypted Manifest & Sidecars

### 3.1 `manifest.enc`
- Single AES-256-GCM combined box.
- Key: `K_vault`
- AAD: `SecureVault.v1/<vault UUID>/manifest`
- Plaintext: UTF-8 JSON containing `name` (friendly vault name), `entries` (array of files and folders with `id`, `name`, `parent`, `isDirectory`, `size`, `createdAt`, optional `trashedAt`, optional `rotationQuarterTurns`), and an optional internal field (`pendingObjectDeletion`, always omitted in portable backups).
- Maximum ciphertext size: `33,554,460` bytes (`32 MiB + 28`).

### 3.2 `library.v1.enc` (Optional)
- Single AES-256-GCM combined box.
- Key: `HKDF-SHA256(K_vault, salt=<vault UUID>, info="SecureVault.library.v1")`
- AAD: `SecureVault.library.v1/<vault UUID>`
- Plaintext: UTF-8 JSON (`version: 1`, `favorites: [UUID]`, `recents: [{id, openedAt}]`, `remembersRecents: Bool`).
- Maximum plaintext size: `1 MiB` (`1,048,576` bytes); ciphertext limit `1 MiB + 28`.

### 3.3 `organization.v1.enc` (Optional)
- Single AES-256-GCM combined box.
- Key: `HKDF-SHA256(K_vault, salt=<vault UUID>, info="SecureVault.organization.v1")`
- AAD: `SecureVault.organization.v1/<vault UUID>`
- Plaintext: UTF-8 JSON (`version: 1`, `groups: [{id, name, kind: "tag"|"collection", itemIDs: [UUID]}]`).
- Maximum plaintext size: `4 MiB` (`4,194,304` bytes); ciphertext limit `4 MiB + 28`.

---

## 4. Encrypted File Object Framing (`SVFILE01`)

Each file stored at `objects/<item UUID>` uses chunked authenticated framing:

1. **Header (16 bytes):**
   - Bytes `0..7`: ASCII magic `SVFILE01`
   - Bytes `8..15`: `plaintext_size` (`uint64_be`, bounded to `<= 10 GiB`)
2. **Per-File Key:**
   - `K_file = HKDF-SHA256(K_vault, salt=<item UUID>, info="SecureVault.file.v1", L=32)`
3. **Chunking:**
   - `chunk_size = 65,536` bytes (`64 KiB`)
   - `chunk_count = ceil(plaintext_size / 65,536)` (so `0` for an empty file)
   - For `index` in `0 ... chunk_count` (inclusive):
     - Plaintext length `count`:
       - If `index < chunk_count`: `min(65,536, plaintext_size - index * 65,536)`
       - If `index == chunk_count`: `0` (independently authenticated empty EOF record)
     - AAD: `UTF8("<vault UUID>/<item UUID>") || header (16 bytes) || uint64_be(index)`
     - Sealed record: `AES-256-GCM(key=K_file, plaintext, aad)` (`count + 28` bytes)
4. **Strict EOF:**
   - Readers must reject any trailing bytes after the final empty EOF record (`index == chunk_count`).
   - Empty files (`plaintext_size == 0`) consist of the 16-byte header followed by one 28-byte authenticated empty record (`index = 0`), totaling 44 bytes.

---

## 5. Portable Encrypted Backup Envelope (`SVBACK04`)

Portable backups wrap the encrypted vault records in a simple, unencrypted container:

```text
magic       (8 bytes ASCII: "SVBACK04")
entry_count (uint64_be)
entries     (entry_count records):
  path_len  (uint64_be, 1 <= path_len < 100)
  path      (UTF-8 bytes)
  data_len  (uint64_be)
  data      (data_len bytes)
```

### Allowed Paths & Version Rules
- `config.json` (required, format 3), `manifest.enc` (required), `objects/<UUID>` (one per file entry in `manifest.enc`), and optionally one each of `library.v1.enc` and `organization.v1.enc`. Entry count `2 ... 100,004`.
- `SVBACK01`, `SVBACK02` and `SVBACK03` held pre-release format 1 vaults and MUST be rejected.
- Duplicate paths, unknown paths, path traversal, size-limit violations, mismatched manifest inventory, and trailing bytes after the last entry MUST be rejected.

### Recovered file paths

A reader that writes files out MUST give every manifest entry its own path, so that no recovered file replaces another or anything already in the destination.

- Item IDs MUST be unique. Every name MUST be 1 to 255 UTF-8 bytes, other than `.` and `..`, without `/`, `\` or control characters (Unicode category Cc). Parents MUST be folders and MUST NOT form a cycle.
- An entry goes under `_Trash/` when it or any folder above it has `trashedAt`, keeping its folder path. A live folder above a trashed item therefore appears both in place and under `_Trash/`.
- Within each output folder, names are compared after Unicode NFC normalization and lowercasing, because macOS and Windows treat such names as the same file. Entries are taken in order of that comparison key, then `createdAt`, then item ID. The first keeps its name. Each later one gets ` (2)`, ` (3)` and so on, the lowest number not in use, inserted before the last `.` unless that `.` begins the name. At the top level `_Trash` is reserved when any entry is in Trash, so a folder of your own with that name becomes `_Trash (2)`.
- The destination MUST be new or empty, and each file MUST be created rather than overwritten.

[`vectors/output_paths.json`](vectors/output_paths.json) lists entries with the exact paths both verifiers produce, and manifests they must reject.

---

## 6. Relationship to the app’s post-quantum protections

The suite identifies the algorithms used across Claspbox. A portable backup authenticates its records individually. It has no archive-wide signature, library signing identity, master catalog or Share Sheet inbox.

| Scope | Key and operation | How to validate |
| --- | --- | --- |
| Vault | The public key in §2.1 belongs to this vault. A password change leaves the data key and binding intact. Restoring a separate copy creates a new UUID and data key, derives new fields and re-encrypts the records. | Both verifiers authenticate the binding. Swift also derives and compares the X-Wing key. |
| Incoming Share Sheet batch | The extension seals a random batch key to a separate installation recipient using HPKE X-Wing (ML-KEM-768 + X25519), SHA-256 and AES-256-GCM. The app alone holds the recipient seed. The destination vault is selected later. | The Swift tests cover the primitive. The extension handoff and Keychain isolation require app tests. |
| Synchronized library | Each vault and registry unit requires Ed25519 and ML-DSA-87 signatures. A merge can reuse signed units from verified parents without a new whole-snapshot signature. | The Swift tests cover the signing primitives. Checkpoint history, merge rules and identity continuity require app tests. |

## 7. Test vectors

Reference vectors and a sample archive generated by `SecureVaultCrypto` are located in `vectors/golden_vectors.json` and `vectors/sample.svback`. `vectors/output_paths.json` specifies the paths for recovered files. `backup_fixture` records the sample's `config_version`, `suite`, `kem_public_key_sha256` and `binding_hex`. Any compliant implementation must reproduce the exact PBKDF2/HKDF keys and format 3 binding, authenticate and decrypt every sample, and reject tampered, truncated, reordered, or wrong-AAD inputs.
