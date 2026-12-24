# Claspbox file map

**Recovering a backup?** Start with [the offline verifier](README.md#check-your-own-backup). You need the vault password or vault recovery key valid at export. Keep the original intact. A master password opens the live catalog and cannot unlock a standalone backup.

The [portable specification](SPECIFICATION.md) defines the reader contract. This guide maps it to real sample records and describes current app storage for transparency. The registry, sync package, inbox and caches are implementation details. They are excluded from portable backups. Do not edit these on a live device or build a restore by copying individual records.

## Which files travel together?

| Path | What it represents | Portable backup |
| --- | --- | --- |
| [config.json](#vault-configuration) | One vault’s keys in protected form | Required |
| [manifest.enc](#directory-and-objects) | Vault name and directory tree | Required |
| [objects/&lt;UUID&gt;](#directory-and-objects) | One encrypted file | Required for each file, including Trash |
| [library.v1.enc](#organization-and-history) | Favorites, recent files and history preference | Optional |
| [organization.v1.enc](#organization-and-history) | Tags, collections and memberships | Optional |
| [.private-access-v1.json](#access-registry) | Catalog access and library signing identity | Excluded |
| [Current.json, Commits and Objects](#icloud-library) | Encrypted library sync | Excluded |
| [ShareInbox-v2](#incoming-share-sheet-files) | Temporary handoff into Claspbox | Excluded |
| [thumbnails-v1 and previews](#thumbnails-and-previews) | Rebuildable display data | Excluded |

The numbers have different scopes. Vault and registry version 3, backup envelope 4, object framing 1 and sidecar schema 1 coexist. Earlier experimental vaults and SVBACK01–03 archives are unsupported. Preserve filenames and UUID spelling. Authenticated data uses exact UTF-8 bytes.

## Walk through the sample

Run from the repository root. The [sample](vectors/sample.svback) contains fictional data. All credentials in [golden_vectors.json](vectors/golden_vectors.json) are public.

```sh
python3 verifier/svback_verify.py inspect vectors/sample.svback
python3 verifier/svback_verify.py self-test
swift test
```

The first command reports public metadata without authenticating it. The Python self-test checks the known results independently. The Swift tests also derive the X-Wing key and exercise the [storage examples](Tests/SecureVaultCryptoTests/StorageExamplesTests.swift) with disposable keys. Those examples test individual records, not a complete restore, a production Keychain or live sync.

The first 16 bytes are ASCII `SVBACK04` followed by the big-endian 64-bit entry count, eight. Each record has a length-prefixed path and length-prefixed bytes. The table pairs the visible paths with the meaning recovered **after** verification. UUIDs below are abbreviated only for readability.

| Sample path | Bytes in payload | Meaning after unlock |
| --- | ---: | --- |
| config.json | 2,118 | Vault ID ending 5555 and two ways to unlock its key |
| manifest.enc | 788 | Verification Sample Vault, one folder and four files |
| library.v1.enc | 197 | hello.txt is a favorite and a recent file |
| organization.v1.enc | 397 | Verified tag and Test Vectors collection |
| objects/…0002 | 44 | Documents/empty.txt, authenticated empty file |
| objects/…0003 | 138 | Documents/hello.txt, 66 bytes |
| objects/…0004 | 140,128 | multichunk.bin, 140,000 bytes |
| objects/…0005 | 130 | old-note.txt in Trash, 58 bytes |

These lengths identify this fixture only. Fresh exports use random nonces. Compare verified plaintext checksums, not entire archive bytes.

### Vault configuration

[Configuration layout](SPECIFICATION.md#2-vault-configuration-configjson). The public JSON exposes creation time, vault ID, key derivation parameters, wrapped keys, suite, X-Wing public key and binding. The app default is 600,000 PBKDF2 rounds. The fixture uses 100,000 to keep tests quick. The config limit is 16 KiB. AES-256-GCM protects the same random vault key separately under the password-derived key and the vault recovery key.

The binding covers the format identity and public key. Both readers verify it after unwrapping. Swift also derives the public key and compares it. A live library can override the original password wrapper in the registry. Export writes the effective wrapper. Changing the live password cannot revoke an older archive. Restoring a separate copy generates a new vault ID, new keys and new encrypted records.

### Directory and objects

The [manifest](SPECIFICATION.md#31-manifestenc) is encrypted directly with the vault key. The sample’s decrypted folder `…0001` is named Documents. The parent of hello.txt is that folder’s UUID. A missing parent field denotes a root entry. Names, parent relationships and Trash dates are encrypted. A folder has no object payload. A trashed file keeps its object until permanently deleted. Optional rotation is zero to three clockwise quarter-turns after image orientation. The live cleanup journal `pendingObjectDeletion` stays out of exports.

A reader must resolve unique item IDs to a finite hierarchy of folders, reject missing or cyclic ancestry, and compare the exact object inventory with the manifest. Use safe destination paths, and give every item its own path as the [recovered paths](SPECIFICATION.md#recovered-file-paths) rules require, so no recovered file replaces another. For [SVFILE01](SPECIFICATION.md#4-encrypted-file-object-framing-svfile01), the 16-byte header exposes plaintext length. The 140,000-byte example uses chunks of 65,536, 65,536 and 8,928 bytes, followed by an authenticated empty record. Each adds 28 bytes. The empty example still requires its end record. The archive entry limit is 11 GiB per encrypted object and the plaintext limit is 10 GiB per file.

### Organization and history

Both [sidecars](SPECIFICATION.md#3-encrypted-manifest--sidecars) use separate derived keys and authenticated labels. The app starts with empty lists and history enabled if the library sidecar is absent. A missing organization sidecar means no groups. A present record must authenticate. A missing optional record alone cannot prove what the original library contained.

- Library version 1 supports up to 10,000 unique favorites and 100 unique recent item IDs with opening dates. The sample references …0003 in both lists.
- Organization version 1 supports up to 128 tags and 128 collections. Labels are at most 64 UTF-8 bytes and unique within each kind after case and diacritic folding. Each group has up to 10,000 distinct IDs, with 50,000 memberships total. The sample’s Verified tag references …0003 and …0004. Test Vectors references …0002 and …0003.

## Access registry

The file `.private-access-v1.json` sits beside vault directories. Its filename is historical. The required JSON version is 3. Dates use seconds from 2001-01-01 UTC, and Swift Data fields use base64. Sizes below refer to decoded data. The registry is bounded to 8 MiB.

| Field | Meaning |
| --- | --- |
| version, id, salt, rounds, masterID | Version 3, installation UUID, 32-byte salt, 600,000 rounds and master slot UUID |
| logins | Up to 512 slots. Each has id, version UUID, 32-byte lookup, sealed credential and optional per-login salt and rounds |
| vaults | Up to 511 UUID-indexed records with loginID, effective password envelope, optional credentialSequence, legacy filesEnabled and wrapped signing material |
| catalog, recovery, wrappedRecovery | Encrypted catalog, recovery-protected catalog key and optional protected recovery secret |
| signingPublicKey, signingPQPublicKey | Public Ed25519 and ML-DSA-87 keys, 32 and 2,592 bytes |
| wrappedSigningKey, wrappedPQSigningSeed | Catalog-protected signing key and seed, 60 bytes each. Vault entries can have their own wrappers under the vault key |
| sequence, credentialSequence, deletedVaults | Optional revision and deletion information |

A registry reveals identifiers, counts and public keys. It keeps the catalog entries encrypted. A decoded catalog entry contains id, name, createdAt and a vault key. For example, a master login can open the catalog to select Documents in the sample vault. A direct login gets just one vault ID and key, with signing material for authorized updates.

For registry UUID R, the ordinary purpose prefix is `SecureVault.access.v1/R/`. The password KDF with the registry salt feeds HKDF-SHA256 using that salt and purposes `lookup` and `credential`, producing 32 bytes each. Current writers also use a fresh 32-byte login salt. They concatenate the credential key with the per-login PBKDF2 result and derive 32 bytes using that salt and purpose `credential/<id>/<version>`. Without a login salt the credential key is used directly. The credential AES-GCM label is `login/<id>/<version>`. The decrypted role selects the catalog key or an individual vault key. A login must agree with its slot and authorized scope.

The catalog and master recovery labels are `catalog` and `recovery`. Ed25519 uses `signing` or `vault-signing/<vault UUID>`. ML-DSA uses the distinct prefix `SecureVault.access.v3/R/` with `signing-pq` or `vault-signing-pq/<vault UUID>`. A reconstructed signing key must match the registered identity. Registry authorization and credential revocation require the app.

## iCloud library

In a synchronized `SecureVault Library.svlibrary`, JSON indexes describe immutable encrypted records. Preserve the complete package. The visible paths, hashes, lengths, identifiers and timing can reveal activity. Names inside vault manifests remain encrypted.

- `Current.json` contains version 3, libraryID, generation and optional previous. It bootstraps discovery. Parent links determine current heads. The older single-device layout uses a version 1 pointer and `Snapshots/<generation>.json` with signed records. Pointer version 2 is unsupported.
- `Commits/<generation>/Index.json` is a version 3 commit containing snapshot, parents, device, deletedVaults and optional retiredUnits. The nested snapshot uses version 1. Its receipt has libraryID, generation, revision and savedAt. Each record has path, digest, size and sourceStamp. Indexes are limited to 96 MiB and 250,000 records.
- `Objects/<sha256>` stores record bytes by lowercase SHA-256 digest. Older per-commit payloads can use `Commits/<generation>/Payload/<sha256>`. Check byte count, digest, allowed path, unique paths ignoring case, required registry and each vault’s configuration and manifest before adoption. The registry ID must match the library ID.

For example, an index may contain a registry record and a vault’s config, manifest and encrypted objects. The first path component identifies a unit. A signed message contains the UTF-8 prefix below, one newline and sorted `path:digest:size` lines joined with LF, without a trailing LF. Use the original path, decimal size and the records for that scope. The receipt and source stamps are outside these messages.

| Scope | Prefix | Purpose | Fields |
| --- | --- | --- | --- |
| Snapshot | `SecureVault.cloud-snapshot.v1/<library UUID>` | cloud-snapshot | signature, pqSignature |
| Unit | `SecureVault.cloud-unit.v1/<library UUID>/<unit>` | cloud-unit | unitSignatures, unitPQSignatures keyed by unit |

Ed25519 signs the message directly. ML-DSA-87 signs `SecureVault.v3/sig/<purpose>` followed by a zero byte and the message, with context `SecureVault.v3/<purpose>`. Signatures use lowercase hex, 128 and 9,254 characters respectively. Require both for every unit. Automatic merges and checkpoints with records identical to a parent may reuse signed units without a fresh pair over the whole snapshot. Other checkpoints require both whole signatures too. Check both public keys for continuity through history. Signatures alone cannot establish which copy is newest.

## Incoming Share Sheet files

`ShareInbox-v2` is an installation handoff. The destination vault can be selected later. Its unencrypted `recipient` holds a 1,216-byte X-Wing public key. The private seed stays in the app’s device-only Keychain. Each batch uses a UUID directory and a fresh random 32-byte content key.

1. `key` holds the 1,120-byte HPKE encapsulation followed by 32 encrypted bytes and a 16-byte tag. The suite is X-Wing with SHA-256 and AES-256-GCM. Info is `SecureVault.v3/kem/share-inbox` and authenticated data is the batch UUID in UTF-8.
2. Each item UUID names an SVFILE01 object using the batch UUID in the vault ID position and the content key in the vault key position.
3. `manifest` is written last. It contains AES-GCM sealed JSON under the batch key with the batch UUID as authenticated data. For example, a decoded batch has id, created and items containing id and name for hello.txt. The key is excluded from JSON. Ignore uncommitted directories. Check the batch ID, UUIDs and safe leaf names before import.

The directory layout exposes counts, identifiers and sizes. Importing does not remove the source app’s original. The vault’s own X-Wing key is unrelated to this recipient.

## Thumbnails and previews

`thumbnails-v1/<item UUID>` is an optional regenerable cache. A filename reveals an identifier and the file length reveals approximate size. Use the thumbnail subkey in the specification. AES-GCM authenticates `SecureVault.thumbnail.v1/<vault UUID>/<item UUID>/<kind>/384/png`. The kind is image, pdf or video. Append `/rotation-N` only for a nonzero rotation. A clockwise quarter-turn therefore ends in `/rotation-1`. Validate the PNG after opening it, up to 1 MiB and 384 pixels per edge. A missing or stale derivative can be regenerated.

Some viewers prepare a decrypted working file in protected temporary storage. The app cleans up owned previews on close or lock. These files have no portable schema and must never be used as backup records. Files explicitly exported by the user are outside this cleanup boundary.
