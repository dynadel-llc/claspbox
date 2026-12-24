# Security model and verification boundaries

This package contains the Swift cryptographic core used by Claspbox, an independent Python implementation of portable backup verification, a format specification and public test data. The app and its storage, Share Sheet and iCloud workflows are separate.

## What a successful check means

| Check | Evidence | Limit |
| --- | --- | --- |
| Inspect | The envelope and configuration can be parsed. | The tool has no secret yet and cannot authenticate the contents. |
| Verify in either CLI | A vault credential unwraps the data key. The tool authenticates the format 3 binding, encrypted manifest, included organization and library records, and each referenced file through its final record. It compares the file inventory and sizes. | Verification covers this backup. It cannot establish when it was made, whether it is the newest copy or whether it includes everything you intended to save. |
| Verify in Swift | Swift also derives the vault’s X-Wing public key from the data key and checks for an exact match. | Python checks the authenticated binding over the stored key but does not implement ML-KEM key derivation. |
| Extract | You can inspect the recovered files and compare their SHA-256 checksums with trusted originals. | Plaintext output is outside the app. A failed extraction may leave files behind. |
| Run the Swift tests | The tests exercise hybrid signatures, X-Wing encryption and decryption, format binding, file framing and backup verification. | These are package tests. They cannot establish how a shipping app handles network traffic, keys or sessions. |

## What requires app testing

Claspbox uses separate keys for the vault configuration, the device’s incoming Share Sheet inbox and the library’s signing identity. The public X-Wing key in a backup belongs to the vault. It cannot be used to open the inbox.

Check the Share Sheet workflow in the app, including the handoff into a locked app and import after unlock. Check iCloud updates through the app’s sync tests, including both Ed25519 and ML-DSA-87 signatures on each merge unit, identity continuity and rejection of incomplete updates. Check recovery, restore as a copy and lock behavior with disposable test libraries. A portable backup contains no sync history and has no archive-wide digital signature.

The package cannot independently establish which code an App Store binary contains or whether the app retains or transmits private information. The tests do not constitute an independent cryptographic audit. The hybrid signature and X-Wing integrations have not undergone a formal third-party audit.

## What remains visible

- The backup exposes opaque identifiers, record counts and lengths, configuration creation time, password derivation parameters, wrapped keys, the public key and its binding. Vault and document names are encrypted. A filename you give the backup itself may reveal information.
- Anyone holding the backup can try passwords offline. Use a strong, unique vault password. Store recovery material separately. Changing a live password cannot revoke an exported copy.
- Verification prints private names and checksums. Avoid saving the output in shared logs. Swift and Python cannot guarantee erasure of every temporary copy in memory.

## Reporting a vulnerability

Report security issues privately via GitHub Private Vulnerability Reporting on this repository or email `support@claspbox.com`. Never send real passwords, recovery keys or private backups. Use the public sample to reproduce problems when possible.
