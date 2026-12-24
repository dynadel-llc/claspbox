# Claspbox Encryption & Backup Verifier

Check an encrypted [Claspbox](https://claspbox.com) backup offline or recover your files without the app. Try the included [sample](vectors/sample.svback) first. You can use Python on macOS, Windows or Linux, or the native Swift tool on macOS.

**Compatibility.** This version reads vault format **3** inside **SVBACK04** backups. The two numbers identify different things. The vault format describes the keys and encrypted records. The backup format describes how those records travel together in one file. Earlier experimental backups (`SVBACK01` through `SVBACK03`) are incompatible. Keep any older backup intact. If you need help identifying its format, contact support@claspbox.com without sending your backup, password or recovery key.

## How Claspbox keeps your files private

**Each vault has its own key.** When you create a vault, Claspbox generates a random key. Your vault password protects one copy of that key. A separate recovery key protects another. Changing the password only changes how you unlock the key. A backup you made last year still needs the password or vault recovery key that worked when you exported it.

**You choose what to open.** The master password opens your catalog of enrolled vaults. A vault password opens just that vault. A portable backup contains one vault. It leaves out the master catalog, so a master password or master recovery key cannot unlock it.

**Names matter too.** Claspbox encrypts file contents, names, folder structure and organization data with AES-256-GCM. It checks each piece as it reads it, including the end of the file, so a missing last piece is detectable. A backup still reveals some details, such as how many encrypted records it holds and their sizes.

## What built-in post-quantum protection adds

A document you save today may still be sensitive decades from now. A powerful future quantum computer could defeat some of the methods used today to protect keys or prove who signed a change. Claspbox pairs established methods with newer ones designed to withstand that risk.

- **When you share a file into Claspbox**, the Share Sheet protects the key for the incoming batch using X-Wing (ML-KEM-768 and X25519). The extension can send the batch and then discard its key. Only the app holds the private key needed to open the waiting batch. The original in the source app stays where it was.
- **When you sync through iCloud**, Claspbox checks two signatures on each part of the update, one Ed25519 and one ML-DSA-87. A forged signature of one kind alone would fail the check.
- **When you export a backup**, your files remain encrypted with AES-256-GCM. The vault includes a public X-Wing key and a check that ties it to this vault. The backup contains neither your iCloud signature history nor the Share Sheet inbox.

Explore the [file map and annotated sample](FILE_FORMATS.md) to see which records travel in a backup and which stay in the app. For the exact format see [SPECIFICATION.md](SPECIFICATION.md). For what each tool checks see [SECURITY.md](SECURITY.md).

## Try the sample first

Download this repository using **Code → Download ZIP**, extract it and open a terminal in the extracted folder. Alternatively, clone it with Git.

```sh
git clone https://github.com/dynadel-llc/claspbox.git
cd claspbox
```

Use Python 3.9 or later. On Windows you can replace `python3` with `py -3`. No Apple frameworks or third-party packages are required. The optional Python package `cryptography` speeds up large files. Results are the same either way: the self-test names the backend it used and, when `cryptography` is installed, checks that both backends accept and reject the same inputs.

```sh
python3 verifier/svback_verify.py inspect vectors/sample.svback
python3 verifier/svback_verify.py self-test
```

Look for `SVBACK04`, configuration version `3` and suite `SV3-MLDSA87+ED25519/XWING768`. The self-test checks the sample with both credentials, compares recovered data with [known results](vectors/golden_vectors.json) and checks rejection of damaged or incompatible inputs. All sample credentials are public. Never reuse them.

## Check your own backup

In Claspbox, choose **Settings → Backups & Recovery → Export encrypted backup**. Copy the encrypted file to your computer. Substitute its path in these commands. Keep the original safe.

```sh
python3 verifier/svback_verify.py inspect "/path/to/backup.svback"
python3 verifier/svback_verify.py verify "/path/to/backup.svback"
```

**Inspect** lists public information without a password. It cannot establish authenticity. **Verify** prompts for your vault password, checks the encrypted records and prints names, sizes and SHA-256 checksums. Keep the terminal output private. You can compare those checksums with your original files.

To use the vault’s 64-character hexadecimal recovery key, supply it through a private environment variable named `VAULT_RECOVERY` and add `--recovery-key-env VAULT_RECOVERY` to the verify or decrypt command. Clear the variable afterwards. Keep credentials out of command history.

### Recover files without Claspbox

Choose a new or empty private folder with enough space. Both tools refuse a folder that already holds files, so nothing of yours is overwritten. Extraction writes ordinary readable files, including items in Trash, which go in a `_Trash` folder. When two items would get the same name, such as two files called notes.txt deleted at different times, the older one keeps its name and the others get (2), (3) and so on. The recovered files remain outside Claspbox when you lock the app. If extraction fails, treat any partial output as unverified.

```sh
python3 verifier/svback_verify.py decrypt "/path/to/backup.svback" --output ./restored-vault
```

To keep the recovered files inside Claspbox, use the app’s restore option instead. If the vault already exists, you can restore a separate copy with a new password and recovery key. Keep that new recovery key safe.

## Run the Swift verifier

Use macOS 26 or later with Swift 6.2 or later and the macOS 26 SDK. Use full Xcode for the XCTest suite. The Swift package keeps the name `SecureVaultCrypto` used by Claspbox.

```sh
swift test
swift build -c release
.build/release/svback-verify inspect vectors/sample.svback
```

The [Swift tool](Sources/svback-verify/main.swift) performs an extra check. It derives the vault’s X-Wing public key again and compares it with the stored key. The independent [Python tool](verifier/svback_verify.py) authenticates the stored key using the vault’s binding. Both check encrypted contents. Neither CLI tests live sync or the Share Sheet.

For example, in Bash on macOS, enter the vault password at the hidden prompt.

```bash
read -rs -p 'Vault password: ' VAULT_PASSWORD && echo
export VAULT_PASSWORD
.build/release/svback-verify verify "/path/to/backup.svback" --password-env VAULT_PASSWORD
unset VAULT_PASSWORD
```

Use `decrypt` with `--output ./restored-vault` to extract files, or `--recovery-key-env VAULT_RECOVERY` in place of the password option to use a vault recovery key.

## Support, Security & Contributions

- **Support:** Visit [claspbox.com/support](https://claspbox.com/support/) or email `support@claspbox.com`.
- **Never share credentials:** Please never email your passwords or recovery keys. Claspbox cannot reset passwords or recover vaults.
- **Security reports:** See [SECURITY.md](SECURITY.md) or email `support@claspbox.com`.
- **Contributions:** This repository is maintained as a read-only public mirror for transparency and independent backup verification and does not accept external pull requests.

## License

MIT License. See [LICENSE](LICENSE).
