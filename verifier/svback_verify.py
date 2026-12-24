#!/usr/bin/env python3
"""
svback_verify.py — Independent Python verifier & decryptor for SecureVault backups.

Zero Apple frameworks are used. Uses `cryptography` (OpenSSL) when installed, and
automatically falls back to a self-contained pure-Python NIST FIPS 197 AES-256 +
SP 800-38D GCM implementation so verification works out of the box with stdlib Python 3.9+.

Usage:
  python3 svback_verify.py inspect <backup.svback>
  python3 svback_verify.py verify  <backup.svback> (--password <pw> | --recovery-key <64-hex>)
  python3 svback_verify.py decrypt <backup.svback> --output <dir> (--password <pw> | --recovery-key <64-hex>)
  python3 svback_verify.py self-test [--vectors-dir ../vectors]
"""

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import pathlib
import struct
import sys
import tempfile
import unicodedata
import uuid
from typing import Dict, List, Optional, Tuple

try:
    from cryptography.exceptions import InvalidTag as _FastInvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _FastAESGCM
    HAS_CRYPTOGRAPHY = True
except ImportError:
    _FastAESGCM = None
    _FastInvalidTag = None
    HAS_CRYPTOGRAPHY = False


# ---------------------------------------------------------------------------
# Pure-Python AES-256-GCM fallback (NIST FIPS 197 + NIST SP 800-38D)
# Used only when `cryptography` is not installed.
# ---------------------------------------------------------------------------

_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _aes256_expand_key(key: bytes) -> List[List[int]]:
    if len(key) != 32:
        raise ValueError("AES-256 requires a 32-byte key")
    w = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        temp = w[i - 1][:]
        if i % 8 == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[(i // 8) - 1], _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
        elif i % 8 == 4:
            temp = [_SBOX[b] for b in temp]
        w.append([w[i - 8][j] ^ temp[j] for j in range(4)])
    return [sum(w[r * 4:(r + 1) * 4], []) for r in range(15)]


def _aes256_encrypt_block(block: bytes, rk: List[List[int]]) -> bytes:
    s = [block[i] ^ rk[0][i] for i in range(16)]
    for r in range(1, 14):
        s = [_SBOX[b] for b in s]
        # ShiftRows (column-major layout)
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        # MixColumns
        out = [0] * 16
        for c in range(0, 16, 4):
            a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
            t = a0 ^ a1 ^ a2 ^ a3
            out[c] = a0 ^ t ^ _xtime(a0 ^ a1)
            out[c + 1] = a1 ^ t ^ _xtime(a1 ^ a2)
            out[c + 2] = a2 ^ t ^ _xtime(a2 ^ a3)
            out[c + 3] = a3 ^ t ^ _xtime(a3 ^ a0)
        k = rk[r]
        s = [out[i] ^ k[i] for i in range(16)]
    s = [_SBOX[b] for b in s]
    s = [
        s[0], s[5], s[10], s[15],
        s[4], s[9], s[14], s[3],
        s[8], s[13], s[2], s[7],
        s[12], s[1], s[6], s[11],
    ]
    k = rk[14]
    return bytes(s[i] ^ k[i] for i in range(16))


def _gf128_mul(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ 0xE1000000000000000000000000000000
        else:
            v >>= 1
    return z


def _ghash(h: int, aad: bytes, ct: bytes) -> bytes:
    y = 0
    for data in (aad, ct):
        for i in range(0, len(data), 16):
            chunk = data[i:i + 16]
            if len(chunk) < 16:
                chunk = chunk + b"\x00" * (16 - len(chunk))
            y = _gf128_mul(y ^ int.from_bytes(chunk, "big"), h)
    lengths = struct.pack(">QQ", len(aad) * 8, len(ct) * 8)
    y = _gf128_mul(y ^ int.from_bytes(lengths, "big"), h)
    return y.to_bytes(16, "big")


def _pure_aes256_gcm_open(key: bytes, nonce: bytes, ct_and_tag: bytes, aad: bytes) -> bytes:
    if len(nonce) != 12 or len(ct_and_tag) < 16:
        raise ValueError("Invalid AES-GCM sealed box")
    ct, tag = ct_and_tag[:-16], ct_and_tag[-16:]
    rk = _aes256_expand_key(key)
    h = int.from_bytes(_aes256_encrypt_block(b"\x00" * 16, rk), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    s = _ghash(h, aad, ct)
    e_j0 = _aes256_encrypt_block(j0, rk)
    expected_tag = bytes(a ^ b for a, b in zip(s, e_j0))
    if not hmac.compare_digest(expected_tag, tag):
        raise ValueError("AES-GCM authentication failed")
    out = bytearray(len(ct))
    counter = 2
    for offset in range(0, len(ct), 16):
        cb = nonce + struct.pack(">I", counter & 0xFFFFFFFF)
        ks = _aes256_encrypt_block(cb, rk)
        block = ct[offset:offset + 16]
        for i, b in enumerate(block):
            out[offset + i] = b ^ ks[i]
        counter += 1
    return bytes(out)


def aes_gcm_open_combined(combined: bytes, key: bytes, aad: bytes, use_fast: Optional[bool] = None) -> bytes:
    if len(combined) < 28:
        raise ValueError("Sealed box is truncated (< 28 bytes)")
    # Both backends must accept and reject exactly the same inputs, with the same
    # ValueError, so callers and the self-test never depend on which one is installed.
    if len(key) != 32:
        raise ValueError("AES-256 requires a 32-byte key")
    nonce = combined[:12]
    ct_and_tag = combined[12:]
    if HAS_CRYPTOGRAPHY if use_fast is None else use_fast:
        try:
            return _FastAESGCM(key).decrypt(nonce, ct_and_tag, aad)
        except _FastInvalidTag:
            raise ValueError("AES-GCM authentication failed") from None
    return _pure_aes256_gcm_open(key, nonce, ct_and_tag, aad)


# ---------------------------------------------------------------------------
# SecureVault v1 Cryptographic Primitives
# ---------------------------------------------------------------------------

SVFILE_MAGIC = b"SVFILE01"
CHUNK_SIZE = 64 * 1024
MAX_FILE_SIZE = 10 * 1024 * 1024 * 1024
MIN_ROUNDS = 100_000
MAX_ROUNDS = 2_000_000
LIBRARY_NAME = "library.v1.enc"
ORGANIZATION_NAME = "organization.v1.enc"
BACKUP_MAGIC = "SVBACK04"
CONFIG_VERSION = 3
SUITE = "SV3-MLDSA87+ED25519/XWING768"
KEM_PUBLIC_KEY_SIZE = 1216
LIBRARY_LIMIT = 1024 * 1024
ORGANIZATION_LIMIT = 4 * 1024 * 1024


def pbkdf2_password_key(password: str, salt: bytes, rounds: int) -> bytes:
    if len(salt) != 32 or not (MIN_ROUNDS <= rounds <= MAX_ROUNDS) or not password:
        raise ValueError("Invalid PBKDF2 password parameters")
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds, dklen=32)


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    # RFC 5869 HKDF-Extract + HKDF-Expand (SHA-256)
    prk = hmac.new(salt if salt else b"\x00" * 32, ikm, hashlib.sha256).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def parse_recovery_key(text: str) -> bytes:
    cleaned = "".join(ch for ch in text if not ch.isspace() and ch != "-")
    if len(cleaned) != 64:
        raise ValueError("Recovery key must contain 64 hexadecimal characters")
    return bytes.fromhex(cleaned)


def vault_aad(vault_id: str, purpose: str) -> bytes:
    return f"SecureVault.v1/{vault_id}/{purpose}".encode("utf-8")


def derive_file_key(vault_key: bytes, item_id: str) -> bytes:
    return hkdf_sha256(vault_key, item_id.encode("utf-8"), b"SecureVault.file.v1", 32)


def derive_library_key(vault_key: bytes, vault_id: str) -> bytes:
    return hkdf_sha256(vault_key, vault_id.encode("utf-8"), b"SecureVault.library.v1", 32)


def derive_organization_key(vault_key: bytes, vault_id: str) -> bytes:
    return hkdf_sha256(vault_key, vault_id.encode("utf-8"), b"SecureVault.organization.v1", 32)


def derive_thumbnail_key(vault_key: bytes, item_id: str) -> bytes:
    return hkdf_sha256(vault_key, item_id.encode("utf-8"), b"SecureVault.thumbnail.v1", 32)


def _read_exact(fp, count: int) -> bytes:
    data = fp.read(count)
    if len(data) != count:
        raise ValueError(f"Unexpected EOF (expected {count} bytes, got {len(data)})")
    return data


def _is_valid_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
        return True
    except ValueError:
        return False


def verify_or_decrypt_svfile01(
    fp,
    start_offset: int,
    expected_encrypted_length: Optional[int],
    item_id: str,
    vault_id: str,
    vault_key: bytes,
    expected_plaintext_size: Optional[int] = None,
    output_fp=None,
) -> Tuple[int, str]:
    fp.seek(start_offset)
    header = _read_exact(fp, 16)
    if header[:8] != SVFILE_MAGIC:
        raise ValueError("Unknown file format (missing SVFILE01 magic)")
    (size,) = struct.unpack(">Q", header[8:16])
    if expected_plaintext_size is not None and size != expected_plaintext_size:
        raise ValueError(f"Plaintext size mismatch: header={size}, manifest={expected_plaintext_size}")
    if size > MAX_FILE_SIZE:
        raise ValueError("File exceeds 10 GiB format limit")

    aad_prefix = f"{vault_id}/{item_id}".encode("utf-8") + header
    file_key = derive_file_key(vault_key, item_id)
    chunks = (size + CHUNK_SIZE - 1) // CHUNK_SIZE
    processed = 0
    sha = hashlib.sha256()

    for index in range(chunks + 1):
        count = 0 if index == chunks else min(CHUNK_SIZE, size - processed)
        sealed = _read_exact(fp, count + 28)
        associated = aad_prefix + struct.pack(">Q", index)
        plain = aes_gcm_open_combined(sealed, file_key, associated)
        if len(plain) != count:
            raise ValueError("Decrypted chunk length mismatch")
        sha.update(plain)
        if output_fp is not None and plain:
            output_fp.write(plain)
        processed += count

    if expected_encrypted_length is not None:
        if fp.tell() != start_offset + expected_encrypted_length:
            raise ValueError("Trailing bytes or length mismatch in SVFILE01 object")
    else:
        if fp.read(1):
            raise ValueError("Unexpected trailing data after SVFILE01 EOF record")

    return size, sha.hexdigest()


# ---------------------------------------------------------------------------
# SVBACK04 Envelope Parser & Verifier (vault config format 3)
# ---------------------------------------------------------------------------

def parse_backup_index(fp, archive_bytes: int) -> dict:
    if archive_bytes < 16:
        raise ValueError("Backup file is too small")
    fp.seek(0)
    magic = _read_exact(fp, 8).decode("ascii", errors="strict")
    if magic in ("SVBACK01", "SVBACK02", "SVBACK03"):
        raise ValueError(f"{magic} holds a pre-release format 1 vault, which is no longer supported")
    if magic != BACKUP_MAGIC:
        raise ValueError(f"Not a SecureVault backup (magic={magic!r})")
    version = 4

    (count,) = struct.unpack(">Q", _read_exact(fp, 8))
    if not (2 <= count <= 100_004):
        raise ValueError(f"Invalid backup entry count: {count}")

    entries: List[Tuple[str, int, int]] = []
    entry_map: Dict[str, Tuple[int, int]] = {}

    for _ in range(count):
        (path_len,) = struct.unpack(">Q", _read_exact(fp, 8))
        if not (0 < path_len < 100):
            raise ValueError("Invalid backup entry path length")
        path = _read_exact(fp, path_len).decode("utf-8", errors="strict")
        obj_id = path[8:] if path.startswith("objects/") else ""
        allowed = (
            path in ("config.json", "manifest.enc")
            or path in (LIBRARY_NAME, ORGANIZATION_NAME)
            or _is_valid_uuid(obj_id)
        )
        if not allowed or path in entry_map:
            raise ValueError(f"Unsafe or duplicate backup entry: {path}")

        (size,) = struct.unpack(">Q", _read_exact(fp, 8))
        if path == "config.json":
            limit = 16_384
        elif path == "manifest.enc":
            limit = 33_554_460
        elif path == LIBRARY_NAME:
            limit = LIBRARY_LIMIT + 28
        elif path == ORGANIZATION_NAME:
            limit = ORGANIZATION_LIMIT + 28
        else:
            limit = 11 * 1024 * 1024 * 1024

        offset = fp.tell()
        if offset > archive_bytes or size > archive_bytes - offset:
            raise ValueError(f"Backup entry exceeds file size: {path}")
        if size > limit:
            raise ValueError(f"Backup entry exceeds format limit: {path}")

        entries.append((path, offset, size))
        entry_map[path] = (offset, size)
        fp.seek(offset + size)

    if fp.read(1):
        raise ValueError("Trailing bytes after last backup entry")

    return {
        "magic": magic,
        "version": version,
        "count": count,
        "entries": entries,
        "map": entry_map,
    }


def _read_archive_entry(fp, index: dict, path: str) -> bytes:
    if path not in index["map"]:
        raise ValueError(f"Backup is missing required metadata: {path}")
    offset, size = index["map"][path]
    fp.seek(offset)
    return _read_exact(fp, size)


def format3_binding_message(vault_id: str, version: int, suite: str, kem_public_key: bytes) -> bytes:
    """Length-prefixed "SecureVault.v3/config" | vaultID | version | suite | kemPublicKey."""
    message = b""
    for field in (b"SecureVault.v3/config", vault_id.encode("utf-8"), struct.pack(">Q", version),
                  suite.encode("utf-8"), kem_public_key):
        message += struct.pack(">Q", len(field)) + field
    return message


def format3_binding(vault_key: bytes, vault_id: str, version: int, suite: str, kem_public_key: bytes) -> bytes:
    key = hkdf_sha256(vault_key, vault_id.encode("utf-8"), b"SecureVault.v3.config-binding")
    return hmac.new(key, format3_binding_message(vault_id, version, suite, kem_public_key), hashlib.sha256).digest()


def authenticate_format3(cfg: dict, vault_key: bytes) -> None:
    """Checks the config's format 3 binding with the unwrapped data key.

    The binding authenticates the version, suite and X-Wing public key bytes. Unlike the Swift
    verifier, this stdlib-only script does not also re-derive the X-Wing public key from the
    data-key-derived seed, because that needs an ML-KEM-768 implementation.
    """
    expected = format3_binding(vault_key, cfg["id"], cfg["version"], cfg["suite"], cfg["kem_public_key"])
    if not hmac.compare_digest(expected, cfg["binding"]):
        raise ValueError("This vault's configuration failed authentication")


def _decode_config(raw: bytes) -> dict:
    cfg = json.loads(raw.decode("utf-8"))
    if cfg.get("version") != CONFIG_VERSION or not _is_valid_uuid(cfg.get("id", "")):
        raise ValueError("Unsupported or damaged vault configuration (format 3 required)")
    kem_public_key = base64.b64decode(cfg.get("kemPublicKey", ""), validate=True)
    binding = base64.b64decode(cfg.get("binding", ""), validate=True)
    if cfg.get("suite") != SUITE or len(kem_public_key) != KEM_PUBLIC_KEY_SIZE or len(binding) != 32:
        raise ValueError("Unsupported or damaged vault configuration (format 3 fields)")
    pw = cfg["password"]
    salt = base64.b64decode(pw["salt"])
    rounds = int(pw["rounds"])
    if len(salt) != 32 or not (MIN_ROUNDS <= rounds <= MAX_ROUNDS):
        raise ValueError("Invalid KDF parameters in config.json")
    return {
        "version": cfg["version"],
        "id": cfg["id"],
        "salt": salt,
        "rounds": rounds,
        "wrapped_key": base64.b64decode(pw["wrappedKey"]),
        "recovery_wrapped_key": base64.b64decode(cfg["recoveryWrappedKey"]),
        "suite": cfg["suite"],
        "kem_public_key": kem_public_key,
        "binding": binding,
    }


TRASH_FOLDER = "_Trash"
MAX_NAME_BYTES = 255


def _is_safe_name(name) -> bool:
    return (
        isinstance(name, str)
        and name not in ("", ".", "..")
        and "/" not in name
        and "\\" not in name
        and len(name.encode("utf-8")) <= MAX_NAME_BYTES
        and not any(unicodedata.category(ch) == "Cc" for ch in name)
    )


def _name_key(name: str) -> str:
    # macOS and Windows treat names that differ only in case or Unicode form as the same file.
    return unicodedata.normalize("NFC", name).lower()


def _numbered(name: str, number: int) -> str:
    dot = name.rfind(".")
    if dot <= 0:
        return f"{name} ({number})"
    return f"{name[:dot]} ({number}){name[dot:]}"


def _resolve_relative_paths(entries: List[dict]) -> Dict[str, str]:
    """Gives every entry its own output path.

    An item goes under _Trash when it or any folder above it is in Trash. Within each output
    folder, names are unique (ignoring case and Unicode form): the oldest item keeps its name,
    later ones get " (2)", " (3)" and so on, so no file can overwrite another. A folder of
    your own named _Trash becomes "_Trash (2)" when the backup has Trash items.
    """
    by_id: Dict[str, dict] = {}
    for entry in entries:
        if entry["id"] in by_id:
            raise ValueError("Manifest contains duplicate item IDs")
        by_id[entry["id"]] = entry

    chains: Dict[str, List[dict]] = {}
    for entry in entries:
        chain: List[dict] = []
        visited = set()
        cursor = entry
        while cursor is not None:
            if cursor["id"] in visited:
                raise ValueError("Manifest contains a folder cycle")
            visited.add(cursor["id"])
            if not _is_safe_name(cursor.get("name")):
                raise ValueError(f"Unsafe entry name in manifest: {cursor.get('name')!r}")
            chain.append(cursor)
            parent_id = cursor.get("parent")
            if parent_id is not None:
                parent = by_id.get(parent_id)
                if parent is None or not parent.get("isDirectory"):
                    raise ValueError(f"Invalid parent reference: {parent_id}")
                cursor = parent
            else:
                cursor = None
        chains[entry["id"]] = list(reversed(chain))

    # Output nodes are (scope, id): a live folder can also appear under _Trash above a trashed item.
    children: Dict[str, Dict[str, dict]] = {}
    parent_of: Dict[str, str] = {}
    for entry in entries:
        chain = chains[entry["id"]]
        scope = "T" if any(e.get("trashedAt") is not None for e in chain) else "L"
        parent_key = scope
        for item in chain:
            key = f"{scope}:{item['id']}"
            children.setdefault(parent_key, {})[key] = item
            parent_of[key] = parent_key
            parent_key = key

    names: Dict[str, str] = {}
    for parent_key, group in children.items():
        used = {_name_key(TRASH_FOLDER)} if parent_key == "L" and "T" in children else set()
        order = sorted(group.items(), key=lambda kv: (_name_key(kv[1]["name"]), float(kv[1].get("createdAt") or 0), kv[1]["id"]))
        for key, item in order:
            name, number = item["name"], 1
            while _name_key(name) in used:
                number += 1
                name = _numbered(item["name"], number)
            used.add(_name_key(name))
            names[key] = name

    paths: Dict[str, str] = {"L": "", "T": TRASH_FOLDER}

    def path_of(key: str) -> str:
        pending = []
        while key not in paths:
            pending.append(key)
            key = parent_of[key]
        for item in reversed(pending):
            parent = paths[parent_of[item]]
            paths[item] = f"{parent}/{names[item]}" if parent else names[item]
        return paths[pending[0]] if pending else paths[key]

    resolved: Dict[str, str] = {}
    for entry in entries:
        chain = chains[entry["id"]]
        scope = "T" if any(e.get("trashedAt") is not None for e in chain) else "L"
        resolved[entry["id"]] = path_of(f"{scope}:{entry['id']}")
    return resolved


def inspect_backup(backup_path: pathlib.Path) -> dict:
    if not backup_path.is_file() or backup_path.is_symlink():
        raise ValueError("Select a regular SecureVault backup file")
    size = backup_path.stat().st_size
    with backup_path.open("rb") as fp:
        idx = parse_backup_index(fp, size)
        cfg = _decode_config(_read_archive_entry(fp, idx, "config.json"))
    return {
        "format_magic": idx["magic"],
        "version": idx["version"],
        "entry_count": idx["count"],
        "vault_id": cfg["id"],
        "config_version": cfg["version"],
        "suite": cfg["suite"],
        "kem_public_key_sha256": hashlib.sha256(cfg["kem_public_key"]).hexdigest(),
        "binding_hex": cfg["binding"].hex(),
        "pbkdf2_rounds": cfg["rounds"],
        "salt_hex": cfg["salt"].hex(),
        "records": [{"path": p, "size": s} for p, _, s in idx["entries"]],
    }


def verify_backup(
    backup_path: pathlib.Path,
    password: Optional[str] = None,
    recovery_key: Optional[str] = None,
    extract_dir: Optional[pathlib.Path] = None,
) -> dict:
    if not backup_path.is_file() or backup_path.is_symlink():
        raise ValueError("Select a regular SecureVault backup file")
    if (password is None) == (recovery_key is None):
        raise ValueError("Provide exactly one of password or recovery_key")
    if extract_dir is not None and extract_dir.exists() and (not extract_dir.is_dir() or any(extract_dir.iterdir())):
        raise ValueError("Choose a new or empty folder for the recovered files")

    size = backup_path.stat().st_size
    with backup_path.open("rb") as fp:
        idx = parse_backup_index(fp, size)
        cfg = _decode_config(_read_archive_entry(fp, idx, "config.json"))
        vault_id = cfg["id"]

        if recovery_key is not None:
            rec_bytes = parse_recovery_key(recovery_key)
            vault_key = aes_gcm_open_combined(cfg["recovery_wrapped_key"], rec_bytes, vault_aad(vault_id, "recovery"))
        else:
            pw_key = pbkdf2_password_key(password, cfg["salt"], cfg["rounds"])
            vault_key = aes_gcm_open_combined(cfg["wrapped_key"], pw_key, vault_aad(vault_id, "password"))

        if len(vault_key) != 32:
            raise ValueError("Unwrapped vault data key is not 32 bytes")
        authenticate_format3(cfg, vault_key)

        manifest_plain = aes_gcm_open_combined(
            _read_archive_entry(fp, idx, "manifest.enc"),
            vault_key,
            vault_aad(vault_id, "manifest"),
        )
        manifest = json.loads(manifest_plain.decode("utf-8"))
        entries = manifest.get("entries", [])

        has_lib = LIBRARY_NAME in idx["map"]
        library = {"favorites": [], "recents": []}
        if has_lib:
            lib_plain = aes_gcm_open_combined(
                _read_archive_entry(fp, idx, LIBRARY_NAME),
                derive_library_key(vault_key, vault_id),
                f"SecureVault.library.v1/{vault_id}".encode("utf-8"),
            )
            library = json.loads(lib_plain.decode("utf-8"))
            if library.get("version") != 1:
                raise ValueError("Unsupported library version")

        org = {"groups": []}
        if ORGANIZATION_NAME in idx["map"]:
            org_plain = aes_gcm_open_combined(
                _read_archive_entry(fp, idx, ORGANIZATION_NAME),
                derive_organization_key(vault_key, vault_id),
                f"SecureVault.organization.v1/{vault_id}".encode("utf-8"),
            )
            org = json.loads(org_plain.decode("utf-8"))
            if org.get("version") != 1:
                raise ValueError("Unsupported organization version")

        file_entries = [e for e in entries if not e.get("isDirectory")]
        folder_entries = [e for e in entries if e.get("isDirectory")]
        expected = {"config.json", "manifest.enc"}
        if has_lib:
            expected.add(LIBRARY_NAME)
        if ORGANIZATION_NAME in idx["map"]:
            expected.add(ORGANIZATION_NAME)
        for item in file_entries:
            expected.add(f"objects/{item['id']}")
        if expected != set(idx["map"].keys()):
            raise ValueError("Backup inventory does not match authenticated manifest")

        rel_paths = _resolve_relative_paths(entries)
        if extract_dir is not None:
            extract_dir.mkdir(parents=True, exist_ok=True)
            for folder in folder_entries:
                (extract_dir / rel_paths[folder["id"]]).mkdir(parents=True, exist_ok=True)

        total_bytes = 0
        verified_files = []
        for item in sorted(file_entries, key=lambda e: rel_paths[e["id"]]):
            item_id = item["id"]
            item_size = int(item["size"])
            if item_size < 0:
                raise ValueError("Negative file size in manifest")
            total_bytes += item_size
            offset, enc_size = idx["map"][f"objects/{item_id}"]

            out_fp = None
            try:
                if extract_dir is not None:
                    out_path = extract_dir / rel_paths[item_id]
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    out_fp = out_path.open("xb")
                _, sha_hex = verify_or_decrypt_svfile01(
                    fp=fp,
                    start_offset=offset,
                    expected_encrypted_length=enc_size,
                    item_id=item_id,
                    vault_id=vault_id,
                    vault_key=vault_key,
                    expected_plaintext_size=item_size,
                    output_fp=out_fp,
                )
            finally:
                if out_fp is not None:
                    out_fp.close()

            verified_files.append({
                "id": item_id,
                "relative_path": rel_paths[item_id],
                "size": item_size,
                "is_trashed": item.get("trashedAt") is not None,
                "sha256": sha_hex,
            })

    groups = org.get("groups", [])
    return {
        "format_magic": idx["magic"],
        "vault_id": vault_id,
        "vault_name": manifest["name"],
        "file_count": len(file_entries),
        "folder_count": len(folder_entries),
        "trashed_count": sum(1 for e in entries if e.get("trashedAt") is not None),
        "total_plaintext_bytes": total_bytes,
        "favorites_count": len(library.get("favorites", [])),
        "recents_count": len(library.get("recents", [])),
        "tags_count": sum(1 for g in groups if g.get("kind") == "tag"),
        "collections_count": sum(1 for g in groups if g.get("kind") == "collection"),
        "files": verified_files,
    }


# ---------------------------------------------------------------------------
# Cross-Implementation Self-Test Suite
# ---------------------------------------------------------------------------

def run_self_test(vectors_dir: pathlib.Path) -> None:
    backend = "cryptography (OpenSSL)" if HAS_CRYPTOGRAPHY else "pure-Python AES-256-GCM fallback"
    print(f"Running independent Python verifier self-test [{backend}]...")

    vectors_path = vectors_dir / "golden_vectors.json"
    backup_path = vectors_dir / "sample.svback"
    vectors = json.loads(vectors_path.read_text(encoding="utf-8"))

    # 1. PBKDF2-HMAC-SHA256 vector
    pb = vectors["pbkdf2"]
    derived_pw = pbkdf2_password_key(vectors["password"], bytes.fromhex(pb["salt_hex"]), int(pb["rounds"]))
    assert derived_pw.hex() == pb["derived_key_hex"], "PBKDF2 vector mismatch!"
    print("  [PASS] PBKDF2-HMAC-SHA256 key derivation matches Swift/CommonCrypto")

    # 2. HKDF-SHA256 subkey vectors
    vault_key = bytes.fromhex(vectors["vault_data_key_hex"])
    vault_id = vectors["vault_id"]
    hk = vectors["hkdf"]
    assert derive_file_key(vault_key, hk["file_item_id"]).hex() == hk["file_key_hex"], "HKDF file key mismatch"
    assert derive_library_key(vault_key, vault_id).hex() == hk["library_key_hex"], "HKDF library key mismatch"
    assert derive_organization_key(vault_key, vault_id).hex() == hk["organization_key_hex"], "HKDF org key mismatch"
    assert derive_thumbnail_key(vault_key, hk["file_item_id"]).hex() == hk["thumbnail_key_hex"], "HKDF thumb key mismatch"
    print("  [PASS] HKDF-SHA256 file/library/organization/thumbnail subkeys match Swift/CryptoKit")

    # 3. AES-256-GCM: a published NIST vector (GCM specification, test case 16) and bad
    # inputs. Every outcome must be the same with or without `cryptography`.
    gk = bytes.fromhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
    gaad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    gplain = bytes.fromhex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
    gbox = bytes.fromhex(
        "cafebabefacedbaddecaf888"
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
        "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
        "76fc6ece0f4e1768cddf8853bb2d551b")

    def flip(data: bytes, index: int) -> bytes:
        changed = bytearray(data)
        changed[index] ^= 0x01
        return bytes(changed)

    gcm_cases = [
        ("valid", gbox, gk, gaad, gplain),
        ("tag changed", flip(gbox, -1), gk, gaad, "AES-GCM authentication failed"),
        ("ciphertext changed", flip(gbox, 20), gk, gaad, "AES-GCM authentication failed"),
        ("nonce changed", flip(gbox, 0), gk, gaad, "AES-GCM authentication failed"),
        ("other AAD", gbox, gk, gaad + b"x", "AES-GCM authentication failed"),
        ("no AAD", gbox, gk, b"", "AES-GCM authentication failed"),
        ("other key", gbox, flip(gk, 0), gaad, "AES-GCM authentication failed"),
        ("16-byte key", gbox, gk[:16], gaad, "AES-256 requires a 32-byte key"),
        ("24-byte key", gbox, gk[:24], gaad, "AES-256 requires a 32-byte key"),
        ("empty ciphertext, bad tag", gbox[:12] + bytes(16), gk, gaad, "AES-GCM authentication failed"),
        ("truncated", gbox[:27], gk, gaad, "Sealed box is truncated (< 28 bytes)"),
    ]
    backends = [False, True] if HAS_CRYPTOGRAPHY else [False]
    for name, box, key, aad, expected in gcm_cases:
        for use_fast in backends:
            try:
                outcome = aes_gcm_open_combined(box, key, aad, use_fast=use_fast)
            except ValueError as exc:
                outcome = str(exc)
            assert outcome == expected, f"AES-GCM case '{name}' ({'cryptography' if use_fast else 'pure Python'}): {outcome!r}"
    compared = "identical in both backends" if HAS_CRYPTOGRAPHY else "pure-Python backend"
    print(f"  [PASS] AES-256-GCM NIST vector and {len(gcm_cases) - 1} rejections ({compared})")

    # 4. Output paths: every recovered file gets its own path, the same in both verifiers.
    paths_doc = json.loads((vectors_dir / "output_paths.json").read_text(encoding="utf-8"))
    got_paths = _resolve_relative_paths(paths_doc["entries"])
    for item_id, expected_path in paths_doc["expected_paths"].items():
        assert got_paths[item_id] == expected_path, f"Output path for {item_id}: {got_paths[item_id]!r}, expected {expected_path!r}"
    assert len(set(got_paths.values())) == len(got_paths), "Two entries share an output path"
    for case in paths_doc["rejected"]:
        try:
            _resolve_relative_paths(case["entries"])
            raise AssertionError(f"Manifest with {case['reason']} should be rejected")
        except ValueError:
            pass
    print(f"  [PASS] {len(got_paths)} recovered paths unique and as specified; {len(paths_doc['rejected'])} unsafe manifests rejected")

    # 5. SVFILE01 sample vectors + negative tamper tests
    with tempfile.TemporaryDirectory() as td:
        td_path = pathlib.Path(td)
        for sample in vectors["svfile01_samples"]:
            enc_bytes = bytes.fromhex(sample["encrypted_hex"])
            sample_file = td_path / f"{sample['id']}.enc"
            sample_file.write_bytes(enc_bytes)
            with sample_file.open("rb") as fp:
                sz, digest = verify_or_decrypt_svfile01(
                    fp, 0, len(enc_bytes), sample["id"], vault_id, vault_key, expected_plaintext_size=sample["plaintext_size"]
                )
            assert sz == sample["plaintext_size"]
            assert digest == sample["plaintext_sha256"]

            # Negative: bit-flip in ciphertext/tag must fail
            tampered = bytearray(enc_bytes)
            tampered[-1] ^= 0x01
            bad_file = td_path / f"{sample['id']}.bad"
            bad_file.write_bytes(bytes(tampered))
            try:
                with bad_file.open("rb") as fp:
                    verify_or_decrypt_svfile01(fp, 0, len(tampered), sample["id"], vault_id, vault_key)
                raise AssertionError("Tampered SVFILE01 should have failed authentication")
            except ValueError:
                pass

            # Negative: trailing byte must fail
            trail_file = td_path / f"{sample['id']}.trail"
            trail_file.write_bytes(enc_bytes + b"\x00")
            try:
                with trail_file.open("rb") as fp:
                    verify_or_decrypt_svfile01(fp, 0, None, sample["id"], vault_id, vault_key)
                raise AssertionError("Trailing byte should have failed")
            except ValueError:
                pass

            # Negative: wrong vault ID must fail
            try:
                with sample_file.open("rb") as fp:
                    verify_or_decrypt_svfile01(fp, 0, len(enc_bytes), sample["id"], str(uuid.uuid4()), vault_key)
                raise AssertionError("Wrong vault ID should have failed")
            except ValueError:
                pass

        print("  [PASS] SVFILE01 samples (including empty file + tamper/trailing/AAD rejection)")

        # 6. Full SVBACK04 inspect, verify (password + recovery key), decrypt, and wrong-credential rejection
        expected_fixture = vectors["backup_fixture"]
        insp = inspect_backup(backup_path)
        assert insp["format_magic"] == expected_fixture["format_magic"] == BACKUP_MAGIC
        assert insp["vault_id"] == vault_id
        assert insp["config_version"] == expected_fixture["config_version"] == CONFIG_VERSION
        assert insp["suite"] == expected_fixture["suite"] == SUITE
        assert insp["kem_public_key_sha256"] == expected_fixture["kem_public_key_sha256"]
        assert insp["binding_hex"] == expected_fixture["binding_hex"]

        pw_report = verify_backup(backup_path, password=vectors["password"])
        extract_dir = td_path / "extracted"
        rec_report = verify_backup(backup_path, recovery_key=vectors["recovery_key_hex"], extract_dir=extract_dir)
        assert pw_report == rec_report

        assert pw_report["vault_name"] == expected_fixture["vault_name"]
        assert pw_report["file_count"] == expected_fixture["file_count"]
        assert pw_report["folder_count"] == expected_fixture["folder_count"]
        assert pw_report["trashed_count"] == expected_fixture["trashed_count"]
        assert pw_report["total_plaintext_bytes"] == expected_fixture["total_plaintext_bytes"]
        assert pw_report["favorites_count"] == expected_fixture["favorites_count"]
        assert pw_report["recents_count"] == expected_fixture["recents_count"]
        assert pw_report["tags_count"] == expected_fixture["tags_count"]
        assert pw_report["collections_count"] == expected_fixture["collections_count"]

        by_id = {f["id"]: f for f in pw_report["files"]}
        for ef in expected_fixture["files"]:
            actual = by_id[ef["id"]]
            assert actual["sha256"] == ef["sha256"]
            assert actual["relative_path"] == ef["relative_path"]
            extracted_bytes = (extract_dir / actual["relative_path"]).read_bytes()
            assert hashlib.sha256(extracted_bytes).hexdigest() == ef["sha256"]

        # Negative: wrong password must fail
        try:
            verify_backup(backup_path, password="wrong-password")
            raise AssertionError("Wrong password should have failed")
        except Exception:
            pass

        # Negative: wrong recovery key must fail
        try:
            verify_backup(backup_path, recovery_key="00" * 32)
            raise AssertionError("Wrong recovery key should have failed")
        except Exception:
            pass

        # Negative: earlier envelopes and tampered format 3 fields must fail
        original = backup_path.read_bytes()
        relabeled = td_path / "relabeled.svback"
        for old in (b"SVBACK01", b"SVBACK02", b"SVBACK03"):
            relabeled.write_bytes(old + original[8:])
            try:
                inspect_backup(relabeled)
                raise AssertionError(f"{old.decode()} should have been rejected")
            except ValueError:
                pass
        binding_b64 = base64.b64encode(bytes.fromhex(expected_fixture["binding_hex"]))
        flipped = bytearray(bytes.fromhex(expected_fixture["binding_hex"]))
        flipped[0] ^= 1
        tampered = original.replace(binding_b64, base64.b64encode(bytes(flipped)), 1)
        assert tampered != original and len(tampered) == len(original)
        tampered_path = td_path / "tampered.svback"
        tampered_path.write_bytes(tampered)
        inspect_backup(tampered_path)  # Shape is still valid; only the key-bound check fails.
        try:
            verify_backup(tampered_path, password=vectors["password"])
            raise AssertionError("Tampered format 3 binding should have failed")
        except ValueError:
            pass

        print("  [PASS] SVBACK04 full archive verification + decryption (password & recovery key, multi-chunk, sidecars)")
        print("  [PASS] Format 3 config binding; SVBACK01-03 and tampered binding rejected")

    print("ALL INDEPENDENT VERIFICATION CHECKS PASSED.")


# ---------------------------------------------------------------------------
# CLI Entry Point
# ---------------------------------------------------------------------------

def _resolve_credentials(args) -> Tuple[Optional[str], Optional[str]]:
    pw = args.password
    rec = args.recovery_key
    if args.password_env:
        pw = os.environ.get(args.password_env)
        if not pw:
            raise ValueError(f"Environment variable {args.password_env} is empty or unset")
    if args.recovery_key_env:
        rec = os.environ.get(args.recovery_key_env)
        if not rec:
            raise ValueError(f"Environment variable {args.recovery_key_env} is empty or unset")
    if pw is None and rec is None:
        pw = getpass.getpass("Vault password: ")
    return pw, rec


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Independent SecureVault backup inspector, verifier, and decryptor."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_inspect = sub.add_parser("inspect", help="Inspect unencrypted envelope and config.json metadata")
    p_inspect.add_argument("backup", type=pathlib.Path)

    for name, help_text in [
        ("verify", "Authenticate and verify every file in an encrypted backup"),
        ("decrypt", "Authenticate, verify, and decrypt an encrypted backup to a directory"),
    ]:
        p = sub.add_parser(name, help=help_text)
        p.add_argument("backup", type=pathlib.Path)
        p.add_argument("--password", default=None)
        p.add_argument("--password-env", default=None)
        p.add_argument("--recovery-key", default=None)
        p.add_argument("--recovery-key-env", default=None)
        if name == "decrypt":
            p.add_argument("--output", "-o", type=pathlib.Path, required=True)

    p_test = sub.add_parser("self-test", help="Run cross-implementation verification against golden vectors")
    p_test.add_argument(
        "--vectors-dir",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent.parent / "vectors",
    )

    args = parser.parse_args()
    try:
        if args.command == "inspect":
            info = inspect_backup(args.backup)
            print(f"Format:       {info['format_magic']} (v{info['version']})")
            print(f"Vault ID:     {info['vault_id']}")
            print(f"Config ver:   {info['config_version']} ({info['suite']})")
            print(f"PBKDF2:       HMAC-SHA256, {info['pbkdf2_rounds']} rounds, salt={info['salt_hex']}")
            print(f"Entries:      {info['entry_count']}")
            for rec in info["records"]:
                print(f"  - {rec['path']} ({rec['size']} bytes)")
            return 0

        if args.command in ("verify", "decrypt"):
            if not HAS_CRYPTOGRAPHY:
                print(
                    "Note: using pure-Python AES-256-GCM fallback. Install `cryptography` (pip install cryptography) for fast decryption of large backups.",
                    file=sys.stderr,
                )
            pw, rec = _resolve_credentials(args)
            extract_dir = args.output if args.command == "decrypt" else None
            report = verify_backup(args.backup, password=pw, recovery_key=rec, extract_dir=extract_dir)
            label = "DECRYPTED & VERIFIED OK" if extract_dir else "VERIFIED OK"
            print(f"{label} ({report['format_magic']})")
            print(f"Vault:        {report['vault_name']} ({report['vault_id']})")
            print(
                f"Summary:      {report['file_count']} files, {report['folder_count']} folders, "
                f"{report['trashed_count']} trashed, {report['total_plaintext_bytes']} plaintext bytes"
            )
            print(
                f"Metadata:     {report['favorites_count']} favorites, {report['recents_count']} recents, "
                f"{report['tags_count']} tags, {report['collections_count']} collections"
            )
            for f in report["files"]:
                print(f"  [OK] {f['sha256']}  {f['size']} B  {f['relative_path']}")
            if extract_dir:
                print(f"Output dir:   {extract_dir}")
            return 0

        if args.command == "self-test":
            run_self_test(args.vectors_dir)
            return 0
    except (KeyError, TypeError, AttributeError) as exc:
        # A structurally damaged record: name the problem instead of printing a bare key.
        print(f"Error: The backup is damaged or incomplete (unexpected or missing field {exc})", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
