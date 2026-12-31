#!/usr/bin/env python3
"""Independent Python standard-library verifier for Kleion v1 test vectors.

Uses zero third-party packages (`hashlib`, `hmac`, `json`, `struct`) to
independently recompute and cross-check `spec/vectors/*.json` against
`spec/format.md` without relying on any Rust crate code.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "spec" / "vectors"

KEYFILE_MAGIC = b"KLKEY\x00\x01\x00"
BECH32M_CONST = 0x2BC830A3
BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def hkdf_sha256(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def encode_cbor_uint(major: int, n: int) -> bytes:
    prefix = major << 5
    if n < 24:
        return bytes([prefix | n])
    if n < 256:
        return bytes([prefix | 24, n])
    if n < 65536:
        return bytes([prefix | 25]) + struct.pack(">H", n)
    if n < 2**32:
        return bytes([prefix | 26]) + struct.pack(">I", n)
    return bytes([prefix | 27]) + struct.pack(">Q", n)


def encode_dcbor_atom(val: object) -> bytes:
    if isinstance(val, int) and val >= 0:
        return encode_cbor_uint(0, val)
    if isinstance(val, str):
        b = val.encode("utf-8")
        return encode_cbor_uint(3, len(b)) + b
    raise TypeError(f"unsupported test atom: {val!r}")


def encode_dcbor_map(entries: list[list[object]]) -> bytes:
    encoded_pairs = [(encode_dcbor_atom(k), encode_dcbor_atom(v)) for k, v in entries]
    # RFC 8949 §4.2.1: sort by encoded key byte length, then lexicographically
    encoded_pairs.sort(key=lambda kv: (len(kv[0]), kv[0]))
    out = bytearray(encode_cbor_uint(5, len(encoded_pairs)))
    for k_bytes, v_bytes in encoded_pairs:
        out.extend(k_bytes)
        out.extend(v_bytes)
    return bytes(out)


def bech32_polymod(values: list[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (b >> i) & 1:
                chk ^= gen[i]
    return chk


def bech32m_encode_grouped(hrp: str, data: bytes) -> str:
    acc, bits, data5 = 0, 0, []
    for byte in data:
        acc = (acc << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            data5.append((acc >> bits) & 31)
    if bits:
        data5.append((acc << (5 - bits)) & 31)
    hrp_exp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    pm = bech32_polymod(hrp_exp + data5 + [0] * 6) ^ BECH32M_CONST
    chk = [(pm >> (5 * (5 - i))) & 31 for i in range(6)]
    payload_str = "".join(BECH32_CHARSET[d] for d in data5 + chk)
    groups = [payload_str[i : i + 4] for i in range(0, len(payload_str), 4)]
    return f"{hrp}1-" + "-".join(groups)


def verify_01_hkdf() -> None:
    doc = json.loads((VECTORS / "01-kdf-and-hkdf.json").read_text(encoding="utf-8"))
    for case in doc["cases"]:
        inp = case["input"]
        exp = case["expected"]
        vu = bytes.fromhex(inp["vault_uuid"])
        sid = bytes.fromhex(inp["slot_id"])
        k1 = bytes.fromhex(inp["k1"])
        m = bytes.fromhex(inp["m"])
        vk = bytes.fromhex(inp["vk"])
        rec = bytes.fromhex(inp["recovery_key"])

        checks = {
            "k2_fido2": hkdf_sha256(vu, bytes.fromhex(inp["raw_fido2"]), b"kleion/v1/k2/\x02" + sid, 32),
            "k2_yubikey": hkdf_sha256(vu, bytes.fromhex(inp["raw_yubikey"]), b"kleion/v1/k2/\x03" + sid, 32),
            "k2_keyfile": hkdf_sha256(vu, bytes.fromhex(inp["raw_keyfile"]), b"kleion/v1/k2/\x04" + sid, 32),
            "kek_tier1": hkdf_sha256(vu, k1, b"kleion/v1/kek-tier1", 32),
            "kek_tier2": hkdf_sha256(vu, k1 + m, b"kleion/v1/kek-tier2", 32),
            "k_recovery": hkdf_sha256(vu, rec, b"kleion/v1/k-recovery", 32),
            "k_item": hkdf_sha256(vu, vk, b"kleion/v1/k-item", 32),
            "k_meta": hkdf_sha256(vu, vk, b"kleion/v1/k-meta", 32),
            "k_mac": hkdf_sha256(vu, vk, b"kleion/v1/k-mac", 32),
        }
        for field, actual in checks.items():
            assert actual.hex() == exp[field], f"01/{case['name']}/{field} mismatch"
    print("OK: 01-kdf-and-hkdf.json (9 HKDF vectors verified)")


def verify_03_commit_dcbor_frames() -> None:
    doc = json.loads((VECTORS / "03-item-commit-aead.json").read_text(encoding="utf-8"))
    for case in doc["commit_cases"]:
        okm = hkdf_sha256(
            bytes.fromhex(case["nonce"]),
            bytes.fromhex(case["key"]),
            case["domain_info"].encode("utf-8"),
            64,
        )
        assert okm[:32].hex() == case["expected_k_enc"], f"k_enc mismatch: {case['name']}"
        assert okm[32:].hex() == case["expected_k_cmt"], f"k_cmt mismatch: {case['name']}"

    for case in doc["dcbor_cases"]:
        actual = encode_dcbor_map(case["entries"]).hex()
        assert actual == case["expected_hex"], f"dCBOR mismatch: {case['name']}"

    for case in doc["frame_padding_cases"]:
        n = case["payload_len"]
        unpadded = 4 + n
        rem = unpadded % 256
        total = max(256, unpadded) if rem == 0 else unpadded + (256 - rem)
        assert total == case["expected_frame_len"], f"frame padding mismatch for {n}"
    print("OK: 03-item-commit-aead.json (commit, dCBOR, and 256B frame vectors verified)")


def verify_05_keyfile_and_recovery() -> None:
    doc = json.loads((VECTORS / "05-keyfile-and-recovery.json").read_text(encoding="utf-8"))
    for case in doc["keyfile_cases"]:
        payload = bytes.fromhex(case["payload"])
        head = KEYFILE_MAGIC + payload
        kf = head + hashlib.sha256(head).digest()[:8]
        assert len(kf) == 48
        assert kf.hex() == case["expected_keyfile_48b"]
        assert hashlib.sha256(payload).digest().hex() == case["expected_raw_factor_output"]

    for case in doc["recovery_cases"]:
        rec_bytes = bytes.fromhex(case["recovery_key"])
        encoded = bech32m_encode_grouped(case["hrp"], rec_bytes)
        assert encoded == case["expected_grouped_bech32m"]
    print("OK: 05-keyfile-and-recovery.json (keyfile 48B and Bech32m recovery vectors verified)")


def verify_06_negative_matrix() -> None:
    doc = json.loads((VECTORS / "06-negative-cases.json").read_text(encoding="utf-8"))
    ids = [c["id"] for c in doc["negative_cases"]]
    expected_ids = [f"N-{i:02d}" for i in range(1, 15)]
    assert ids == expected_ids, f"negative matrix incomplete: {ids}"
    print("OK: 06-negative-cases.json (N-01..N-14 complete)")


def main() -> int:
    verify_01_hkdf()
    verify_03_commit_dcbor_frames()
    verify_05_keyfile_and_recovery()
    verify_06_negative_matrix()
    print("ALL KLEION V1 INDEPENDENT VECTOR CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
