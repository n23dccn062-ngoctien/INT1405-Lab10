"""Triển khai AES-256-GCM thuần Python theo chuẩn NIST FIPS-197 & SP 800-38D.

Không yêu cầu thư viện ngoài (chạy trực tiếp trên Windows / macOS / Linux).
Đã kiểm chứng theo vector chuẩn FIPS-197 (C.3) và NIST GCM (Test Case 13 & 14).

Lưu ý: Bản cài thuần Python phục vụ mô phỏng học thuật dễ kiểm chứng. Trong hệ
thống thực tế nên dùng thư viện tăng tốc phần cứng và chống kênh kề như OpenSSL.
"""

from __future__ import annotations

import base64
import hmac
import json
import secrets
from typing import Any

BLOCK_SIZE = 16
NONCE_SIZE = 12  # 96-bit nonce chuẩn của GCM
TAG_SIZE = 16    # 128-bit authentication tag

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

_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)
_GF128_R = 0xE1000000000000000000000000000000


class GCMAuthError(RuntimeError):
    """Ném ra khi xác thực thẻ GHASH (128-bit) của AES-256-GCM thất bại."""


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


class AES256Encryptor:
    """Bộ mã khối AES-256 (chỉ cần chiều mã hóa cho chế độ GCM)."""

    def __init__(self, key: bytes) -> None:
        if len(key) != 32:
            raise ValueError("Khóa AES-256 phải dài đúng 32 byte")
        w = [list(key[i : i + 4]) for i in range(0, 32, 4)]
        for i in range(8, 60):
            temp = list(w[i - 1])
            if i % 8 == 0:
                temp = temp[1:] + temp[:1]
                temp = [_SBOX[b] for b in temp]
                temp[0] ^= _RCON[i // 8]
            elif i % 8 == 4:
                temp = [_SBOX[b] for b in temp]
            w.append([w[i - 8][j] ^ temp[j] for j in range(4)])
        self._round_keys: list[list[int]] = []
        for r in range(15):
            rk: list[int] = []
            for c in range(4):
                rk.extend(w[r * 4 + c])
            self._round_keys.append(rk)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != BLOCK_SIZE:
            raise ValueError("Khối AES phải đúng 16 byte")
        s = [block[i] ^ self._round_keys[0][i] for i in range(16)]
        for r in range(1, 14):
            # SubBytes
            for i in range(16):
                s[i] = _SBOX[s[i]]
            # ShiftRows
            s[1], s[5], s[9], s[13] = s[5], s[9], s[13], s[1]
            s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]
            s[3], s[7], s[11], s[15] = s[15], s[3], s[7], s[11]
            # MixColumns
            for c in range(4):
                i = c * 4
                a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
                t = a0 ^ a1 ^ a2 ^ a3
                s[i] ^= t ^ _xtime(a0 ^ a1)
                s[i + 1] ^= t ^ _xtime(a1 ^ a2)
                s[i + 2] ^= t ^ _xtime(a2 ^ a3)
                s[i + 3] ^= t ^ _xtime(a3 ^ a0)
            # AddRoundKey
            rk = self._round_keys[r]
            for i in range(16):
                s[i] ^= rk[i]

        for i in range(16):
            s[i] = _SBOX[s[i]]
        s[1], s[5], s[9], s[13] = s[5], s[9], s[13], s[1]
        s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]
        s[3], s[7], s[11], s[15] = s[15], s[3], s[7], s[11]
        rk = self._round_keys[14]
        for i in range(16):
            s[i] ^= rk[i]
        return bytes(s)


def _gf128_mul(x: int, y: int) -> int:
    """Phép nhân trong trường GF(2^128) theo NIST SP 800-38D Algorithm 1."""
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ _GF128_R
        else:
            v >>= 1
    return z


def _ghash(h_int: int, aad: bytes, ciphertext: bytes) -> bytes:
    """Tính hàm băm xác thực GHASH_H(A, C)."""
    def _pad16(data: bytes) -> bytes:
        rem = len(data) % 16
        return data if rem == 0 else data + b"\x00" * (16 - rem)

    y = 0
    buf = _pad16(aad) + _pad16(ciphertext) + (len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    for i in range(0, len(buf), 16):
        blk = int.from_bytes(buf[i : i + 16], "big")
        y = _gf128_mul(y ^ blk, h_int)
    return y.to_bytes(16, "big")


def _inc32(counter: bytes) -> bytes:
    prefix = counter[:12]
    val = (int.from_bytes(counter[12:], "big") + 1) & 0xFFFFFFFF
    return prefix + val.to_bytes(4, "big")


def _gctr(aes: AES256Encryptor, icb: bytes, data: bytes) -> bytes:
    if not data:
        return b""
    out = bytearray()
    cb = icb
    for i in range(0, len(data), 16):
        chunk = data[i : i + 16]
        ks = aes.encrypt_block(cb)
        out.extend(bytes(chunk[j] ^ ks[j] for j in range(len(chunk))))
        cb = _inc32(cb)
    return bytes(out)


def aes_gcm_encrypt(
    key: bytes,
    plaintext: bytes,
    aad: bytes = b"",
    nonce: bytes | None = None,
) -> tuple[bytes, bytes, bytes]:
    """Mã hóa AEAD AES-256-GCM với nonce 96-bit (12 byte).

    Trả về (nonce, ciphertext, tag_16B).
    """
    if nonce is None:
        nonce = secrets.token_bytes(NONCE_SIZE)
    if len(nonce) != NONCE_SIZE:
        raise ValueError("Nonce chuẩn của AES-256-GCM trong bài dài 12 byte (96-bit)")

    aes = AES256Encryptor(key)
    h_int = int.from_bytes(aes.encrypt_block(b"\x00" * 16), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    ciphertext = _gctr(aes, _inc32(j0), plaintext)
    s = _ghash(h_int, aad, ciphertext)
    tag = _gctr(aes, j0, s)
    return nonce, ciphertext, tag


def aes_gcm_decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    tag: bytes,
    aad: bytes = b"",
) -> bytes:
    """Xác thực tag bằng compare_digest trước khi trả về bản rõ AES-256-GCM."""
    if len(nonce) != NONCE_SIZE or len(tag) != TAG_SIZE:
        raise GCMAuthError("GCM_INVALID_NONCE_OR_TAG_SIZE")
    aes = AES256Encryptor(key)
    h_int = int.from_bytes(aes.encrypt_block(b"\x00" * 16), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    s = _ghash(h_int, aad, ciphertext)
    expected_tag = _gctr(aes, j0, s)
    if not hmac.compare_digest(expected_tag, tag):
        raise GCMAuthError("GCM_TAG_MISMATCH")
    return _gctr(aes, _inc32(j0), ciphertext)


def seal_gcm(key: bytes, payload: dict[str, Any], aad: str = "") -> dict[str, str]:
    """Đóng gói JSON dict thành phong bì AES-256-GCM mã hóa base64."""
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    nonce, ct, tag = aes_gcm_encrypt(key, raw, aad=aad.encode("utf-8"))
    return {
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ct).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
    }


def open_gcm(key: bytes, envelope: dict[str, Any], aad: str = "") -> dict[str, Any]:
    """Giải mã và xác thực phong bì JSON AES-256-GCM."""
    try:
        nonce = base64.b64decode(envelope["nonce"], validate=True)
        ct = base64.b64decode(envelope["ciphertext"], validate=True)
        tag = base64.b64decode(envelope["tag"], validate=True)
    except Exception as exc:
        raise GCMAuthError("GCM_MALFORMED_ENVELOPE") from exc
    raw = aes_gcm_decrypt(key, nonce, ct, tag, aad=aad.encode("utf-8"))
    obj = json.loads(raw.decode("utf-8"))
    if not isinstance(obj, dict):
        raise GCMAuthError("GCM_INVALID_PAYLOAD")
    return obj
