"""
Free Fire API/Payload Crypto & Protobuf Wire Inspector Helper.
Uses `cryptography` (already installed) for AES-128-CBC PKCS7 encrypt/decrypt
and a dependency-free Protobuf wire-format decoder for inspecting captured payloads.

Note: Garena rotates AES keys/IVs across OB updates; supply the key/IV extracted
from your target build (e.g., via Frida / binary analysis) to decrypt live traffic.
"""

from __future__ import annotations

from typing import Any

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def aes_cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes")
    if len(iv) != 16:
        raise ValueError("AES-CBC IV must be 16 bytes")
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def aes_cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes")
    if len(iv) != 16:
        raise ValueError("AES-CBC IV must be 16 bytes")
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
    raise ValueError("Truncated varint")


def decode_protobuf_wire(buf: bytes) -> list[dict[str, Any]]:
    """Decode raw Protobuf wire bytes into (field_number, wire_type, value) without .proto."""
    fields: list[dict[str, Any]] = []
    pos = 0
    while pos < len(buf):
        tag, pos = _read_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if wire_type == 0:  # Varint
            val, pos = _read_varint(buf, pos)
            fields.append({"field": field_num, "type": "varint", "value": val})
        elif wire_type == 1:  # 64-bit
            val_b = buf[pos : pos + 8]
            pos += 8
            fields.append({"field": field_num, "type": "fixed64", "value": val_b.hex()})
        elif wire_type == 2:  # Length-delimited
            ln, pos = _read_varint(buf, pos)
            chunk = buf[pos : pos + ln]
            pos += ln
            try:
                text = chunk.decode("utf-8")
                fields.append({"field": field_num, "type": "string/bytes", "value": text})
            except UnicodeDecodeError:
                fields.append({"field": field_num, "type": "bytes", "value": chunk.hex()})
        elif wire_type == 5:  # 32-bit
            val_b = buf[pos : pos + 4]
            pos += 4
            fields.append({"field": field_num, "type": "fixed32", "value": val_b.hex()})
        else:
            raise ValueError(f"Unsupported wire type {wire_type} at offset {pos}")
    return fields
