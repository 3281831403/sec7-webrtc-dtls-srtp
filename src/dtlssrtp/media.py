"""DTLS-SRTP media path: record framing, transcript, fingerprints and SRTP.

A datagram arrives carrying one or more DTLS records. The handshake transcript
is hashed and compared with the fingerprint that was signalled out of band, the
media keys are expanded from the master secret, and every SRTP packet walks the
same ordered stages: length, version, authentication tag, replay window, decrypt.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping

RECORD_TYPES = {
    20: "change_cipher_spec",
    21: "alert",
    22: "handshake",
    23: "application_data",
}
DTLS_VERSION = b"\xfe\xfd"
HEADER_LEN = 13
RTP_HEADER_LEN = 12
TAG_LEN = 10
WINDOW = 64


def _fail(reason):
    return {
        "ok": False,
        "reason": reason,
        "payload": None,
        "ssrc": None,
        "sequence": None,
    }


def parse_record_header(data):
    """Read one DTLS record header and prove the body is fully present.

    The declared length must match the bytes that follow the header exactly:
    a single missing byte is truncation, a single extra byte is malformed.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("record must be bytes")
    if len(data) < HEADER_LEN:
        raise ValueError("record header is truncated")
    content_type = data[0]
    if content_type not in RECORD_TYPES:
        raise ValueError("unknown record content type")
    version = bytes(data[1:3])
    if version != DTLS_VERSION:
        raise ValueError("unsupported record version")
    epoch = int.from_bytes(data[3:5], "big")
    sequence = int.from_bytes(data[5:11], "big")
    length = int.from_bytes(data[11:13], "big")
    if length != len(data) - HEADER_LEN:
        raise ValueError("record body is truncated")
    return {
        "content_type": content_type,
        "version": version,
        "epoch": epoch,
        "sequence": sequence,
        "length": length,
    }


def parse_records(data):
    """Walk every record in one datagram; records must be back to back.

    Trailing bytes that cannot form another header, and a final record whose
    declared body runs past the datagram, are both rejected.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("datagram must be bytes")
    records = []
    offset = 0
    total = len(data)
    while offset < total:
        remaining = total - offset
        if remaining < HEADER_LEN:
            raise ValueError("trailing bytes shorter than a record header")
        length = int.from_bytes(data[offset + 11 : offset + 13], "big")
        if remaining < HEADER_LEN + length:
            raise ValueError("record body is truncated")
        chunk = bytes(data[offset : offset + HEADER_LEN + length])
        header = parse_record_header(chunk)
        records.append((header, chunk[HEADER_LEN:]))
        offset += HEADER_LEN + length
    return records


def handshake_transcript(payloads):
    """Concatenate handshake messages with their framing headers."""
    if not isinstance(payloads, (list, tuple)) or not payloads:
        raise ValueError("transcript needs at least one handshake payload")
    out = bytearray()
    for item in payloads:
        if not isinstance(item, Mapping):
            raise ValueError("handshake payload must be a mapping")
        msg_type = item.get("msg_type")
        body = item.get("body", b"")
        if isinstance(msg_type, bool) or not isinstance(msg_type, int):
            raise ValueError("handshake msg_type must be an integer")
        if not 0 <= msg_type <= 255:
            raise ValueError("handshake msg_type must be a single byte")
        if not isinstance(body, (bytes, bytearray)):
            raise ValueError("handshake body must be bytes")
        if len(body) > 0xFFFFFF:
            raise ValueError("handshake body is too long for its length prefix")
        out.append(msg_type)
        out.extend(len(body).to_bytes(3, "big"))
        out.extend(body)
    return bytes(out)


def fingerprint_digest(der):
    """Return the SHA-256 fingerprint of DER bytes as uppercase hex pairs."""
    if not isinstance(der, (bytes, bytearray)) or not der:
        raise ValueError("certificate must be non-empty DER bytes")
    digest = hashlib.sha256(bytes(der)).digest()
    return ":".join(f"{byte:02X}" for byte in digest)


def canonical_fingerprint(value):
    """Normalise a signalled fingerprint and prove it covers 32 octets."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("fingerprint must be a non-empty string")
    cleaned = "".join(value.split()).replace(":", "").upper()
    if len(cleaned) != 64:
        raise ValueError("fingerprint must cover exactly 32 octets")
    if any(char not in "0123456789ABCDEF" for char in cleaned):
        raise ValueError("fingerprint must be hexadecimal")
    return ":".join(cleaned[index : index + 2] for index in range(0, 64, 2))


def _expand(secret, label, salt, length):
    out = b""
    counter = 1
    while len(out) < length:
        material = label.encode("utf-8") + salt + bytes([counter])
        out += hmac.new(secret, material, hashlib.sha256).digest()
        counter += 1
    return out[:length]


def derive_keying_material(master_secret, master_salt, policy):
    """Expand the four SRTP keys from the master secret and salt."""
    if not isinstance(policy, Mapping):
        raise ValueError("policy must be a mapping")
    if not isinstance(master_secret, (bytes, bytearray)) or not master_secret:
        raise ValueError("master secret must be non-empty bytes")
    if not isinstance(master_salt, (bytes, bytearray)) or not master_salt:
        raise ValueError("master salt must be non-empty bytes")
    key_length = policy.get("key_length", 16)
    salt_length = policy.get("salt_length", 14)
    if isinstance(key_length, bool) or not isinstance(key_length, int) or key_length <= 0:
        raise ValueError("key_length must be a positive integer")
    if isinstance(salt_length, bool) or not isinstance(salt_length, int) or salt_length <= 0:
        raise ValueError("salt_length must be a positive integer")
    secret = bytes(master_secret)
    salt = bytes(master_salt)
    return {
        "client_key": _expand(secret, "client key", salt, key_length),
        "server_key": _expand(secret, "server key", salt, key_length),
        "client_salt": _expand(secret, "client salt", salt, salt_length),
        "server_salt": _expand(secret, "server salt", salt, salt_length),
    }


def _session_material(session):
    if not isinstance(session, Mapping):
        raise ValueError("session must be a mapping")
    key = session.get("key")
    salt = session.get("salt")
    if not isinstance(key, (bytes, bytearray)) or not key:
        raise ValueError("session needs a non-empty key")
    if not isinstance(salt, (bytes, bytearray)) or not salt:
        raise ValueError("session needs a non-empty salt")
    return bytes(key), bytes(salt)


def srtp_tag(session, header, payload):
    """Authentication tag over the packet header, payload and salt."""
    key, salt = _session_material(session)
    for part in (header, payload):
        if not isinstance(part, (bytes, bytearray)):
            raise ValueError("header and payload must be bytes")
    mac = hmac.new(
        key, bytes(header) + bytes(payload) + salt, hashlib.sha256
    ).digest()
    return mac[:TAG_LEN]


def srtp_keystream(session, ssrc, index, length):
    """Deterministic keystream bound to the stream and the packet index."""
    key, salt = _session_material(session)
    for name, value in (("ssrc", ssrc), ("index", index)):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"{name} must be a non-negative integer")
    if length < 0:
        raise ValueError("length must not be negative")
    out = b""
    counter = 0
    while len(out) < length:
        material = (
            salt
            + ssrc.to_bytes(4, "big")
            + index.to_bytes(6, "big")
            + counter.to_bytes(4, "big")
        )
        out += hmac.new(key, material, hashlib.sha256).digest()
        counter += 1
    return out[:length]


def unprotect_rtp(packet, session, state):
    """Validate and decrypt one SRTP packet against a sliding replay window.

    Stages run in a fixed order: length, version, authentication tag, replay
    window, decrypt. The window only advances once every stage succeeds, so a
    rejected packet never consumes window state.
    """
    if not isinstance(packet, (bytes, bytearray)):
        raise ValueError("packet must be bytes")
    if not isinstance(state, dict):
        raise ValueError("state must be a mutable mapping")
    # Stage 1: length.
    if len(packet) < RTP_HEADER_LEN + TAG_LEN:
        return _fail("packet")
    header = bytes(packet[:RTP_HEADER_LEN])
    body = bytes(packet[RTP_HEADER_LEN:-TAG_LEN])
    tag = bytes(packet[-TAG_LEN:])
    # Stage 2: version.
    if header[0] >> 6 != 2:
        return _fail("version")
    sequence = int.from_bytes(header[2:4], "big")
    ssrc = int.from_bytes(header[8:12], "big")
    # Stage 3: authentication tag (covers header, payload and salt).
    if not hmac.compare_digest(srtp_tag(session, header, body), tag):
        return _fail("tag")

    # Stage 4: replay window. Compute the candidate window state without
    # touching ``state`` so a later failure cannot consume window state.
    highest = state.get("highest", -1)
    bitmap = state.get("bitmap", 0)
    if sequence > highest:
        shift = sequence - highest
        if shift >= WINDOW:
            candidate_bitmap = 0
        else:
            candidate_bitmap = (bitmap << shift) & ((1 << WINDOW) - 1)
        candidate_bitmap |= 1
        candidate_highest = sequence
    else:
        offset = highest - sequence
        if offset >= WINDOW:
            return _fail("replay")
        if bitmap & (1 << offset):
            return _fail("replay")
        candidate_bitmap = bitmap | (1 << offset)
        candidate_highest = highest

    # Stage 5: decrypt. Only now is the window allowed to advance.
    keystream = srtp_keystream(session, ssrc, sequence, len(body))
    payload = bytes(left ^ right for left, right in zip(body, keystream))
    state["highest"] = candidate_highest
    state["bitmap"] = candidate_bitmap
    return {
        "ok": True,
        "reason": None,
        "payload": payload,
        "ssrc": ssrc,
        "sequence": sequence,
    }