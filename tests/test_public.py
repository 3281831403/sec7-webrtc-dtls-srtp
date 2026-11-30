"""Public smoke tests for the DTLS-SRTP media path."""

from __future__ import annotations

import hashlib
import hmac

from dtlssrtp import (
    canonical_fingerprint,
    derive_keying_material,
    fingerprint_digest,
    parse_record_header,
    srtp_keystream,
    srtp_tag,
    unprotect_rtp,
)

MS = bytes(range(16))
SALT = bytes(range(14))
SSRC = 0x11223344


def record(content_type, payload, epoch=1, sequence=0):
    return (
        bytes([content_type])
        + b"\xfe\xfd"
        + epoch.to_bytes(2, "big")
        + sequence.to_bytes(6, "big")
        + len(payload).to_bytes(2, "big")
        + payload
    )


def session_for():
    material = derive_keying_material(MS, SALT, {"key_length": 16, "salt_length": 14})
    return {"key": material["client_key"], "salt": material["client_salt"]}


def protect(payload, sequence=1, ssrc=SSRC):
    session = session_for()
    header = (
        bytes([0x80, 96])
        + sequence.to_bytes(2, "big")
        + (0).to_bytes(4, "big")
        + ssrc.to_bytes(4, "big")
    )
    mask = srtp_keystream(session, ssrc, sequence, len(payload))
    body = bytes(left ^ right for left, right in zip(payload, mask))
    return header + body + srtp_tag(session, header, body)


def expand(secret, label, salt, length):
    out = b""
    counter = 1
    while len(out) < length:
        out += hmac.new(
            secret, label.encode("utf-8") + salt + bytes([counter]), hashlib.sha256
        ).digest()
        counter += 1
    return out[:length]


def test_fingerprint_is_uppercase_hex_pairs():
    digest = hashlib.sha256(b"abc").digest()
    expected = ":".join(f"{byte:02X}" for byte in digest)

    assert fingerprint_digest(b"abc") == expected


def test_fingerprint_must_cover_thirty_two_octets():
    try:
        canonical_fingerprint("ab:cd:ef:01")
    except ValueError:
        return
    raise AssertionError("a four octet fingerprint must be refused")


def test_keying_material_follows_label_and_counter():
    material = derive_keying_material(MS, SALT, {"key_length": 16, "salt_length": 14})

    assert material["client_key"] == expand(MS, "client key", SALT, 16)
    assert material["server_key"] == expand(MS, "server key", SALT, 16)
    assert material["client_salt"] == expand(MS, "client salt", SALT, 14)


def test_record_epoch_is_big_endian():
    data = record(22, b"hello", epoch=2, sequence=5)
    header = parse_record_header(data)

    assert header["epoch"] == 2
    assert header["sequence"] == 5
    assert header["length"] == 5


def test_replayed_packet_is_refused():
    state = {}
    packet = protect(b"media")

    assert unprotect_rtp(packet, session_for(), state)["ok"] is True
    again = unprotect_rtp(packet, session_for(), state)
    assert again["ok"] is False
    assert again["reason"] == "replay"