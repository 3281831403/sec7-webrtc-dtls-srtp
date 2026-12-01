"""Regression tests for the Tuesday media-path incidents."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from dtlssrtp import (
    canonical_fingerprint,
    derive_keying_material,
    fingerprint_digest,
    handshake_transcript,
    parse_record_header,
    parse_records,
    srtp_keystream,
    srtp_tag,
    unprotect_rtp,
)
from dtlssrtp.media import HEADER_LEN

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


# --- 1. record framing -------------------------------------------------------

def test_declared_length_one_byte_short_is_truncation():
    good = record(22, b"x" * 40)
    # Keep 39 body bytes while the header still declares 40.
    datagram = good[: HEADER_LEN + 39]
    with pytest.raises(ValueError):
        parse_record_header(datagram)
    with pytest.raises(ValueError):
        parse_records(datagram)


def test_extra_body_byte_is_rejected():
    good = record(22, b"x" * 5)
    with pytest.raises(ValueError):
        parse_record_header(good + b"y")


def test_two_records_in_one_datagram_parse_back_to_back():
    first = record(22, b"first", sequence=1)
    second = record(23, b"second", sequence=2)
    records = parse_records(first + second)
    assert len(records) == 2
    assert records[0][1] == b"first"
    assert records[1][1] == b"second"


def test_trailing_padding_is_rejected():
    first = record(22, b"first", sequence=1)
    second = record(23, b"second", sequence=2)
    with pytest.raises(ValueError):
        parse_records(first + second + b"\x00" * 5)


def test_trailing_bytes_shorter_than_a_header_are_rejected():
    first = record(22, b"first")
    with pytest.raises(ValueError):
        parse_records(first + b"\x00\x01\x02")


def test_epoch_is_big_endian():
    datagram = record(20, b"", epoch=0x0102)
    assert parse_record_header(datagram)["epoch"] == 0x0102


# --- 2. handshake transcript -------------------------------------------------

def test_transcript_uses_three_byte_length_prefix_in_arrival_order():
    transcript = handshake_transcript(
        [
            {"msg_type": 1, "body": b"abc"},
            {"msg_type": 2, "body": b"x" * 300},
        ]
    )
    assert transcript[:4] == bytes([1]) + (3).to_bytes(3, "big")
    assert transcript[4:7] == b"abc"
    assert transcript[7:11] == bytes([2]) + (300).to_bytes(3, "big")
    assert transcript[11:] == b"x" * 300


# --- 3. fingerprints ---------------------------------------------------------

def test_digest_fingerprint_is_uppercase_colon_hex():
    digest = hashlib.sha256(b"abc").digest()
    expected = ":".join(f"{byte:02X}" for byte in digest)
    assert fingerprint_digest(b"abc") == expected
    assert all(part == part.upper() for part in expected.split(":"))


def test_canonical_accepts_lowercase_whitespace_and_colons():
    digest = hashlib.sha256(b"abc").hexdigest().upper()
    spaced = " ".join(digest[i : i + 2] for i in range(0, 64, 2)).lower()
    canonical = canonical_fingerprint(spaced)
    assert canonical == ":".join(digest[i : i + 2] for i in range(0, 64, 2))


def test_canonical_rejects_short_and_non_hex_fingerprints():
    with pytest.raises(ValueError):
        canonical_fingerprint("ab:cd:ef:01")  # four octets only
    with pytest.raises(ValueError):
        canonical_fingerprint("zz" * 32)
    with pytest.raises(ValueError):
        canonical_fingerprint("a" * 63)


# --- 4. keying material ------------------------------------------------------

def test_client_and_server_labels_are_not_swapped():
    material = derive_keying_material(MS, SALT, {"key_length": 16, "salt_length": 14})

    def expand(label, length):
        out = b""
        counter = 1
        while len(out) < length:
            out += hmac.new(
                MS, label.encode() + SALT + bytes([counter]), hashlib.sha256
            ).digest()
            counter += 1
        return out[:length]

    assert material["client_key"] == expand("client key", 16)
    assert material["server_key"] == expand("server key", 16)
    assert material["client_salt"] == expand("client salt", 14)
    assert material["server_salt"] == expand("server salt", 14)
    assert material["client_key"] != material["server_key"]


def test_key_and_salt_lengths_come_from_policy():
    material = derive_keying_material(MS, SALT, {"key_length": 24, "salt_length": 10})
    assert len(material["client_key"]) == 24
    assert len(material["server_key"]) == 24
    assert len(material["client_salt"]) == 10
    assert len(material["server_salt"]) == 10


# --- 5. SRTP protection ------------------------------------------------------

def test_modified_ssrc_fails_authentication():
    packet = bytearray(protect(b"media"))
    packet[8] ^= 0x01
    result = unprotect_rtp(bytes(packet), session_for(), {})
    assert result["ok"] is False
    assert result["reason"] == "tag"


def test_replayed_packet_is_refused_three_times():
    state = {}
    packet = protect(b"media")
    assert unprotect_rtp(packet, session_for(), state)["ok"] is True
    for _ in range(3):
        again = unprotect_rtp(packet, session_for(), state)
        assert again["ok"] is False
        assert again["reason"] == "replay"


def test_old_sequence_outside_window_is_refused():
    state = {}
    assert unprotect_rtp(protect(b"a", sequence=100), session_for(), state)["ok"] is True
    stale = unprotect_rtp(protect(b"b", sequence=10), session_for(), state)
    assert stale["ok"] is False
    assert stale["reason"] == "replay"


def test_window_slides_forward_for_higher_sequence():
    state = {}
    assert unprotect_rtp(protect(b"a", sequence=5), session_for(), state)["ok"] is True
    assert unprotect_rtp(protect(b"b", sequence=8), session_for(), state)["ok"] is True
    assert state["highest"] == 8
    # Sequence 5 is remembered inside the window and must now replay-fail.
    again = unprotect_rtp(protect(b"a", sequence=5), session_for(), state)
    assert again["ok"] is False
    assert again["reason"] == "replay"


def test_failed_tag_does_not_consume_window_state():
    state = {}
    good = protect(b"media", sequence=7)
    forged = bytearray(good)
    forged[-1] ^= 0xFF
    rejected = unprotect_rtp(bytes(forged), session_for(), state)
    assert rejected["ok"] is False
    assert state == {}
    # The genuine packet with the same sequence still succeeds once.
    assert unprotect_rtp(good, session_for(), state)["ok"] is True
    assert state["highest"] == 7


def test_bad_version_is_rejected_before_window_changes():
    state = {}
    packet = bytearray(protect(b"media"))
    packet[0] = 0x40  # version 1
    result = unprotect_rtp(bytes(packet), session_for(), state)
    assert result["ok"] is False
    assert result["reason"] == "version"
    assert state == {}


def test_short_packet_is_rejected_on_length_stage():
    result = unprotect_rtp(b"\x80" * 5, session_for(), {})
    assert result["ok"] is False
    assert result["reason"] == "packet"
