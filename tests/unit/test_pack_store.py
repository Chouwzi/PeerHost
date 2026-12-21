"""Unit tests for the immutable ``.phpack`` packfile engine and Local/S3 backends."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import re
import struct
import urllib.parse
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
import zstandard

import peerhost.server.pack_store as pack_store_mod
from peerhost.server.pack_store import (
    DEFAULT_PACK_TARGET_BYTES,
    PACK_FOOTER_MAGIC,
    PACK_ID_RE,
    PACK_MAGIC,
    PACK_VERSION,
    LocalPackBackend,
    PackBackend,
    PackBackendError,
    PackEntryMeta,
    PackFormatError,
    PackNotFoundError,
    PackStoreError,
    S3PackBackend,
    build_pack_bytes,
    decode_pack_slice,
    parse_pack_footer,
)
from peerhost.shared.files import EMPTY_BLAKE3, blake3_bytes
from peerhost.shared.phb1 import (
    BLOB_FLAG_RAW,
    BLOB_FLAG_ZSTD,
    MAX_PHB1_BLOB_BYTES,
)

VALID_PACK_ID = "0123456789abcdef0123456789abcdef"
VALID_PACK_ID_2 = "fedcba9876543210fedcba9876543210"
VALID_PACK_ID_3 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"


def _make_synthetic_pack(
    entries_payload: object,
    *,
    body_bytes: bytes = b"\x00" * 64,
    header: bytes = b"PHPK\x01\x00\x00\x00",
    footer_magic: bytes = PACK_FOOTER_MAGIC,
    override_footer_len: int | None = None,
    raw_footer_wire: bytes | None = None,
) -> bytes:
    """Construct a synthetic ``.phpack`` payload for adversarial parser testing."""
    if raw_footer_wire is None:
        footer_json = json.dumps(entries_payload, separators=(",", ":")).encode("utf-8")
        footer_wire = zstandard.ZstdCompressor(level=3).compress(footer_json)
    else:
        footer_wire = raw_footer_wire
    declared_len = len(footer_wire) if override_footer_len is None else override_footer_len
    trailer = struct.pack("!I4s", declared_len, footer_magic)
    return header + body_bytes + footer_wire + trailer


def _expected_sigv4_signature(
    *,
    method: str,
    canonical_uri: str,
    canonical_query: str,
    headers: dict[str, str],
    payload_hash: str,
    amz_date: str,
    region: str,
    secret_access_key: str,
) -> str:
    """Independent reference AWS SigV4 signature calculation for determinism tests."""
    date_stamp = amz_date[:8]
    scope = f"{date_stamp}/{region}/s3/aws4_request"
    sorted_headers = sorted((k.lower(), " ".join(v.strip().split())) for k, v in headers.items())
    canonical_headers = "".join(f"{k}:{v}\n" for k, v in sorted_headers)
    signed_headers = ";".join(k for k, _ in sorted_headers)
    canonical_request = "\n".join(
        (
            method,
            canonical_uri,
            canonical_query,
            canonical_headers,
            signed_headers,
            payload_hash,
        )
    )
    string_to_sign = "\n".join(
        (
            "AWS4-HMAC-SHA256",
            amz_date,
            scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        )
    )

    def _sign(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _sign(f"AWS4{secret_access_key}".encode(), date_stamp)
    k_region = _sign(k_date, region)
    k_service = _sign(k_region, "s3")
    k_signing = _sign(k_service, "aws4_request")
    return hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()


class TestPackConstantsAndWireFormat:
    """Tests for ``.phpack`` constants, building, footer parsing, and slice decoding."""

    def test_exported_constants_and_exception_hierarchy(self) -> None:
        assert PACK_MAGIC == b"PHPK"
        assert PACK_FOOTER_MAGIC == b"PKFT"
        assert PACK_VERSION == 1
        assert DEFAULT_PACK_TARGET_BYTES == 16 * 1024 * 1024
        assert PACK_ID_RE == r"^[0-9a-f]{32}$"
        assert re.fullmatch(PACK_ID_RE, VALID_PACK_ID) is not None
        assert re.fullmatch(PACK_ID_RE, "A" * 32) is None

        assert issubclass(PackFormatError, PackStoreError)
        assert issubclass(PackBackendError, PackStoreError)
        assert issubclass(PackNotFoundError, PackStoreError)

    def test_build_parse_and_decode_roundtrip_mixed_blobs(self) -> None:
        compressible = b"minecraft-anvil-chunk-block-palette-" * 150
        incompressible = os.urandom(512)
        raw_forced = b"keep-me-uncompressed-" * 80
        empty = b""

        items = [
            (blake3_bytes(compressible), compressible, True),
            (blake3_bytes(incompressible), incompressible, True),
            (blake3_bytes(raw_forced), raw_forced, False),
            (EMPTY_BLAKE3, empty, True),
        ]

        pack_bytes, built_entries = build_pack_bytes(items)
        assert pack_bytes[:8] == b"PHPK\x01\x00\x00\x00"
        assert pack_bytes[-4:] == b"PKFT"
        assert len(built_entries) == 4

        # First entry starts immediately after 8B header + 41B entry header = 49.
        assert built_entries[0].data_offset == 49
        assert built_entries[0].flags == BLOB_FLAG_ZSTD
        assert built_entries[0].wire_len < built_entries[0].raw_len == len(compressible)

        # Incompressible data falls back to raw even when compress_zstd=True.
        assert built_entries[1].flags == BLOB_FLAG_RAW
        assert built_entries[1].wire_len == built_entries[1].raw_len == len(incompressible)

        # Explicit compress_zstd=False stays raw.
        assert built_entries[2].flags == BLOB_FLAG_RAW
        assert built_entries[2].wire_len == built_entries[2].raw_len == len(raw_forced)

        # Empty blob stays raw with zero wire_len/raw_len.
        assert built_entries[3].flags == BLOB_FLAG_RAW
        assert built_entries[3].wire_len == 0
        assert built_entries[3].raw_len == 0

        # Verify binary per-entry header: [flags(1B), blake3(32B), raw_len(4B), wire_len(4B)].
        for meta in built_entries:
            assert isinstance(meta, PackEntryMeta)
            entry_hdr = pack_bytes[meta.data_offset - 41 : meta.data_offset]
            hdr_flags, hdr_digest, hdr_raw_len, hdr_wire_len = struct.unpack("!B32sII", entry_hdr)
            assert hdr_flags == meta.flags
            assert hdr_digest.hex() == meta.blob_hash
            assert hdr_raw_len == meta.raw_len
            assert hdr_wire_len == meta.wire_len

        # Footer round-trips identically.
        parsed_entries = parse_pack_footer(pack_bytes)
        assert parsed_entries == built_entries

        # Decode every slice with and without hash verification.
        expected_raws = [compressible, incompressible, raw_forced, empty]
        for meta, expected_raw in zip(parsed_entries, expected_raws, strict=True):
            wire_slice = pack_bytes[meta.data_offset : meta.data_offset + meta.wire_len]
            decoded = decode_pack_slice(
                wire_slice,
                flags=meta.flags,
                expected_raw_len=meta.raw_len,
                expected_hash=meta.blob_hash,
            )
            assert decoded == expected_raw
            decoded_no_hash = decode_pack_slice(
                wire_slice,
                flags=meta.flags,
                expected_raw_len=meta.raw_len,
                expected_hash=None,
            )
            assert decoded_no_hash == expected_raw

    def test_build_pack_empty_items_roundtrips(self) -> None:
        pack_bytes, entries = build_pack_bytes([])
        assert entries == ()
        assert parse_pack_footer(pack_bytes) == ()

    def test_build_pack_ultra_compressible_large_blob_still_decodes_strictly(self) -> None:
        # 256 KiB of zeros would exceed 100x zstd ratio if stored compressed;
        # build_pack_bytes must keep it decodable by decode_pack_slice.
        zeros = b"\x00" * (256 * 1024)
        digest = blake3_bytes(zeros)
        pack_bytes, entries = build_pack_bytes([(digest, zeros, True)])
        parsed = parse_pack_footer(pack_bytes)
        assert len(parsed) == 1
        meta = parsed[0]
        wire = pack_bytes[meta.data_offset : meta.data_offset + meta.wire_len]
        assert (
            decode_pack_slice(
                wire,
                flags=meta.flags,
                expected_raw_len=meta.raw_len,
                expected_hash=meta.blob_hash,
            )
            == zeros
        )

    def test_build_pack_rejects_invalid_inputs(self) -> None:
        raw = b"valid-blob"
        digest = blake3_bytes(raw)

        # Duplicate hash in same pack.
        with pytest.raises(PackFormatError, match="Duplicate"):
            build_pack_bytes([(digest, raw, False), (digest, raw, False)])

        # Invalid hash (uppercase or malformed).
        with pytest.raises(PackFormatError):
            build_pack_bytes([(digest.upper(), raw, False)])
        with pytest.raises(PackFormatError):
            build_pack_bytes([("not-a-hash", raw, False)])

        # Bool zstd_level.
        with pytest.raises(PackFormatError):
            build_pack_bytes([(digest, raw, True)], zstd_level=True)

        # Oversized single blob > MAX_PHB1_BLOB_BYTES.
        oversized = b"x" * (MAX_PHB1_BLOB_BYTES + 1)
        with pytest.raises(PackFormatError):
            build_pack_bytes([(blake3_bytes(oversized), oversized, False)])

    def test_parse_pack_footer_rejects_header_trailer_and_underflow_corruption(self) -> None:
        raw = b"sample-pack-content"
        good_pack, _ = build_pack_bytes([(blake3_bytes(raw), raw, False)])

        # Too short (< 16 bytes).
        for short in (b"", b"PHPK", b"PHPK\x01\x00\x00\x00\x00\x00\x00PKFT"):
            with pytest.raises(PackFormatError):
                parse_pack_footer(short)

        # Bad header magic, version, or reserved bytes.
        with pytest.raises(PackFormatError):
            parse_pack_footer(b"NOPE" + good_pack[4:])
        with pytest.raises(PackFormatError):
            parse_pack_footer(b"PHPK\x02\x00\x00\x00" + good_pack[8:])
        with pytest.raises(PackFormatError):
            parse_pack_footer(b"PHPK\x01\x01\x00\x00" + good_pack[8:])
        with pytest.raises(PackFormatError):
            parse_pack_footer(b"PHPK\x01\x00\x00\x01" + good_pack[8:])

        # Bad footer magic.
        with pytest.raises(PackFormatError):
            parse_pack_footer(good_pack[:-4] + b"NOPE")

        # footer_len == 0.
        with pytest.raises(PackFormatError):
            parse_pack_footer(_make_synthetic_pack([], override_footer_len=0))

        # footer_len > 4 MiB.
        with pytest.raises(PackFormatError):
            parse_pack_footer(
                _make_synthetic_pack([], override_footer_len=(4 * 1024 * 1024) + 1)
            )

        # Underflow: 8 + footer_len + 8 > len(pack_bytes).
        tiny_pack = b"PHPK\x01\x00\x00\x00" + b"ab" + struct.pack("!I4s", 10, PACK_FOOTER_MAGIC)
        with pytest.raises(PackFormatError):
            parse_pack_footer(tiny_pack)

        # Exact boundary where 8 + footer_len + 8 == len + 1.
        almost = b"PHPK\x01\x00\x00\x00" + b"abcd" + struct.pack("!I4s", 5, PACK_FOOTER_MAGIC)
        with pytest.raises(PackFormatError):
            parse_pack_footer(almost)

    def test_parse_pack_footer_rejects_zstd_bomb_and_malformed_json(self) -> None:
        cctx = zstandard.ZstdCompressor(level=3)

        # Known content-size zstd bomb (256 KiB of zeros -> ~25 B wire, ratio > 100x).
        bomb_wire = cctx.compress(b"\x00" * (256 * 1024))
        with pytest.raises(PackFormatError):
            parse_pack_footer(_make_synthetic_pack([], raw_footer_wire=bomb_wire))

        # Unknown content-size zstd bomb.
        buf = io.BytesIO()
        stream_cctx = zstandard.ZstdCompressor(level=3, write_content_size=False)
        with stream_cctx.stream_writer(buf, closefd=False) as writer:
            writer.write(b"\x00" * (256 * 1024))
        with pytest.raises(PackFormatError):
            parse_pack_footer(_make_synthetic_pack([], raw_footer_wire=buf.getvalue()))

        # Non-zstd garbage in footer.
        with pytest.raises(PackFormatError):
            parse_pack_footer(_make_synthetic_pack([], raw_footer_wire=b"not-zstd-at-all"))

        # Valid zstd containing non-list JSON or non-dict element or invalid UTF-8.
        for bad_json_bytes in (b"{}", b"123", b"[123]", b"not-json", b"\xff\xfe"):
            bad_wire = cctx.compress(bad_json_bytes)
            with pytest.raises(PackFormatError):
                parse_pack_footer(_make_synthetic_pack([], raw_footer_wire=bad_wire))

    def test_parse_pack_footer_rejects_invalid_entries_duplicates_bools_and_bounds(self) -> None:
        h1 = blake3_bytes(b"one")
        h2 = blake3_bytes(b"two")

        # Duplicate hashes.
        dup_entries = [
            {"h": h1, "o": 49, "wl": 3, "rl": 3, "f": 0},
            {"h": h1, "o": 52, "wl": 3, "rl": 3, "f": 0},
        ]
        with pytest.raises(PackFormatError, match="[Dd]uplicate"):
            parse_pack_footer(_make_synthetic_pack(dup_entries, body_bytes=b"\x00" * 100))

        # Bool values masquerading as ints in any numeric field.
        bool_cases = [
            {"h": h1, "o": 49, "wl": 3, "rl": 3, "f": False},
            {"h": h1, "o": 49, "wl": 3, "rl": 3, "f": True},
            {"h": h1, "o": True, "wl": 3, "rl": 3, "f": 0},
            {"h": h1, "o": 49, "wl": True, "rl": 1, "f": 0},
            {"h": h1, "o": 49, "wl": 1, "rl": True, "f": 0},
        ]
        for bad_entry in bool_cases:
            with pytest.raises(PackFormatError):
                parse_pack_footer(_make_synthetic_pack([bad_entry], body_bytes=b"\x00" * 100))

        # o < 49 (overlaps 8B pack header + 41B entry header).
        with pytest.raises(PackFormatError):
            parse_pack_footer(
                _make_synthetic_pack(
                    [{"h": h1, "o": 48, "wl": 3, "rl": 3, "f": 0}],
                    body_bytes=b"\x00" * 100,
                )
            )

        # o + wl > footer_start (body_bytes is 64 B -> footer_start = 8 + 64 = 72).
        with pytest.raises(PackFormatError):
            parse_pack_footer(
                _make_synthetic_pack(
                    [{"h": h1, "o": 49, "wl": 24, "rl": 24, "f": 0}],
                    body_bytes=b"\x00" * 64,
                )
            )

        # wl > MAX_PHB1_BLOB_BYTES.
        with pytest.raises(PackFormatError):
            parse_pack_footer(
                _make_synthetic_pack(
                    [
                        {
                            "h": h1,
                            "o": 49,
                            "wl": MAX_PHB1_BLOB_BYTES + 1,
                            "rl": MAX_PHB1_BLOB_BYTES + 1,
                            "f": 0,
                        }
                    ],
                    body_bytes=b"\x00" * 100,
                )
            )

        # rl > MAX_PHB1_BLOB_BYTES.
        with pytest.raises(PackFormatError):
            parse_pack_footer(
                _make_synthetic_pack(
                    [
                        {
                            "h": h1,
                            "o": 49,
                            "wl": 10,
                            "rl": MAX_PHB1_BLOB_BYTES + 1,
                            "f": 1,
                        }
                    ],
                    body_bytes=b"\x00" * 100,
                )
            )

        # flags == 0 with raw_len != wire_len.
        with pytest.raises(PackFormatError):
            parse_pack_footer(
                _make_synthetic_pack(
                    [{"h": h1, "o": 49, "wl": 10, "rl": 11, "f": 0}],
                    body_bytes=b"\x00" * 100,
                )
            )

        # flags == 1 with wire_len == 0 (impossible for zstd frame).
        with pytest.raises(PackFormatError):
            parse_pack_footer(
                _make_synthetic_pack(
                    [{"h": h1, "o": 49, "wl": 0, "rl": 10, "f": 1}],
                    body_bytes=b"\x00" * 100,
                )
            )

        # Unknown flags, uppercase hash, missing/extra keys.
        invalid_entries: list[dict[str, object]] = [
            {"h": h1, "o": 49, "wl": 3, "rl": 3, "f": 2},
            {"h": h1.upper(), "o": 49, "wl": 3, "rl": 3, "f": 0},
            {"h": h2, "o": 49, "wl": 3, "rl": 3},
            {"h": h2, "o": 49, "wl": 3, "rl": 3, "f": 0, "extra": 1},
        ]
        for bad in invalid_entries:
            with pytest.raises(PackFormatError):
                parse_pack_footer(_make_synthetic_pack([bad], body_bytes=b"\x00" * 100))

    def test_parse_pack_footer_rejects_overlapping_entry_spans(self) -> None:
        h1 = blake3_bytes(b"entry-one")
        h2 = blake3_bytes(b"entry-two")

        # 1. Identical offsets.
        same_offset = [
            {"h": h1, "o": 49, "wl": 10, "rl": 10, "f": 0},
            {"h": h2, "o": 49, "wl": 10, "rl": 10, "f": 0},
        ]
        with pytest.raises(PackFormatError, match="overlap"):
            parse_pack_footer(_make_synthetic_pack(same_offset, body_bytes=b"\x00" * 200))

        # 2. Partial payload overlap.
        partial_overlap = [
            {"h": h1, "o": 49, "wl": 20, "rl": 20, "f": 0},
            {"h": h2, "o": 60, "wl": 10, "rl": 10, "f": 0},
        ]
        with pytest.raises(PackFormatError, match="overlap"):
            parse_pack_footer(_make_synthetic_pack(partial_overlap, body_bytes=b"\x00" * 200))

        # 3. Zero-length entries sharing the same offset (both occupy 41B header [8, 49)).
        zero_len_shared = [
            {"h": h1, "o": 49, "wl": 0, "rl": 0, "f": 0},
            {"h": h2, "o": 49, "wl": 0, "rl": 0, "f": 0},
        ]
        with pytest.raises(PackFormatError, match="overlap"):
            parse_pack_footer(_make_synthetic_pack(zero_len_shared, body_bytes=b"\x00" * 200))

        # 4. Payload overlapping a subsequent entry's 41-byte binary header:
        # Entry 1 occupies [8, 59); entry 2 at o=99 occupies [58, 104) -> overlaps byte 58.
        header_overlap = [
            {"h": h1, "o": 49, "wl": 10, "rl": 10, "f": 0},
            {"h": h2, "o": 99, "wl": 5, "rl": 5, "f": 0},
        ]
        with pytest.raises(PackFormatError, match="overlap"):
            parse_pack_footer(_make_synthetic_pack(header_overlap, body_bytes=b"\x00" * 200))

        # 5. Out-of-order entries in footer that still overlap header/payload.
        reversed_overlap = [
            {"h": h2, "o": 99, "wl": 5, "rl": 5, "f": 0},
            {"h": h1, "o": 49, "wl": 10, "rl": 10, "f": 0},
        ]
        with pytest.raises(PackFormatError, match="overlap"):
            parse_pack_footer(_make_synthetic_pack(reversed_overlap, body_bytes=b"\x00" * 200))

        # 6. Exact non-overlapping boundary (entry 1 [8, 59), entry 2 [59, 105)) succeeds.
        exact_adjacent = [
            {"h": h1, "o": 49, "wl": 10, "rl": 10, "f": 0},
            {"h": h2, "o": 100, "wl": 5, "rl": 5, "f": 0},
        ]
        parsed_adj = parse_pack_footer(
            _make_synthetic_pack(exact_adjacent, body_bytes=b"\x00" * 200)
        )
        assert len(parsed_adj) == 2

        # 7. Exact non-overlapping zero-length entries ([8, 49) and [49, 90)) succeed.
        zero_len_adjacent = [
            {"h": h1, "o": 49, "wl": 0, "rl": 0, "f": 0},
            {"h": h2, "o": 90, "wl": 0, "rl": 0, "f": 0},
        ]
        parsed_zero = parse_pack_footer(
            _make_synthetic_pack(zero_len_adjacent, body_bytes=b"\x00" * 200)
        )
        assert len(parsed_zero) == 2

    def test_parse_pack_footer_rejects_deeply_nested_json_without_recursion_error(self) -> None:
        # 40 KiB (< 64 KiB zstd ratio floor) of deeply nested brackets passes zstd decode
        # and triggers RecursionError inside json.loads unless explicitly caught.
        nested_json = (b"[" * 20_000) + (b"]" * 20_000)
        nested_wire = zstandard.ZstdCompressor(level=3).compress(nested_json)
        with pytest.raises(PackFormatError, match="nesting depth"):
            parse_pack_footer(_make_synthetic_pack([], raw_footer_wire=nested_wire))

    def test_decode_pack_slice_rejects_corrupt_hash_length_flags_and_zstd_bomb(self) -> None:
        raw = b"anvil-chunk-data-" * 100
        digest = blake3_bytes(raw)
        cctx = zstandard.ZstdCompressor(level=3)
        zstd_wire = cctx.compress(raw)

        # Hash mismatch on raw and zstd.
        wrong_hash = blake3_bytes(b"something-else")
        with pytest.raises(PackFormatError, match="BLAKE3"):
            decode_pack_slice(
                raw, flags=BLOB_FLAG_RAW, expected_raw_len=len(raw), expected_hash=wrong_hash
            )
        with pytest.raises(PackFormatError, match="BLAKE3"):
            decode_pack_slice(
                zstd_wire,
                flags=BLOB_FLAG_ZSTD,
                expected_raw_len=len(raw),
                expected_hash=wrong_hash,
            )

        # Raw length mismatch.
        with pytest.raises(PackFormatError):
            decode_pack_slice(
                raw, flags=BLOB_FLAG_RAW, expected_raw_len=len(raw) + 1, expected_hash=digest
            )

        # Zstd decoded length mismatch (both shorter and longer than expected_raw_len).
        with pytest.raises(PackFormatError):
            decode_pack_slice(
                zstd_wire,
                flags=BLOB_FLAG_ZSTD,
                expected_raw_len=len(raw) + 1,
                expected_hash=None,
            )
        with pytest.raises(PackFormatError):
            decode_pack_slice(
                zstd_wire,
                flags=BLOB_FLAG_ZSTD,
                expected_raw_len=len(raw) - 1,
                expected_hash=None,
            )

        # Zstd decompression ratio bomb.
        bomb_raw = b"\x00" * (256 * 1024)
        bomb_wire = cctx.compress(bomb_raw)
        with pytest.raises(PackFormatError):
            decode_pack_slice(
                bomb_wire,
                flags=BLOB_FLAG_ZSTD,
                expected_raw_len=len(bomb_raw),
                expected_hash=None,
            )

        # Trailing garbage / corrupted zstd / unknown flags / bool flags / bool expected_raw_len.
        with pytest.raises(PackFormatError):
            decode_pack_slice(
                zstd_wire + b"\x00",
                flags=BLOB_FLAG_ZSTD,
                expected_raw_len=len(raw),
                expected_hash=digest,
            )
        with pytest.raises(PackFormatError):
            decode_pack_slice(
                raw, flags=99, expected_raw_len=len(raw), expected_hash=digest
            )
        with pytest.raises(PackFormatError):
            decode_pack_slice(
                raw, flags=False, expected_raw_len=len(raw), expected_hash=digest
            )
        with pytest.raises(PackFormatError):
            decode_pack_slice(
                b"a", flags=BLOB_FLAG_RAW, expected_raw_len=True, expected_hash=None
            )
        with pytest.raises(PackFormatError):
            decode_pack_slice(
                raw, flags=BLOB_FLAG_RAW, expected_raw_len=len(raw), expected_hash="BAD"
            )


class TestLocalPackBackend:
    """Tests for synchronous ``LocalPackBackend``."""

    def test_lazy_dir_creation_invariant(self, tmp_path: Path) -> None:
        packs_dir = tmp_path / "nested" / "packs"
        backend = LocalPackBackend(packs_dir)
        assert isinstance(backend, PackBackend)

        # __init__, list_packs, delete_pack, presign_get_url, read_range MUST NOT mkdir().
        assert not packs_dir.exists()
        assert backend.list_packs() == []
        assert not packs_dir.exists()
        backend.delete_pack(VALID_PACK_ID)
        assert not packs_dir.exists()
        assert backend.presign_get_url(VALID_PACK_ID) is None
        assert not packs_dir.exists()
        with pytest.raises(PackNotFoundError):
            backend.read_range(VALID_PACK_ID, 0, 8)
        assert not packs_dir.exists()

        # put_pack creates packs_dir lazily.
        payload, _ = build_pack_bytes([(blake3_bytes(b"abc"), b"abc", False)])
        backend.put_pack(VALID_PACK_ID, payload)
        assert packs_dir.is_dir()
        assert (packs_dir / f"{VALID_PACK_ID}.phpack").is_file()
        backend.close()

    def test_put_read_range_list_delete_and_context_manager(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        packs_dir = tmp_path / "packs"
        fsync_calls: list[int] = []
        real_fsync = os.fsync

        def _counting_fsync(fd: int) -> None:
            fsync_calls.append(fd)
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", _counting_fsync)

        blob_a = b"alpha-chunk-" * 100
        blob_b = b"beta-chunk-data"
        pack_bytes, entries = build_pack_bytes(
            [
                (blake3_bytes(blob_a), blob_a, True),
                (blake3_bytes(blob_b), blob_b, False),
            ]
        )

        with LocalPackBackend(packs_dir) as backend:
            backend.put_pack(VALID_PACK_ID, pack_bytes)
            assert len(fsync_calls) == 1

            # Put a second pack and stray non-pack files that list_packs must ignore.
            backend.put_pack(VALID_PACK_ID_2, pack_bytes)
            (packs_dir / ".ph-stale.tmp").write_bytes(b"tmp")
            (packs_dir / "not-a-valid-id.phpack").write_bytes(b"bad")
            (packs_dir / "README.txt").write_text("ignore", encoding="utf-8")
            (packs_dir / f"{VALID_PACK_ID_3}.phpack").mkdir()

            assert backend.list_packs() == sorted([VALID_PACK_ID, VALID_PACK_ID_2])

            # Read exact slices for both blobs and decode them.
            for meta, expected in zip(entries, (blob_a, blob_b), strict=True):
                wire = backend.read_range(VALID_PACK_ID, meta.data_offset, meta.wire_len)
                assert (
                    decode_pack_slice(
                        wire,
                        flags=meta.flags,
                        expected_raw_len=meta.raw_len,
                        expected_hash=meta.blob_hash,
                    )
                    == expected
                )

            # Zero-length range read within bounds returns empty bytes.
            assert backend.read_range(VALID_PACK_ID, 0, 0) == b""
            assert backend.read_range(VALID_PACK_ID, len(pack_bytes), 0) == b""

            # Out-of-bounds range raises PackBackendError.
            with pytest.raises(PackBackendError):
                backend.read_range(VALID_PACK_ID, len(pack_bytes), 1)
            with pytest.raises(PackBackendError):
                backend.read_range(VALID_PACK_ID, 0, len(pack_bytes) + 1)

            # Delete is idempotent.
            backend.delete_pack(VALID_PACK_ID)
            assert backend.list_packs() == [VALID_PACK_ID_2]
            backend.delete_pack(VALID_PACK_ID)
            with pytest.raises(PackNotFoundError):
                backend.read_range(VALID_PACK_ID, 0, 8)

    def test_local_read_range_short_read_loop_and_lseek_fallback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        packs_dir = tmp_path / "packs"
        backend = LocalPackBackend(packs_dir)
        payload = bytes(range(256))
        backend.put_pack(VALID_PACK_ID, payload)

        # Simulate short reads returning at most 7 bytes per os.pread call.
        real_pread = os.pread
        calls = 0

        def _short_pread(fd: int, length: int, offset: int) -> bytes:
            nonlocal calls
            calls += 1
            return real_pread(fd, min(length, 7), offset)

        monkeypatch.setattr(os, "pread", _short_pread)
        result = backend.read_range(VALID_PACK_ID, 10, 50)
        assert result == payload[10:60]
        assert calls >= 8

        # Simulate unexpected EOF during short read -> PackBackendError.
        def _eof_pread(fd: int, length: int, offset: int) -> bytes:
            return b""

        monkeypatch.setattr(os, "pread", _eof_pread)
        with pytest.raises(PackBackendError, match="EOF"):
            backend.read_range(VALID_PACK_ID, 0, 10)

        # Simulate Windows environment lacking os.pread -> lseek + os.read fallback.
        monkeypatch.delattr(os, "pread")
        assert backend.read_range(VALID_PACK_ID, 20, 40) == payload[20:60]

    def test_local_rejects_invalid_pack_id_traversal_and_symlinks(self, tmp_path: Path) -> None:
        packs_dir = tmp_path / "packs"
        backend = LocalPackBackend(packs_dir)

        bad_ids = [
            "",
            "abc",
            "a" * 31,
            "a" * 33,
            "A" * 32,
            f"{VALID_PACK_ID}.phpack",
            "../" + "a" * 29,
            "../../etc/passwd",
            "0123456789abcdef0123456789abcde\x00",
            "0123456789abcdef0123456789abcdeg",
        ]
        for bad_id in bad_ids:
            with pytest.raises(PackFormatError):
                backend.put_pack(bad_id, b"data")
            with pytest.raises(PackFormatError):
                backend.read_range(bad_id, 0, 4)
            with pytest.raises(PackFormatError):
                backend.delete_pack(bad_id)
            with pytest.raises(PackFormatError):
                backend.presign_get_url(bad_id)

        # Negative or bool range arguments rejected.
        backend.put_pack(VALID_PACK_ID, b"0123456789abcdef")
        for bad_off, bad_len in [(-1, 4), (0, -1), (True, 4), (0, False)]:
            with pytest.raises(PackFormatError):
                backend.read_range(VALID_PACK_ID, bad_off, bad_len)

        # Symlink pack pointing outside packs_dir rejected on read/put/delete and skipped in list.
        outside_file = tmp_path / "secret.txt"
        outside_file.write_bytes(b"top-secret-data-outside-packs")
        symlink_pack = packs_dir / f"{VALID_PACK_ID_2}.phpack"
        symlink_pack.symlink_to(outside_file)

        assert VALID_PACK_ID_2 not in backend.list_packs()
        with pytest.raises(PackBackendError):
            backend.read_range(VALID_PACK_ID_2, 0, 10)
        with pytest.raises(PackBackendError):
            backend.put_pack(VALID_PACK_ID_2, b"overwrite-attempt")
        with pytest.raises(PackBackendError):
            backend.delete_pack(VALID_PACK_ID_2)
        assert outside_file.read_bytes() == b"top-secret-data-outside-packs"

        # Directory colliding with pack filename rejected on read_range and put_pack.
        dir_pack = packs_dir / f"{VALID_PACK_ID_3}.phpack"
        dir_pack.mkdir()
        with pytest.raises(PackBackendError):
            backend.read_range(VALID_PACK_ID_3, 0, 4)
        with pytest.raises(PackBackendError):
            backend.put_pack(VALID_PACK_ID_3, b"data")

        # Symlinked packs_dir itself rejected everywhere.
        real_dir = tmp_path / "real_packs"
        real_dir.mkdir()
        link_dir = tmp_path / "link_packs"
        link_dir.symlink_to(real_dir)
        link_backend = LocalPackBackend(link_dir)
        with pytest.raises(PackBackendError):
            link_backend.put_pack(VALID_PACK_ID, b"data")
        with pytest.raises(PackBackendError):
            link_backend.read_range(VALID_PACK_ID, 0, 4)
        with pytest.raises(PackBackendError):
            link_backend.list_packs()
        with pytest.raises(PackBackendError):
            link_backend.delete_pack(VALID_PACK_ID)


class TestS3PackBackend:
    """Tests for zero-dependency synchronous ``S3PackBackend``."""

    def test_security_config_validation_and_secret_redaction(self) -> None:
        # Plain http:// rejected by default (both remote and localhost!), plus port 0.
        for bad_url in (
            "http://s3.example.com",
            "http://localhost:9000",
            "http://127.0.0.1:9000",
            "https://s3.example.com:0",
            "https://s3.example.com//double-slash",
            "ftp://s3.example.com",
            "https://user:pass@s3.example.com",
            "https://s3.example.com?foo=bar",
            "https://s3.example.com#frag",
            "https://s3.example.com\r\nEvil: 1",
            "",
        ):
            with pytest.raises(ValueError):
                S3PackBackend(
                    bad_url,
                    "packs-bucket",
                    "AKIAEXAMPLEKEY",
                    "SuperSecretKeyValue123",
                )

        # Plain http:// allowed only with allow_insecure_http=True; non-default port kept.
        http_backend = S3PackBackend(
            "http://127.0.0.1:9000",
            "packs-bucket",
            "AKIAEXAMPLEKEY",
            "SuperSecretKeyValue123",
            allow_insecure_http=True,
        )
        assert isinstance(http_backend, PackBackend)
        assert http_backend._client._trust_env is False
        assert http_backend._client.follow_redirects is False
        assert http_backend._host_header == "127.0.0.1:9000"

        # Default port :80 omitted on http://.
        http_default = S3PackBackend(
            "http://minio.local:80",
            "packs-bucket",
            "AKIAEXAMPLEKEY",
            "SuperSecretKeyValue123",
            allow_insecure_http=True,
        )
        assert http_default._host_header == "minio.local"
        http_default.close()

        # Neither access_key_id nor secret_access_key leaks in repr() or str().
        repr_text = repr(http_backend)
        str_text = str(http_backend)
        for secret_val in ("AKIAEXAMPLEKEY", "SuperSecretKeyValue123"):
            assert secret_val not in repr_text
            assert secret_val not in str_text
        http_backend.close()

        # Empty credentials / bad bucket / bad region / bad timeout rejected.
        with pytest.raises(ValueError):
            S3PackBackend("https://r2.example.com", "", "ak", "sk")
        with pytest.raises(ValueError):
            S3PackBackend("https://r2.example.com", "bad/bucket", "ak", "sk")
        with pytest.raises(ValueError):
            S3PackBackend("https://r2.example.com", "bucket", "", "sk")
        with pytest.raises(ValueError):
            S3PackBackend("https://r2.example.com", "bucket", "ak", "")
        with pytest.raises(ValueError):
            S3PackBackend("https://r2.example.com", "bucket", "ak", "sk", timeout_seconds=0)
        with pytest.raises(ValueError):
            S3PackBackend("https://r2.example.com", "bucket", "ak", "sk", prefix="../escape")

    def test_sigv4_determinism_default_port_omission_and_crud_operations(self) -> None:
        fixed_ts = datetime(2026, 12, 20, 19, 30, 0, tzinfo=UTC).timestamp()
        amz_date = "20261220T193000Z"
        captured: list[httpx.Request] = []
        stored: dict[str, bytes] = {}

        def _handler(request: httpx.Request) -> httpx.Response:
            captured.append(request)
            path = request.url.path
            if request.method == "PUT":
                stored[path] = request.content
                return httpx.Response(200, headers={"ETag": '"etag1"'})
            if request.method == "GET":
                if path not in stored:
                    return httpx.Response(404, text="<Error><Code>NoSuchKey</Code></Error>")
                range_hdr = request.headers.get("range", "")
                match = re.fullmatch(r"bytes=(\d+)-(\d+)", range_hdr)
                assert match is not None
                start, end = int(match.group(1)), int(match.group(2))
                blob = stored[path]
                if start >= len(blob) or end >= len(blob):
                    return httpx.Response(416)
                return httpx.Response(206, content=blob[start : end + 1])
            if request.method == "DELETE":
                stored.pop(path, None)
                return httpx.Response(204)
            return httpx.Response(405)

        transport = httpx.MockTransport(_handler)
        ak = "AKIA1234567890"
        sk = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        with S3PackBackend(
            "https://acct.r2.cloudflarestorage.com:443/",
            "world-packs",
            ak,
            sk,
            region="auto",
            prefix="peerhost/packs/",
            transport=transport,
            clock=lambda: fixed_ts,
        ) as backend:
            payload = b"PHPK\x01\x00\x00\x00test-pack-payload-bytes"
            backend.put_pack(VALID_PACK_ID, payload)

            # Verify exact SigV4 request & default :443 port omission on Host.
            put_req = captured[0]
            assert put_req.method == "PUT"
            assert put_req.headers["host"] == "acct.r2.cloudflarestorage.com"
            assert ":443" not in str(put_req.url)
            expected_body_hash = hashlib.sha256(payload).hexdigest()
            assert put_req.headers["x-amz-content-sha256"] == expected_body_hash
            assert put_req.headers["x-amz-date"] == amz_date

            signed_hdr_names = (
                put_req.headers["authorization"]
                .split("SignedHeaders=")[1]
                .split(",")[0]
                .split(";")
            )
            signed_map = {name: put_req.headers[name] for name in signed_hdr_names}
            expected_sig = _expected_sigv4_signature(
                method="PUT",
                canonical_uri=f"/world-packs/peerhost/packs/{VALID_PACK_ID}.phpack",
                canonical_query="",
                headers=signed_map,
                payload_hash=expected_body_hash,
                amz_date=amz_date,
                region="auto",
                secret_access_key=sk,
            )
            assert put_req.headers["authorization"].endswith(f"Signature={expected_sig}")

            # GET with Range returns exact slice.
            part = backend.read_range(VALID_PACK_ID, 8, 9)
            assert part == b"test-pack"
            get_req = captured[1]
            assert get_req.headers["range"] == "bytes=8-16"

            # Zero-length range returns b"" cleanly without invalid Range header.
            assert backend.read_range(VALID_PACK_ID, 8, 0) == b""

            # Out-of-bounds range -> 416 -> PackBackendError.
            with pytest.raises(PackBackendError):
                backend.read_range(VALID_PACK_ID, 0, len(payload) + 10)

            # DELETE removes object and subsequent read_range raises PackNotFoundError.
            backend.delete_pack(VALID_PACK_ID)
            backend.delete_pack(VALID_PACK_ID)  # idempotent
            with pytest.raises(PackNotFoundError):
                backend.read_range(VALID_PACK_ID, 0, 8)

    def test_s3_paginated_list_objects_v2_regex_and_html_unescape(self) -> None:
        fixed_ts = datetime(2026, 12, 20, 19, 30, 0, tzinfo=UTC).timestamp()
        amz_date = "20261220T193000Z"
        page_requests: list[str] = []
        sk = "secretkey"
        empty_sha256 = hashlib.sha256(b"").hexdigest()

        # Continuation token with +, /, =, & to verify RFC 3986 encoding + html.unescape.
        raw_token = "tok+page/2=next&part"
        xml_escaped_token = "tok+page/2=next&amp;part"

        page1_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>my-bucket</Name>
  <Prefix>a&amp;b/packs/</Prefix>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>{xml_escaped_token}</NextContinuationToken>
  <Contents>
    <Key>a&amp;b/packs/{VALID_PACK_ID_2}.phpack</Key>
    <Size>100</Size>
  </Contents>
  <Contents>
    <Key>a&amp;b/packs/not-a-pack.txt</Key>
    <Size>12</Size>
  </Contents>
</ListBucketResult>"""

        page2_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>my-bucket</Name>
  <Prefix>a&amp;b/packs/</Prefix>
  <IsTruncated>false</IsTruncated>
  <Contents>
    <Key>a&amp;b/packs/{VALID_PACK_ID}.phpack</Key>
    <Size>200</Size>
  </Contents>
  <Contents>
    <Key>a&amp;b/packs/nested/{VALID_PACK_ID_3}.phpack</Key>
    <Size>50</Size>
  </Contents>
</ListBucketResult>"""

        def _handler(request: httpx.Request) -> httpx.Response:
            assert request.method == "GET"
            raw_query = request.url.query.decode("ascii")
            page_requests.append(raw_query)

            # Verify SigV4 signature matches exact canonical query on EVERY page!
            signed_hdrs = (
                request.headers["authorization"]
                .split("SignedHeaders=")[1]
                .split(",")[0]
                .split(";")
            )
            expected_sig = _expected_sigv4_signature(
                method="GET",
                canonical_uri="/my-bucket",
                canonical_query=raw_query,
                headers={h: request.headers[h] for h in signed_hdrs},
                payload_hash=empty_sha256,
                amz_date=amz_date,
                region="us-west-004",
                secret_access_key=sk,
            )
            assert request.headers["authorization"].endswith(f"Signature={expected_sig}")

            if "continuation-token=" not in raw_query:
                return httpx.Response(200, text=page1_xml)
            expected_encoded = urllib.parse.quote(raw_token, safe="-_.~")
            assert f"continuation-token={expected_encoded}" in raw_query
            return httpx.Response(200, text=page2_xml)

        with S3PackBackend(
            "https://s3.us-west-004.backblazeb2.com",
            "my-bucket",
            "keyid",
            sk,
            region="us-west-004",
            prefix="a&b/packs/",
            transport=httpx.MockTransport(_handler),
            clock=lambda: fixed_ts,
        ) as backend:
            ids = backend.list_packs()
            assert ids == sorted([VALID_PACK_ID, VALID_PACK_ID_2])
            assert len(page_requests) == 2

        # Empty bucket returns [].
        empty_xml = "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>"
        with S3PackBackend(
            "https://r2.example.com",
            "my-bucket",
            "ak",
            "sk",
            prefix="",
            transport=httpx.MockTransport(lambda req: httpx.Response(200, text=empty_xml)),
        ) as backend:
            assert backend.list_packs() == []

        # Pagination loop (repeated continuation token) rejected.
        loop_xml = (
            "<ListBucketResult><IsTruncated>true</IsTruncated>"
            "<NextContinuationToken>same-tok</NextContinuationToken></ListBucketResult>"
        )
        with (
            S3PackBackend(
                "https://r2.example.com",
                "my-bucket",
                "ak",
                "sk",
                transport=httpx.MockTransport(lambda req: httpx.Response(200, text=loop_xml)),
            ) as backend,
            pytest.raises(PackBackendError, match="loop"),
        ):
            backend.list_packs()

        # IsTruncated=true without NextContinuationToken rejected.
        missing_tok_xml = "<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>"
        with (
            S3PackBackend(
                "https://r2.example.com",
                "my-bucket",
                "ak",
                "sk",
                transport=httpx.MockTransport(
                    lambda req: httpx.Response(200, text=missing_tok_xml)
                ),
            ) as backend,
            pytest.raises(PackBackendError, match="NextContinuationToken"),
        ):
            backend.list_packs()

        # Non-ListBucketResult body (e.g. HTML proxy error) rejected.
        with (
            S3PackBackend(
                "https://r2.example.com",
                "my-bucket",
                "ak",
                "sk",
                transport=httpx.MockTransport(
                    lambda req: httpx.Response(200, text="<html>not s3</html>")
                ),
            ) as backend,
            pytest.raises(PackBackendError, match="ListBucketResult"),
        ):
            backend.list_packs()

    def test_s3_presign_get_url_security_clamping_and_signature_determinism(self) -> None:
        fixed_ts = datetime(2026, 12, 20, 19, 30, 0, tzinfo=UTC).timestamp()
        amz_date = "20261220T193000Z"
        ak = "AKIAPRESIGNTEST"
        sk = "SecretPresignKeyNeverInUrl999"

        with S3PackBackend(
            "https://acct.r2.cloudflarestorage.com:443",
            "world-packs",
            ak,
            sk,
            region="auto",
            prefix="peerhost/packs/",
            clock=lambda: fixed_ts,
        ) as backend:
            url = backend.presign_get_url(VALID_PACK_ID, expires_seconds=300)
            assert url is not None
            assert sk not in url
            assert url.startswith(
                f"https://acct.r2.cloudflarestorage.com/world-packs/peerhost/packs/{VALID_PACK_ID}.phpack?"
            )

            parsed = urllib.parse.urlsplit(url)
            params = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
            assert params["X-Amz-Algorithm"] == "AWS4-HMAC-SHA256"
            assert params["X-Amz-Credential"] == f"{ak}/20261220/auto/s3/aws4_request"
            assert params["X-Amz-Date"] == amz_date
            assert params["X-Amz-Expires"] == "300"
            assert params["X-Amz-SignedHeaders"] == "host"

            # Verify exact SigV4 UNSIGNED-PAYLOAD signature independently.
            unsigned_pairs = [
                ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
                ("X-Amz-Credential", f"{ak}/20261220/auto/s3/aws4_request"),
                ("X-Amz-Date", amz_date),
                ("X-Amz-Expires", "300"),
                ("X-Amz-SignedHeaders", "host"),
            ]
            canonical_query = "&".join(
                f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
                for k, v in sorted(unsigned_pairs)
            )
            expected_sig = _expected_sigv4_signature(
                method="GET",
                canonical_uri=f"/world-packs/peerhost/packs/{VALID_PACK_ID}.phpack",
                canonical_query=canonical_query,
                headers={"host": "acct.r2.cloudflarestorage.com"},
                payload_hash="UNSIGNED-PAYLOAD",
                amz_date=amz_date,
                region="auto",
                secret_access_key=sk,
            )
            assert params["X-Amz-Signature"] == expected_sig

            # Expires clamped strictly to 1..3600.
            low_url = backend.presign_get_url(VALID_PACK_ID, expires_seconds=0)
            high_url = backend.presign_get_url(VALID_PACK_ID, expires_seconds=86400)
            assert "X-Amz-Expires=1" in (low_url or "")
            assert "X-Amz-Expires=3600" in (high_url or "")

            # Bool expires_seconds and invalid pack_id rejected.
            with pytest.raises(ValueError):
                backend.presign_get_url(VALID_PACK_ID, expires_seconds=True)
            with pytest.raises(PackFormatError):
                backend.presign_get_url("../evil")

    def test_s3_rejects_redirects_200_on_range_clock_skew_and_invalid_pack_id(self) -> None:
        # 1. 302 redirect rejected across PUT, GET, DELETE, LIST without following.
        redirect_calls = 0

        def _redirect_handler(request: httpx.Request) -> httpx.Response:
            nonlocal redirect_calls
            redirect_calls += 1
            return httpx.Response(302, headers={"Location": "https://evil.example.com/steal"})

        with S3PackBackend(
            "https://r2.example.com",
            "packs",
            "ak",
            "sk",
            transport=httpx.MockTransport(_redirect_handler),
        ) as backend:
            with pytest.raises(PackBackendError, match="redirect"):
                backend.put_pack(VALID_PACK_ID, b"data")
            with pytest.raises(PackBackendError, match="redirect"):
                backend.read_range(VALID_PACK_ID, 0, 4)
            with pytest.raises(PackBackendError, match="redirect"):
                backend.delete_pack(VALID_PACK_ID)
            with pytest.raises(PackBackendError, match="redirect"):
                backend.list_packs()
            assert redirect_calls == 4

        # 2. HTTP 200 OK ignoring Range header and short 206 body rejected on read_range.
        with (
            S3PackBackend(
                "https://r2.example.com",
                "packs",
                "ak",
                "sk",
                transport=httpx.MockTransport(
                    lambda req: httpx.Response(200, content=b"full-object-ignoring-range")
                ),
            ) as backend,
            pytest.raises(PackBackendError, match="206"),
        ):
            backend.read_range(VALID_PACK_ID, 0, 4)

        with (
            S3PackBackend(
                "https://r2.example.com",
                "packs",
                "ak",
                "sk",
                transport=httpx.MockTransport(lambda req: httpx.Response(206, content=b"ab")),
            ) as backend,
            pytest.raises(PackBackendError, match="mismatch"),
        ):
            backend.read_range(VALID_PACK_ID, 0, 4)

        # 3. RequestTimeTooSkewed detected with clear error message (and no secrets).
        skew_xml = (
            "<Error><Code>RequestTimeTooSkewed</Code>"
            "<Message>The difference between the request time and the current time is too large."
            "</Message></Error>"
        )
        with S3PackBackend(
            "https://r2.example.com",
            "packs",
            "AK_SECRET_ID",
            "SK_SUPER_SECRET",
            transport=httpx.MockTransport(lambda req: httpx.Response(403, text=skew_xml)),
        ) as backend:
            with pytest.raises(PackBackendError, match="RequestTimeTooSkewed") as exc_info:
                backend.put_pack(VALID_PACK_ID, b"data")
            assert "AK_SECRET_ID" not in str(exc_info.value)
            assert "SK_SUPER_SECRET" not in str(exc_info.value)

        # 4. Network transport errors wrapped cleanly without leaking secrets.
        def _failing_transport(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("connection refused")

        with S3PackBackend(
            "https://r2.example.com",
            "packs",
            "AK_NET_SECRET",
            "SK_NET_SECRET",
            transport=httpx.MockTransport(_failing_transport),
        ) as backend:
            with pytest.raises(PackBackendError, match="ConnectError") as net_exc:
                backend.put_pack(VALID_PACK_ID, b"data")
            assert "AK_NET_SECRET" not in str(net_exc.value)
            assert "SK_NET_SECRET" not in str(net_exc.value)

        # 5. Invalid pack_id rejected before any HTTP call is issued.
        called = False

        def _never_called(request: httpx.Request) -> httpx.Response:
            nonlocal called
            called = True
            return httpx.Response(200)

        with S3PackBackend(
            "https://r2.example.com",
            "packs",
            "ak",
            "sk",
            transport=httpx.MockTransport(_never_called),
        ) as backend:
            with pytest.raises(PackFormatError):
                backend.put_pack("../bad", b"data")
            with pytest.raises(PackFormatError):
                backend.read_range("UPPER" + "0" * 27, 0, 4)
            with pytest.raises(PackFormatError):
                backend.delete_pack("short")
            assert called is False

    def test_s3_sends_identity_encoding_and_bounds_streaming_responses(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class _CountingStream(httpx.SyncByteStream):
            def __init__(self, chunks: list[bytes]) -> None:
                self._chunks = chunks
                self.chunks_yielded = 0
                self.closed = False

            def __iter__(self) -> Iterator[bytes]:
                for chunk in self._chunks:
                    self.chunks_yielded += 1
                    yield chunk

            def close(self) -> None:
                self.closed = True

        # 1. Accept-Encoding: identity sent on PUT, GET, DELETE, LIST.
        seen_encodings: list[tuple[str, str]] = []

        def _identity_handler(request: httpx.Request) -> httpx.Response:
            seen_encodings.append((request.method, request.headers.get("accept-encoding", "")))
            if request.method == "PUT":
                return httpx.Response(200)
            if request.method == "DELETE":
                return httpx.Response(204)
            if request.url.query:
                xml = "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>"
                return httpx.Response(200, text=xml)
            return httpx.Response(206, content=b"1234")

        with S3PackBackend(
            "https://r2.example.com",
            "packs",
            "ak",
            "sk",
            transport=httpx.MockTransport(_identity_handler),
        ) as backend:
            backend.put_pack(VALID_PACK_ID, b"data")
            assert backend.read_range(VALID_PACK_ID, 0, 4) == b"1234"
            assert backend.list_packs() == []
            backend.delete_pack(VALID_PACK_ID)

        assert seen_encodings == [
            ("PUT", "identity"),
            ("GET", "identity"),
            ("GET", "identity"),
            ("DELETE", "identity"),
        ]

        # 2. HTTP 200 OK on read_range rejects BEFORE reading any body chunks.
        stream_200 = _CountingStream([b"x" * 1024 for _ in range(50)])
        with (
            S3PackBackend(
                "https://r2.example.com",
                "packs",
                "ak",
                "sk",
                transport=httpx.MockTransport(
                    lambda req: httpx.Response(200, stream=stream_200)
                ),
            ) as backend,
            pytest.raises(PackBackendError, match="206"),
        ):
            backend.read_range(VALID_PACK_ID, 0, 16)
        assert stream_200.chunks_yielded == 0
        assert stream_200.closed is True

        # 3. Oversized streaming 206 Partial Content aborts without consuming excess chunks.
        stream_206 = _CountingStream([b"a" * 10 for _ in range(50)])
        with (
            S3PackBackend(
                "https://r2.example.com",
                "packs",
                "ak",
                "sk",
                transport=httpx.MockTransport(
                    lambda req: httpx.Response(206, stream=stream_206)
                ),
            ) as backend,
            pytest.raises(PackBackendError, match="exceeded"),
        ):
            backend.read_range(VALID_PACK_ID, 0, 15)
        assert stream_206.chunks_yielded == 2
        assert stream_206.closed is True

        # 4. Oversized streaming ListObjectsV2 page aborts without buffering past cap.
        monkeypatch.setattr(pack_store_mod, "_MAX_LIST_PAGE_BYTES", 256)
        stream_list = _CountingStream([b"<Key>" + (b"x" * 95) for _ in range(50)])
        with (
            S3PackBackend(
                "https://r2.example.com",
                "packs",
                "ak",
                "sk",
                transport=httpx.MockTransport(
                    lambda req: httpx.Response(200, stream=stream_list)
                ),
            ) as backend,
            pytest.raises(PackBackendError, match="exceeded"),
        ):
            backend.list_packs()
        assert stream_list.chunks_yielded == 3
        assert stream_list.closed is True

        # 5. Huge error body stops reading at bounded error sample cap and still detects code.
        err_chunks = [b"<Error><Code>RequestTimeTooSkewed</Code>"] + [
            b"z" * 4096 for _ in range(100)
        ]
        stream_err = _CountingStream(err_chunks)
        with (
            S3PackBackend(
                "https://r2.example.com",
                "packs",
                "ak",
                "sk",
                transport=httpx.MockTransport(
                    lambda req: httpx.Response(403, stream=stream_err)
                ),
            ) as backend,
            pytest.raises(PackBackendError, match="RequestTimeTooSkewed"),
        ):
            backend.put_pack(VALID_PACK_ID, b"data")
        assert stream_err.chunks_yielded <= 6
        assert stream_err.closed is True

    def test_s3_list_packs_rejects_truncated_or_incomplete_xml(self) -> None:
        # 1. Missing </ListBucketResult> (truncated mid-stream after valid keys + IsTruncated).
        missing_close_xml = (
            "<ListBucketResult>"
            "<IsTruncated>false</IsTruncated>"
            f"<Contents><Key>peerhost/packs/{VALID_PACK_ID}.phpack</Key></Contents>"
        )
        with (
            S3PackBackend(
                "https://r2.example.com",
                "packs",
                "ak",
                "sk",
                transport=httpx.MockTransport(
                    lambda req: httpx.Response(200, text=missing_close_xml)
                ),
            ) as backend,
            pytest.raises(PackBackendError, match="ListBucketResult"),
        ):
            backend.list_packs()

        # 2. Missing <IsTruncated> element must fail closed rather than silently stop.
        missing_trunc_xml = (
            "<ListBucketResult>"
            f"<Contents><Key>peerhost/packs/{VALID_PACK_ID}.phpack</Key></Contents>"
            "</ListBucketResult>"
        )
        with (
            S3PackBackend(
                "https://r2.example.com",
                "packs",
                "ak",
                "sk",
                transport=httpx.MockTransport(
                    lambda req: httpx.Response(200, text=missing_trunc_xml)
                ),
            ) as backend,
            pytest.raises(PackBackendError, match="IsTruncated"),
        ):
            backend.list_packs()


class TestFinalAuditFixWavePackStore:
    def test_s3_rejects_non_identity_content_encoding_before_reading_or_decompressing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import gzip

        class _CountingStream(httpx.SyncByteStream):
            def __init__(self, chunks: list[bytes]) -> None:
                self._chunks = chunks
                self.chunks_yielded = 0
                self.closed = False

            def __iter__(self) -> Iterator[bytes]:
                for chunk in self._chunks:
                    self.chunks_yielded += 1
                    yield chunk

            def close(self) -> None:
                self.closed = True

        iter_bytes_called = {"count": 0}

        def _forbid_iter_bytes(self: httpx.Response, *args: object, **kwargs: object) -> object:
            iter_bytes_called["count"] += 1
            raise AssertionError("httpx.Response.iter_bytes() must never be called on S3 streams")

        monkeypatch.setattr(httpx.Response, "iter_bytes", _forbid_iter_bytes)

        gz_bomb = gzip.compress(b"\x00" * (2 * 1024 * 1024), compresslevel=1)

        # 1. 206 range response with Content-Encoding: gzip -> rejected BEFORE reading stream!
        s_206 = _CountingStream([gz_bomb])
        with (
            S3PackBackend(
                "https://r2.example.com",
                "packs",
                "ak",
                "sk",
                transport=httpx.MockTransport(
                    lambda req: httpx.Response(
                        206,
                        headers={"Content-Encoding": "gzip"},
                        stream=s_206,
                    )
                ),
            ) as backend,
            pytest.raises(PackBackendError, match="Content-Encoding"),
        ):
            backend.read_range(VALID_PACK_ID, 0, 16)
        assert s_206.chunks_yielded == 0
        assert s_206.closed is True

        # 2. 200 ListObjectsV2 response with Content-Encoding: deflate -> rejected!
        s_list = _CountingStream([gz_bomb])
        with (
            S3PackBackend(
                "https://r2.example.com",
                "packs",
                "ak",
                "sk",
                transport=httpx.MockTransport(
                    lambda req: httpx.Response(
                        200,
                        headers={"Content-Encoding": "identity, deflate"},
                        stream=s_list,
                    )
                ),
            ) as backend,
            pytest.raises(PackBackendError, match="Content-Encoding"),
        ):
            backend.list_packs()
        assert s_list.chunks_yielded == 0
        assert s_list.closed is True

        # 3. 500 error response with Content-Encoding: gzip -> rejected BEFORE error sample read!
        s_err = _CountingStream([gz_bomb])
        with (
            S3PackBackend(
                "https://r2.example.com",
                "packs",
                "ak",
                "sk",
                transport=httpx.MockTransport(
                    lambda req: httpx.Response(
                        500,
                        headers={"Content-Encoding": "gzip"},
                        stream=s_err,
                    )
                ),
            ) as backend,
            pytest.raises(PackBackendError, match="Content-Encoding"),
        ):
            backend.put_pack(VALID_PACK_ID, b"abc")
        assert s_err.chunks_yielded == 0
        assert s_err.closed is True

        # 4. Identity 206 works via iter_raw without ever calling iter_bytes.
        s_ok = _CountingStream([b"hello123"])
        with S3PackBackend(
            "https://r2.example.com",
            "packs",
            "ak",
            "sk",
            transport=httpx.MockTransport(
                lambda req: httpx.Response(
                    206,
                    headers={"Content-Encoding": "identity", "Content-Range": "bytes 0-7/100"},
                    stream=s_ok,
                )
            ),
        ) as backend:
            assert backend.read_range(VALID_PACK_ID, 0, 8) == b"hello123"
        assert iter_bytes_called["count"] == 0

    def test_s3_read_range_validates_content_range_header(self) -> None:
        # Valid Content-Range headers (exact total & wildcard total) pass.
        for valid_cr in ("bytes 8-15/100", "bytes 8-15/*"):
            with S3PackBackend(
                "https://r2.example.com",
                "packs",
                "ak",
                "sk",
                transport=httpx.MockTransport(
                    lambda req, cr=valid_cr: httpx.Response(
                        206,
                        headers={"Content-Range": cr},
                        content=b"12345678",
                    )
                ),
            ) as backend:
                assert backend.read_range(VALID_PACK_ID, 8, 8) == b"12345678"

        # Mismatched start/end, end >= total, or malformed header MUST raise PackBackendError.
        for bad_cr in (
            "bytes 0-7/100",
            "bytes 8-16/100",
            "bytes 8-15/15",
            "items 8-15/100",
            "bytes */100",
        ):
            with (
                S3PackBackend(
                    "https://r2.example.com",
                    "packs",
                    "ak",
                    "sk",
                    transport=httpx.MockTransport(
                        lambda req, cr=bad_cr: httpx.Response(
                            206,
                            headers={"Content-Range": cr},
                            content=b"12345678",
                        )
                    ),
                ) as backend,
                pytest.raises(PackBackendError, match="Content-Range"),
            ):
                backend.read_range(VALID_PACK_ID, 8, 8)

    def test_s3_put_and_delete_drain_small_success_body_for_keepalive(self) -> None:
        class _DrainTrackStream(httpx.SyncByteStream):
            def __init__(self, body: bytes) -> None:
                self._body = body
                self.drained = False
                self.closed = False

            def __iter__(self) -> Iterator[bytes]:
                if self._body:
                    yield self._body
                self.drained = True

            def close(self) -> None:
                self.closed = True

        put_stream = _DrainTrackStream(b"<PutResult/>")
        del_stream = _DrainTrackStream(b"<DeleteResult/>")

        def _handler(req: httpx.Request) -> httpx.Response:
            if req.method == "PUT":
                return httpx.Response(200, stream=put_stream)
            return httpx.Response(200, stream=del_stream)

        with S3PackBackend(
            "https://r2.example.com",
            "packs",
            "ak",
            "sk",
            transport=httpx.MockTransport(_handler),
        ) as backend:
            backend.put_pack(VALID_PACK_ID, b"hello")
            backend.delete_pack(VALID_PACK_ID)

        assert put_stream.drained is True
        assert del_stream.drained is True

    def test_parse_pack_footer_rejects_int_max_str_digits_as_pack_format_error(self) -> None:
        huge_int_json = ("[" + ("9" * 5000) + "]").encode("ascii")
        footer_wire = zstandard.ZstdCompressor(level=3).compress(huge_int_json)
        pack = _make_synthetic_pack([], raw_footer_wire=footer_wire)
        with pytest.raises(PackFormatError, match="footer JSON"):
            parse_pack_footer(pack)

    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX mkfifo unavailable")
    def test_local_pack_backend_read_range_rejects_posix_fifo_without_blocking(
        self, tmp_path: Path
    ) -> None:
        packs_dir = tmp_path / "packs"
        packs_dir.mkdir()
        fifo_path = packs_dir / f"{VALID_PACK_ID}.phpack"
        os.mkfifo(fifo_path)
        backend = LocalPackBackend(packs_dir)
        with pytest.raises(PackBackendError, match="regular file"):
            backend.read_range(VALID_PACK_ID, 0, 8)

