# MIT License © 2025 Motohiro Suzuki
"""
Stage144(A/B): Transport frame codec

Goal:
- Keep a stable, minimal frame format for async client/server.
- Provide BOTH function names used across stages:
  - encode_frame
  - decode_frame
  - read_frame (async helper)

Frame format (simple & robust):
[4 bytes]  total_len (big-endian, length of "body" below)
[2 bytes]  header_json_len (big-endian)
[N bytes]  header_json (utf-8, compact JSON)
[rest]     payload bytes
"""

from __future__ import annotations

import asyncio
import json
import struct
from dataclasses import dataclass, asdict
from enum import Enum
from typing import Tuple, Optional


class QSPFrameType(str, Enum):
    HANDSHAKE = "HANDSHAKE"
    TEXT = "TEXT"
    FILE = "FILE"
    ACK = "ACK"
    ERROR = "ERROR"
    CLOSE = "CLOSE"


# ---- Backward compatible alias (older code may import FrameType) ----
FrameType = QSPFrameType


@dataclass(frozen=True)
class QSPFrameHeader:
    """
    Fields are intentionally flexible:
    - sid      : session id (uuid string)
    - seq      : sequence number
    - stream_id: multi-stream id
    - sig_alg  : signature algorithm name (e.g., "DILITHIUM_PQCLEAN", "SPHINCS_PQCLEAN")
    - verify   : server-side verification result (server logs can print this)
    """
    frame_type: QSPFrameType
    sid: str = ""
    seq: int = 0
    stream_id: int = 0
    sig_alg: str = ""
    verify: bool = False

    def to_json_bytes(self) -> bytes:
        d = asdict(self)
        # Enum -> value
        d["frame_type"] = self.frame_type.value
        return json.dumps(d, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    @staticmethod
    def from_json_bytes(b: bytes) -> "QSPFrameHeader":
        d = json.loads(b.decode("utf-8"))
        ft = QSPFrameType(d.get("frame_type", "TEXT"))
        return QSPFrameHeader(
            frame_type=ft,
            sid=str(d.get("sid", "")),
            seq=int(d.get("seq", 0)),
            stream_id=int(d.get("stream_id", 0)),
            sig_alg=str(d.get("sig_alg", "")),
            verify=bool(d.get("verify", False)),
        )


def encode_frame(header: QSPFrameHeader, payload: Optional[bytes] = b"") -> bytes:
    """
    Build a full frame bytes including the 4-byte length prefix.
    """
    if payload is None:
        payload = b""
    h = header.to_json_bytes()
    body = struct.pack("!H", len(h)) + h + payload
    return struct.pack("!I", len(body)) + body


def decode_frame(raw_body: bytes) -> Tuple[QSPFrameHeader, bytes]:
    """
    Decode a frame body (WITHOUT the initial 4-byte length prefix).
    """
    if len(raw_body) < 2:
        raise ValueError("frame body too short (missing header_len)")
    (h_len,) = struct.unpack("!H", raw_body[:2])
    if len(raw_body) < 2 + h_len:
        raise ValueError("frame body too short (incomplete header json)")
    h_json = raw_body[2 : 2 + h_len]
    payload = raw_body[2 + h_len :]
    header = QSPFrameHeader.from_json_bytes(h_json)
    return header, payload


# ---- Backward compatible alias (older code may import decode_frame as decode_frame) ----
# (already same name)


async def read_frame(reader: asyncio.StreamReader) -> Tuple[QSPFrameHeader, bytes]:
    """
    Async helper to read one frame from StreamReader.
    """
    raw_len = await reader.readexactly(4)
    (body_len,) = struct.unpack("!I", raw_len)
    if body_len <= 0:
        raise ValueError(f"invalid body_len={body_len}")
    raw_body = await reader.readexactly(body_len)
    return decode_frame(raw_body)
