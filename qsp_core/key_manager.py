# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import dataclass
from typing import Optional


def _kdf(initial_key: bytes, label: bytes, out_len: int = 32) -> bytes:
    h = hashlib.sha256(initial_key + b"|" + label).digest()
    if out_len <= len(h):
        return h[:out_len]
    out = bytearray()
    ctr = 0
    while len(out) < out_len:
        out.extend(hashlib.sha256(h + bytes([ctr])).digest())
        ctr = (ctr + 1) % 256
    return bytes(out[:out_len])


@dataclass
class KeyManager:
    """
    Stage144:
      - session_id / epoch / seq handling
      - stable signature message bytes builder
      - binds chosen signature algorithm name into message bytes

    NOTE:
      This KeyManager does NOT implement public-key crypto itself.
      It only provides deterministic bytes for signing/verifying.
    """
    initial_key: bytes
    session_id: bytes
    epoch: int = 1
    _seq: int = 1
    sig_key: bytes = b""
    sig_alg: str = "HMAC_DEMO"  # negotiated algorithm name

    def __post_init__(self) -> None:
        if not isinstance(self.initial_key, (bytes, bytearray)):
            raise TypeError("initial_key must be bytes")
        if not isinstance(self.session_id, (bytes, bytearray)):
            raise TypeError("session_id must be bytes")
        # For HMAC_DEMO backend key (demo). REAL backends may ignore this.
        self.sig_key = _kdf(self.initial_key, b"sig", 32)

    @classmethod
    def create(cls, initial_key: bytes, session_id: Optional[bytes] = None) -> "KeyManager":
        if session_id is None:
            session_id = os.urandom(16)
        return cls(initial_key=initial_key, session_id=session_id, epoch=1, _seq=1, sig_alg="HMAC_DEMO")

    def next_seq(self) -> int:
        s = self._seq
        self._seq += 1
        return s

    def bump_epoch(self) -> int:
        self.epoch += 1
        return self.epoch

    def set_sig_alg(self, alg: str) -> None:
        if not alg:
            raise ValueError("sig_alg is empty")
        self.sig_alg = alg

    def sign_message_bytes(self, frame_type: int, flags: int, seq: int, epoch: int, payload: bytes) -> bytes:
        """
        Stable signature bytes rule (Stage144):

          frame_type(4) | flags(4) | seq(4) | epoch(4)
          | sig_alg_len(4) | sig_alg_utf8
          | session_id_len(4) | session_id
          | payload_len(4) | payload

        This ensures the negotiated algorithm is bound into the signature domain.
        """
        if payload is None:
            payload = b""
        sid = self.session_id
        alg_b = self.sig_alg.encode("utf-8")

        return b"".join(
            [
                struct.pack(">IIII", int(frame_type), int(flags), int(seq), int(epoch)),
                struct.pack(">I", len(alg_b)),
                alg_b,
                struct.pack(">I", len(sid)),
                sid,
                struct.pack(">I", len(payload)),
                payload,
            ]
        )
