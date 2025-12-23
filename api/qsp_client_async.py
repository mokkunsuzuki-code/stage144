# MIT License © 2025 Motohiro Suzuki
"""
Stage144(A): Async client using SignatureEngine (algorithm agility)
"""

from __future__ import annotations

import asyncio
import logging
import uuid

from qsp_core.signature_policy import SignaturePolicy
from qsp_core.sig_engine import SignatureEngine

from transport.message_frame import (
    QSPFrameType,
    QSPFrameHeader,
    encode_frame,
    read_frame,
)


log = logging.getLogger(__name__)


class QSPClientAsync:
    def __init__(self, host: str = "127.0.0.1", port: int = 9033) -> None:
        self.host = host
        self.port = port
        self.sid = str(uuid.uuid4())
        self.seq = 0
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None

        self.policy = SignaturePolicy.from_env(default="REAL_ONLY")
        self.engine = SignatureEngine(policy=self.policy)

        self.chosen_alg: str = ""
        self.pk: bytes = b""
        self.sk: bytes = b""

    async def connect(self) -> None:
        self.reader, self.writer = await asyncio.open_connection(self.host, self.port)
        log.info("Connected to %s:%d", self.host, self.port)
        await self._send_handshake()
        # (optional) wait for server response
        try:
            hdr, payload = await read_frame(self.reader)
            log.info("Server reply: %s payload=%r", hdr.frame_type, payload[:100])
        except Exception:
            # server may close early by design in failure paths
            pass

    async def _send_handshake(self) -> None:
        assert self.writer is not None

        payload, alg, pk, sk = self.engine.make_handshake(self.sid)
        self.chosen_alg, self.pk, self.sk = alg, pk, sk

        hdr = QSPFrameHeader(
            frame_type=QSPFrameType.HANDSHAKE,
            sid=self.sid,
            seq=self.seq,
            stream_id=0,
            sig_alg=alg,
            verify=False,
        )
        self.seq += 1
        self.writer.write(encode_frame(hdr, payload))
        await self.writer.drain()
        log.info("HANDSHAKE sent: sid=%s alg=%s pk_len=%d", self.sid, alg, len(pk))

    async def send_text(self, text: str) -> None:
        assert self.writer is not None
        hdr = QSPFrameHeader(
            frame_type=QSPFrameType.TEXT,
            sid=self.sid,
            seq=self.seq,
            stream_id=0,
            sig_alg=self.chosen_alg,
            verify=False,
        )
        self.seq += 1
        self.writer.write(encode_frame(hdr, text.encode("utf-8")))
        await self.writer.drain()

    async def close(self) -> None:
        if self.writer is None:
            return
        hdr = QSPFrameHeader(frame_type=QSPFrameType.CLOSE, sid=self.sid, seq=self.seq)
        self.writer.write(encode_frame(hdr, b""))
        await self.writer.drain()
        self.writer.close()
        try:
            await self.writer.wait_closed()
        except Exception:
            pass
