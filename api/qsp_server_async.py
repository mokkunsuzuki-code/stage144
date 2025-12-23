# MIT License © 2025 Motohiro Suzuki
"""
Stage144(A): Async server verifying handshake with SignatureEngine (algorithm agility)
"""

from __future__ import annotations

import asyncio
import logging

from qsp_core.signature_policy import SignaturePolicy
from qsp_core.sig_engine import SignatureEngine

from transport.message_frame import (
    QSPFrameType,
    QSPFrameHeader,
    encode_frame,
    read_frame,
)

log = logging.getLogger(__name__)


class QSPServerAsync:
    def __init__(self, host: str = "127.0.0.1", port: int = 9033) -> None:
        self.host = host
        self.port = port

        self.policy = SignaturePolicy.from_env(default="REAL_ONLY")
        self.engine = SignatureEngine(policy=self.policy)

        self._server: asyncio.base_events.Server | None = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
        log.info("Listening on (%r, %d)", self.host, self.port)
        async with self._server:
            await self._server.serve_forever()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        sid = "unknown"
        try:
            # Expect HANDSHAKE first
            hdr, payload = await read_frame(reader)
            if hdr.frame_type != QSPFrameType.HANDSHAKE:
                raise ValueError("First frame must be HANDSHAKE")

            ok, alg, client_pk, sig, sid = self.engine.verify_handshake(payload)
            log.info("HANDSHAKE verify=%s sid=%s alg=%s pk_len=%d sig_len=%d", ok, sid, alg, len(client_pk), len(sig))
            if not ok:
                # fail-fast
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return

            # Reply OK (optional)
            reply_hdr = QSPFrameHeader(frame_type=QSPFrameType.ACK, sid=sid, seq=0, sig_alg=alg, verify=True)
            writer.write(encode_frame(reply_hdr, b"HELLO"))
            await writer.drain()

            # Read next frames until CLOSE or EOF
            while True:
                try:
                    h, p = await read_frame(reader)
                except asyncio.IncompleteReadError:
                    break

                if h.frame_type == QSPFrameType.TEXT:
                    log.info("TEXT verify=True sid=%s seq=%d bytes=%d", h.sid, h.seq, len(p))
                    # echo ACK
                    ack = QSPFrameHeader(frame_type=QSPFrameType.ACK, sid=sid, seq=h.seq, sig_alg=alg, verify=True)
                    writer.write(encode_frame(ack, b"OK"))
                    await writer.drain()

                elif h.frame_type == QSPFrameType.CLOSE:
                    log.info("CLOSE verify=True sid=%s", sid)
                    break
                else:
                    # ignore or handle as needed
                    log.info("Frame %s sid=%s seq=%d bytes=%d", h.frame_type, h.sid, h.seq, len(p))

        except Exception as e:
            log.error("Server handler error sid=%s peer=%r: %s", sid, peer, e)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            log.info("Session closed: peer=%r sid=%s", peer, sid)
