# MIT License © 2025 Motohiro Suzuki
"""
Stage144(A): SignatureEngine (algorithm agility)

- Chooses available backend based on policy + availability
- Provides stable API required by client/server:
    - choose_alg()
    - keypair(alg)
    - sign(alg, message, sk)
    - verify(alg, message, sig, pk)
    - make_handshake(sid) -> (handshake_payload_bytes, chosen_alg, pk, sk)
    - verify_handshake(payload) -> (ok, chosen_alg, client_pk, signature)
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Dict, Tuple, List

from qsp_core.signature_policy import SignaturePolicy
from qsp_core.sig_backends import (
    SigBackend,
    PQCleanDilithiumBackend,
    PQCleanSphincsBackend,
    SigBackendError,
)


@dataclass
class SignatureEngine:
    policy: SignaturePolicy

    def __post_init__(self) -> None:
        self.backends: Dict[str, SigBackend] = {
            "DILITHIUM_PQCLEAN": PQCleanDilithiumBackend(),
            "SPHINCS_PQCLEAN": PQCleanSphincsBackend(),
        }

    def available_algs(self) -> List[str]:
        out: List[str] = []
        for name, be in self.backends.items():
            try:
                if be.is_available():
                    out.append(name)
            except Exception:
                continue
        return out

    def choose_alg(self) -> str:
        avail = set(self.available_algs())
        for alg in self.policy.preferred_order():
            if alg in avail:
                return alg
        raise SigBackendError("No signature backend available (check QSP_*_DYLIB env)")

    def _get_backend(self, alg: str) -> SigBackend:
        if alg not in self.backends:
            raise SigBackendError(f"Unknown signature algorithm: {alg}")
        be = self.backends[alg]
        if not be.is_available():
            raise SigBackendError(f"Backend not available for alg={alg} (missing env var or dylib)")
        return be

    def keypair(self, alg: str) -> Tuple[bytes, bytes]:
        be = self._get_backend(alg)
        return be.keypair()

    def sign(self, alg: str, message: bytes, sk: bytes) -> bytes:
        be = self._get_backend(alg)
        return be.sign(message, sk)

    def verify(self, alg: str, message: bytes, sig: bytes, pk: bytes) -> bool:
        be = self._get_backend(alg)
        return be.verify(message, sig, pk)

    # ---- Stable handshake helpers ----

    def make_handshake(self, sid: str) -> Tuple[bytes, str, bytes, bytes]:
        """
        Client-side: choose alg, generate keypair, sign (sid), build payload.

        payload(JSON):
          {
            "sid": "...",
            "alg": "DILITHIUM_PQCLEAN" or "SPHINCS_PQCLEAN",
            "pk": "<hex>",
            "sig": "<hex>"
          }
        """
        alg = self.choose_alg()
        pk, sk = self.keypair(alg)
        msg = sid.encode("utf-8")
        sig = self.sign(alg, msg, sk)

        payload = {
            "sid": sid,
            "alg": alg,
            "pk": pk.hex(),
            "sig": sig.hex(),
        }
        return json.dumps(payload, separators=(",", ":")).encode("utf-8"), alg, pk, sk

    def verify_handshake(self, payload_bytes: bytes) -> Tuple[bool, str, bytes, bytes, str]:
        """
        Server-side: parse payload, verify signature over sid.
        returns: (ok, alg, client_pk, signature, sid)
        """
        d = json.loads(payload_bytes.decode("utf-8"))
        sid = str(d["sid"])
        alg = str(d["alg"])
        pk = bytes.fromhex(d["pk"])
        sig = bytes.fromhex(d["sig"])

        msg = sid.encode("utf-8")
        ok = self.verify(alg, msg, sig, pk)
        return ok, alg, pk, sig, sid
