# MIT License © 2025 Motohiro Suzuki
# Stage144: Signature backends (ctypes) - auto switchable
#
# Supports:
#  - Dilithium (PQClean ML-DSA-65 clean): exports qsp_dilithium_*
#  - SPHINCS+ (PQClean, e.g. sphincs-shake-256s-simple): exports qsp_sig_*
#
# Public API:
#  - get_sig_backend(name: str | None) -> SigBackend
#  - SigBackend.keypair() -> (pk: bytes, sk: bytes)
#  - SigBackend.sign(msg: bytes, sk: bytes) -> sig: bytes
#  - SigBackend.verify(msg: bytes, sig: bytes, pk: bytes) -> bool
#  - SigBackend.publickey_bytes / secretkey_bytes / signature_bytes (properties)

from __future__ import annotations

import os
import ctypes
from pathlib import Path
from dataclasses import dataclass
from typing import Optional, Tuple


# ----------------------------
# Errors
# ----------------------------

class SigBackendError(RuntimeError):
    pass


# ----------------------------
# Low-level ctypes helpers
# ----------------------------

def _resolve_dylib_path(relpath: str) -> Path:
    """
    Resolve dylib path relative to qsp_core/ directory (this file location).
    """
    here = Path(__file__).resolve()
    qsp_core_dir = here.parent  # .../qsp_core
    p = (qsp_core_dir / relpath).resolve()
    return p


def _load_cdll(dylib_path: Path) -> ctypes.CDLL:
    if not dylib_path.exists():
        raise SigBackendError(f"dylib not found: {dylib_path}")
    try:
        return ctypes.CDLL(str(dylib_path))
    except OSError as e:
        raise SigBackendError(f"failed to load dylib: {dylib_path} ({e})") from e


def _must_get(lib: ctypes.CDLL, name: str):
    fn = getattr(lib, name, None)
    if fn is None:
        raise SigBackendError(f"symbol not found in dylib: {name}")
    return fn


def _setup_sig_api(
    lib: ctypes.CDLL,
    prefix: str,
) -> dict:
    """
    Setup function pointers for:
      {prefix}_publickeybytes() -> int
      {prefix}_secretkeybytes() -> int
      {prefix}_signaturebytes() -> int
      {prefix}_keypair(uint8_t* pk, uint8_t* sk) -> int
      {prefix}_sign(uint8_t* sig, size_t* siglen, uint8_t* msg, size_t msglen, uint8_t* sk) -> int
      {prefix}_verify(uint8_t* sig, size_t siglen, uint8_t* msg, size_t msglen, uint8_t* pk) -> int
    """
    f_public = _must_get(lib, f"{prefix}_publickeybytes")
    f_secret = _must_get(lib, f"{prefix}_secretkeybytes")
    f_sigb   = _must_get(lib, f"{prefix}_signaturebytes")

    f_keypair = _must_get(lib, f"{prefix}_keypair")
    f_sign    = _must_get(lib, f"{prefix}_sign")
    f_verify  = _must_get(lib, f"{prefix}_verify")

    # restype/argtypes
    f_public.restype = ctypes.c_int
    f_secret.restype = ctypes.c_int
    f_sigb.restype   = ctypes.c_int

    f_keypair.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    f_keypair.restype  = ctypes.c_int

    f_sign.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_void_p, ctypes.c_size_t,
        ctypes.c_void_p,
    ]
    f_sign.restype = ctypes.c_int

    f_verify.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t,
        ctypes.c_void_p, ctypes.c_size_t,
        ctypes.c_void_p,
    ]
    f_verify.restype = ctypes.c_int

    return {
        "publickeybytes": f_public,
        "secretkeybytes": f_secret,
        "signaturebytes": f_sigb,
        "keypair": f_keypair,
        "sign": f_sign,
        "verify": f_verify,
    }


# ----------------------------
# Backend interface
# ----------------------------

@dataclass(frozen=True)
class SigBackend:
    name: str
    _lib: ctypes.CDLL
    _api: dict

    @property
    def publickey_bytes(self) -> int:
        return int(self._api["publickeybytes"]())

    @property
    def secretkey_bytes(self) -> int:
        return int(self._api["secretkeybytes"]())

    @property
    def signature_bytes(self) -> int:
        return int(self._api["signaturebytes"]())

    def keypair(self) -> Tuple[bytes, bytes]:
        pkb = self.publickey_bytes
        skb = self.secretkey_bytes
        pk = (ctypes.c_ubyte * pkb)()
        sk = (ctypes.c_ubyte * skb)()
        rc = int(self._api["keypair"](pk, sk))
        if rc != 0:
            raise SigBackendError(f"{self.name}: keypair failed rc={rc}")
        return bytes(pk), bytes(sk)

    def sign(self, msg: bytes, sk: bytes) -> bytes:
        if not isinstance(msg, (bytes, bytearray)):
            raise TypeError("msg must be bytes")
        if not isinstance(sk, (bytes, bytearray)):
            raise TypeError("sk must be bytes")

        sig_max = self.signature_bytes
        sig = (ctypes.c_ubyte * sig_max)()
        siglen = ctypes.c_size_t(0)

        msg_buf = (ctypes.c_ubyte * len(msg)).from_buffer_copy(msg)
        sk_buf  = (ctypes.c_ubyte * len(sk)).from_buffer_copy(sk)

        rc = int(self._api["sign"](sig, ctypes.byref(siglen), msg_buf, len(msg), sk_buf))
        if rc != 0:
            raise SigBackendError(f"{self.name}: sign failed rc={rc}")

        # siglen may be <= sig_max
        out = bytes(bytearray(sig)[: int(siglen.value)])
        return out

    def verify(self, msg: bytes, sig: bytes, pk: bytes) -> bool:
        if not isinstance(msg, (bytes, bytearray)):
            raise TypeError("msg must be bytes")
        if not isinstance(sig, (bytes, bytearray)):
            raise TypeError("sig must be bytes")
        if not isinstance(pk, (bytes, bytearray)):
            raise TypeError("pk must be bytes")

        msg_buf = (ctypes.c_ubyte * len(msg)).from_buffer_copy(msg)
        sig_buf = (ctypes.c_ubyte * len(sig)).from_buffer_copy(sig)
        pk_buf  = (ctypes.c_ubyte * len(pk)).from_buffer_copy(pk)

        rc = int(self._api["verify"](sig_buf, len(sig), msg_buf, len(msg), pk_buf))
        return rc == 0


# ----------------------------
# Factory / Auto switch
# ----------------------------

def _load_dilithium_backend() -> SigBackend:
    # Your Stage144 dylib name
    dylib = _resolve_dylib_path("native/libqsp_dilithium_wrapper.dylib")
    lib = _load_cdll(dylib)

    # Primary: qsp_dilithium_*  (your confirmed exports)
    api = _setup_sig_api(lib, "qsp_dilithium")
    return SigBackend(name="dilithium", _lib=lib, _api=api)


def _load_sphincs_backend() -> SigBackend:
    dylib = _resolve_dylib_path("native/libqsp_sphincs_wrapper.dylib")
    lib = _load_cdll(dylib)

    # Primary: qsp_sig_* (your SPHINCS wrapper exports)
    api = _setup_sig_api(lib, "qsp_sig")
    return SigBackend(name="sphincs", _lib=lib, _api=api)


def get_sig_backend(name: Optional[str] = None) -> SigBackend:
    """
    Switchable backend selector.

    Priority:
      1) explicit argument `name`
      2) environment QSP_SIG_ALG (or QSP_SIG_BACKEND)
      3) default: dilithium

    Accepted:
      - "dilithium", "mldsa", "ml-dsa", "mldsa65", "ml-dsa-65"
      - "sphincs", "sphincsplus", "sphincs+"
    """
    if name is None:
        name = os.environ.get("QSP_SIG_ALG") or os.environ.get("QSP_SIG_BACKEND") or "dilithium"

    key = str(name).strip().lower()

    # normalize
    if key in {"dilithium", "mldsa", "ml-dsa", "mldsa65", "ml-dsa-65", "mldsa-65"}:
        return _load_dilithium_backend()
    if key in {"sphincs", "sphincsplus", "sphincs+", "sphincs-plus"}:
        return _load_sphincs_backend()

    raise SigBackendError(f"unknown sig backend: {name}")
