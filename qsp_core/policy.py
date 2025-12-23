# MIT License © 2025 Motohiro Suzuki
"""
Stage143: Policy (compat + signature policy)

- Handshake flags: FLAG_HS_*
- Signature engine IDs: SIG_*
- Signature policy: SigPolicy + env(QSP_SIG_POLICY)

Stage143 requirement:
- policy = REAL_ONLY (no fallback)
"""

from __future__ import annotations

import os
from enum import Enum
from typing import List

# =============================
# Handshake flags (compat)
# =============================
FLAG_HS_CLIENT_HELLO = 0x01
FLAG_HS_SERVER_HELLO = 0x02
FLAG_HS_SUCCESS = 0x04
FLAG_HS_FAILURE = 0x08

# backward compat (Stage141/142 imports)
FLAG_HS_OK = FLAG_HS_SUCCESS
FLAG_HS_FAIL = FLAG_HS_FAILURE

# =============================
# Signature engine IDs (compat)
# =============================
SIG_HMAC = "HMAC"
SIG_SPHINCS_STUB = "SPHINCS_STUB"
SIG_SPHINCS_REAL = "SPHINCS_REAL"


class SigPolicy(str, Enum):
    """
    Env: QSP_SIG_POLICY
      - AUTO: allow both (prefer REAL if available)
      - STUB_ONLY: allow only STUB engines (+HMAC)
      - REAL_ONLY: allow only REAL engine
    """
    AUTO = "AUTO"
    STUB_ONLY = "STUB_ONLY"
    REAL_ONLY = "REAL_ONLY"


def get_sig_policy() -> SigPolicy:
    raw = os.getenv("QSP_SIG_POLICY", "AUTO")
    raw = (raw or "AUTO").strip().upper()
    try:
        return SigPolicy(raw)
    except Exception:
        return SigPolicy.AUTO


def allowed_sig_engines(policy: SigPolicy) -> List[str]:
    """
    サーバ/クライアント内部で「選んで良いエンジン」を制限するためのリスト。
    Stage143では REAL_ONLY を推奨（fallback禁止）。
    """
    if policy == SigPolicy.STUB_ONLY:
        return [SIG_HMAC, SIG_SPHINCS_STUB]
    if policy == SigPolicy.REAL_ONLY:
        return [SIG_SPHINCS_REAL]
    # AUTO
    return [SIG_SPHINCS_REAL, SIG_HMAC, SIG_SPHINCS_STUB]


def client_offered_sig_engines() -> List[str]:
    # client advertises all capabilities; policy decides what is picked
    return [SIG_HMAC, SIG_SPHINCS_STUB, SIG_SPHINCS_REAL]


def server_supported_sig_engines() -> List[str]:
    # server supports all capabilities; policy decides what is used
    return [SIG_HMAC, SIG_SPHINCS_STUB, SIG_SPHINCS_REAL]


# backward compat exports
CLIENT_OFFERED_SIG_ENGINES = client_offered_sig_engines()
SERVER_SUPPORTED_SIG_ENGINES = server_supported_sig_engines()
