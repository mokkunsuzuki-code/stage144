# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Iterable, List, Optional


class SigAlg(str, Enum):
    NONE = "NONE"
    SPHINCS_PQCLEAN = "SPHINCS_PQCLEAN"
    DILITHIUM_PQCLEAN = "DILITHIUM_PQCLEAN"


@dataclass(frozen=True)
class SignaturePolicy:
    """
    Stage144(A): Algorithm Agility Policy
    - propose order (client)
    - choose order (server)
    """

    prefer: List[str]

    @staticmethod
    def default_client() -> "SignaturePolicy":
        # client preference order (highest first)
        return SignaturePolicy(prefer=[
            SigAlg.SPHINCS_PQCLEAN.value,
            SigAlg.DILITHIUM_PQCLEAN.value,
        ])

    @staticmethod
    def default_server() -> "SignaturePolicy":
        # server preference order (highest first)
        return SignaturePolicy(prefer=[
            SigAlg.SPHINCS_PQCLEAN.value,
            SigAlg.DILITHIUM_PQCLEAN.value,
        ])

    def propose_algorithms(self, available: Iterable[str]) -> List[str]:
        avail = set(available)
        return [a for a in self.prefer if a in avail]

    def choose_algorithm(self, client_algs: List[str], server_available: Iterable[str]) -> Optional[str]:
        cset = set(client_algs)
        sset = set(server_available)
        for a in self.prefer:
            if a in cset and a in sset:
                return a
        return None
