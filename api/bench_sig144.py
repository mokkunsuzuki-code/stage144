# MIT License © 2025 Motohiro Suzuki
"""
Stage144: Signature benchmark for BOTH backends (Dilithium / SPHINCS)

Usage:
  export QSP_DILITHIUM_DYLIB=".../libqsp_dilithium_wrapper.dylib"
  export QSP_SPHINCS_DYLIB=".../libqsp_sphincs_wrapper.dylib"
  python bench_sig144.py
"""

from __future__ import annotations

import os
import time

from qsp_core.signature_policy import SignaturePolicy
from qsp_core.sig_engine import SignatureEngine


def bench_one(engine: SignatureEngine, alg: str, iters: int = 50) -> None:
    msg = b"bench-message-hello-qsp-stage144"

    # keypair
    t0 = time.perf_counter()
    kps = []
    for _ in range(iters):
        pk, sk = engine.keypair(alg)
        kps.append((pk, sk))
    t1 = time.perf_counter()

    # sign
    sigs = []
    t2 = time.perf_counter()
    for pk, sk in kps:
        sigs.append(engine.sign(alg, msg, sk))
    t3 = time.perf_counter()

    # verify
    t4 = time.perf_counter()
    ok_count = 0
    for (pk, sk), sig in zip(kps, sigs):
        if engine.verify(alg, msg, sig, pk):
            ok_count += 1
    t5 = time.perf_counter()

    def ms(dt: float) -> float:
        return dt * 1000.0

    print("=" * 72)
    print(f"ALG: {alg}")
    print(f"keypair : {iters:4d} ops  total={ms(t1-t0):9.2f} ms   avg={ms((t1-t0)/iters):7.2f} ms/op")
    print(f"sign    : {iters:4d} ops  total={ms(t3-t2):9.2f} ms   avg={ms((t3-t2)/iters):7.2f} ms/op")
    print(f"verify  : {iters:4d} ops  total={ms(t5-t4):9.2f} ms   avg={ms((t5-t4)/iters):7.2f} ms/op   ok={ok_count}/{iters}")


def main() -> None:
    print("QSP_DILITHIUM_DYLIB =", os.getenv("QSP_DILITHIUM_DYLIB", ""))
    print("QSP_SPHINCS_DYLIB   =", os.getenv("QSP_SPHINCS_DYLIB", ""))
    print("QSP_SIG_POLICY      =", os.getenv("QSP_SIG_POLICY", ""))

    policy = SignaturePolicy.from_env(default="REAL_ONLY")
    engine = SignatureEngine(policy=policy)

    avail = engine.available_algs()
    print("available_algs =", avail)

    # Run bench for BOTH if available
    for alg in ["DILITHIUM_PQCLEAN", "SPHINCS_PQCLEAN"]:
        if alg in avail:
            bench_one(engine, alg, iters=30)
        else:
            print("=" * 72)
            print(f"ALG: {alg}  -> NOT AVAILABLE (missing dylib env or load failed)")


if __name__ == "__main__":
    main()
