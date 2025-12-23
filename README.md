README – Stage144

QSP Protocol: Algorithm-Agile Post-Quantum Signatures
MIT License © 2025 Motohiro Suzuki

What is Stage144?

Stage144 demonstrates a fully algorithm-agnostic post-quantum signature layer inside a custom secure protocol.

The same protocol code successfully operates with:

Dilithium

SPHINCS+

without modification.

Why This Matters

Most PQC integrations hard-code a single algorithm.

Stage144 shows a different approach:

Design the protocol so cryptography can be replaced, measured, and questioned.

This is essential for long-term security systems.

Quick Start
1. Build Native Backends
cd qsp_core/native

make -f Makefile.dilithium
make -f Makefile.sphincs

2. Verify Backend Switching
python3 - << 'PY'
from qsp_core.sig_backends import get_sig_backend

for alg in ["dilithium", "sphincs"]:
    b = get_sig_backend(alg)
    pk, sk = b.keypair()
    msg = b"hello-stage144"
    sig = b.sign(msg, sk)
    ok = b.verify(msg, sig, pk)
    print(alg, ok, len(pk), len(sig))
PY


Expected output:

dilithium True 1952 3309
sphincs   True   64 29792

Benchmark
python3 bench/bench_signatures_144.py


Outputs:

deterministic latency metrics

size comparison

JSON-ready results

Design Highlights

Real PQClean integration (no mocks)

Unified API across PQC families

Clean Python ↔ native boundary

Benchmark-first mindset

Future-proof architecture

Project Status

Stage144 is research-grade complete.

Next stages may include:

hybrid signatures

policy-driven negotiation

QKD-assisted key lifecycles

License

MIT License © 2025 Motohiro Suzuki