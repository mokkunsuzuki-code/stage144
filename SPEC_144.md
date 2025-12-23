Stage144 Specification

QSP Protocol – Stage144: Algorithm-Agile Post-Quantum Signatures
MIT License © 2025 Motohiro Suzuki

1. Overview

Stage144 is a major architectural milestone of the QSP (Quantum-Safe Protocol) project.

This stage completes algorithm agility for post-quantum digital signatures, allowing the protocol to dynamically switch between multiple PQC signature algorithms at runtime without changing protocol logic.

The implementation integrates REAL PQC implementations via PQClean, not mock or simulated cryptography.

2. Motivation

Post-quantum security is not about selecting a single algorithm.

It is about survivability in an environment where:

standards evolve,

cryptanalysis progresses,

and operational constraints change.

Stage144 addresses this by making the signature algorithm:

replaceable

comparable

measurable

without redesigning the protocol.

3. Scope
In Scope

Real PQC signature backends via PQClean

Algorithm-independent signature interface

Runtime backend selection

Deterministic benchmark comparison

Async-safe integration (client/server compatible)

Out of Scope

Transport encryption (handled in earlier stages)

Key exchange (QKD / hybrid handled separately)

Hardware acceleration

Production hardening

4. Supported Signature Algorithms
Algorithm	PQClean Scheme	Characteristics
Dilithium	ML-DSA-65	Fast, compact, lattice-based
SPHINCS+	shake-256s-simple	Stateless, hash-based, conservative

Both are compiled into native dylib backends and loaded via ctypes.

5. Architecture
qsp_core/
├─ sig_backends.py      # Algorithm-agnostic selector
├─ signature_policy.py # Policy (dilithium / sphincs / hybrid)
├─ native/
│  ├─ libqsp_dilithium_wrapper.dylib
│  ├─ libqsp_sphincs_wrapper.dylib
│  └─ PQClean/          # Unmodified upstream PQClean

Key Design Principle

Cryptography is a backend, not a dependency.

The protocol logic never directly references a specific algorithm.

6. Unified Signature API

All algorithms expose the same interface:

pk, sk = backend.keypair()
sig = backend.sign(message, sk)
ok  = backend.verify(message, sig, pk)


This holds true regardless of the underlying cryptosystem.

7. Runtime Algorithm Selection
from qsp_core.sig_backends import get_sig_backend

backend = get_sig_backend("dilithium")  # or "sphincs"


Selection can be driven by:

environment variables

configuration files

policy logic (future work)

8. Benchmarking Methodology

Stage144 includes deterministic benchmarks to compare:

key sizes

signature sizes

signing latency

verification latency

All benchmarks:

use identical message payloads

run in the same process

are reproducible

9. Verified Results (Reference)
Algorithm	Public Key	Signature	Sign	Verify
Dilithium (ML-DSA-65)	1952 B	3309 B	~298 µs	~63 µs
SPHINCS+ (shake-256s-simple)	64 B	29,792 B	~516 ms	~706 µs

(Measured on Apple Silicon, clang, O2)

These results confirm expected trade-offs, not optimization artifacts.

10. Security Philosophy

Prefer explicit failure over silent fallback

Separate protocol correctness from cryptographic choice

Assume future algorithm replacement is inevitable

Stage144 does not claim one algorithm is superior.
It proves the protocol survives change.

11. Intended Audience

Post-quantum cryptography researchers

Secure protocol designers

Infrastructure security teams

Organizations evaluating PQC migration paths

12. License

MIT License © 2025 Motohiro Suzuki