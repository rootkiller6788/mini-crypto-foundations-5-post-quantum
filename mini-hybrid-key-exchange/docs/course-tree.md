# Course Dependency Tree — Mini Hybrid Key Exchange

## Prerequisite Knowledge

### Tier 0: Mathematical Foundations
```
Discrete Mathematics
  |- Modular arithmetic (Z_q, Z_q[X])
  |- Probability theory (distributions, entropy)
  |- Linear algebra (vectors, matrices, inner products)

Abstract Algebra
  |- Groups: elliptic curve groups (G, +)
  |- Rings: R_q = Z_q[X]/(X^256 + 1)
  |- Fields: F_2, F_q for code-based crypto
```

### Tier 1: Core Cryptography
```
Basic Cryptography
  |- Symmetric encryption and MACs
  |- Public-key encryption (RSA, ElGamal)
  |- Diffie-Hellman key exchange
  |- Hash functions and PRFs
  |- IND-CPA and IND-CCA security games

Complexity Theory
  |- PPT (Probabilistic Polynomial Time) adversaries
  |- Negligible functions: negl(lambda) < 1/p(lambda)
  |- Security parameter lambda and asymptotic definitions
  |- Reduction proofs: A breaks scheme => B breaks assumption
```

### Tier 2: Advanced Cryptography Prerequisites
```
Key Encapsulation Mechanisms (KEM)
  |- (KeyGen, Encaps, Decaps) formal definition
  |- IND-CCA2 security for KEMs
  |- FO transform for CPA-to-CCA conversion
  |- DHKEM: Diffie-Hellman as a KEM

Post-Quantum Cryptography
  |- Shor's algorithm threat model
  |- Lattice problems: SVP, CVP, LWE, Ring-LWE
  |- Code-based cryptography: McEliece, QC-MDPC
  |- NIST PQC standardization process

Key Derivation
  |- HKDF (RFC 5869): Extract-then-Expand
  |- PRF security definition
  |- Domain separation in KDFs
```

## This Module: Mini Hybrid Key Exchange

### Depends On (within mini-theory-of-computation)
```
mini-crypto-foundations-1 (basic crypto)
  |- Hash functions, MACs, symmetric encryption

mini-complexity-foundations (complexity theory)
  |- Security definitions, PPT adversaries, reductions

mini-crypto-foundations-2 (public-key)
  |- PKE, KEM definitions, DH key exchange
```

### Modules That Depend On This
```
mini-crypto-foundations-6 (TLS 1.3 integration)
  |- Hybrid key exchange in TLS handshake
  |- Certificate-based authentication with hybrid KEM

mini-pqc-applications (post-quantum applications)
  |- End-to-end encrypted messaging with PQ
  |- Hybrid KEM in Signal protocol

mini-formal-verification-crypto
  |- EasyCrypt proofs of hybrid KEX security
  |- CryptoVerif models of IND-CCA2 game
```

## Learning Path

### Step 1: Understand KEM (2 hours)
- Read kem.h: formal KEM definition and types
- Study kem.c: KeyGen, Encaps, Decaps implementations
- Run test_kem: verify correctness

### Step 2: Study Combiner Theory (2 hours)
- Read combiner.h: combiner types and API
- Study combiner.c: 6 combiner implementations
- Understand Robust Combiner Theorem (L4 documentation)
- Run test_combiner: verify properties

### Step 3: Build Hybrid Exchange (2 hours)
- Read hkex.h: HKEX protocol state machine
- Study hkex.c: session management, dual encap/decap
- Run example_hybrid_exchange: end-to-end demo

### Step 4: Security Analysis (1 hour)
- Study kem_game.c: IND-CCA2 game implementation
- Study combiner_analysis.c: robustness verification
- Run example_security_game: Monte Carlo simulation

### Step 5: Real-World Applications (1 hour)
- Study serialization.c: TLS 1.3 wire format
- Study crypto_hash.c: SHA-256, HMAC, HKDF
- Run example_forward_secrecy: entropy + FS analysis

## Total Learning Time: ~8 hours
