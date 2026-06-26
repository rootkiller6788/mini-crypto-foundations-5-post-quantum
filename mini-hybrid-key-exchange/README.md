# Mini Hybrid Key Exchange (mini-hybrid-key-exchange)

Post-Quantum + Classical Hybrid Key Encapsulation Mechanism Framework

## Module Status: COMPLETE

- **L1-L6**: Complete
- **L7**: Complete (3 applications: TLS 1.3 hybrid, NIST 800-56C, HPKE encoding)
- **L8**: Partial (2 advanced topics: Monte Carlo security estimation, combiner robustness)
- **L9**: Partial (documented: NIST PQC Round 4, n-way combiners)

**include/ + src/ lines**: 4719 >= 3000  
**make**: Compiles with zero warnings  
**make test**: 72/72 tests passing  
**No TODO/FIXME/stub/placeholder**: Verified

---

## Overview

This module implements a framework for **Hybrid Key Exchange** that combines
classical (ECDH) and post-quantum (ML-KEM, BIKE, HQC) Key Encapsulation
Mechanisms through **robust KEM combiners**.

### Why Hybrid?

Quantum computers will break elliptic curve cryptography (Shor's algorithm).
We need post-quantum cryptography, but PQ algorithms are newer and less
battle-tested. A **hybrid approach** combines both — if either KEM is secure,
the combined exchange is secure (Robust Combiner Theorem).

### Architecture

```
+------------------+     +------------------+
| Classical KEM    |     | PQ KEM           |
| (ECDH-X25519)    |     | (ML-KEM-512)     |
+--------+---------+     +--------+---------+
         |                        |
         v                        v
    Shared Secret 1         Shared Secret 2
         |                        |
         +-----------+------------+
                     |
                     v
            +--------+--------+
            | KEM Combiner    |
            | (Dual-PRF/XOR)  |
            +--------+--------+
                     |
                     v
            Final Shared Secret
```

---

## Core Definitions (L1)

| Term | Definition |
|------|-----------|
| **KEM** | Triple (KeyGen, Encaps, Decaps) for key establishment |
| **KeyGen(1^lambda)** | Generate (pk, sk) key pair |
| **Encaps(pk)** | Produce (ct, ss) — ciphertext and shared secret |
| **Decaps(sk, ct)** | Recover ss from ciphertext using secret key |
| **HKEX** | Hybrid Key Exchange combining two KEMs via combiner |
| **Combiner** | C: {0,1}^k1 x {0,1}^k2 -> {0,1}^k |

## Core Theorems (L4)

### 1. KEM Correctness
For all (pk, sk) <- KeyGen(1^lambda), for all (ct, ss) <- Encaps(pk):
**Decaps(sk, ct) = ss**

### 2. Robust Combiner Theorem (Giacon-Heuer-Poettering, PKC 2018)
If combiner C is a dual-PRF, then the hybrid KEM is IND-CCA2 secure
whenever **at least one** input KEM is IND-CCA2 secure.

### 3. XOR Combiner Security (Information-Theoretic)
If at least one input is uniformly random: Pr[s1 XOR s2 = y] = 1/2^n

### 4. FO Transform with Implicit Rejection (Hofheinz-Hovelmanns-Kiltz, TCC 2017)
The FO^not_perp transform produces IND-CCA2 KEM from OW-CPA PKE
without requiring perfect correctness.

## Core Algorithms (L5)

| Algorithm | Description | Reference |
|-----------|-------------|-----------|
| **KeyGen** | Generate keypair for KEM type | FIPS 203 |
| **Encaps** | Encapsulate shared secret under pk | FIPS 203 |
| **Decaps** | Decapsulate with implicit rejection | FIPS 203 |
| **XOR Combiner** | C(s1,s2) = s1 XOR s2 | Bindel 2018 |
| **HKDF Combiner** | HMAC-based Extract-and-Expand | RFC 5869 |
| **Dual-PRF Combiner** | PRF_{s1}(ctx) XOR PRF_{s2}(ctx) | Giacon 2018 |
| **SHA-256** | Merkle-Damgard hash | FIPS 180-4 |
| **HMAC-SHA256** | Keyed-hash MAC | RFC 2104 |

## Supported KEM Types

| Type | Security | |pk| | |sk| | |ct| | PQ? |
|------|----------|------|------|------|-----|
| ECDH-P256 | 128-bit | 65 | 32 | 65 | No |
| ECDH-X25519 | 128-bit | 32 | 32 | 32 | No |
| ML-KEM-512 | 128-bit | 800 | 1632 | 768 | Yes |
| ML-KEM-768 | 192-bit | 1184 | 2400 | 1088 | Yes |
| ML-KEM-1024 | 256-bit | 1568 | 3168 | 1568 | Yes |
| Classic McEliece | 128-bit | 261120 | 6452 | 188 | Yes |
| BIKE-L1 | 128-bit | 1541 | 3110 | 1573 | Yes |
| HQC-128 | 128-bit | 2249 | 2289 | 4481 | Yes |

---

## Nine-Layer Knowledge Coverage

| L | Name | Status | Key Items |
|---|------|--------|-----------|
| L1 | Definitions | Complete | KEM triple, HKEX states, 8 KEM types, 7 combiner types |
| L2 | Core Concepts | Complete | Classical/PQ taxonomy, registry, session lifecycle |
| L3 | Math Structures | Complete | Elliptic curves, lattice rings, code-based, entropy |
| L4 | Fundamental Laws | Complete | IND-CCA2, Robust Combiner, FO transform, forward secrecy |
| L5 | Algorithms/Methods | Complete | KeyGen/Encaps/Decaps, 6 combiners, SHA-256, HMAC, HKDF |
| L6 | Canonical Problems | Complete | Key establishment, combiner selection, IND-CCA2 game, entropy analysis |
| L7 | Applications | Complete | TLS 1.3 hybrid, NIST 800-56C, HPKE encoding, wire format |
| L8 | Advanced Topics | Partial | Monte Carlo estimation, combiner robustness verification |
| L9 | Research Frontiers | Partial | NIST PQC Round 4, n-way combiners documented |

---

## Building and Testing

```bash
make          # Build library + tests + examples
make test     # Run all 72 tests
make examples # Build examples
make clean    # Remove artifacts
```

---

## File Structure

```
mini-hybrid-key-exchange/
  Makefile
  README.md                          <- This file
  include/
    kem.h                            <- KEM interface and types
    combiner.h                       <- Combiner types and API
    hkex.h                           <- Hybrid KEX protocol
  src/
    kem.c                            <- KEM core operations (739 lines)
    kem_registry.c                   <- KEM interface registry
    kem_game.c                       <- IND-CCA2 security game
    combiner.c                       <- 6 combiner implementations (541 lines)
    combiner_analysis.c              <- Robustness verification
    hkex.c                           <- HKEX protocol engine (654 lines)
    crypto_hash.c                    <- SHA-256, HMAC, HKDF
    crypto_prf.c                     <- PRF constructions
    crypto_entropy.c                 <- Entropy analysis
    crypto_rand.c                    <- RNG and permutations
    serialization.c                  <- Network wire format
  tests/
    test_kem.c                       <- 25 KEM tests
    test_combiner.c                  <- 12 combiner tests
    test_hkex.c                      <- 10 HKEX tests
    test_security.c                  <- 9 security tests
    test_crypto.c                    <- 16 crypto tests
  examples/
    example_hybrid_exchange.c        <- End-to-end HKEX demo
    example_combiner_demo.c          <- Combiner comparison
    example_security_game.c          <- IND-CCA2 game simulation
    example_forward_secrecy.c        <- FS and entropy analysis
  docs/
    knowledge-graph.md               <- L1-L9 knowledge map
    coverage-report.md               <- Coverage assessment
    gap-report.md                    <- Identified gaps
    course-alignment.md              <- 9-school course mapping
    course-tree.md                   <- Prerequisite tree
```

---

## Nine-School Curriculum Alignment

| School | Course | Key Concepts Covered |
|--------|--------|---------------------|
| MIT | 6.875 Cryptography | KEM definitions, IND-CCA2, FO transform |
| Stanford | CS355 Advanced Crypto | Hybrid KEM, PRF theory, Dual-PRF |
| Berkeley | CS276 Grad Crypto | Lattice KEM (ML-KEM), reductions |
| CMU | 15-855 Grad Complexity | Cryptographic assumptions |
| Princeton | COS 551 | Post-quantum crypto, lattices |
| Caltech | CS 151 Complexity | OWF, cryptographic hardness |
| Cambridge | Part II Crypto | Hybrid encryption, KEM-DEM |
| Oxford | Advanced Crypto | PQC, NIST standardization |
| ETH | 263-4650 | Lattice crypto, LWE |

---

## References

- NIST FIPS 203: ML-KEM Standard (2024)
- NIST SP 800-56C Rev.2: Key-Derivation Methods
- IETF RFC 9180: Hybrid Public Key Encryption (HPKE)
- IETF RFC 5869: HKDF
- IETF RFC 2104: HMAC
- Bindel et al., "Hybrid KEMs", PQCrypto 2018
- Giacon, Heuer, Poettering, "KEM Combiners", PKC 2018
- Hofheinz-Hovelmanns-Kiltz, "FO Transform Analysis", TCC 2017
- Cramer-Shoup, "CCA2-secure PKE", SICOMP 2003
