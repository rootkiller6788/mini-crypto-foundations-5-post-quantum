# mini-hash-based-signatures

Hash-Based Signature Schemes: Post-Quantum Digital Signatures from Hash Functions

## Module Status: COMPLETE

- L1 Definitions: Complete (12/12)
- L2 Core Concepts: Complete (15/15)
- L3 Mathematical Structures: Complete (16/16)
- L4 Fundamental Laws: Complete (8/8)
- L5 Algorithms/Methods: Complete (33/33)
- L6 Canonical Problems: Complete (5/5)
- L7 Applications: Complete (4/4)
- L8 Advanced Topics: Partial (4/5)
- L9 Research Frontiers: Partial (documented)

**Score: 16/18** (COMPLETE threshold: >= 16)

## Overview

This module implements the complete family of hash-based digital signature schemes,
from the foundational Lamport OTS (1979) to the NIST-standardized SPHINCS+ (2020).
All schemes are built on SHA-256 (FIPS 180-4) and provide post-quantum security.

## Core Definitions (L1)

| Scheme | Year | Type | Security Basis |
|--------|------|------|----------------|
| Lamport OTS | 1979 | One-time | One-way function |
| WOTS+ | 2013 | One-time | Second-preimage resistance |
| Merkle Tree | 1979 | Data structure | Collision resistance |
| MSS | 1979 | Many-time (stateful) | OWF + Collision resistance |
| XMSS | 2018 | Many-time (stateful) | Second-preimage UFF |
| SPHINCS+ | 2019 | Many-time (stateless) | Second-preimage UFF + QROM |

## Core Theorems (L4)

1. **Lamport (1979)**: If H is one-way, Lamport OTS is EU-CMA secure (1 query).
   - Post-quantum: n/2-bit security via Grover's algorithm.

2. **Hulsing (2013)**: WOTS+ is EU-CMA secure if H is a second-preimage
   resistant undetectable function family. Security loss factor = 1 (tight).

3. **Merkle (1979)**: If H is collision-resistant, the Merkle root is a
   binding commitment to all leaves.

4. **Merkle (1979)**: If OTS is EU-CMA (1-query) and H is collision-resistant,
   MSS is EU-CMA for up to 2^h queries.

5. **RFC 8391 (2018)**: XMSS is EU-CMA secure in the standard model under
   second-preimage resistance of the hash function family.

6. **Bernstein et al. (2015/2019)**: SPHINCS+ is EU-CMA secure in the
   quantum random oracle model (QROM).

## Core Algorithms (L5)

33 algorithms implemented:

- **SHA-256**: One-shot, streaming, prefixed, HMAC (sha256.c)
- **Lamport OTS**: Keygen, sign, verify, sign_message, verify_message (lamport_ots.c)
- **WOTS+**: Chain step, full chain, keygen, sign, verify, pk_from_sig (winternitz_ots.c)
- **Merkle Tree**: Init, free, set_leaf, build, get_root, auth_path, verify_auth_path,
  L-tree build (merkle_tree.c)
- **MSS**: Keygen, free, sign, verify, remaining (mss.c)
- **XMSS**: Keygen, sign, verify, remaining, advance_index (xmss.c)
- **SPHINCS+**: FORS keygen/sign/verify/free, SPX keygen/sign/verify/free (sphincs_plus.c)
- **Utilities**: Constant-time compare, XOR, secure zero, base-w, checksum, PRF,
  address encoding, uint32_to_bytes (common.c)

## Classical Problems (L6)

| Problem | Example File |
|---------|-------------|
| Sign with Lamport OTS | examples/example_lamport.c |
| Multi-message signing with MSS | examples/example_mss.c |
| Stateful signing with XMSS | examples/example_xmss.c |
| SHA-256 FIPS vector validation | tests/test_all.c |
| Merkle membership proof | tests/test_all.c |

## Applications (L7)

- Firmware signing with XMSS (RFC 8391, NIST SP 800-208)
- Software update authentication with MSS
- Post-quantum digital signatures with SPHINCS+ (NIST FIPS 205 draft)
- Cryptographic commitment schemes via Merkle trees

## Nine-School Course Mapping

| School | Courses | Topics |
|--------|---------|--------|
| MIT | 6.875 Cryptography, 6.845 Quantum Complexity | Lamport, SPHINCS+, quantum attacks |
| Stanford | CS255 Cryptography, CS355 Advanced Crypto | Hash functions, digital signatures |
| Berkeley | CS276 Cryptography | Post-quantum signatures |
| CMU | 15-455/15-855 Complexity | One-way functions |
| Princeton | COS 551 Advanced Cryptography | WOTS+, XMSS, SPHINCS+ |
| Caltech | CS 151 Complexity | OWF constructions |
| Cambridge | Part II Cryptography | SHA-256, Lamport, WOTS+ |
| Oxford | Advanced Cryptography | Post-quantum HBS |
| ETH | 263-4660 Applied Cryptography | XMSS, SPHINCS+ |

## Building

```bash
make          # Build library, tests, and examples
make test     # Build and run all tests
make examples # Build all examples
make clean    # Remove build artifacts
```

## File Structure

```
mini-hash-based-signatures/
  README.md           - This file
  Makefile            - Build system
  include/            - 7 header files
    hbs_common.h      - Common types, constants, API
    lamport_ots.h     - Lamport OTS API
    winternitz_ots.h  - WOTS+ API
    merkle_tree.h     - Merkle tree + L-tree API
    mss.h             - MSS API
    xmss.h            - XMSS API
    sphincs_plus.h    - SPHINCS+ + FORS API
  src/                - 8 implementation files
    sha256.c          - SHA-256 + HMAC
    common.c          - Utility functions
    lamport_ots.c     - Lamport OTS
    winternitz_ots.c  - WOTS+
    merkle_tree.c     - Merkle tree + L-tree
    mss.c             - MSS
    xmss.c            - XMSS
    sphincs_plus.c    - SPHINCS+ + FORS
  tests/              - 1 test file
    test_all.c        - 17 tests covering all schemes
  examples/           - 3 example files
    example_lamport.c - Lamport end-to-end
    example_mss.c     - MSS end-to-end
    example_xmss.c    - XMSS end-to-end
  docs/               - 5 knowledge documents
    knowledge-graph.md    - L1-L9 knowledge graph
    coverage-report.md    - Coverage assessment
    gap-report.md         - Gaps and future work
    course-alignment.md   - Course mappings
    course-tree.md        - Dependency tree
  benches/            - Benchmark directory (future)
  demos/              - Demo directory (future)
```

## References

- FIPS 180-4: Secure Hash Standard (SHA-256)
- RFC 8391: XMSS - eXtended Merkle Signature Scheme
- RFC 2104: HMAC - Keyed-Hashing for Message Authentication
- NIST SP 800-208: Recommendation for Stateful Hash-Based Signature Schemes
- NIST FIPS 205 (Draft): Stateless Hash-Based Digital Signature Standard (SPHINCS+)
- Lamport, L. (1979). Constructing Digital Signatures from a One-Way Function
- Merkle, R. (1979). Secrecy, Authentication, and Public Key Systems
- Hulsing, A. (2013). W-OTS+ - Shorter Signatures for Hash-Based Signature Schemes
- Bernstein et al. (2015). SPHINCS: practical stateless hash-based signatures
