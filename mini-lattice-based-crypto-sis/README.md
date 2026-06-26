# mini-lattice-based-crypto-sis — Short Integer Solution (SIS) Lattice Cryptography

Post-quantum cryptographic foundations based on the Short Integer Solution (SIS) problem on integer lattices. Implements lattice operations, SIS/ISIS problem instances, discrete Gaussian sampling, trapdoor generation (MP12), GPV signatures, and SIS-based hash functions — all reducing to worst-case lattice assumptions.

## Module Status: COMPLETE

- **L1 Definitions**: Complete — lattice, basis, SIS/ISIS, trapdoor, gadget, Gaussian, hash digest, signature
- **L2 Core Concepts**: Complete — SVP/CVP/SIVP, smoothing parameter, EUF-CMA, collision resistance, one-wayness
- **L3 Math Structures**: Complete — Z^m vectors, Z_q^(n x m) matrices, Gram-Schmidt, gadget tensor, NTT ring
- **L4 Fundamental Theorems**: Complete — Minkowski's Theorem, Ajtai worst-case to average-case reduction
- **L5 Algorithms/Methods**: Complete — Gram-Schmidt, Babai nearest-plane, Klein/GPV sampler, MP12 trapgen, Merkle-Damgard, SWIFFT
- **L6 Canonical Problems**: Complete — SIS, ISIS, Decisional SIS, Ring-SIS, collision finding
- **L7 Applications**: Complete — post-quantum hashing (Ajtai hash), digital signatures (GPV), NIST PQC context
- **L8 Advanced Topics**: Complete — Peikert convolution sampling, G-trapdoors, entropy loss analysis
- **L9 Research Frontiers**: Partial — NIST PQC standardization (Falcon/Dilithium), FFT-based sampling

## Quick Start

```
make          # build all (library + tests + examples)
make test     # run 43 unit tests
make examples # run 3 end-to-end demos
make clean    # clean build artifacts
```

## Core Definitions (L1)

| Concept | Symbol | Definition |
|---------|--------|------------|
| Lattice | Lambda = L(B) | { B*x : x in Z^n }, B in Z^(m x n) basis |
| q-ary lattice | Lambda_q^perp(A) | { x in Z^m : A*x = 0 (mod q) } |
| SIS problem | SIS_{n,m,q,beta} | Given random A in Z_q^(n x m), find x != 0 with A*x = 0 (mod q), ||x|| <= beta |
| ISIS problem | ISIS_{n,m,q,beta} | Given A, u, find x with A*x = u (mod q), ||x|| <= beta |
| Discrete Gaussian | D_{Lambda,s,c} | Pr[x] propto rho_{s,c}(x) = exp(-pi*||x-c||^2/s^2) |
| Trapdoor | T for A | Short basis for Lambda_q^perp(A), enables Gaussian preimage sampling |
| Gadget matrix | G = I_n tensor g^T | g = [1,2,4,...,2^{k-1}], trivial short preimage |
| Ajtai function | f_A(x) = A*x | Compressing one-way function from SIS |
| GPV signature | sigma = SamplePre(A,T,H(mu),s) | EUF-CMA secure in ROM |

## Core Theorems (L4)

| Theorem | Statement |
|---------|-----------|
| **Minkowski's First Theorem** | lambda_1(Lambda) <= sqrt(n) * det(Lambda)^(1/n) |
| **Ajtai's Reduction (1996)** | SIS average-case => SIVP/GapSVP worst-case (poly(n) approximation) |
| **GPV Security (2008)** | SIS hard => GPV signature EUF-CMA secure in ROM |
| **Gaussian Smoothing** | For s >= eta_epsilon(Lambda), D_{Lambda,s,c} mod Lambda' is within 2*epsilon of uniform |
| **Collision Resistance** | f_A collision => SIS solution with ||x|| <= 2*||x_input|| |

## Core Algorithms (L5)

| Algorithm | Complexity | Description |
|-----------|------------|-------------|
| Gram-Schmidt | O(n^2*m) | Orthogonalize lattice basis |
| Babai Nearest-Plane | O(n^2*m) | Approximate CVP solver |
| Klein/GPV Gaussian Sampler | O(n^2*m) | Sample from D_{Lambda,s,c} |
| MP12 Trapdoor Generation | O(n*m*log q) | Generate A with G-trapdoor |
| Gadget Preimage | O(n*log q) | Bit-decomposition for G |
| SIS Hash (Merkle-Damgard) | O(n*m) per block | Collision-resistant hashing |
| SWIFFT Hash | O(n*log n*m) | FFT-based SIS hashing |
| GPV Sign/Verify | O(n^2*log q) / O(n*m) | Lattice signature scheme |

## Canonical Problems (L6)

- **SIS**: Find short x != 0 with A*x = 0 (mod q)
- **ISIS**: Find short x with A*x = u (mod q)
- **Decisional SIS**: Distinguish (A, A*x) from (A, uniform)
- **Ring-SIS**: SIS over polynomial rings (reduced storage)
- **Collision Finding**: Birthday method on Ajtai function

## Nine-School Curriculum Mapping

| School | Course | Connection |
|--------|--------|------------|
| **MIT** | 6.875 Cryptography & Cryptanalysis | Lattice-based crypto, GPV signatures |
| **Stanford** | CS355 Advanced Cryptography | SIS/LWE, trapdoor functions |
| **Berkeley** | CS276 Cryptography | Post-quantum foundations |
| **CMU** | 15-859 Post-Quantum Cryptography | NIST PQC, lattice schemes |
| **Princeton** | COS 551 Advanced Complexity | Ajtai reduction, worst-case to avg-case |
| **Caltech** | CS 151 Complexity Theory | Lattice problems, SVP/CVP |
| **Cambridge** | Part III Lattices in Crypto | Gaussian measures, smoothing |
| **Oxford** | Advanced Crypto | Discrete Gaussians, sampling |
| **ETH** | 263-4660 Advanced Crypto | Lattice trapdoors, MP12 |

## File Structure

```
mini-lattice-based-crypto-sis/
  Makefile              — build system
  README.md             — this file
  include/              — 6 header files (1788 lines)
    lattice.h           — lattices, vectors, Gram-Schmidt, Minkowski
    sis.h               — SIS/ISIS definitions, parameters, Ajtai
    trapdoor.h          — MP12 trapdoors, gadget, preimage sampling
    gaussian.h          — discrete Gaussians, smoothing, Klein/GPV
    hash.h              — SIS hash, SWIFFT, collision resistance
    signature.h         — GPV signatures, serialization, NIST PQC
  src/                  — 6 implementation files (3103 lines)
    lattice.c           — vector ops, basis ops, modular lattice (575 lines)
    sis.c               — SIS instances, params, security, Ajtai fn (494 lines)
    gaussian.c          — 1D/ND Gaussian, Klein/GPV, smoothing (493 lines)
    trapdoor.c          — gadget, MP12/Ajtai trapgen, preimage (521 lines)
    hash.c              — SIS hash init/update/finalize, SWIFFT (550 lines)
    signature.c         — GPV keygen/sign/verify, serialization (443 lines)
  tests/                — 4 test suites (43 tests total)
  examples/             — 3 end-to-end examples
  docs/                 — knowledge documentation
```

## Parameter Selection

| Security Level | n | m | q | beta | Attack Cost |
|----------------|---|---|---|------|-------------|
| 128-bit (demo) | 256 | 4352 | ~2^16 | ~2^15 | ~128 bits (BKZ) |
| 192-bit | 384 | ~8000 | ~2^20 | ~2^19 | ~192 bits |
| 256-bit | 512 | ~12800 | ~2^24 | ~2^23 | ~256 bits |

## References

- Ajtai (1996): "Generating hard instances of lattice problems" — SIS foundation
- Gentry, Peikert, Vaikuntanathan (STOC 2008): "Trapdoors for hard lattices" — GPV
- Micciancio & Peikert (EUROCRYPT 2012): "Trapdoors for lattices" — MP12
- Micciancio & Regev (2007): "Worst-case to average-case reductions"
- Peikert (2016): "A decade of lattice cryptography" — survey
- NIST PQC Standardization: Falcon (FIPS 204 draft), CRYSTALS-Dilithium (FIPS 204)
