# Mini Crypto Foundations 5 — Post-Quantum Cryptography

A collection of **from-scratch, zero-dependency C implementations** of post-quantum cryptographic primitives and protocols. This module covers the five major PQC families (lattice, code, multivariate, hash, isogeny), the NIST standardization process, hybrid key exchange, and the quantum threat model (Shor's algorithm). Each sub-module maps to MIT, Stanford, CMU, and Oxford graduate-level courses.

## Sub-Modules

| Sub-Module | Topics | Key Courses |
|------------|--------|-------------|
| [mini-code-based-crypto-mceliece](mini-code-based-crypto-mceliece/) | McEliece cryptosystem, binary Goppa codes, error-correcting codes, Patterson decoding, GF(2^m) arithmetic | MIT 6.876, Stanford CS355 |
| [mini-hash-based-signatures](mini-hash-based-signatures/) | SPHINCS+ stateless signatures, XMSS stateful signatures, Lamport/Winternitz OTS, Merkle trees, WOTS+ chains | MIT 6.875, Stanford CS255 |
| [mini-hybrid-key-exchange](mini-hybrid-key-exchange/) | Hybrid KEM (classical + PQ), combiner functions (XOR/HKDF/Dual-PRF), IND-CCA2 robust composition | MIT 6.875, Stanford CS355 |
| [mini-isogeny-based-crypto-sike](mini-isogeny-based-crypto-sike/) | SIKE/SIDH protocol, supersingular isogeny graph, Vélu's formulas, Montgomery curve arithmetic, F_p² field operations | MIT 6.875, Stanford CS355, CMU 15-855 |
| [mini-lattice-based-crypto-sis](mini-lattice-based-crypto-sis/) | SIS/ISIS problems, integer lattices, trapdoor sampling (MP12), discrete Gaussian, Ajtai reduction | MIT 6.876, Stanford CS355 |
| [mini-multivariate-crypto](mini-multivariate-crypto/) | HFE encryption, Oil-and-Vinegar signatures, Rainbow scheme, MQ problem, XL/Gröbner attacks, GF(256) polynomials | MIT 6.875, Stanford CS355, Princeton COS 522 |
| [mini-nist-pqc-standardization](mini-nist-pqc-standardization/) | NIST PQC rounds 1-4, FIPS 203/204/205 (ML-KEM, ML-DSA, SLH-DSA), KEM/signature APIs, security levels 1-5 | Princeton COS 522, MIT 6.845, Oxford Advanced Complexity |
| [mini-shors-algorithm-threat](mini-shors-algorithm-threat/) | Shor's factoring/DLP algorithms, Grover's search, quantum threat model, key size migration, crypto inventory analysis | MIT 6.845, Princeton COS 551, Oxford Quantum Computing |

## Design Philosophy

- **Zero external dependencies** — pure C (C99/C11), only `libc` and `libm`
- **Self-contained modules** — each directory has its own `Makefile`, `include/`, `src/`, `docs/`, `demos/`, `tests/`
- **Theory-to-code mapping** — every module maps .h file constructs directly to textbook definitions, theorems, and algorithms
- **Educational fidelity** — implementations are designed for understanding, not production use; each scheme exposes its full algebraic structure

## Building

Each module is standalone. Navigate to a module directory and run:

```bash
cd mini-code-based-crypto-mceliece
make all    # build everything
make test   # run tests
```

Requires **GCC** and **GNU Make**.

## Project Structure

```
mini-crypto-foundations-5-post-quantum/
├── mini-code-based-crypto-mceliece/   # McEliece code-based cryptosystem
├── mini-hash-based-signatures/        # SPHINCS+, XMSS, hash-based signatures
├── mini-hybrid-key-exchange/          # Classical + post-quantum hybrid KEM
├── mini-isogeny-based-crypto-sike/    # SIKE/SIDH supersingular isogeny KEM
├── mini-lattice-based-crypto-sis/     # SIS-based lattice cryptography
├── mini-multivariate-crypto/          # HFE, Oil-and-Vinegar, multivariate crypto
├── mini-nist-pqc-standardization/     # NIST PQC FIPS 203/204/205 standards
└── mini-shors-algorithm-threat/       # Shor's quantum threat to classical crypto
```

## License

MIT
