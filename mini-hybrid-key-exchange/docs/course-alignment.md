# Course Alignment — Mini Hybrid Key Exchange

## Nine-School Graduate Curriculum Mapping

### MIT — 6.875 Cryptography and Cryptanalysis
- **KEM Formal Definitions**: The (KeyGen, Encaps, Decaps) triple with IND-CCA2 security
- **FO Transform**: Fujisaki-Okamoto transform from OW-CPA to IND-CCA2 (Hofheinz et al.)
- **Hybrid Encryption**: KEM-DEM paradigm for combining asymmetric and symmetric crypto
- **Module Coverage**: kem.h (KEM interface), kem_game.c (IND-CCA2 game)

### Stanford — CS355 Advanced Topics in Cryptography
- **Hybrid KEM Constructions**: Combining classical and post-quantum KEMs
- **PRF Theory**: Dual-PRF construction for robust combiners
- **Random Oracle Model**: Security proofs in ROM vs Standard Model
- **Module Coverage**: combiner.c (Dual-PRF), crypto_prf.c (PRF constructions)

### Berkeley — CS276 Graduate Cryptography
- **Lattice-Based Cryptography**: ML-KEM based on Module-LWE
- **Security Reductions**: Worst-case to average-case reductions for lattices
- **Post-Quantum Standardization**: NIST PQC process and algorithm selection
- **Module Coverage**: kem.c (ML-KEM parameters), docs (NIST FIPS 203)

### CMU — 15-855 Graduate Complexity Theory
- **Cryptographic Assumptions**: OWF, trapdoor permutations, LWE
- **Hardness Amplification**: From weak to strong KEM security
- **Black-Box Separations**: Limitations of certain proof techniques
- **Module Coverage**: kem_game.c (security game reductions)

### Princeton — COS 551 Advanced Complexity
- **Post-Quantum Cryptography**: Survey of lattice, code, hash, isogeny KEMs
- **Lattice Problems**: SVP, CVP, LWE, Ring-LWE, Module-LWE
- **Parameter Selection**: Concrete security parameter estimation
- **Module Coverage**: kem.c (8 KEM types with parameter sets)

### Caltech — CS 151 Complexity Theory
- **One-Way Functions**: Cryptographic building blocks from complexity assumptions
- **Pseudorandomness**: PRGs, PRFs, and their role in KEM construction
- **Interactive Proofs**: Connection to CCA security definitions
- **Module Coverage**: crypto_prf.c (PRF constructions), crypto_rand.c (PRNG)

### Cambridge — Part II Cryptography
- **Hybrid Encryption**: KEM-DEM paradigm in practical protocols
- **Key Establishment**: Comparing key transport vs key agreement vs KEM
- **Protocol Design**: TLS, SSH, Signal protocol analysis
- **Module Coverage**: hkex.c (HKEX protocol), serialization.c (wire format)

### Oxford — Advanced Cryptography (Part C)
- **Post-Quantum KEMs**: Detailed analysis of NIST PQC finalists
- **Lattice Cryptography**: NTT, polynomial rings, centered binomial sampling
- **Implementation Security**: Side-channel attacks and countermeasures
- **Module Coverage**: kem.c (ML-KEM documentation), crypto_hash.c (SHA-256)

### ETH — 263-4650 Advanced Complexity
- **Lattice-Based Crypto**: Worst-case hardness, Regev's reduction
- **Learning With Errors**: Search, decision, and module variants
- **Cryptographic Constructions**: From LWE to PKE to KEM
- **Module Coverage**: kem.c (ML-KEM parameters), docs (lattice background)

## Reference Textbook Alignment

| Textbook | Author(s) | Module Sections |
|----------|-----------|----------------|
| Introduction to Modern Cryptography (3e) | Katz & Lindell | KEM definitions, IND-CCA2, hybrid encryption |
| A Graduate Course in Applied Cryptography | Boneh & Shoup | KEM security, authenticated KEM, HPKE |
| Post-Quantum Cryptography | Bernstein, Buchmann, Dahmen | Lattice, code, hash-based KEMs |
| NIST FIPS 203 | NIST | ML-KEM specification and parameters |
| RFC 9180 (HPKE) | IETF | Hybrid public key encryption |
| NIST SP 800-56C Rev.2 | NIST | Key derivation in hybrid key establishment |
