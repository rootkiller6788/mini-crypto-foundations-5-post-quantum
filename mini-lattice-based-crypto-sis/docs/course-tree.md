# Course Tree — Prerequisite Dependencies

## Prerequisites

```
Linear Algebra (Z_q, matrices, norms)
  -> Lattice Theory (bases, SVP, CVP)
    -> SIS Problem Definition
      -> Ajtai Reduction (worst-case to avg-case)
        -> Lattice-Based Crypto
          -> SIS Hash Functions
          -> GPV Signatures
          -> Trapdoor Generation (MP12)

Probability Theory (Gaussians)
  -> Discrete Gaussian Distributions
    -> Smoothing Parameter
    -> Klein/GPV Sampling
    -> MP12 Trapdoor Preimage Sampling

Number Theory (Z_q, polynomial rings)
  -> NTT (Number Theoretic Transform)
    -> SWIFFT Hashing
    -> Ring-SIS
```

## This Module Depends On

- Linear algebra over Z and Z_q
- Basic probability (Gaussian distributions)
- Complexity theory (NP-hardness, reductions)
- Cryptographic primitives (hash functions, signatures)

## Subsequent Modules

- mini-lwe-based-crypto (Learning With Errors)
- mini-ntru-crypto (NTRU lattice encryption)
- mini-pqc-standardization (NIST PQC: Falcon, Dilithium, Kyber)
