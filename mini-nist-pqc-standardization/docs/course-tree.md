# Course Tree — NIST PQC Standardization

## Prerequisites

This module depends on knowledge from:

```
mini-crypto-foundations-1-classical/
├── mini-aes-des-standards          (symmetric crypto primitives)
├── mini-rsa-ecc-foundations        (asymmetric crypto, Shor's algorithm threat)
└── mini-hash-signatures            (hash functions, digital signatures)

mini-complexity-foundations/
├── mini-p-np-np-completeness       (computational hardness foundations)
└── mini-cook-levin-theorem         (NP-completeness, reduction concepts)

mini-circuit-complexity/
└── mini-boolean-circuits-model     (circuit lower bounds → hardness assumptions)
```

## Knowledge Dependency Graph

```
Symmetric Crypto (AES, SHA)
    │
    ├─→ Security Categories (Cat 1-5 mapped to AES/SHA strength)
    │
Asymmetric Crypto (RSA, ECC)
    │
    ├─→ Shor's Algorithm Threat
    │       │
    │       └─→ Post-Quantum Motivation
    │
Computational Complexity
    │
    ├─→ One-Way Functions
    │       │
    │       └─→ Hardness Assumptions (LWE, SIS, NTRU, Syndrome Decoding)
    │
    ├─→ Reduction Concepts
    │       │
    │       └─→ Worst-Case to Average-Case Reductions
    │
    └─→ Lattice Problems
            │
            └─→ BKZ Cost Model → Core-SVP Estimation
```

## This Module Feeds Into

```
mini-nist-pqc-standardization  (THIS MODULE)
    │
    ├─→ mini-lattice-crypto-foundations
    │       Implementations of Kyber, Dilithium, FALCON
    │
    ├─→ mini-code-based-crypto
    │       Implementations of McEliece, BIKE, HQC
    │
    ├─→ mini-hash-based-signatures
    │       Implementation of SPHINCS+ / SLH-DSA
    │
    └─→ mini-pqc-deployment
            Migration planning, hybrid mode design
```

## Learning Path

1. **Start here**: Understand why quantum computers threaten classical crypto
2. **Then**: Learn the five NIST PQC algorithm families and their assumptions
3. **Then**: Master the NIST security category framework (Cat 1-5)
4. **Then**: Explore specific algorithms (Kyber, Dilithium, SPHINCS+)
5. **Finally**: Apply to real deployment scenarios (IoT, web, archival)
