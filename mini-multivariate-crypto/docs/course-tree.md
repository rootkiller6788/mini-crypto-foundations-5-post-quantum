# Course Tree — mini-multivariate-crypto

## Prerequisites

```
mini-multivariate-crypto
├── GF(256) Finite Field (L3)
│   ├── Finite fields: Lidl & Niederreiter §2.3
│   └── AES irreducible: FIPS 197
├── Multivariate Polynomials (L3)
│   ├── Quadratic forms over finite fields
│   └── Polynomial evaluation and composition
├── MQ Problem (L1, L4)
│   ├── NP-completeness: Garey & Johnson AN9
│   ├── Arithmetization of SAT
│   └── 3SAT → MQ reduction
├── Cryptography Foundations (L7)
│   ├── Public-key encryption
│   ├── Digital signatures
│   └── Trapdoor one-way functions
└── Algebraic Algorithms (L5)
    ├── Gaussian elimination
    ├── Buchberger's algorithm
    └── Macaulay matrices
```

## Dependency Chain

```
gf256.h ─────────────┐
                     ├── multivariate_poly.h ──┬── mq_problem.h ──┐
                     │                         │                   │
                     │                         ├── oil_vinegar.h ──┤
                     │                         │                   │
                     │                         ├── rainbow.h ──────┤
                     │                         │                   │
                     │                         ├── hfe.h ──────────┤
                     │                         │                   │
                     │                         └── xl_grobner.h ───┘
```

## Learning Path

1. **Start with GF(256)** — understand finite field arithmetic, log/exp tables
2. **MQ Polynomials** — evaluation, UT quadratic form, polynomial maps
3. **MQ Problem** — formal definition, NP-completeness, hardness estimation
4. **Oil-Vinegar** — simplest MQ trapdoor, unbroken since 1999
5. **Rainbow** — multi-layer extension of UOV (historically important despite break)
6. **HFE** — extension field approach to MQ trapdoors
7. **XL/Gröbner** — primary attack algorithms against MQ schemes
