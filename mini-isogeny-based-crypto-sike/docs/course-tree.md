# Course Tree — mini-isogeny-based-crypto-sike

## Prerequisite Knowledge Dependencies

```
mini-isogeny-based-crypto-sike
├── mini-crypto-foundations-4-elliptic-curves/
│   ├── Group theory (Z/pZ)×
│   ├── Elliptic curve group law
│   ├── Scalar multiplication
│   └── Projective coordinates
├── mini-crypto-foundations-3-lattice-based/
│   └── Post-quantum hardness assumptions
├── mini-complexity-foundations/
│   ├── Polynomial-time reductions
│   ├── One-way functions
│   └── Cryptographic assumptions (LWE → SIDH)
├── mini-circuit-complexity/
│   └── Algebraic circuit lower bounds (isogeny graphs)
└── mini-theory-of-computation-core/
    ├── Finite fields (F_p, extensions)
    ├── Modular arithmetic
    ├── Computational complexity classes (BQP, PQC)
    └── Random oracle model
```

## This Module's Dependents

```
mini-isogeny-based-crypto-sike
└── (standalone post-quantum crypto module)
    ├── Can feed into: mini-post-quantum-tls/
    ├── Can feed into: mini-pqc-migration-tooling/
    └── Can feed into: mini-isogeny-signatures-SQISign/
```

## Knowledge Lattice

```
Level 0: Modular arithmetic ──→ F_p field operations
                                    │
Level 1: F_p operations ───────────→ F_{p^2} extension field
                                    │
Level 2: F_{p^2} + Group law ──────→ Montgomery curve arithmetic
                                    │
Level 3: Montgomery curves ────────→ Vélu's formulas (ℓ=2,3)
                                    │
Level 4: Vélu's formulas ──────────→ 2^e / 3^e isogenies
                                    │
Level 5: Isogeny composition ──────→ SIDH key exchange
                                    │
Level 6: SIDH + FO transform ──────→ SIKE KEM (IND-CCA)
                                    │
Level 7: SIKE KEM + SHAKE ─────────→ Post-quantum key encapsulation
```

## Related Modules

| Module | Relationship |
|--------|-------------|
| mini-crypto-foundations-1-symmetric | SHAKE-128/256, cSHAKE primitives |
| mini-crypto-foundations-2-asymmetric | Key exchange frameworks |
| mini-crypto-foundations-3-lattice-based | Alternative post-quantum approach (comparison) |
| mini-crypto-foundations-4-elliptic-curves | Elliptic curve foundations |
| mini-post-quantum-tls | Application: TLS with SIKE ciphersuites |
