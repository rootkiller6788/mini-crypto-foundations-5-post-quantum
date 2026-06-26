# Course Tree — mini-shors-algorithm-threat

## Prerequisite Dependencies

```
                            ┌─────────────────────────┐
                            │ This Module:             │
                            │ mini-shors-algorithm-    │
                            │ threat                   │
                            └────────────┬────────────┘
                                         │
              ┌──────────────────────────┼──────────────────────────┐
              │                          │                          │
    ┌─────────▼──────────┐   ┌──────────▼──────────┐   ┌──────────▼──────────┐
    │ mini-p-np-np-      │   │ mini-cryptography-   │   │ mini-quantum-        │
    │ completeness       │   │ foundations          │   │ computing-basics     │
    └────────────────────┘   └─────────────────────┘   └─────────────────────┘
              │                          │                          │
    ┌─────────▼──────────┐   ┌──────────▼──────────┐   ┌──────────▼──────────┐
    │ mini-cook-levin-   │   │ mini-one-way-        │   │ mini-circuit-        │
    │ theorem            │   │ functions            │   │ complexity           │
    └────────────────────┘   └─────────────────────┘   └─────────────────────┘
              │                                             │
    ┌─────────▼──────────┐                        ┌─────────▼──────────┐
    │ mini-complexity-   │                        │ mini-boolean-       │
    │ foundations        │                        │ circuits-model      │
    └────────────────────┘                        └────────────────────┘
```

## Knowledge Dependencies

### Direct Prerequisites

| Dependency | Why needed |
|-----------|-----------|
| Complexity Theory (P, NP, BPP) | Understanding BQP as a complexity class |
| Modular Arithmetic | GCD, modular exponentiation, CRT |
| Group Theory | Elliptic curves, HSP, cyclic groups |
| Cryptographic Primitives | RSA, Diffie-Hellman, ECDSA, AES |
| Quantum Mechanics (basics) | Qubit, superposition, measurement |

### Soft Prerequisites (not strictly required)

| Topic | Useful for |
|-------|-----------|
| Fourier Analysis | Understanding QFT as a unitary transform |
| Number Theory (advanced) | GNFS complexity, smoothness bounds |
| Circuit Complexity | Quantum circuit depth analysis |

## Internal Module Dependency Tree

```
quantum_primitives.h/c         ← Foundation (Complex, Qubit, Circuit)
        │
        ├──→ shor_algorithm.h/c      ← Shor's algorithm, QFT, RSA estimates
        │
        ├──→ factoring_threat.h/c    ← Classical factoring, RSA threat
        │
        ├──→ discrete_log_threat.h/c ← ECC, DLP, HSP
        │
        ├──→ grover_threat.h/c       ← Grover's, symmetric threat
        │
        ├──→ key_analysis.h/c        ← PQC key recommendations
        │
        └──→ crypto_inventory.h/c    ← Enterprise inventory & risk
```

## Learning Pathway

### Phase 1: Quantum Foundations (2-3 hours)
1. Read quantum_primitives.h — understand Complex, Qubit, gate types
2. Study Pauli matrices and their Lie algebra su(2)
3. Implement simple quantum circuits (H, CNOT, Bell state creation)
4. Understand tensor products and entanglement detection

### Phase 2: Shor's Algorithm (3-4 hours)
1. Study the classical number theory: gcd, modexp, order finding
2. Understand modular exponentiation oracle
3. Build QFT circuit and apply to periodic function
4. Trace through Shor's full algorithm on N=15

### Phase 3: Cryptographic Applications (2-3 hours)
1. RSA key generation and the threat of quantum factoring
2. Elliptic curve group law and ECDLP
3. Grover's algorithm and symmetric key threat
4. Harvest-Now-Decrypt-Later scenario analysis

### Phase 4: Migration Planning (1-2 hours)
1. NIST PQC standards: Kyber, Dilithium, SPHINCS+
2. Cryptographic inventory and risk assessment
3. Migration timeline generation
4. Compliance mapping (NIST, FIPS, ISO, GDPR)
