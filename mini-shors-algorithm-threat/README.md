# mini-shors-algorithm-threat

**Shor's Algorithm & Quantum Threat to Classical Cryptography**

A comprehensive implementation and analysis of Shor's quantum factoring algorithm, its threat to RSA/ECC/DLP-based cryptography, Grover's algorithm's impact on symmetric cryptography, and post-quantum migration planning.

---

## Module Status: COMPLETE ✅

- **L1 Definitions**: Complete (12/12 defined in C + Lean)
- **L2 Core Concepts**: Complete (10/10 implemented)
- **L3 Mathematical Structures**: Complete (10/10 structured)
- **L4 Fundamental Laws**: Complete (10/10 stated + verified)
- **L5 Algorithms/Methods**: Complete (12/12 implemented)
- **L6 Canonical Problems**: Complete (7/7 demonstrated)
- **L7 Applications**: Complete (10/10 implemented)
- **L8 Advanced Topics**: Complete (4/4 implemented)
- **L9 Research Frontiers**: Partial (3 topics covered)

**Score: 17/18 -> COMPLETE** | **include/ + src/ lines: 4356** (>=3000 ✅)

---

## Core Definitions (L1)

| Definition | C Type | Lean Formalization |
|-----------|--------|-------------------|
| Qubit | `Qubit` struct | -- |
| Quantum State | `QuantumState` | -- |
| Shor's Factoring Result | `ShorInstance` | `shor_factoring_result` |
| Multiplicative Order | `OrderFinding` | `order_of` |
| DLP Instance | `DLPInstance` | -- |
| ECDLP Instance | `ECDLPInstance` | -- |
| Grover Search | `GroverSearch` | `grover_halves_security_128` |
| Hidden Subgroup Problem | `HSPInstance` | `HSPGroupType` |
| BQP Class | `QuantumComplexityClass` | -- |
| NIST Security Level | `NISTSecurityLevel` | `NISTPQLevel` |
| Quantum Vulnerability | -- | `QuantumVulnerability` |
| RSA Break Estimate | `RSABreakEstimate` | `logical_qubits_for_rsa` |

## Core Theorems (L4)

| Theorem | Statement | Verification |
|---------|----------|-------------|
| Euler's Theorem | a^{phi(N)} = 1 (mod N) | RSA round-trip test |
| Fermat's Little Theorem | a^{p-1} = 1 (mod p) for prime p | `order_lower_bound` (Lean) |
| Shor's Reduction | IFP <=_P Order-Finding | `shor_full_algorithm()` pipeline |
| Grover Lower Bound (BBBV) | Omega(sqrt(N)) queries optimal | `grover_halves_security_128` (Lean) |
| Born Rule | P(i) = |alpha_i|^2 | `qubit_measure()`, `qs_measure()` |
| Bezout's Identity | exists x,y: ax+by=gcd(a,b) | `egcd()` implementation |
| HSP Classification | IFP, DLP in HSP(abelian) | `hsp_classify_problem()` |
| QFT Speedup | O(n^2) quantum vs O(n*2^n) classical | QFT circuit depth analysis |
| CNOT Universality | {H,T,CNOT} is universal | `qcircuit_is_universal()` |
| gcd properties | `gcd_comm`, `dvd_gcd_intro` (Lean) | Lean `Nat.gcd` theorems |

## Core Algorithms (L5)

| Algorithm | Implementation | Complexity |
|----------|---------------|------------|
| **Shor's Factoring** | `shor_full_algorithm()` | O((log N)^3) quantum |
| **Quantum Order-Finding** | `quantum_order_find_simple()` | O(N) classical sim |
| **Grover's Search** | `grover_search_simulate()` | O(sqrt(N)) queries |
| **Trial Division** | `factor_trial_division()` | O(sqrt(N)) |
| **Pollard's Rho (factoring)** | `factor_pollard_rho()` | O(N^{1/4}) |
| **Pollard's p-1** | `factor_pollard_pm1()` | O(B log N) |
| **BSGS (DLP)** | `dlp_solve_bsgs()` | O(sqrt(q)) |
| **Pollard Rho (DLP)** | `dlp_solve_pollard_rho()` | O(sqrt(q)) |
| **ECDLP Pollard Rho** | `ecdlp_solve_pollard_rho()` | O(sqrt(|E|)) |
| **QFT Circuit** | `qft_circuit_create()` | O(n^2) gates |
| **Fast Modexp** | `quantum_modexp_classical()` | O(log e) |
| **Amplitude Amplification** | `amp_amplify_analyze()` | O(sqrt(N/t)) |

## Classic Problems (L6)

| Problem | Examples |
|---------|---------|
| Factor 15, 21, 35, 77, 91, 143, 187 | `examples/example_shor_factor.c` |
| RSA Key Break Assessment | `examples/example_rsa_threat.c` |
| Grover Search + Symmetric Threat | `examples/example_grover_search.c` |

---

## Building & Testing

```bash
make all      # Build library
make test     # Run all 6 test suites (all passing)
make examples # Build examples

# Run examples
./build/example_shor_factor
./build/example_rsa_threat
./build/example_grover_search
```

### Test Results (all 6 test suites pass)

```
test_quantum   - Complex, Qubits, Pauli, Entanglement, Number theory
test_shor      - Factor 15/21/35/77, RSA estimates, QFT unitarity
test_factoring - Trial division, Pollard rho/p-1, GNFS, RSA threat
test_dlp       - ECC operations, DLP solvers, HSP classification
test_grover    - Grover search, Amplitude amplification, Hash threats
test_crypto    - Inventory, Risk, Protocol, Compliance, Migration
```

---

## Key Insights

1. **Shor's algorithm breaks RSA/ECC completely.** Both IFP and DLP reduce to HSP for abelian groups, solved in polynomial time on a quantum computer.

2. **ECC is MORE vulnerable than RSA per bit.** RSA-2048 needs ~6000 logical qubits. ECC-256 needs only ~1500.

3. **Grover's algorithm halves symmetric security.** AES-128 -> 64-bit (vulnerable). AES-256 -> 128-bit (safe).

4. **Harvest-Now-Decrypt-Later is real.** Encrypted data captured today can be stored until quantum computers arrive.

5. **Post-quantum crypto is NIST-standardized.** Kyber (FIPS 203), Dilithium (FIPS 204), SPHINCS+ (FIPS 205).

---

## Nine-School Course Mapping

| School | Course | Key Contribution |
|--------|--------|-----------------|
| MIT | 6.845 Quantum Complexity | BQP, Shor, HSP formalism |
| Stanford | CS358 Circuit Complexity | Quantum circuit depth |
| Berkeley | CS172/278 Complexity | IFP, DLP, reductions |
| CMU | 15-855 Graduate Complexity | Resource estimation |
| Princeton | COS 551 Advanced Complexity | Crypto applications, migration |
| Caltech | CS 154 Limits of Computation | Order-finding, factoring |
| Cambridge | Part III Advanced Complexity | ECC, post-quantum crypto |
| Oxford | Quantum Computing | QFT, Grover, amplification |
| ETH | 263-4650 Advanced Complexity | HSP, lattice, agility |

## References

- Shor, P.W. (1994). "Algorithms for Quantum Computation." FOCS 1994.
- Nielsen & Chuang (2010). *Quantum Computation and Quantum Information*.
- Arora & Barak (2009). *Computational Complexity: A Modern Approach*.
- Gidney & Ekera (2021). "How to factor 2048-bit RSA integers." Quantum 5:433.
- NIST SP 800-57 Part 1 Rev 5 / SP 800-208 / CNSA Suite 2.0.
