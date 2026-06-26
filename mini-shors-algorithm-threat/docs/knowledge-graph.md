# Knowledge Graph — mini-shors-algorithm-threat

## L1: Definitions (Complete ✅)

| # | Knowledge Item | C Implementation | Lean Formalization |
|---|---------------|-----------------|-------------------|
| 1 | Qubit: unit vector | `Qubit` struct, `qubit_create()` | — |
| 2 | Quantum State (pure): | `QuantumState` struct, `qs_create()` | — |
| 3 | Shor's Algorithm | `ShorInstance` struct, `shor_full_algorithm()` | `shor_factoring_result` |
| 4 | Integer Factorization Problem (IFP) | `FactorizationResult` struct | `shor_factoring_result` |
| 5 | Discrete Logarithm Problem (DLP) | `DLPInstance` struct | — |
| 6 | Elliptic Curve DLP (ECDLP) | `ECDLPInstance` struct | — |
| 7 | Grover's Algorithm | `GroverSearch` struct | `grover_halves_security_128` |
| 8 | Multiplicative Order | `OrderFinding` struct, `classical_order_find()` | `order_of` |
| 9 | BQP Complexity Class | `QuantumComplexityClass` enum | — |
| 10 | Post-Quantum Security Level | `NISTSecurityLevel` enum | `NISTPQLevel` |
| 11 | Hidden Subgroup Problem (HSP) | `HSPInstance` struct | `HSPGroupType` |
| 12 | Quantum Gate | `QuantumGateType` enum, `Unitary2x2` | — |

## L2: Core Concepts (Complete ✅)

| # | Concept | Implementation |
|---|---------|---------------|
| 1 | Superposition Principle | `qubit_plus()`, `qubit_minus()`, `qs_initialize_uniform()` |
| 2 | Measurement (Born Rule) | `qubit_measure()`, `qs_measure()` |
| 3 | Quantum Parallelism | `qs_initialize_uniform()` — uniform superposition of all basis states |
| 4 | Entanglement | `tq_is_entangled()`, `tq_bell_phi_plus()` |
| 5 | Quantum Circuit Model | `QuantumCircuit` struct + `qcircuit_*` API |
| 6 | Universal Gate Set {H, T, CNOT} | `qcircuit_is_universal()` |
| 7 | Quantum Fourier Transform | `qft_circuit_create()`, `qft_amplitude()` |
| 8 | Quantum Oracle Model | `ModExpOracle` struct, `modexp_oracle_create()` |
| 9 | Amplitude Amplification | `AmplitudeAmplification`, `amp_amplify_analyze()` |
| 10 | Query Complexity | Grover `iterations` field = O(√N) |

## L3: Mathematical Structures (Complete ✅)

| # | Structure | Implementation |
|---|----------|---------------|
| 1 | Complex Numbers ℂ | `Complex` struct, `cpx_*` arithmetic |
| 2 | SU(2) Group (qubit unitaries) | `Unitary2x2`, Pauli/Hadamard/Phase gates |
| 3 | Tensor Product ℂ²⊗ℂ²=ℂ⁴ | `TwoQubitState`, `tq_tensor()` |
| 4 | Pauli Matrices {σ_x,σ_y,σ_z} | `u2_pauli_x/y/z()` |
| 5 | Elliptic Curve Group Law | `ECPoint`, `ec_point_add/double/mul()` |
| 6 | Modular Arithmetic ℤ_N | `quantum_modexp_classical()`, `mod_inv()` |
| 7 | Quantum Circuit DAG | Gates + depth calculation |
| 8 | HSP Group Types | `HSPGroupType` (cyclic/abelian/nonAbelian) |
| 9 | QFT Unitary Matrix | `QFTMatrix` struct, `qft_build_matrix()` |
| 10 | Bell States | `tq_bell_phi_plus()`, `tq_bell_psi_minus()` |

## L4: Fundamental Laws (Complete ✅)

| # | Theorem / Law | Code Verification | Lean Statement |
|---|--------------|------------------|---------------|
| 1 | Euler's Theorem: a^{φ(N)}≡1 mod N | RSA round-trip test | — |
| 2 | Fermat's Little Theorem | `is_prime_bruteforce`, modular exp tests | `fermat_little_order` → `order_lower_bound` |
| 3 | Shor's Reduction: IFP ≤ Order-Finding | `shor_full_algorithm()` pipeline | — |
| 4 | Shor-DLP: DLP ≤ HSP(ℤ_q×ℤ_q) | `hsp_classify_problem()` | — |
| 5 | Grover Lower Bound: Ω(√N) | `grover_search_simulate()` iterations | `grover_halves_security_128` |
| 6 | Born Rule: P(i)=|α_i|² | `qubit_measure()`, `qs_measure()` | — |
| 7 | QFT Speedup: O(n²) vs O(n·2ⁿ) | `qft_circuit_create()` depth analysis | — |
| 8 | Bézout's Identity: ax+by=gcd(a,b) | `egcd()` in quantum_primitives.c | `gcd_comm`, `dvd_gcd_intro` |
| 9 | Chinese Remainder Theorem (implicit) | Shor factor extraction | — |
| 10 | HSP Classification | `hsp_classify_problem()` | `HSPGroupType` |

## L5: Algorithms/Methods (Complete ✅)

| # | Algorithm | Implementation |
|---|----------|---------------|
| 1 | Shor's Full Algorithm | `shor_full_algorithm()` |
| 2 | Quantum Order-Finding (simulated) | `quantum_order_find_simple()`, `classical_order_find()` |
| 3 | Grover's Search | `grover_search_simulate()` |
| 4 | Trial Division Factoring | `factor_trial_division()` |
| 5 | Pollard's Rho (Factoring) | `factor_pollard_rho()` |
| 6 | Pollard's p-1 (Factoring) | `factor_pollard_pm1()` |
| 7 | Baby-Step Giant-Step (DLP) | `dlp_solve_bsgs()` |
| 8 | Pollard Rho (DLP) | `dlp_solve_pollard_rho()` |
| 9 | Elliptic Curve Pollard Rho | `ecdlp_solve_pollard_rho()` |
| 10 | QFT Circuit Construction | `qft_circuit_create()` |
| 11 | Modular Exponentiation | `quantum_modexp_classical()` |
| 12 | Amplitude Amplification | `amp_amplify_analyze()` |

## L6: Canonical Problems (Complete ✅)

| # | Problem | Example/Solution |
|---|---------|-----------------|
| 1 | Factor 15 (Shor's origin) | `examples/example_shor_factor.c` |
| 2 | Factor 21 | Tests + examples |
| 3 | Factor 35 | Tests + examples |
| 4 | RSA Key Break Assessment | `examples/example_rsa_threat.c` |
| 5 | Grover Search Demo | `examples/example_grover_search.c` |
| 6 | DLP Solve (2^x=8 mod 13) | Tests `test_dlp.c` |
| 7 | ECC Point Operations | Tests `test_dlp.c` |

## L7: Applications (Complete ✅ — 6 applications)

| # | Application | Implementation |
|---|------------|---------------|
| 1 | RSA Vulnerability Assessment | `shor_estimate_rsa_break()`, `shor_print_threat_report()` |
| 2 | Harvest-Now-Decrypt-Later | `assess_harvest_decrypt()` |
| 3 | Standard Curve Threat | `assess_curve_threat()` |
| 4 | Symmetric Crypto Threat | `assess_symmetric_threat()`, `print_grover_threat_summary()` |
| 5 | Hash Function Threat | `assess_hash_threat()` |
| 6 | Crypto Inventory System | `CryptoInventory` + `crypto_inventory_*` API |
| 7 | Migration Planning | `MigrationPlan` + `migration_plan_generate()` |
| 8 | Protocol Threat Table | `assess_protocol_threat()`, `print_protocol_threat_table()` |
| 9 | Compliance Mapping | `get_compliance_requirement()`, `print_compliance_summary()` |
| 10 | Key Size Recommendations | `recommend_key_size()`, `ComparisonTable` |

## L8: Advanced Topics (Complete ✅ — 4 topics)

| # | Topic | Implementation |
|---|-------|---------------|
| 1 | Quantum Resource Estimation | `shor_estimate_rsa_break()` — logical vs physical qubits |
| 2 | Amplitude Amplification (general Grover) | `amp_amplify_analyze()` — BHT generalization |
| 3 | Surface Code Overhead Analysis | Physical qubit estimate (1000× logical) |
| 4 | HSP Non-Abelian Hardness | `hsp_classify_problem()` — lattice security basis |

## L9: Research Frontiers (Partial ⚠️)

| # | Topic | Status |
|---|-------|--------|
| 1 | Quantum Complexity Classes (BQP vs QMA) | `qcc_contains()` — containment relationships |
| 2 | Post-Quantum Standardization (NIST PQC) | `recommend_key_size()` — Kyber/Dilithium/SPHINCS+ |
| 3 | Quantum Advantage (speedup quantification) | `compare_shor_vs_classical()` |
