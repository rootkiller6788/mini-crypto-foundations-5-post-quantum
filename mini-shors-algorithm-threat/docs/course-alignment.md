# Course Alignment — mini-shors-algorithm-threat

## Nine-School Curriculum Mapping

| School | Course | Module Coverage | Key Topics Mapped |
|--------|--------|----------------|------------------|
| **MIT** | 6.845 Quantum Complexity Theory | ✅ Full | Shor's algorithm, BQP, quantum circuits, QFT, HSP |
| **Stanford** | CS358 Circuit Complexity | ✅ Partial | Quantum circuit model, gate complexity, depth analysis |
| **Berkeley** | CS172/278 Complexity | ✅ Full | IFP, DLP, ECDLP, reductions to HSP, Grover lower bound |
| **CMU** | 15-855 Graduate Complexity | ✅ Partial | RSA threat analysis, quantum resource estimation |
| **Princeton** | COS 551 Advanced Complexity | ✅ Full | Crypto applications, harvest-now-decrypt-later, migration planning |
| **Caltech** | CS 154 Limits of Computation | ✅ Full | Quantum algorithms, order-finding, Shor's factoring |
| **Cambridge** | Part III Advanced Complexity | ✅ Partial | Elliptic curves, DLP, post-quantum cryptography |
| **Oxford** | Quantum Computing / Quantum Complexity | ✅ Full | Quantum circuits, QFT, Grover's, Shor's, amplitude amplification |
| **ETH** | 263-4650 Advanced Complexity | ✅ Partial | HSP classification, lattice crypto, crypto agility |

## Detailed Course-Specific Mapping

### MIT 6.845 — Quantum Complexity Theory
- **Shor's algorithm** (§5): `shor_full_algorithm()`, `shor_order_finding()`
- **Quantum Fourier Transform** (§3): `qft_circuit_create()`, `qft_amplitude()`
- **BQP class**: `QuantumComplexityClass`, `qcc_contains()`
- **Hidden Subgroup Problem** (§7): `hsp_classify_problem()`

### Princeton COS 551 — Cryptographic Applications
- **RSA threat assessment**: `shor_estimate_rsa_break()`
- **Harvest-Now-Decrypt-Later**: `assess_harvest_decrypt()`
- **Migration planning**: `migration_plan_generate()`
- **Crypto inventory**: `crypto_inventory_*` API

### Caltech CS 154 — Limits of Computation
- **Order-finding reduction**: `classical_order_find()`, `quantum_order_find_simple()`
- **Shor's factoring**: `shor_full_algorithm()` pipeline
- **Grover's search**: `grover_search_simulate()`

### Oxford Quantum Computing
- **Quantum circuits**: `QuantumCircuit`, `qcircuit_*` API
- **Entanglement & Bell states**: `tq_bell_phi_plus()`, `tq_is_entangled()`
- **Amplitude amplification**: `amp_amplify_analyze()`

### ETH 263-4650 Advanced Complexity
- **HSP classification**: `hsp_classify_problem()`
- **Post-quantum crypto**: `recommend_key_size()`, `ComparisonTable`
- **Crypto agility**: `assess_crypto_agility()`

## Reference Textbooks

| Textbook | Chapters | Coverage |
|----------|---------|----------|
| Nielsen & Chuang (2010) | §1-6 | Quantum primitives, circuits, Shor, Grover |
| Arora & Barak (2009) | §10 | Quantum complexity, BQP, Shor |
| Menezes, van Oorschot, Vanstone | §3 | Elliptic curves, DLP |
| NIST SP 800-57 Part 1 Rev 5 | All | Key management, PQC transition |
| NIST SP 800-208 | All | PQC standards (Kyber, Dilithium, SPHINCS+) |
| ETSI TR 103 619 | All | Quantum-safe VPN migration |
