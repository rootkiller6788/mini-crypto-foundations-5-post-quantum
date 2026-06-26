# Knowledge Graph — NIST PQC Standardization

## L1: Definitions

| Item | Type | Location |
|------|------|----------|
| NistPqcRound enum | Round lifecycle (Round 1-4, Standardized, Withdrawn, Rejected) | `include/nist_pqc.h` |
| NistSecurityCategory enum | NIST security categories 1-5 | `include/nist_pqc.h` |
| NistAlgorithmId enum | Algorithm identifiers (Kyber, Dilithium, SPHINCS+, ...) | `include/nist_pqc.h` |
| AlgorithmFamily enum | Mathematical family taxonomy (Lattice, Code, Hash, Multivariate, Isogeny) | `include/nist_pqc.h` |
| CryptographicPrimitive enum | KEM vs Signature | `include/nist_pqc.h` |
| NistAlgorithmDescriptor struct | Full algorithm descriptor (sizes, family, hardness, status) | `include/nist_pqc.h` |
| NistPqcTimelineEvent struct | Timeline event (year, month, event, description) | `include/nist_pqc.h` |
| KemKeyPair struct | KEM public/secret key pair | `include/kem_interface.h` |
| KemEncapsulation struct | KEM ciphertext + shared secret | `include/kem_interface.h` |
| SigKeyPair struct | Signature public/secret key pair | `include/signature_interface.h` |
| NistSecurityLevelDescriptor struct | Security category with classical + quantum strength | `include/security_levels.h` |
| HardnessAssumptionDescriptor struct | Mathematical hardness assumption metadata | `include/algorithm_family.h` |
| PerformanceResult struct | Benchmark result (time, size, memory) | `include/performance_metrics.h` |

## L2: Core Concepts

| Item | Description | Location |
|------|-------------|----------|
| IND-CCA2 security | Ciphertext indistinguishability under adaptive chosen-ciphertext attack | `include/kem_interface.h`, `src/kem_interface.c` |
| EUF-CMA security | Existential unforgeability under chosen-message attack | `include/signature_interface.h`, `src/signature_interface.c` |
| Grover speedup | Square-root quantum speedup for unstructured search | `include/security_levels.h`, `src/security_levels.c` |
| Fujisaki-Okamoto transform | CPA-to-CCA conversion for KEMs | `src/kem_interface.c` |
| Fiat-Shamir with aborts | Signature construction from identification protocol | `src/signature_interface.c` |
| Mosca migration model | Key migration timing under quantum threat | `src/security_levels.c` |
| Core-SVP hardness model | BKZ cost estimation for lattice problems | `src/algorithm_family.c` |

## L3: Mathematical Structures

| Item | Description | Location |
|------|-------------|----------|
| Module-LWE | Learning With Errors over module lattices R_q^k | `include/algorithm_family.h`, `src/algorithm_family.c` |
| Module-SIS | Short Integer Solution over module lattices | `include/algorithm_family.h` |
| NTRU problem | Lattice problem over polynomial rings | `include/algorithm_family.h` |
| Syndrome Decoding | Decoding random linear codes (Goppa, QC-MDPC, QC-LDPC) | `include/algorithm_family.h` |
| Hash hypertrees | SPHINCS+ WOTS+/XMSS hypertree construction | `include/signature_interface.h` |
| Gaussian sampling | FALCON GPV framework over NTRU lattices | `include/signature_interface.h` |
| LWE parameter space | Dimension n, modulus q, error distribution | `include/algorithm_family.h`, `src/algorithm_family.c` |

## L4: Fundamental Laws

| Theorem / Law | Description | Location |
|---------------|-------------|----------|
| Grover's Theorem | Quantum search in O(sqrt(N)), applied to symmetric crypto | `src/security_levels.c` |
| BKZ Core-SVP formula | Classical: 2^{0.292*beta+16.4}, Quantum: 2^{0.265*beta+16.4} | `src/algorithm_family.c` |
| Mosca Theorem | Key migration urgency condition: lifetime + migrate > q-arrival | `src/security_levels.c` |
| FO Transform Security | IND-CPA KEM + ROM => IND-CCA2 KEM (Dent 2003) | `src/kem_interface.c` |
| Fiat-Shamir Security | Sigma protocol + ROM => signature scheme | `src/signature_interface.c` |

## L5: Algorithms / Methods

| Algorithm | Description | Location |
|-----------|-------------|----------|
| KEM Key Generation | Generate (pk, sk) pair for KEM | `src/kem_interface.c` |
| KEM Encapsulation | Encapsulate shared secret under pk | `src/kem_interface.c` |
| KEM Decapsulation | Decapsulate shared secret from ct with sk | `src/kem_interface.c` |
| Signature Key Generation | Generate (pk, sk) pair for signatures | `src/signature_interface.c` |
| Signature Signing | Sign message with sk | `src/signature_interface.c` |
| Signature Verification | Verify signature with pk | `src/signature_interface.c` |
| LWE Hardness Estimation | Estimate concrete security from LWE parameters | `src/algorithm_family.c` |
| Performance Benchmarking | Multi-dimensional algorithm performance measurement | `src/performance_metrics.c` |
| Security Margin Analysis | Compare claimed vs required quantum security | `src/security_levels.c` |

## L6: Canonical Problems

| Problem | Description | Examples |
|---------|-------------|----------|
| ML-KEM (Kyber) | Module-lattice-based KEM, FIPS 203 | `examples/example_kem.c` |
| ML-DSA (Dilithium) | Module-lattice-based signature, FIPS 204 | `examples/example_sig.c` |
| SLH-DSA (SPHINCS+) | Hash-based signature, FIPS 205 | `examples/example_sig.c` |
| Classic McEliece | Code-based KEM (Round 4) | `examples/example_kem.c` |
| Algorithm Registry | Complete NIST PQC candidate database | `examples/example_registry.c` |

## L7: Applications

| Application | Description | Location |
|-------------|-------------|----------|
| Algorithm selection for IoT | Minimize size/memory for constrained devices | `src/performance_metrics.c`, `examples/example_benchmark.c` |
| Web server certificate planning | Fast verification for TLS handshakes | `examples/example_benchmark.c` |
| Long-term data protection | Mosca model for archival crypto selection | `examples/example_security.c` |
| Algorithm family evaluation | NIST recommended vs broken families | `examples/example_registry.c` |

## L8: Advanced Topics

| Topic | Description | Location |
|-------|-------------|----------|
| BKZ cost model analysis | Lattice reduction cost estimation (primal/dual attack) | `src/algorithm_family.c` |
| Side-channel resistance categorization | NIST recommendations by security level | `src/security_levels.c` |
| Quantum adversary modeling | Grover-accelerated attack cost estimation | `src/security_levels.c` |

## L9: Research Frontiers

| Topic | Description | Location |
|-------|-------------|----------|
| Post-SIKE isogeny landscape | Current status after Castryck-Decru (2022) | `docs/coverage-report.md` |
| NIST additional signature call | Ongoing evaluation of non-lattice signatures | `docs/course-alignment.md` |
