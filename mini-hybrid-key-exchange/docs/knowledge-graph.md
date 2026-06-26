# Knowledge Graph — Mini Hybrid Key Exchange

## L1: Definitions (Complete)

| Concept | Implementation | File |
|---------|---------------|------|
| KEM Triple (KeyGen, Encaps, Decaps) | typedefs + function pointers | kem.h |
| KEM_Type enumeration (8 types) | typedef enum | kem.h |
| KEM_Params (security, sizes) | typedef struct | kem.h |
| KEM_KeyPair (pk, sk) | typedef struct + alloc/free/clone | kem.h, kem.c |
| KEM_Ciphertext (ct data) | typedef struct + alloc/free/equal | kem.h, kem.c |
| KEM_SharedSecret (ss bytes) | typedef struct + init/random/xor | kem.h, kem.c |
| HKEX_State (INIT->COMPLETE) | typedef enum | hkex.h |
| HKEX_Session (full state) | typedef struct | hkex.h |
| Combiner_Type (7 types) | typedef enum | combiner.h |
| Combiner_Context | typedef struct | combiner.h |

## L2: Core Concepts (Complete)

| Concept | Implementation | File |
|---------|---------------|------|
| Classical vs Post-Quantum taxonomy | is_post_quantum flag, kem_is_post_quantum() | kem.h, kem.c |
| KEM Interface Registry | kem_register/lookup/count/clear | kem_registry.c |
| Security level comparison | kem_security_compare() | kem.c |
| Session lifecycle management | hkex_session_alloc/init/free/reset | hkex.c |
| Combiner symmetry classification | combiner_is_symmetric() | combiner_analysis.c |
| Default parameter selection | kem_get_default_params() | kem.c |
| Runtime algorithm dispatch | combiner_get_function/apply | combiner.c |
| State machine transitions | hkex_generate_keys/encapsulate/decapsulate | hkex.c |

## L3: Mathematical Structures (Complete)

| Structure | Implementation | File |
|-----------|---------------|------|
| Elliptic curve groups (ECDH) | KEM_TYPE_ECDH_* parameter sets | kem.c |
| Lattice rings R_q = Z_q[X]/(X^256+1) | ML-KEM parameter documentation | kem.c |
| Code-based structures (F_2^n) | BIKE/HQC parameter sets | kem.c |
| Shannon entropy H(X) = -sum p log p | entropy_shannon_byte() | crypto_entropy.c |
| Min-entropy H_inf(X) = -log(max p) | entropy_min_byte() | crypto_entropy.c |
| Collision entropy H_2(X) | entropy_collision_byte() | crypto_entropy.c |
| Chi-squared goodness-of-fit | entropy_chi_squared() | crypto_entropy.c |
| Constant-time byte operations | kem_ct_equal(), kem_ss_is_zero() | kem.c |

## L4: Fundamental Laws (Complete)

| Theorem/Law | Implementation | File |
|-------------|---------------|------|
| IND-CCA2 Security Definition | KEM_INDCCA2_Game, formal game functions | kem.h, kem_game.c |
| KEM Correctness: Decaps(Encaps(pk))=ss | kem_verify_correctness() | kem.c |
| Robust Combiner Theorem | combiner_verify_robustness(), documented proofs | combiner.c, combiner_analysis.c |
| FO Transform (Implicit Rejection) | Implicit rejection in kem_decapsulate() | kem.c |
| XOR Combiner IT-Security Proof | Documented in combiner_xor() | combiner.c |
| Forward Secrecy | hkex_check_forward_secrecy() | hkex.c |
| FIPS 140-3 Zeroization | volatile zeroization in kem_keypair_free() | kem.c |
| Timing Attack Mitigation | Constant-time comparisons | kem.c |

## L5: Algorithms/Methods (Complete)

| Algorithm | Implementation | File |
|-----------|---------------|------|
| KeyGen(1^lambda) -> (pk,sk) | kem_generate_keypair() | kem.c |
| Encaps(pk) -> (ct,ss) | kem_encapsulate() | kem.c |
| Decaps(sk,ct) -> ss | kem_decapsulate() with implicit rejection | kem.c |
| XOR Combiner | combiner_xor() | combiner.c |
| Triple-XOR Combiner | combiner_triple_xor() | combiner.c |
| HKDF Combiner | combiner_hkdf() | combiner.c |
| Dual-PRF Combiner | combiner_dual_prf() | combiner.c |
| Concatenation Combiner | combiner_concatenation() | combiner.c |
| Cascade Combiner | combiner_cascade() | combiner.c |
| SHA-256 (Merkle-Damgard) | sha256_init/update/final | crypto_hash.c |
| HMAC-SHA256 (ipad/opad) | crypto_hmac_sha256() | crypto_hash.c |
| HKDF Extract-and-Expand | crypto_hkdf_extract/expand/full | crypto_hash.c |
| PRF FNV-1a CTR mode | prf_fnv1a_ctr() | crypto_prf.c |
| TLS 1.2 PRF | prf_tls12_kdf() | crypto_prf.c |
| Xorshift128+ PRNG | crypto_rand_bytes() fallback | crypto_rand.c |
| Fisher-Yates Shuffle | crypto_rand_permutation() | crypto_rand.c |

## L6: Canonical Problems (Complete)

| Problem | Example File | Lines |
|---------|-------------|-------|
| Key Establishment (Post-Quantum) | example_hybrid_exchange.c | 99 |
| KEM Combiner Selection | example_combiner_demo.c | 88 |
| IND-CCA2 Game Simulation | example_security_game.c | 82 |
| Forward Secrecy Analysis | example_forward_secrecy.c | 83 |

## L7: Applications (Complete)

| Application | Implementation | Reference |
|------------|---------------|-----------|
| TLS 1.3 Hybrid KEX Extension | Wire format, serialization | draft-ietf-tls-hybrid-design-09 |
| NIST SP 800-56C Key Derivation | HKDF combiner | NIST SP 800-56C Rev.2 |
| HPKE Message Encoding | Tag-length-value serialization | RFC 9180 |
| Network Wire Format | hkex_serialize/deserialize | serialization.c |

## L8: Advanced Topics (Partial+)

| Topic | Implementation | File |
|-------|---------------|------|
| Monte Carlo IND-CCA2 Estimation | kem_indcca2_advantage() | kem_game.c |
| Statistical Combiner Robustness | combiner_verify_robustness() | combiner_analysis.c |
| Entropy Preservation Analysis | combiner_entropy_bound() | combiner_analysis.c |
| Output Diffusion Measurement | combiner_compare_outputs() | combiner_analysis.c |

## L9: Research Frontiers (Partial)

| Topic | Status | Notes |
|-------|--------|-------|
| NIST PQC Round 4 Candidates | Documented | BIKE, HQC, Classic McEliece parameters included |
| n-Way KEM Combiners | Implemented | Triple-XOR for 3-KEM hybrid |
| Formal Verification of Hybrid KEX | Documented | Gap identified for EasyCrypt/CryptoVerif |
| Quantum Random Oracle Model | Documented | ROM vs QROM distinction noted |
