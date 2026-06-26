# Knowledge Graph — mini-isogeny-based-crypto-sike

## L1: Definitions

| Concept | C Implementation | File |
|---------|-----------------|------|
| Prime field F_p | `typedef uint64_t fp_t` | `include/fp2.h` |
| Quadratic extension F_{p^2} | `typedef struct { fp_t re, im; } fp2_t` | `include/fp2.h` |
| Projective point P^1(F_{p^2}) | `typedef struct { fp2_t X, Z; } fp2_proj_t` | `include/fp2.h` |
| Montgomery curve | `typedef struct { fp2_t A, C, A24; fp_t p; } mont_curve_fp2_t` | `include/montgomery.h` |
| x-only point | `typedef struct { fp2_t X, Z; } mont_pt_fp2_t` | `include/montgomery.h` |
| SIKE parameter set | `typedef struct { ... } sike_params_t` | `include/fp2.h` |
| Isogeny codomain | `typedef struct { fp2_t A, A24; } isogeny_codomain_t` | `include/isogeny.h` |
| Strategy node | `typedef struct strategy_node { ... } strategy_t` | `include/isogeny.h` |
| SIKE key structures | `sike_privkey_t`, `sike_pubkey_t`, `sike_ciphertext_t`, `sike_ss_t` | `include/sike.h` |
| Keccak state | `typedef struct { uint64_t lanes[25]; } keccak_state_t` | `include/symmetric_primitives.h` |
| Barrett context | `typedef struct { uint64_t p, mu; int k; } barrett_ctx_t` | `include/fp2.h` |
| Montgomery mult ctx | `typedef struct { uint64_t p, R, R2, p_inv; } mont_ctx_t` | `include/fp2.h` |

## L2: Core Concepts

| Concept | Implementation | File |
|---------|---------------|------|
| Modular arithmetic | `fp_add`, `fp_sub`, `fp_mul`, `fp_sqr`, `fp_pow`, `fp_inv` | `src/fp2.c` |
| Quadratic extension arithmetic | `fp2_add`, `fp2_mul`, `fp2_sqr`, `fp2_inv`, `fp2_pow` | `src/fp2.c` |
| Frobenius automorphism | `fp2_frob` | `src/fp2.c` |
| Field norm and conjugate | `fp2_norm`, `fp2_conj` | `src/fp2.c` |
| Montgomery ladder (scalar mult) | `mont_ladder_fp`, `mont_ladder_fp2` | `src/montgomery.c` |
| Differential addition | `mont_xADD_fp`, `mont_xADD_fp2` | `src/montgomery.c` |
| Point doubling | `mont_xDBL_fp`, `mont_xDBL_fp2` | `src/montgomery.c` |
| Constant-time swap | `mont_pt_cswap_fp`, `mont_pt_cswap_fp2` | `src/montgomery.c` |
| Vélu's formulas (ℓ=2,3) | `velu_2_fp`, `velu_2_fp2`, `velu_3_fp2` | `src/isogeny.c` |
| Isogeny evaluation | `velu_eval_2_fp2`, `velu_eval_3_fp2`, `isogeny_eval_point` | `src/isogeny.c` |
| Optimal strategy tree | `isogeny_build_strategy`, `isogeny_optimal_strategy` | `src/isogeny.c` |
| SIDH key exchange | `sike_compute_public_key`, `sike_compute_shared_secret` | `src/sike.c` |
| SIKE KEM protocol | `sike_keygen`, `sike_encaps`, `sike_decaps` | `src/sike.c` |
| Fujisaki-Okamoto transform | `sike_hash_function_g`, `sike_hash_function_h` | `src/symmetric_primitives.c` |
| Sponge construction | `sponge_absorb`, `sponge_squeeze` | `src/symmetric_primitives.c` |
| Keccak-f[1600] | `keccak_f_round`, `keccak_f_permute` | `src/symmetric_primitives.c` |

## L3: Mathematical Structures

| Structure | Implementation |
|-----------|---------------|
| (F_p, +, ×) prime field | `fp_add`, `fp_mul`, etc. with modular reduction |
| (F_{p^2}, +, ×) extension field | `fp2_*` operations with i^2 = -1 |
| Montgomery curve equation | `mont_curve_fp_t`, `mont_curve_fp2_t` |
| Projective line P^1 | x-only coordinates (X:Z) with equivalences |
| j-invariant algebra | `mont_j_invariant_fp`, `mont_j_invariant_fp2` |
| 2-torsion polynomial | `isogeny_validate_kernel` (ell=2) |
| 3-torsion polynomial | `isogeny_validate_kernel` (ell=3) |
| Isogeny graph structure | `isogeny_build_strategy` (tree topology) |
| Sponge (Keccak) | `keccak_state_t` + absorb/squeeze |
| Keccak-p permutation | θ∘ρ∘π∘χ∘ι steps |
| Barrett reduction | `barrett_ctx_t`, `barrett_reduce` |
| Montgomery reduction | `mont_ctx_t`, `mont_reduce`, `mont_mul` |

## L4: Fundamental Laws

| Theorem | Verification | File |
|---------|-------------|------|
| Fermat's Little Theorem | `fp_pow(a, p-1, p) == 1` test | `tests/test_sike.c` |
| Euler's criterion | `fp_is_square` implementation | `src/fp2.c` |
| Tonelli-Shanks sqrt existence | `fp_sqrt` algorithm | `src/fp2.c` |
| Bézout's identity | `fp_xgcd` implementation | `src/fp2.c` |
| Montgomery ladder correctness | `mont_ladder_fp` with cswap invariant | `src/montgomery.c` |
| Vélu's formulas (degree 2) | `velu_2_fp`, `velu_2_fp2` | `src/isogeny.c` |
| Vélu's formulas (degree 3) | `velu_3_fp2` | `src/isogeny.c` |
| j-invariant formula | `mont_j_invariant_fp`, `mont_j_invariant_fp2` | `src/montgomery.c` |
| Hasse's bound / supersingularity | `mont_is_supersingular` | `src/montgomery.c` |
| Frobenius endomorphism | `fp2_frob` (σ(a)=a^p for F_{p^2}) | `src/fp2.c` |
| SIDH commutativity | `test_sike_encaps_decaps` test (ss equality) | `tests/test_sike.c` |

## L5: Algorithms/Methods

| Algorithm | Implementation | Complexity |
|-----------|---------------|------------|
| Square-and-multiply exponentiation | `fp_pow`, `fp2_pow` | O(log n) |
| Extended Euclidean algorithm | `fp_xgcd` | O(log min(a,b)) |
| Tonelli-Shanks square root | `fp_sqrt` | O((log p)^2) |
| Barrett modular reduction | `barrett_reduce` | O(1) (no division) |
| Montgomery multiplication | `mont_mul`, `mont_reduce` | O(1) |
| Karatsuba F_{p^2} multiplication | `fp2_mul` (3M+5a) | 3 F_p muls |
| Montgomery xDBL | `mont_xDBL_fp`, `mont_xDBL_fp2` | 4M+2S+4a |
| Montgomery xADD | `mont_xADD_fp`, `mont_xADD_fp2` | 4M+2S+6a |
| Montgomery xDBLADD | `mont_xDBLADD_fp`, `mont_xDBLADD_fp2` | ~6M+4S |
| Montgomery ladder (cswap) | `mont_ladder_fp`, `mont_ladder_fp2` | O(log k) · ~10M |
| Vélu ℓ=2 isogeny | `velu_2_fp`, `velu_2_fp2` | O(1) field ops |
| Vélu ℓ=3 isogeny | `velu_3_fp2` | O(1) field ops |
| ℓ^e-isogeny (iterative) | `isogeny_2e`, `isogeny_3e` | O(e^2) ladder calls |
| Optimal isogeny strategy | `isogeny_build_strategy` | DP: O(e) |
| Keccak-f[1600] permutation | `keccak_f_permute` | 24 rounds |
| SHAKE-128 XOF | `shake128` | variable |
| SHAKE-256 XOF | `shake256` | variable |
| cSHAKE128/cSHAKE256 | `cshake128`, `cshake256` | variable |
| bytepad / left_encode | `bytepad`, `left_encode`, `right_encode` | O(n) |
| Constant-time comparison | `sike_constant_time_compare` | O(n) |

## L6: Canonical Problems

| Problem | Context | Implementation |
|---------|---------|---------------|
| Supersingular Isogeny Problem (SIP) | Find isogeny between two supersingular curves | Security basis of SIKE |
| Computational Supersingular Isogeny (CSSI) | Given E_A, find φ_A (secret isogeny) | SIKE private key recovery |
| SIDH Key Exchange | Commutative isogeny square | `sike_compute_public_key`, `sike_compute_shared_secret` |
| SIKE KEM (CCA-secure) | Keygen/Encaps/Decaps | `sike_keygen`, `sike_encaps`, `sike_decaps` |
| Quadratic residuosity | (a\|p) = a^{(p-1)/2} | `fp_is_square` |
| Modular square root | Tonelli-Shanks | `fp_sqrt` |

## L7: Applications

| Application | Implementation |
|-------------|---------------|
| Post-quantum key exchange | SIKE KEM demo in `examples/sike_demo.c` |
| Cryptographic hashing | SHAKE-128/256, cSHAKE in `src/symmetric_primitives.c` |
| Side-channel resistance | `mont_pt_cswap_fp`, `sike_constant_time_compare` |
| NIST PQC parameter sets | `sike_params_init_p434`, p503, p610, p751 in `src/sike_params.c` |

## L8: Advanced Topics

| Topic | Status |
|-------|--------|
| Fujisaki-Okamoto CCA transform | Implemented in `sike_encaps`/`sike_decaps` |
| Optimal isogeny strategy (De Feo-Jao-Plût) | `isogeny_build_strategy` framework |
| Constant-time ladder | `mont_ladder_fp` with cswap |
| Supersingularity detection | `mont_is_supersingular` |
| Isogeny graph expansion (Ramanujan) | Documented in `examples/isogeny_demo.c` |

## L9: Research Frontiers

| Topic | Status |
|-------|--------|
| Multi-party non-interactive key exchange (SIDH extension) | Documented |
| Quantum attacks on isogeny problems | Documented (Grover's algorithm, claw-finding) |
| SQISign (isogeny-based signatures) | Documented only |
| CSIDH (commutative SIDH) | Documented only |
| SIKE cryptanalysis (Petit 2017, Castryck-Decru 2022) | Documented |
