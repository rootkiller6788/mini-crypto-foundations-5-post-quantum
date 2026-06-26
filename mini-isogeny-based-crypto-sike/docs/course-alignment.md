# Course Alignment — mini-isogeny-based-crypto-sike

## MIT 6.875 — Cryptography & Cryptanalysis
- Finite field arithmetic → `fp2.c` (F_p, F_{p^2})
- Elliptic curve arithmetic → `montgomery.c` (x-only Montgomery)
- Isogeny-based cryptography → `isogeny.c` (Vélu's formulas)
- Post-quantum KEM → `sike.c` (SIKE protocol)
- SHA-3/SHAKE → `symmetric_primitives.c`

## Stanford CS355 — Topics in Cryptography
- SIDH key exchange → `sike_compute_public_key`, `sike_compute_shared_secret`
- SIKE KEM construction → `sike_keygen`, `sike_encaps`, `sike_decaps`
- Fujisaki-Okamoto transform → `sike_hash_function_g`, `sike_hash_function_h`
- Side-channel resistance → `mont_pt_cswap_fp`, `sike_constant_time_compare`
- NIST PQC parameter analysis → `sike_params.c` (p434, p503, p610, p751)

## CMU 15-855 — Graduate Complexity Theory
- SIDH implementation techniques → `isogeny_build_strategy`
- Optimal isogeny strategies → `isogeny_optimal_strategy`
- Constant-time Montgomery ladder → `mont_ladder_fp` with cswap
- Karatsuba field optimization → `fp2_mul` (3M instead of 4M)

## Cambridge Part III — Elliptic Curves
- Vélu's formulas (degree ℓ=2,3) → `velu_2_fp2`, `velu_3_fp2`
- Isogeny composition → `isogeny_2e`, `isogeny_3e`
- j-invariant computation → `mont_j_invariant_fp2`
- Supersingularity criterion → `mont_is_supersingular`
- Frobenius endomorphism → `fp2_frob`

## ETH 263-4650 — Advanced Complexity
- Cryptographic hardness assumptions → SIKE security analysis
- Quantum complexity of isogeny problems → L9 documentation
- Polynomial-time reductions → FO transform → CCA security
