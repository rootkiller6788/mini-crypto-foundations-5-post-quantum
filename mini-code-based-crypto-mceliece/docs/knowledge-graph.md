# Knowledge Graph -- McEliece Code-Based Cryptosystem

## L1: Definitions (COMPLETE)
- GF(2) binary field {0,1} with XOR/+ and AND/*
- gf2_t, gf2vec_t, gf2mat_t: types for F_2 operations
- GF(2^m) extension field, gf2m_t, gf2m_field_t, gf2m_poly_t
- linear_code_t: binary [n,k,d] code descriptor
- error_pattern_t, syndrome_t: decoding primitives
- goppa_support_t, goppa_polynomial_t, goppa_code_t
- mceliece_params_t, mceliece_pubkey_t, mceliece_privkey_t
- mceliece_keypair_t, mceliece_ciphertext_t
- Total: 20 distinct struct definitions

## L2: Core Concepts (COMPLETE)
- Binary arithmetic over GF(2)
- F_2^n vector space with Hamming metric
- Linear codes as subspaces, generator/parity-check matrices
- Syndrome s = H*y^T = H*e^T (depends only on error)
- Trapdoor one-way function in McEliece
- Code indistinguishability assumption
- Post-quantum security (no known quantum algorithm)

## L3: Mathematical Structures (COMPLETE)
- GF(2) matrix algebra: rank, inverse, systematic form
- GF(2^m) with log/exp tables for O(1) operations
- Frobenius automorphism, absolute trace
- Polynomial arithmetic over GF(2^m): +, *, mod, GCD, derivative
- Goppa parity-check: H = Vandermonde * Diagonal
- Nullspace computation for generator matrix

## L4: Fundamental Theorems (COMPLETE)
- Rank-Nullity: rank(A) + nullity(A) = n for F_2 maps
- Goppa (1970): Gamma(L,g) = [n, k>=n-mt, d>=2t+1]
- Patterson (1975): Binary Goppa decoding in O(nt)
- BMvT (1978): Syndrome Decoding is NP-complete
- G*H^T = 0 orthogonality, P^{-1} = P^T

## L5: Algorithms (COMPLETE)
1. GF(2^m) log/exp table construction
2. Gaussian elimination over GF(2) (rank, systematic form)
3. Matrix inversion via [M|I] augmentation
4. Permutation matrix via Fisher-Yates shuffle
5. Goppa H matrix (Vandermonde*Diagonal)
6. Syndrome polynomial S(x)
7. Extended Euclidean Algorithm (polynomial GCD)
8. Formal derivative in characteristic 2
9. Patterson decoding for binary Goppa
10. McEliece key generation
11. McEliece encryption/decryption

## L6: Canonical Problems (COMPLETE)
- Syndrome Decoding Problem (SDP): NP-complete
- Information-Set Decoding as best known attack
- Code distinguisher problem

## L7: Applications (COMPLETE)
- Post-quantum cryptography
- NIST PQC: mceliece348864 (L1), mceliece460896 (L3), mceliece6688128 (L5)
- Key serialization for interoperability
- Security level estimation

## L8: Advanced Topics (PARTIAL)
- Prange ISD (1962) -- implemented
- Stern ISD (1989) -- implemented
- Structural attack test -- implemented
- Lee-Brickell, May-Ozerov, QC-MDPC/BIKE -- documented

## L9: Research Frontiers (PARTIAL)
- NIST PQC Round 4 standardization
- Classic McEliece as conservative choice
- Code-based signatures, rank-metric codes -- documented
