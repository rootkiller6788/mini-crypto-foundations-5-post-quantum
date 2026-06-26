# Knowledge Graph — Lattice-Based Crypto (SIS)

## L1: Definitions — COMPLETE

| # | Concept | Location | Implementation |
|---|---------|----------|----------------|
| 1 | Lattice Lambda = L(B) | lattice.h:50-63 | lattice_basis_t |
| 2 | q-ary lattice Lambda_q_perp(A) | lattice.h:73-79 | modular_lattice_t |
| 3 | SIS_{n,m,q,beta} | sis.h:35-39 | sis_instance_t |
| 4 | ISIS_{n,m,q,beta} | sis.h:41-44 | isis_instance_t |
| 5 | Discrete Gaussian D_{Lambda,s,c} | gaussian.h:36-47 | gaussian_params_t |
| 6 | Trapdoor T for A | trapdoor.h:58-64 | lattice_trapdoor_t |
| 7 | Gadget matrix G | trapdoor.h:109-115 | gadget_matrix_t |
| 8 | Ajtai function f_A(x) | sis.h:273-291 | sis_ajtai_hash() |
| 9 | GPV signature scheme | signature.h:38-53 | gpv_keypair_t, gpv_signature_t |
| 10 | SIS hash digest | hash.h:73-78 | sis_hash_digest_t |

## L2: Core Concepts — COMPLETE

| # | Concept | Location |
|---|---------|----------|
| 1 | Shortest Vector Problem (SVP) | lattice.h:102-108 |
| 2 | Closest Vector Problem (CVP) | lattice.h:125-128 |
| 3 | Short Independent Vectors (SIVP) | lattice.h:111-122 |
| 4 | Smoothing parameter eta_epsilon | gaussian.h:76-98 |
| 5 | Gaussian tail bounds | gaussian.h:242-249 |
| 6 | Statistical distance | gaussian.h:229-240 |
| 7 | Collision resistance | hash.h:34-49 |
| 8 | One-wayness from SIS | hash.h:46-49 |
| 9 | EUF-CMA security | signature.h:150-168 |
| 10 | Ring-SIS variant | sis.h:313-339 |

## L3: Mathematical Structures — COMPLETE

| # | Structure | Implementation |
|---|-----------|----------------|
| 1 | Z^m vector space | lattice_vector_t + 7 ops |
| 2 | Z_q^(n x m) matrices | modular_lattice_t |
| 3 | Gram-Schmidt orthogonalization | lattice_gram_schmidt() |
| 4 | Gadget tensor I_n tensor g^T | gadget_matrix_t |
| 5 | Polynomial ring R_q = Z_q[x]/(x^n+1) | SWIFFT (hash.c) |
| 6 | Negacyclic convolution | sis_hash_swifft() |
| 7 | Centered modular arithmetic | modular_lattice_mv_mult() |

## L4: Fundamental Laws — COMPLETE

| # | Theorem | Code |
|---|---------|------|
| 1 | Minkowski's First Theorem | lattice_minkowski_bound() |
| 2 | Ajtai worst-case to average-case | sis_ajtai_reduction_applies() |
| 3 | GPV signature EUF-CMA | gpv_security_estimate() |
| 4 | Gaussian smoothing bound | gaussian_smoothing_parameter() |
| 5 | Pigeonhole for SIS | sis_params_validate() |

## L5: Algorithms/Methods — COMPLETE

| # | Algorithm | Function |
|---|-----------|----------|
| 1 | Gram-Schmidt orthogonalization | lattice_gram_schmidt() |
| 2 | Babai Nearest-Plane (CVP approx) | lattice_babai_nearest_plane() |
| 3 | 1D Gaussian rejection sampling | gaussian_sample_1d() |
| 4 | m-D product Gaussian | gaussian_sample_zm() |
| 5 | Klein/GPV lattice Gaussian | gaussian_sample_lattice() |
| 6 | Peikert convolution sampling | gaussian_sample_convolution() |
| 7 | Gadget preimage (bit-decomp) | gadget_sample_preimage() |
| 8 | MP12 trapdoor generation | trapdoor_generate_mp12() |
| 9 | Ajtai trapdoor generation | trapdoor_generate_ajtai() |
| 10 | Merkle-Damgard hash iteration | sis_hash_update/finalize() |
| 11 | SWIFFT polynomial hash | sis_hash_swifft() |
| 12 | GPV key generation | gpv_keygen() |
| 13 | GPV signing (preimage samp) | gpv_sign() |
| 14 | GPV verification | gpv_verify() |
| 15 | BKZ security estimation | sis_estimate_security_bits() |

## L6: Canonical Problems — COMPLETE

| # | Problem | Examples |
|---|---------|----------|
| 1 | SIS solving | example_sis_solve.c |
| 2 | ISIS instance creation | isis_instance_create() |
| 3 | SIS collision finding | sis_find_collision_birthday() |
| 4 | Hash collision demo | sis_hash_find_collision_demo() |
| 5 | Ring-SIS analysis | sis_is_ring_suitable() |
| 6 | Signature forgery attempt | example_signature.c |

## L7: Applications — COMPLETE (3+)

| # | Application | Implementation |
|---|-------------|----------------|
| 1 | Post-quantum hash function | sis_hash_direct() + example_hash.c |
| 2 | Digital signature scheme | gpv_sign/verify() + example_signature.c |
| 3 | Message encoding for signing | gpv_hash_message() |
| 4 | NIST PQC context | signature.c L9 section |
| 5 | Signature serialization | gpv_signature_serialize/deserialize() |

## L8: Advanced Topics — COMPLETE (2+)

| # | Topic | Implementation |
|---|-------|----------------|
| 1 | MP12 G-trapdoors | trapdoor_generate_mp12() |
| 2 | Peikert convolution sampling | gaussian_sample_convolution() |
| 3 | SWIFFT FFT-based hashing | sis_hash_swifft() |
| 4 | Entropy loss analysis | sis_hash_entropy_loss() |
| 5 | Perturbation sampling | trapdoor_perturbation_sample() |

## L9: Research Frontiers — PARTIAL

| # | Topic | Status |
|---|-------|--------|
| 1 | NIST PQC Falcon (Ducas-Prest 2016) | Documented in signature.c |
| 2 | CRYSTALS-Dilithium (FIPS 204) | Documented, structural comparison |
| 3 | FFT-based fast Fourier sampling | NTT butterfly helper in hash.c |
| 4 | Concrete parameter selection | sis_select_params(), sis_estimate_security_bits() |
