/**
 * algorithm_family.h — PQC Algorithm Family Classification & Hardness Assumptions
 *
 * Classifies post-quantum algorithms by their underlying mathematical
 * hardness assumptions. Each family corresponds to a distinct intractability
 * problem believed to resist quantum attacks.
 *
 * Families and their assumptions:
 * ┌──────────────────┬──────────────────────────────────────────┐
 * │ Lattice-Based    │ Module-LWE, Ring-LWE, NTRU, Module-SIS   │
 * │ Code-Based       │ Syndrome Decoding, QC-MDPC, QC-LDPC      │
 * │ Hash-Based       │ Second-preimage resistance of hash fn    │
 * │ Multivariate     │ MQ Problem (solving quadratic equations) │
 * │ Isogeny-Based    │ Supersingular Isogeny Problem (SSI)      │
 * └──────────────────┴──────────────────────────────────────────┘
 *
 * Current NIST status:
 *   - Lattice: Kyber (ML-KEM), Dilithium (ML-DSA), Falcon (FN-DSA) — standardized
 *   - Hash: SPHINCS+ (SLH-DSA) — standardized
 *   - Code: Classic McEliece, BIKE, HQC — Round 4
 *   - Multivariate: All broken/withdrawn
 *   - Isogeny: SIKE broken (Castryck-Decru, 2022)
 *
 * References:
 *   - Regev (2005): On lattices, learning with errors (LWE)
 *   - Lyubashevsky et al. (2010): Ring-LWE
 *   - Ajtai (1996): SIS hardness
 *   - McEliece (1978): Code-based encryption
 *   - Merkle (1979): Hash-based signatures
 *   - Jao & De Feo (2011): Supersingular isogeny Diffie-Hellman
 *   - Castryck & Decru (2022): Efficient key recovery attack on SIKE
 *
 * Course Mapping:
 *   - Stanford CS358 (circuit complexity → hardness assumptions)
 *   - Princeton COS 551 (cryptographic intractability)
 *   - ETH 263-4650 (algebraic complexity → lattice problems)
 */

#ifndef ALGORITHM_FAMILY_H
#define ALGORITHM_FAMILY_H

#include <stddef.h>
#include <stdbool.h>
#include "nist_pqc.h"

/* ──────────────────────────────────────────────
 * Hardness Assumption Descriptor
 * ────────────────────────────────────────────── */

typedef struct {
    const char *assumption_name;         /* e.g., "Module-LWE" */
    const char *problem_family;          /* e.g., "Learning With Errors" */
    const char *mathematical_domain;     /* e.g., "Lattice: R_q = Z_q[x]/(x^n+1)" */
    const char *worst_case_connection;   /* e.g., "Reduces from approx-SVP on ideal lattices" */
    bool is_quantum_hard;                /* Believed to resist quantum attacks */
    bool has_classical_reduction;        /* Known classical reduction from worst-case */
    int problem_dimension;               /* Typical problem dimension */
    const char *best_known_attack;       /* e.g., "BKZ lattice reduction" */
    double best_attack_complexity;       /* log2 of best known attack cost */
} HardnessAssumptionDescriptor;

/* ──────────────────────────────────────────────
 * Algorithm Family Report
 *
 * Comprehensive analysis of an algorithm family's current status
 * and security posture within the NIST PQC process.
 * ────────────────────────────────────────────── */

typedef struct {
    AlgorithmFamily family;
    const char *family_name;
    size_t total_submissions;            /* Total NIST PQC submissions */
    size_t round_3_finalists;            /* Num that reached Round 3 */
    size_t standardized_count;           /* Num standardized */
    size_t round_4_count;                /* Num in Round 4 */
    size_t broken_count;                 /* Num broken/withdrawn */
    bool dominant_family;                /* Lattice is dominant family */
    const char *primary_assumption;      /* Main hardness assumption */
    const char *typical_pk_size;         /* e.g., "~768-1568 bytes" */
    const char *typical_sig_size;        /* e.g., "~1312-7856 bytes" */
    const char *nist_assessment;         /* NIST's public evaluation */
} AlgorithmFamilyReport;

/* ──────────────────────────────────────────────
 * Problem Parameter Space
 *
 * Defines the parameter space for a given hardness problem.
 * For lattice problems: dimension n, modulus q, error distribution.
 * For code problems: code length n, dimension k, error weight t.
 * ────────────────────────────────────────────── */

typedef struct {
    char problem_name[64];
    size_t dimension_n;                  /* Primary security parameter */
    size_t parameter_k;                  /* Secondary parameter */
    size_t modulus_q;                    /* Modulus (lattice) or field size */
    double error_rate;                   /* Error probability or weight fraction */
    double estimated_classical_security; /* log2 classical cost */
    double estimated_quantum_security;   /* log2 quantum cost */
} ProblemParameters;

/* ──────────────────────────────────────────────
 * LWE Hardness Estimator
 *
 * Estimates the concrete hardness of an LWE instance given
 * parameters (n, q, error_rate). Based on the BKZ lattice
 * reduction algorithm and the Core-SVP model.
 * ────────────────────────────────────────────── */

typedef struct {
    size_t dimension_n;                  /* LWE dimension */
    size_t modulus_q_bits;               /* log2(q) */
    double error_stddev;                 /* Standard deviation of error */
    double bkz_blocksize_estimate;       /* Estimated BKZ blocksize β */
    double classical_security_bits;      /* Classical Core-SVP hardness */
    double quantum_security_bits;        /* Quantum Core-SVP hardness */
    bool meets_nist_category_1;          /* ≥ 143 classical bits */
    bool meets_nist_category_3;          /* ≥ 207 classical bits */
    bool meets_nist_category_5;          /* ≥ 272 classical bits */
} LweHardnessEstimate;

/* ──────────────────────────────────────────────
 * API: Family Queries
 * ────────────────────────────────────────────── */

/**
 * Get the algorithm family for a given algorithm ID.
 * Complexity: O(1)
 */
AlgorithmFamily algorithm_get_family(NistAlgorithmId id);

/**
 * Get the primary hardness assumption for an algorithm.
 * Returns a statically allocated string.
 * Complexity: O(1)
 */
const char *algorithm_get_hardness_assumption(NistAlgorithmId id);

/**
 * Get the hardness assumption descriptor for a given assumption name.
 * Returns NULL if unknown.
 * Complexity: O(k) where k = known assumptions
 */
const HardnessAssumptionDescriptor *hardness_assumption_lookup(
    const char *assumption_name);

/**
 * Generate a comprehensive family report.
 * Complexity: O(n) where n = registered algorithms
 */
AlgorithmFamilyReport algorithm_family_generate_report(
    AlgorithmFamily family,
    const NistAlgorithmRegistry *registry);

/**
 * Compute the Core-SVP hardness estimate for LWE with given parameters.
 *
 * Uses the BKZ cost model:
 *   Classical Core-SVP: 2^{0.292*β + 16.4}
 *   Quantum Core-SVP:   2^{0.265*β + 16.4}
 *
 * where β is estimated from the LWE parameters using the
 * LWE-Estimator methodology (Albrecht et al., 2015).
 *
 * Complexity: O(1)
 */
LweHardnessEstimate lwe_estimate_hardness(
    size_t dimension_n,
    size_t modulus_q_bits,
    double error_stddev);

/**
 * Check if an algorithm family is considered quantum-safe by NIST.
 * Returns true if the family has at least one algorithm in Round 3+.
 * Complexity: O(1)
 */
bool algorithm_family_is_nist_recommended(AlgorithmFamily family);

/**
 * Get the typical public key size range for an algorithm family.
 * Returns a descriptive string like "768-1568 bytes".
 * Complexity: O(1)
 */
const char *algorithm_family_typical_pk_size(AlgorithmFamily family);

/**
 * Get the current NIST status summary for an algorithm family.
 * Complexity: O(1)
 */
void algorithm_family_print_status(AlgorithmFamily family,
                                    const NistAlgorithmRegistry *registry);

#endif /* ALGORITHM_FAMILY_H */
