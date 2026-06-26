/**
 * security_levels.h — NIST Security Level Framework
 *
 * Defines the quantitative mapping between classical and quantum bit-strength
 * under the NIST PQC security category framework (Categories 1-5).
 *
 * The NIST PQC Call for Proposals defines five security categories based on
 * the computational resources required to break AES and SHA:
 *
 *   Cat 1: At least as hard as key search on AES-128 (2^143 classical gates)
 *   Cat 2: At least as hard as collision search on SHA-256 (2^146 classical)
 *   Cat 3: At least as hard as key search on AES-192 (2^207 classical gates)
 *   Cat 4: At least as hard as collision search on SHA-384 (2^210 classical)
 *   Cat 5: At least as hard as key search on AES-256 (2^272 classical gates)
 *
 * Under Grover's algorithm, quantum attacks provide a square-root speedup:
 *   Quantum cost ≈ sqrt(Classical cost).
 *
 * This yields quantum security levels (in qubit-cycles):
 *   Cat 1: ~2^72, Cat 2: ~2^73, Cat 3: ~2^104, Cat 4: ~2^105, Cat 5: ~2^136
 *
 * References:
 *   - NIST IR 8413-upd1 (2023): Status Report on the Third Round
 *   - NIST SP 800-57 Part 1: Recommendation for Key Management
 *   - Grover (1996): A fast quantum mechanical algorithm for database search
 *   - Grassl et al. (2016): Applying Grover's algorithm to AES
 *
 * Course Mapping:
 *   - MIT 6.845 Quantum Complexity (Grover's algorithm, quantum query complexity)
 *   - Oxford Advanced Complexity (quantum attack models)
 *   - Princeton COS 551 (applied post-quantum security)
 */

#ifndef SECURITY_LEVELS_H
#define SECURITY_LEVELS_H

#include <stddef.h>
#include <stdint.h>
#include "nist_pqc.h"

/* ──────────────────────────────────────────────
 * Classical Security Estimates (log2 of gate count)
 * ────────────────────────────────────────────── */

#define CLASSICAL_AES128_GATES      143.0   /* log2(BKZ cost for AES-128) */
#define CLASSICAL_SHA256_GATES      146.0   /* log2(collision cost SHA-256) */
#define CLASSICAL_AES192_GATES      207.0   /* log2(BKZ cost for AES-192) */
#define CLASSICAL_SHA384_GATES      210.0   /* log2(collision cost SHA-384) */
#define CLASSICAL_AES256_GATES      272.0   /* log2(BKZ cost for AES-256) */

/* ──────────────────────────────────────────────
 * Grover Speedup Factor
 *
 * Grover's algorithm searches an unstructured database of size N in
 * O(sqrt(N)) quantum operations. For symmetric cryptography:
 *   Quantum security ≈ Classical security / 2 (in log2).
 *
 * Grover factor = 2.0 → square-root speedup in computational cost.
 * ────────────────────────────────────────────── */

#define GROVER_SPEEDUP_FACTOR        2.0

/* ──────────────────────────────────────────────
 * Estimated quantum bit-strength (log2)
 * ────────────────────────────────────────────── */

#define QUANTUM_AES128_SECURITY     (CLASSICAL_AES128_GATES / GROVER_SPEEDUP_FACTOR)
#define QUANTUM_SHA256_SECURITY     (CLASSICAL_SHA256_GATES / GROVER_SPEEDUP_FACTOR)
#define QUANTUM_AES192_SECURITY     (CLASSICAL_AES192_GATES / GROVER_SPEEDUP_FACTOR)
#define QUANTUM_SHA384_SECURITY     (CLASSICAL_SHA384_GATES / GROVER_SPEEDUP_FACTOR)
#define QUANTUM_AES256_SECURITY     (CLASSICAL_AES256_GATES / GROVER_SPEEDUP_FACTOR)

/* ──────────────────────────────────────────────
 * Security Level Descriptor
 * ────────────────────────────────────────────── */

typedef struct {
    NistSecurityCategory category;
    const char *category_name;           /* Human-readable name */
    const char *classical_equivalent;    /* e.g., "AES-128 key search" */
    double classical_bit_strength;       /* log2 of classical gate count */
    double quantum_bit_strength;         /* log2 of quantum operations */
    size_t min_public_key_bytes;         /* Recommended minimum |pk| */
    size_t min_ciphertext_bytes;         /* Recommended minimum |ct| */
    size_t min_signature_bytes;          /* Recommended minimum |sig| */
    bool requires_side_channel_protection; /* Side-channel: Cat 3+ recommended */
} NistSecurityLevelDescriptor;

/* ──────────────────────────────────────────────
 * Security Comparison Result
 *
 * Used to compare the security of two algorithms or parameter sets.
 * ────────────────────────────────────────────── */

typedef struct {
    NistAlgorithmId alg_a;
    NistAlgorithmId alg_b;
    NistSecurityCategory cat_a;
    NistSecurityCategory cat_b;
    double quantum_strength_a;           /* log2 quantum bit-strength */
    double quantum_strength_b;
    bool a_is_stronger;                  /* a has higher quantum security */
    double strength_difference;          /* log2 ratio */
} SecurityComparison;

/* ──────────────────────────────────────────────
 * Security Margin Analysis
 *
 * Assesses how much security margin exists above the category requirement.
 * A positive margin means the algorithm exceeds the minimum requirement.
 * ────────────────────────────────────────────── */

typedef struct {
    NistAlgorithmId algorithm;
    NistSecurityCategory claimed_category;
    double claimed_quantum_strength;
    double category_required_strength;
    double security_margin;              /* claimed - required (log2) */
    bool meets_category;                 /* true if margin >= 0 */
    const char *assessment;              /* "adequate" / "marginal" / "insufficient" */
} SecurityMarginAnalysis;

/* ──────────────────────────────────────────────
 * API: Security Level Queries
 * ────────────────────────────────────────────── */

/**
 * Get the security level descriptor for a given NIST category.
 * Returns NULL for invalid categories.
 * Complexity: O(1)
 */
const NistSecurityLevelDescriptor *security_level_get(NistSecurityCategory cat);

/**
 * Compute classical bit-strength from a NIST category.
 * Returns 0.0 for invalid categories.
 * Complexity: O(1)
 */
double security_level_classical_strength(NistSecurityCategory cat);

/**
 * Compute estimated quantum bit-strength (under Grover) from a NIST category.
 * Returns 0.0 for invalid categories.
 * Complexity: O(1)
 */
double security_level_quantum_strength(NistSecurityCategory cat);

/**
 * Compare quantum security of two NIST categories.
 * Returns a filled SecurityComparison struct.
 * Complexity: O(1)
 */
SecurityComparison security_level_compare_categories(
    NistSecurityCategory cat_a, NistSecurityCategory cat_b);

/**
 * Analyze security margin of an algorithm relative to its claimed category.
 * Requires the quantum bit-strength claimed by the algorithm.
 * Complexity: O(1)
 */
SecurityMarginAnalysis security_level_analyze_margin(
    NistAlgorithmId algorithm,
    NistSecurityCategory claimed_category,
    double claimed_quantum_strength);

/**
 * Check if a given quantum security level is sufficient for a target category.
 * Returns true if claimed_strength >= category_required_strength.
 * Complexity: O(1)
 */
bool security_level_is_sufficient(double claimed_quantum_strength,
                                   NistSecurityCategory target_category);

/**
 * Get the recommended NIST category for protecting data with a given
 * required lifetime (in years) against future quantum adversaries.
 *
 * The Mosca model: if x = years until large quantum computer,
 * y = data lifetime in years, z = migration time in years,
 * then we need migration when x < y + z.
 *
 * Complexity: O(1)
 */
NistSecurityCategory security_level_recommend_for_lifetime(
    int data_lifetime_years,
    int estimated_quantum_arrival_years,
    int migration_time_years);

/**
 * Print a formatted security level comparison table to stdout.
 * Complexity: O(k) where k = number of categories
 */
void security_level_print_comparison_table(void);

#endif /* SECURITY_LEVELS_H */
