/**
 * nist_pqc.h — NIST Post-Quantum Cryptography Standardization
 *
 * Core definitions for the NIST PQC standardization process (2016-2024).
 * Encodes the algorithm taxonomy, security categories, round structure,
 * and the standardized algorithm identifiers for FIPS 203/204/205.
 *
 * References:
 *   - NIST IR 8413: Status Report on the Third Round of the NIST PQC
 *   - FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)
 *   - FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA)
 *   - FIPS 205: Stateless Hash-Based Digital Signature Standard (SLH-DSA)
 *   - NIST PQC Call for Proposals (2016)
 *
 * Course mapping:
 *   - Princeton COS 522 (cryptographic applications)
 *   - MIT 6.845 (quantum complexity → post-quantum crypto)
 *   - Oxford Advanced Complexity (quantum security models)
 */

#ifndef NIST_PQC_H
#define NIST_PQC_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

/* ──────────────────────────────────────────────
 * NIST PQC Standardization Rounds
 *
 * Round 1 (2017-2019): 69 candidates → 26 selected
 * Round 2 (2019-2020): 26 candidates → 15 selected
 * Round 3 (2020-2022): 7 finalists + 8 alternates
 * Round 4 (2022-2024+): 4 KEM candidates ongoing
 * Standardization (2024): FIPS 203, 204, 205 published
 * ────────────────────────────────────────────── */

typedef enum {
    NIST_PQC_ROUND_1 = 0,
    NIST_PQC_ROUND_2 = 1,
    NIST_PQC_ROUND_3 = 2,
    NIST_PQC_ROUND_4 = 3,
    NIST_PQC_STANDARDIZED = 4,
    NIST_PQC_WITHDRAWN = 5,
    NIST_PQC_REJECTED = 6
} NistPqcRound;

/* NIST Security Categories (1-5) */
typedef enum {
    NIST_SECURITY_CAT_1 = 1,
    NIST_SECURITY_CAT_2 = 2,
    NIST_SECURITY_CAT_3 = 3,
    NIST_SECURITY_CAT_4 = 4,
    NIST_SECURITY_CAT_5 = 5
} NistSecurityCategory;

/* Algorithm Identifiers */
typedef enum {
    NIST_ALG_KYBER,
    NIST_ALG_DILITHIUM,
    NIST_ALG_SPHINCS_PLUS,
    NIST_ALG_FALCON,
    NIST_ALG_CLASSIC_MCELIECE,
    NIST_ALG_BIKE,
    NIST_ALG_HQC,
    NIST_ALG_SIKE,
    NIST_ALG_NTRU,
    NIST_ALG_SABER,
    NIST_ALG_COUNT
} NistAlgorithmId;

/* Algorithm Family Taxonomy */
typedef enum {
    FAMILY_LATTICE_BASED,
    FAMILY_CODE_BASED,
    FAMILY_HASH_BASED,
    FAMILY_MULTIVARIATE,
    FAMILY_ISOGENY_BASED,
    FAMILY_COUNT
} AlgorithmFamily;

/* Cryptographic Primitive Type */
typedef enum {
    PRIMITIVE_KEM,
    PRIMITIVE_SIGNATURE,
    PRIMITIVE_COUNT
} CryptographicPrimitive;

/* NIST Algorithm Descriptor */
typedef struct {
    const char *name;
    const char *fips_designation;
    NistAlgorithmId algorithm_id;
    AlgorithmFamily family;
    CryptographicPrimitive primitive;
    NistSecurityCategory security_category;
    NistPqcRound current_round;
    bool is_standardized;
    bool is_withdrawn;

    size_t public_key_size;
    size_t secret_key_size;
    size_t ciphertext_size;
    size_t signature_size;
    size_t shared_secret_size;

    const char *hardness_assumption;
    const char *parameter_set;
} NistAlgorithmDescriptor;

/* PQC Standardization Timeline Event */
typedef struct {
    int year;
    int month;
    const char *event;
    const char *description;
} NistPqcTimelineEvent;

#define NIST_PQC_TIMELINE_EVENTS 12

/* Algorithm Registry */
typedef struct {
    NistAlgorithmDescriptor *algorithms;
    size_t count;
    size_t capacity;
} NistAlgorithmRegistry;

/* Core API */
NistAlgorithmRegistry *nist_registry_create(size_t initial_capacity);
bool nist_registry_register(NistAlgorithmRegistry *reg,
                             const NistAlgorithmDescriptor *desc);
const NistAlgorithmDescriptor *nist_registry_find(
    const NistAlgorithmRegistry *reg, NistAlgorithmId id);
size_t nist_registry_count_by_family(const NistAlgorithmRegistry *reg,
                                      AlgorithmFamily family);
size_t nist_registry_count_by_round(const NistAlgorithmRegistry *reg,
                                     NistPqcRound round);
size_t nist_registry_get_standardized(const NistAlgorithmRegistry *reg,
                                       NistAlgorithmId *out,
                                       size_t capacity);
void nist_registry_destroy(NistAlgorithmRegistry *reg);
NistAlgorithmRegistry *nist_registry_populate_default(void);
size_t nist_pqc_get_timeline(NistPqcTimelineEvent *out_events);
const char *nist_security_category_name(NistSecurityCategory cat);
const char *nist_algorithm_family_name(AlgorithmFamily family);
const char *nist_round_name(NistPqcRound round);
const char *nist_fips_designation(NistAlgorithmId id);
void nist_registry_print_summary(const NistAlgorithmRegistry *reg);

#endif /* NIST_PQC_H */
