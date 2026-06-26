/*
 * key_analysis.h — Post-Quantum Key Size Analysis & Migration
 *
 * L7 Applications:
 *   Cryptographic inventory assessment, migration timeline planning,
 *   hybrid key exchange design for transition period.
 *
 * L8 Advanced Topics:
 *   Quantum resource estimation, logical vs physical qubit gap,
 *   surface code overhead analysis, NIST PQC standardization process.
 *
 * L1 Definitions:
 *   Security Level (bits): log2 of the best attack complexity.
 *   For symmetric crypto: n-bit key → n bits of security.
 *   For RSA n-bit modulus: ≈ L_N[1/3, 1.923] bits classically,
 *                            0 bits against large quantum computer.
 *
 *   Post-Quantum Security Level: security against both classical
 *   and quantum attacks. NIST defines levels 1-5 (128-256 bits).
 *
 * Reference: NIST SP 800-57 Part 1 Rev 5, ETSI TR 103 619,
 *   ANSSI PQC recommendations, BSI TR-02102-1
 * Courses: Princeton COS 551, CMU 15-855, ETH 263-4650
 */

#ifndef KEY_ANALYSIS_H
#define KEY_ANALYSIS_H

#include <stdlib.h>
#include <stdint.h>
#include <stdio.h>

/* ── NIST Security Levels (Post-Quantum) ──────────────────── */
typedef enum {
    NIST_LEVEL_1 = 1,   /* ≥128 bits vs classical + quantum (≈AES-128) */
    NIST_LEVEL_2 = 2,   /* ≥128 bits (stricter) */
    NIST_LEVEL_3 = 3,   /* ≥192 bits (≈AES-192) */
    NIST_LEVEL_4 = 4,   /* ≥256 bits */
    NIST_LEVEL_5 = 5    /* ≥256 bits (stricter, ≈AES-256) */
} NISTSecurityLevel;

const char* nist_level_name(NISTSecurityLevel level);
const char* nist_level_description(NISTSecurityLevel level);

/* ── Cryptographic Primitive Type ──────────────────────────── */
typedef enum {
    PRIM_RSA,
    PRIM_ECDSA,
    PRIM_EDDSA,
    PRIM_DH,
    PRIM_ECDH,
    PRIM_AES,
    PRIM_SHA2,
    PRIM_SHA3,
    PRIM_KYBER,         /* ML-KEM (CRYSTALS-Kyber) */
    PRIM_DILITHIUM,     /* ML-DSA (CRYSTALS-Dilithium) */
    PRIM_SPHINCS,       /* SLH-DSA */
    PRIM_FALCON,
    PRIM_CLASSIC_MCELIECE,
    PRIM_BIKE,
    PRIM_HQC
} CryptoPrimitive;

/* ── Key Size Recommendation ────────────────────────────────── */
typedef struct {
    CryptoPrimitive primitive;
    char            name[32];
    uint64_t        public_key_bytes;
    uint64_t        private_key_bytes;
    uint64_t        signature_bytes;
    uint64_t        ciphertext_bytes;
    uint64_t        shared_secret_bytes;
    NISTSecurityLevel security_level;
    int             quantum_safe;         /* 1 = resistant, 0 = broken */
    int             nist_standardized;    /* 1 = FIPS approved */
    double          estimated_ops_quantum_break;  /* log2 of quantum ops needed */
} KeySizeRecommendation;

/* ── Migration Timeline ────────────────────────────────────── */
typedef struct {
    int year;
    char milestone[128];
    char action_required[256];
    int urgency;  /* 0=planning, 1=prepare, 2=act, 3=emergency */
} MigrationMilestone;

typedef struct {
    int             n_milestones;
    int             cap_milestones;
    MigrationMilestone* milestones;
    int             organization_size;  /* 0=small, 1=medium, 2=large, 3=gov */
    int             data_sensitivity;   /* 0=public, 1=internal, 2=confidential, 3=secret */
    char            report[4096];
} MigrationPlan;

/* ── Comparison Tables ─────────────────────────────────────── */
typedef struct {
    CryptoPrimitive prim;
    uint64_t         classical_key_bits;
    uint64_t         pq_key_bits;
    double           classical_ops_per_sec;
    double           quantum_ops_per_sec;
    double           classical_latency_us;
    double           quantum_latency_us;
    int              viable_pq_replacement;
    char             recommended_pq_primitive[32];
} PrimitiveComparison;

typedef struct {
    int                n_comparisons;
    int                cap_comparisons;
    PrimitiveComparison* comparisons;
} ComparisonTable;

/* ── API ───────────────────────────────────────────────────── */
KeySizeRecommendation recommend_key_size(CryptoPrimitive prim,
                                          NISTSecurityLevel level);
void                  print_recommendation(FILE* fp,
                                           const KeySizeRecommendation* rec);

MigrationPlan* migration_plan_create(int org_size, int data_sensitivity);
void           migration_plan_free(MigrationPlan* plan);
int            migration_plan_add_milestone(MigrationPlan* plan, int year,
                                            const char* milestone,
                                            const char* action, int urgency);
void           migration_plan_generate(MigrationPlan* plan);
void           migration_plan_print(FILE* fp, const MigrationPlan* plan);

ComparisonTable* comparison_table_create(void);
void             comparison_table_free(ComparisonTable* ct);
int              comparison_table_add(ComparisonTable* ct, CryptoPrimitive prim,
                                      uint64_t classical_bits, uint64_t pq_bits,
                                      const char* recommended_pq);
void             comparison_table_print(FILE* fp, const ComparisonTable* ct);

/* ── Crypto Agility Score ──────────────────────────────────── */
typedef struct {
    int agility_score;      /* 0-100, higher = more agile */
    int algorithm_diversity;
    int key_rotation_ready;
    int hybrid_mode_support;
    int pq_library_integrated;
    char assessment[512];
} CryptoAgilityScore;

CryptoAgilityScore assess_crypto_agility(int algo_diversity,
                                          int key_rotation,
                                          int hybrid_support,
                                          int pq_lib);

#endif /* KEY_ANALYSIS_H */
