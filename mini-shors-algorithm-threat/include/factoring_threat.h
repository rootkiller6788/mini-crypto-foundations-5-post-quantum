/*
 * factoring_threat.h — Integer Factorization Threat Analysis
 *
 * L1 Definitions:
 *   Integer Factorization Problem (IFP): Given composite N = p×q,
 *   find p and q. Classical best: GNFS in L_N[1/3, c] time.
 *   Quantum: O((log N)^3) via Shor's algorithm.
 *
 * L4 Fundamental Laws:
 *   Reduction: Order-Finding ≤_P IFP (via Shor)
 *   Euler's Theorem: a^(φ(N)) ≡ 1 (mod N) for gcd(a,N)=1
 *   CRT: ℤ_N ≅ ℤ_p × ℤ_q for N = p×q with gcd(p,q)=1
 *
 * L5 Algorithms/Methods:
 *   Classical: Trial division, Pollard ρ, Quadratic Sieve, GNFS
 *   Quantum: Shor's order-finding → factoring
 *   Hybrid: Classical pre-processing + quantum order-finding
 *
 * L7 Applications:
 *   RSA vulnerability assessment, TLS certificate threat modeling,
 *   blockchain quantum threat analysis
 *
 * Reference: Shor (1994), NIST SP 800-57, Arora-Barak §10.6
 * Courses: MIT 6.845, Princeton COS 551, Oxford Quantum Computing
 */

#ifndef FACTORING_THREAT_H
#define FACTORING_THREAT_H

#include <stdlib.h>
#include <stdint.h>
#include <stdio.h>

/* ── Factorization Result ──────────────────────────────────── */
typedef struct {
    uint64_t N;
    uint64_t p;
    uint64_t q;
    int      success;
    char     method[64];  /* "SHOR", "GNFS", "POLLARD_RHO", "TRIAL_DIV" */
    double   time_estimate_seconds;
} FactorizationResult;

/* ── Classical Factoring Algorithms ────────────────────────── */
FactorizationResult factor_trial_division(uint64_t N);
FactorizationResult factor_pollard_rho(uint64_t N);
FactorizationResult factor_pollard_pm1(uint64_t N, uint64_t B);

/* ── GNFS Parameter Estimation ──────────────────────────────── */
/* Based on L_N[1/3, (64/9)^(1/3) ≈ 1.923] approximation */
typedef struct {
    uint64_t N_bits;
    double   L_complexity;       /* L_N[1/3, 1.923] */
    double   operations_log2;    /* log2 of operations */
    double   estimated_years;    /* on 10^12 ops/sec classical computer */
    int      feasible_now;       /* < 1 year on current hardware */
} GNFSEstimate;

GNFSEstimate gnfs_estimate(uint64_t N_bits);

/* ── Shor vs Classical Comparison ──────────────────────────── */
typedef struct {
    uint64_t N_bits;
    double   classical_ops_log2;   /* log2(GNFS operations) */
    double   quantum_ops_log2;     /* log2(Shor gate ops) */
    double   quantum_gate_depth;
    uint64_t logical_qubits;
    uint64_t physical_qubits;      /* with surface code error correction */
    double   speedup_factor_log10; /* log10(classical_time / quantum_time) */
} ShorVsClassical;

ShorVsClassical compare_shor_vs_classical(uint64_t N_bits);

/* ── RSA Key Size Under Threat ─────────────────────────────── */
typedef struct {
    uint64_t rsa_bits;
    int      breakable_2025;   /* feasible with current quantum hardware? */
    int      breakable_2030;   /* projected by 2030 */
    int      breakable_2035;
    int      breakable_2040;
    uint64_t recommended_replacement_bits; /* post-quantum key size */
    char     urgency[16];      /* "NOW", "5YR", "10YR", "SAFE" */
} RSAKeyThreat;

RSAKeyThreat assess_rsa_key_threat(uint64_t rsa_bits);

/* ── Harvest-Now-Decrypt-Later Threat ──────────────────────── */
typedef struct {
    int      year_data_captured;
    int      year_quantum_available;
    uint64_t rsa_bits;
    int      data_still_valuable;  /* sensitive data shelf life */
    double   exposure_risk;        /* 0.0 to 1.0 */
    char     recommendation[256];
} HarvestDecryptAssessment;

HarvestDecryptAssessment assess_harvest_decrypt(int capture_year,
                                                 int quantum_year,
                                                 uint64_t rsa_bits,
                                                 int data_shelf_life_years);

/* ── RSA Key Generation (for testing/demonstration) ────────── */
/* Generates small RSA keys using known primes for demonstration */
typedef struct {
    uint64_t p, q;      /* primes */
    uint64_t N;          /* modulus = p*q */
    uint64_t phi;        /* φ(N) = (p-1)(q-1) */
    uint64_t e;          /* public exponent (commonly 65537) */
    uint64_t d;          /* private exponent = e^{-1} mod φ(N) */
} RSAKeyDemo;

RSAKeyDemo rsa_keygen_demo(uint64_t p, uint64_t q, uint64_t e);
uint64_t   rsa_encrypt_demo(uint64_t m, uint64_t e, uint64_t N);
uint64_t   rsa_decrypt_demo(uint64_t c, uint64_t d, uint64_t N);

#endif /* FACTORING_THREAT_H */
