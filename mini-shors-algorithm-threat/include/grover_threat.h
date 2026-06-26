/*
 * grover_threat.h — Grover's Algorithm Threat to Symmetric Cryptography
 *
 * L1 Definitions:
 *   Grover's algorithm (1996): Quantum search in an unstructured
 *   database of N items in O(√N) time. For an n-bit symmetric key,
 *   classical brute force is O(2^n), Grover reduces to O(2^{n/2}).
 *
 *   Impact: AES-128 provides only 64 bits of security against
 *   quantum adversaries. AES-256 provides 128 bits.
 *
 * L4 Fundamental Laws:
 *   Grover lower bound: Ω(√N) queries are provably optimal for
 *   quantum unstructured search (BBBV theorem, 1994).
 *
 *   Brassard-Høyer-Tapp (1998): Generalization for multi-target.
 *
 * L2 Core Concepts:
 *   Amplitude amplification, oracle model, query complexity,
 *   quadratic speedup (not exponential like Shor).
 *
 * L5 Algorithms/Methods:
 *   Grover iteration: Oracle + Diffusion operator.
 *   Optimal number of iterations: ⌊π/4 · √N⌋.
 *
 * L7 Applications:
 *   AES key search, SHA-256 preimage finding, hash collision
 *   (BHT algorithm ≈ O(2^{n/3})), block cipher key recovery.
 *
 * Reference: Grover (STOC 1996), Nielsen & Chuang §6.1-6.2
 * Courses: MIT 6.845, Caltech CS 154, Oxford Quantum Computing
 */

#ifndef GROVER_THREAT_H
#define GROVER_THREAT_H

#include <stdlib.h>
#include <stdint.h>
#include <stdio.h>

/* ── Grover Instance ───────────────────────────────────────── */
typedef struct {
    int      n_bits;           /* key/input size in bits */
    uint64_t N;                /* search space size = 2^n */
    uint64_t target;           /* the marked element (secret) */
    uint64_t iterations;       /* optimal: ⌊π/4 · √N⌋ */
    uint64_t found_index;      /* result after quantum search */
    int      success;
} GroverSearch;

/* ── Symmetric Crypto Threat ───────────────────────────────── */
typedef struct {
    char     algorithm[32];    /* "AES-128", "AES-192", "AES-256", etc. */
    int      key_bits;
    uint64_t classical_brute_force_ops;
    uint64_t grover_iterations;
    double   classical_security_bits;
    double   quantum_security_bits;   /* ≈ key_bits/2 */
    uint64_t grover_qubits_required;
    int      quantum_broken;          /* quantum_security < 80 */
    int      doubling_recommended;    /* recommend doubling key size? */
} SymmetricThreat;

/* ── Hash Function Threat ──────────────────────────────────── */
typedef struct {
    char     hash_name[32];    /* "SHA-256", "SHA-512", "SHA3-256", etc. */
    int      output_bits;
    uint64_t classical_preimage_ops;      /* 2^n */
    uint64_t grover_preimage_ops;         /* 2^{n/2} */
    uint64_t classical_collision_ops;     /* 2^{n/2} (birthday) */
    uint64_t quantum_collision_ops;       /* ≈ 2^{n/3} (BHT algorithm) */
    double   classical_preimage_security;
    double   quantum_preimage_security;
    double   quantum_collision_security;
} HashThreat;

/* ── Grover Simulation ──────────────────────────────────────── */
/* Classical simulation of Grover's algorithm for small n */
GroverSearch grover_search_simulate(int n_bits, uint64_t target);

/* ── Amplitude Amplification ───────────────────────────────── */
/* Generalization of Grover: amplify amplitude of "good" states */
typedef struct {
    int      n_qubits;
    uint64_t n_total;          /* 2^n_qubits */
    uint64_t n_good;           /* number of solutions */
    double   initial_amplitude;
    double   amplified_amplitude;
    uint64_t optimal_iterations;
} AmplitudeAmplification;

AmplitudeAmplification amp_amplify_analyze(int n_qubits, uint64_t n_good);

/* ── Threat Assessment ─────────────────────────────────────── */
SymmetricThreat assess_symmetric_threat(const char* algorithm);
HashThreat      assess_hash_threat(const char* hash_name);
void            print_grover_threat_summary(FILE* fp);

/* ── Security Level Translation ────────────────────────────── */
/* Map between classical security levels and quantum security levels
   for key length selection */
typedef struct {
    int      target_classical_bits;   /* desired classical security */
    int      recommended_aes_bits;    /* → AES key size */
    int      recommended_sha_bits;    /* → SHA output size */
    int      recommended_rsa_bits;    /* → RSA modulus (already broken by Shor) */
    int      recommended_ecc_bits;    /* → ECC key size (already broken by Shor) */
} SecurityTranslation;

SecurityTranslation translate_security_requirement(int target_bits);

/* ── Triple Encryption (3DES-style quantum analysis) ────────── */
/* 3-key triple encryption provides 2^(2n) security classically,
   but only ~2^n against Grover's meet-in-the-middle (quantum). */
typedef struct {
    int      n_key;
    uint64_t classical_security;
    uint64_t quantum_security;
    double   quantum_advantage_log2;
} MultiEncryptionThreat;

MultiEncryptionThreat assess_multi_encryption(int n_keys, int key_bits_each);

#endif /* GROVER_THREAT_H */
