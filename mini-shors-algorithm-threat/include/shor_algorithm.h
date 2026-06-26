/*
 * shor_algorithm.h — Shor's Quantum Factoring Algorithm
 *
 * Formal Definition (L1, L3):
 *   Shor's algorithm (1994) solves the integer factorization problem
 *   in polynomial time on a quantum computer. The algorithm reduces
 *   factoring to order-finding, which is solved efficiently via the
 *   Quantum Fourier Transform (QFT).
 *
 *   Input:  composite integer N
 *   Output: a non-trivial factor of N
 *
 *   Algorithm sketch:
 *     1. Pick random a ∈ [2, N-1]
 *     2. If gcd(a, N) > 1: return gcd(a, N)
 *     3. Find order r of a mod N (quantum order-finding)
 *     4. If r is odd or a^(r/2) ≡ -1 mod N: retry from step 1
 *     5. Compute gcd(a^(r/2) ± 1, N) → non-trivial factor
 *
 * Complexity (Quantum): O((log N)^3) gate operations
 * Complexity (Classical): exp(O((log N)^(1/3))) — exponential speedup
 *
 * Reference: Shor (FOCS 1994), Nielsen & Chuang §5.3
 * Courses: MIT 6.845, Caltech CS 154, Oxford Quantum Complexity
 */

#ifndef SHOR_ALGORITHM_H
#define SHOR_ALGORITHM_H

#include <stdlib.h>
#include <stdint.h>
#include <stdio.h>
#include "quantum_primitives.h"

/* ── Quantum State Representation ───────────────────────────── */
/* A pure quantum state of n qubits is a complex vector of 2^n amplitudes */
typedef struct {
    Complex* amplitudes;  /* length = 2^n_qubits */
    int      n_qubits;
    int      measured;    /* 1 if collapsed */
} QuantumState;

/* ── Quantum Register ──────────────────────────────────────── */
typedef struct {
    QuantumState* state;
    int           n_qubits;
    int*          measured_values;  /* classical output after measurement */
} QuantumRegister;

/* ── Order-Finding Instance ────────────────────────────────── */
typedef struct {
    uint64_t N;       /* number to factor */
    uint64_t a;       /* base for order-finding (gcd(a,N)=1) */
    uint64_t order;   /* result: smallest r > 0 with a^r ≡ 1 (mod N) */
    int      qbits;   /* qubits needed for precision */
    int      success; /* did order-finding succeed? */
} OrderFinding;

/* ── Shor's Algorithm Instance ─────────────────────────────── */
typedef struct {
    uint64_t N;           /* composite number to factor */
    uint64_t factor1;     /* first non-trivial factor found */
    uint64_t factor2;     /* second factor (N / factor1) */
    uint64_t attempts;    /* number of random 'a' tried */
    int      success;     /* did factoring succeed? */
    char*    log_buffer;  /* diagnostic log */
    int      log_len;
    int      log_cap;
} ShorInstance;

/* ── QFT Data ──────────────────────────────────────────────── */
typedef struct {
    int      n_qubits;
    Complex* matrix;  /* 2^n × 2^n QFT unitary matrix */
    int      dim;     /* = 2^n_qubits */
} QFTMatrix;

/* ── BQP Complexity Class ──────────────────────────────────── */
typedef enum {
    BQP_CLASS,       /* Bounded-error Quantum Polynomial time */
    QMA_CLASS,       /* Quantum Merlin-Arthur */
    QCMA_CLASS,      /* Quantum Classical Merlin-Arthur */
    POSTBQP_CLASS,   /* BQP with post-selection = PP */
    EXP_CLASS        /* Classical exponential time */
} QuantumComplexityClass;

/* ── Construction / Destruction ────────────────────────────── */
QuantumState*    qs_create(int n_qubits);
void             qs_free(QuantumState* qs);
QuantumRegister* qreg_create(int n_qubits);
void             qreg_free(QuantumRegister* qr);
OrderFinding*    of_create(uint64_t N, uint64_t a);
void             of_free(OrderFinding* of);
ShorInstance*    shor_create(uint64_t N);
void             shor_free(ShorInstance* si);
QFTMatrix*       qft_create(int n_qubits);
void             qft_free(QFTMatrix* qft);

/* ── Quantum Operations ────────────────────────────────────── */
void qs_initialize_zeros(QuantumState* qs);
void qs_initialize_uniform(QuantumState* qs);
void qs_apply_hadamard(QuantumState* qs, int target_qubit);
void qs_measure(QuantumState* qs, int* outcome);

/* ── QFT Operations ────────────────────────────────────────── */
void qft_build_matrix(QFTMatrix* qft);
void qft_apply(QFTMatrix* qft, QuantumState* qs);

/* ── Shor's Algorithm Steps ────────────────────────────────── */
int  shor_pick_random_a(ShorInstance* si);
int  shor_classical_gcd_check(ShorInstance* si);
int  shor_order_finding(ShorInstance* si);
int  shor_extract_factors(ShorInstance* si);
int  shor_full_algorithm(ShorInstance* si);

/* ── Threat Assessment ─────────────────────────────────────── */
typedef struct {
    uint64_t rsa_key_bits;
    uint64_t logical_qubits_required;
    uint64_t physical_qubits_required;
    double   gate_operations;
    double   estimated_runtime_hours;
    int      feasible_by_2030;
    int      feasible_by_2040;
    char     threat_level[32];   /* "IMMEDIATE", "HIGH", "MODERATE", "LOW" */
} RSABreakEstimate;

RSABreakEstimate shor_estimate_rsa_break(uint64_t key_bits);
void             shor_print_threat_report(FILE* fp, uint64_t key_bits);

/* ── Quantum Complexity ────────────────────────────────────── */
const char* qcc_name(QuantumComplexityClass c);
int         qcc_contains(QuantumComplexityClass super,
                         QuantumComplexityClass sub);

#endif /* SHOR_ALGORITHM_H */
