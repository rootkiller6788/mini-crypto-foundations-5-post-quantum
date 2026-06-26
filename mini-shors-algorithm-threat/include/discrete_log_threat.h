/*
 * discrete_log_threat.h — Discrete Logarithm Threat Analysis
 *
 * L1 Definitions:
 *   Discrete Logarithm Problem (DLP): Given generator g of group G
 *   of order q, and y = g^x, find x ∈ [0, q-1].
 *   DLP underlies: Diffie-Hellman, DSA, ElGamal
 *
 *   Elliptic Curve DLP (ECDLP): DLP in group E(𝔽_p) of an elliptic
 *   curve. Classical best: Pollard ρ in O(√n), where n=|E(𝔽_p)|.
 *
 * L4 Fundamental Laws:
 *   Shor DLP algorithm: Extends order-finding to group representations.
 *   Both DLP and IFP are instances of the Hidden Subgroup Problem (HSP)
 *   for finite abelian groups.
 *
 * L2 Core Concepts:
 *   Generic group model, Shor's group representation approach,
 *   HSP reduction: DLP ≤_P HSP(ℤ_N × ℤ_N)
 *
 * L5 Algorithms/Methods:
 *   Classical: Baby-step Giant-step O(√n), Pollard ρ O(√n),
 *   Index Calculus (sub-exponential for 𝔽_p^*)
 *   Quantum: Shor's algorithm solves DLP in poly(log|G|) time
 *
 * L7 Applications:
 *   Diffie-Hellman key exchange vulnerability,
 *   DSA/ECDSA signature forgery threat,
 *   Bitcoin/Ethereum ECDSA secp256k1 quantum vulnerability
 *
 * Reference: Shor (1994/1997), Proos-Zalka (2003), NIST SP 800-186
 * Courses: MIT 6.845, Princeton COS 551, Stanford CS358
 */

#ifndef DISCRETE_LOG_THREAT_H
#define DISCRETE_LOG_THREAT_H

#include <stdlib.h>
#include <stdint.h>
#include <stdio.h>

/* ── DLP Instance ──────────────────────────────────────────── */
typedef struct {
    uint64_t prime_modulus;   /* p for 𝔽_p^* DLP */
    uint64_t generator;       /* g, a primitive root mod p */
    uint64_t target;          /* y = g^x mod p */
    uint64_t solution;        /* x (to be found) */
    int      solved;
    char     method[64];
} DLPInstance;

/* ── Elliptic Curve Point ──────────────────────────────────── */
typedef struct {
    int      is_infinity;     /* point at infinity (identity) */
    uint64_t x, y;            /* affine coordinates */
} ECPoint;

/* ── Elliptic Curve Group ──────────────────────────────────── */
typedef struct {
    uint64_t a, b;    /* curve: y² = x³ + ax + b */
    uint64_t p;       /* prime modulus */
    uint64_t n;       /* group order */
    ECPoint  G;       /* generator (base point) */
} EllipticCurve;

/* ── ECDLP Instance ────────────────────────────────────────── */
typedef struct {
    EllipticCurve curve;
    ECPoint       Q;         /* Q = d*G, find d */
    uint64_t      solution;  /* d */
    int           solved;
    char          method[64];
} ECDLPInstance;

/* ── ECPoint Operations ────────────────────────────────────── */
ECPoint ec_point_zero(void);
ECPoint ec_point_create(uint64_t x, uint64_t y);
int     ec_point_equal(ECPoint P, ECPoint Q);
int     ec_point_on_curve(ECPoint P, EllipticCurve E);
ECPoint ec_point_add(ECPoint P, ECPoint Q, EllipticCurve E);
ECPoint ec_point_double(ECPoint P, EllipticCurve E);
ECPoint ec_point_mul(uint64_t k, ECPoint P, EllipticCurve E);
ECPoint ec_point_neg(ECPoint P, EllipticCurve E);
int     ec_point_order(ECPoint P, EllipticCurve E, uint64_t* order);

/* ── Classical DLP Solvers ──────────────────────────────────── */
DLPInstance dlp_solve_bsgs(DLPInstance dlp);     /* Baby-step Giant-step */
DLPInstance dlp_solve_pollard_rho(DLPInstance dlp);

/* ── ECDLP Classical Solver ────────────────────────────────── */
ECDLPInstance ecdlp_solve_pollard_rho(ECDLPInstance instance, int max_steps);

/* ── Quantum Threat Assessment ─────────────────────────────── */
typedef struct {
    char     scheme[32];        /* "DH", "DSA", "ECDSA", "EdDSA", "ElGamal" */
    uint64_t key_bits;          /* security parameter bits */
    uint64_t classical_security; /* bits of security classically */
    uint64_t quantum_security;   /* bits of security against quantum */
    uint64_t shor_qubits_needed;
    int      quantum_broken;     /* quantum_security < 80 */
    char     migration_urgency[32];  /* "IMMEDIATE", "5YR", "10YR", "SAFE" */
} DLPThreatAssessment;

DLPThreatAssessment assess_dlp_threat(const char* scheme, uint64_t key_bits);

/* ── Standard Curves Threat ────────────────────────────────── */
typedef struct {
    char     curve_name[32];    /* "secp256k1", "P-256", "Curve25519" */
    uint64_t field_bits;
    uint64_t classical_security;
    uint64_t shor_qubits_needed;
    int      quantum_broken;
} CurveThreat;

CurveThreat assess_curve_threat(const char* curve_name);

/* ── Hidden Subgroup Problem ────────────────────────────────── */
/* HSP(ℤ_N × ℤ_N) formulation that unifies IFP and DLP quantum attacks */
typedef struct {
    int      group_type;    /* 0=cyclic, 1=abelian, 2=non-abelian */
    uint64_t group_order;
    int      solvable_by_shor;  /* 1 if abelian HSP (Shor-applicable) */
    char     description[128];
} HSPInstance;

HSPInstance hsp_classify_problem(const char* problem_name);

#endif /* DISCRETE_LOG_THREAT_H */
