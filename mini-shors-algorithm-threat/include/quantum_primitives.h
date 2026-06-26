/*
 * quantum_primitives.h — Quantum Computing Primitives
 *
 * Defines the mathematical structures underlying quantum computation:
 * quantum bits (qubits), unitary gates, tensor products, and the
 * quantum circuit model — all needed to understand Shor's algorithm.
 *
 * L1 Definitions:
 *   Qubit: a unit vector in ℂ², |ψ⟩ = α|0⟩ + β|1⟩, |α|²+|β|² = 1
 *   Quantum Gate: a unitary matrix U (U†U = I) acting on qubits
 *   Tensor Product: combines independent quantum systems
 *   Entanglement: state not expressible as tensor product of substates
 *
 * L2 Core Concepts:
 *   Superposition principle, quantum parallelism, measurement collapse
 *
 * L3 Mathematical Structures:
 *   H = ℂ²ⁿ (n-qubit Hilbert space)
 *   Pauli matrices, Hadamard gate, CNOT, Toffoli
 *   Universal gate set: H, T, CNOT (Solovay-Kitaev)
 *
 * Reference: Nielsen & Chuang §1-4, Arora-Barak §10
 * Courses: MIT 6.845, Oxford Quantum Computing, Caltech CS 154
 */

#ifndef QUANTUM_PRIMITIVES_H
#define QUANTUM_PRIMITIVES_H

#include <stdlib.h>
#include <stdint.h>
#include <math.h>

/* ── Complex Number ────────────────────────────────────────── */
typedef struct { double re, im; } Complex;

/* Complex arithmetic */
Complex cpx_add(Complex a, Complex b);
Complex cpx_sub(Complex a, Complex b);
Complex cpx_mul(Complex a, Complex b);
Complex cpx_div(Complex a, Complex b);
Complex cpx_conj(Complex a);
Complex cpx_exp_i(double theta);  /* e^{iθ} */
double  cpx_abs_sq(Complex a);   /* |a|² */
double  cpx_abs(Complex a);      /* |a| */
Complex cpx_from_polar(double r, double theta);

/* ── Pauli Matrices ────────────────────────────────────────── */
/* σ_x = [[0,1],[1,0]], σ_y = [[0,-i],[i,0]], σ_z = [[1,0],[0,-1]] */
typedef struct {
    Complex m00, m01, m10, m11;
} Unitary2x2;

Unitary2x2 u2_pauli_x(void);
Unitary2x2 u2_pauli_y(void);
Unitary2x2 u2_pauli_z(void);
Unitary2x2 u2_hadamard(void);
Unitary2x2 u2_phase(double theta);  /* R_z(θ) = [[1,0],[0,e^{iθ}]] */
Unitary2x2 u2_identity(void);
Unitary2x2 u2_mul(Unitary2x2 a, Unitary2x2 b);
void       u2_apply(Unitary2x2 gate, Complex* in_out);

/* ── Qubit ─────────────────────────────────────────────────── */
typedef struct {
    Complex alpha;   /* |0⟩ amplitude */
    Complex beta;    /* |1⟩ amplitude */
    int     collapsed;
    int     measured_value;  /* 0 or 1 after measurement */
} Qubit;

Qubit qubit_create(Complex alpha, Complex beta);
Qubit qubit_zero(void);   /* |0⟩ */
Qubit qubit_one(void);    /* |1⟩ */
Qubit qubit_plus(void);   /* (|0⟩+|1⟩)/√2 */
Qubit qubit_minus(void);  /* (|0⟩-|1⟩)/√2 */
void  qubit_normalize(Qubit* q);
void  qubit_apply_gate(Qubit* q, Unitary2x2 gate);
int   qubit_measure(Qubit* q, double* prob0, double* prob1);

/* ── Tensor Product ────────────────────────────────────────── */
/* |ψ⟩ ⊗ |φ⟩ for two-qubit systems */
typedef struct {
    Complex a00, a01, a10, a11;  /* amplitudes for |00⟩,|01⟩,|10⟩,|11⟩ */
} TwoQubitState;

TwoQubitState tq_tensor(Qubit q1, Qubit q2);
TwoQubitState tq_apply_cnot(TwoQubitState in);  /* CNOT: control=0, target=1 */
TwoQubitState tq_bell_phi_plus(void);  /* (|00⟩+|11⟩)/√2 — maximally entangled */
TwoQubitState tq_bell_psi_minus(void); /* (|01⟩-|10⟩)/√2 */
int           tq_is_entangled(TwoQubitState ts);  /* Schmidt rank > 1 */
void          tq_partial_measure(TwoQubitState* ts, int qubit_idx, int* outcome,
                                 double* prob);

/* ── Quantum Circuit ───────────────────────────────────────── */
/* Directed acyclic graph of quantum gates */
typedef enum {
    QGATE_H,       /* Hadamard */
    QGATE_X,       /* Pauli-X (NOT) */
    QGATE_Y,       /* Pauli-Y */
    QGATE_Z,       /* Pauli-Z */
    QGATE_S,       /* Phase gate (√Z) */
    QGATE_T,       /* π/8 gate */
    QGATE_CNOT,    /* Controlled-NOT */
    QGATE_TOFFOLI, /* CCNOT = controlled-controlled-NOT */
    QGATE_RZ,      /* Rotation-Z by angle θ */
} QuantumGateType;

typedef struct {
    QuantumGateType type;
    int             target;
    int             control1;
    int             control2;   /* -1 if unused */
    double          param;      /* angle for RZ gate */
} QuantumGate;

typedef struct {
    int           n_qubits;
    int           n_gates;
    int           gate_cap;
    QuantumGate*  gates;
    int           n_classical_bits;  /* measurement results */
} QuantumCircuit;

QuantumCircuit* qcircuit_create(int n_qubits);
void            qcircuit_free(QuantumCircuit* qc);
int             qcircuit_add_gate(QuantumCircuit* qc, QuantumGateType type,
                                  int target, int ctrl1, int ctrl2, double param);
int             qcircuit_depth(QuantumCircuit* qc);
uint64_t        qcircuit_gate_count(QuantumCircuit* qc);
int             qcircuit_is_universal(QuantumCircuit* qc);

/* ── Quantum Fourier Transform Circuit ─────────────────────── */
QuantumCircuit* qft_circuit_create(int n_qubits);

/* ── Modular Exponentiation Circuit ────────────────────────── */
/* Classical subroutine represented as a quantum oracle U_f|x⟩|y⟩ = |x⟩|y⊕f(x)⟩ */
typedef struct {
    uint64_t N;   /* modulus */
    uint64_t a;   /* base */
    int      x_qubits;  /* qubits for |x⟩ register */
    int      y_qubits;  /* qubits for |y⟩ register */
} ModExpOracle;

QuantumCircuit* modexp_oracle_create(ModExpOracle* oracle);
ModExpOracle*   modexp_oracle_alloc(uint64_t N, uint64_t a, int xq, int yq);
void            modexp_oracle_free(ModExpOracle* oracle);

/* ── Number-Theoretic Subroutines ───────────────────────────── */
uint64_t quantum_modexp_classical(uint64_t a, uint64_t x, uint64_t N);
uint64_t classical_order_find(uint64_t a, uint64_t N);
uint64_t quantum_order_find_simple(uint64_t a, uint64_t N);
Complex  qft_amplitude(int k, int j, int Q);

#endif /* QUANTUM_PRIMITIVES_H */
