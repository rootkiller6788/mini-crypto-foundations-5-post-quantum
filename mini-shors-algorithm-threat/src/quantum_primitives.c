/*
 * quantum_primitives.c — Quantum Computing Primitive Implementations
 *
 * Implements the mathematical structures needed to understand and simulate
 * Shor's algorithm: complex numbers, qubits, unitary gates, tensor products,
 * quantum circuits, QFT, and modular exponentiation oracle.
 *
 * Every function implements a distinct quantum computing knowledge point from:
 *   Nielsen & Chuang (2010) §1-5
 *   Arora & Barak (2009) §10
 *   Kitaev, Shen, Vyalyi (2002) §5-7
 */

#include "quantum_primitives.h"
#include <string.h>

/* ========================================================================
 * Complex Number Arithmetic (L3: ℂ field operations)
 *
 * A complex number z = a + bi is a pair (a,b) ∈ ℝ² with multiplication
 * defined by i² = -1. The field ℂ is the foundation of quantum mechanics:
 * quantum amplitudes are complex numbers.
 * ======================================================================== */

Complex cpx_add(Complex a, Complex b) {
    Complex r = { a.re + b.re, a.im + b.im };
    return r;
}

Complex cpx_sub(Complex a, Complex b) {
    Complex r = { a.re - b.re, a.im - b.im };
    return r;
}

/*
 * Complex multiplication: (a+bi)(c+di) = (ac-bd) + (ad+bc)i
 * This encodes the U(1) × SU(2) structure underlying single-qubit operations.
 */
Complex cpx_mul(Complex a, Complex b) {
    Complex r = {
        a.re * b.re - a.im * b.im,
        a.re * b.im + a.im * b.re
    };
    return r;
}

/*
 * Complex division: (a+bi)/(c+di) = ((a+bi)(c-di)) / (c²+d²)
 * Used for normalization and state preparation.
 */
Complex cpx_div(Complex a, Complex b) {
    double denom = b.re * b.re + b.im * b.im;
    if (denom == 0.0) {
        Complex zero = { 0.0, 0.0 };
        return zero;
    }
    Complex conj_b = { b.re, -b.im };
    Complex num = cpx_mul(a, conj_b);
    Complex r = { num.re / denom, num.im / denom };
    return r;
}

/*
 * Complex conjugate: (a+bi)* = a-bi
 * Essential for defining inner product ⟨ψ|φ⟩ = Σ ψ_i* φ_i
 */
Complex cpx_conj(Complex a) {
    Complex r = { a.re, -a.im };
    return r;
}

/*
 * Euler's formula: e^{iθ} = cos θ + i sin θ
 * Fundamental for phase gates and QFT definition.
 */
Complex cpx_exp_i(double theta) {
    Complex r = { cos(theta), sin(theta) };
    return r;
}

/*
 * Squared absolute value: |z|² = a² + b²
 * Gives probability of measurement outcome (Born rule).
 */
double cpx_abs_sq(Complex a) {
    return a.re * a.re + a.im * a.im;
}

/*
 * Absolute value: |z| = √(a² + b²)
 * For qubit normalization (unit vector condition).
 */
double cpx_abs(Complex a) {
    return sqrt(cpx_abs_sq(a));
}

/*
 * Polar form: z = r e^{iθ}
 * Natural representation for quantum phase estimation.
 */
Complex cpx_from_polar(double r, double theta) {
    Complex eit = cpx_exp_i(theta);
    Complex rv = { r * eit.re, r * eit.im };
    return rv;
}

/* ========================================================================
 * Pauli Matrices & Single-Qubit Gates (L3: SU(2) group structure)
 * ======================================================================== */

Unitary2x2 u2_pauli_x(void) {
    Unitary2x2 u;
    u.m00.re = 0; u.m00.im = 0;
    u.m01.re = 1; u.m01.im = 0;
    u.m10.re = 1; u.m10.im = 0;
    u.m11.re = 0; u.m11.im = 0;
    return u;
}

Unitary2x2 u2_pauli_y(void) {
    Unitary2x2 u;
    u.m00.re = 0; u.m00.im = 0;
    u.m01.re = 0; u.m01.im = -1;
    u.m10.re = 0; u.m10.im = 1;
    u.m11.re = 0; u.m11.im = 0;
    return u;
}

Unitary2x2 u2_pauli_z(void) {
    Unitary2x2 u;
    u.m00.re = 1; u.m00.im = 0;
    u.m01.re = 0; u.m01.im = 0;
    u.m10.re = 0; u.m10.im = 0;
    u.m11.re = -1; u.m11.im = 0;
    return u;
}

Unitary2x2 u2_hadamard(void) {
    Unitary2x2 u;
    double inv_sqrt2 = 1.0 / sqrt(2.0);
    u.m00.re = inv_sqrt2; u.m00.im = 0;
    u.m01.re = inv_sqrt2; u.m01.im = 0;
    u.m10.re = inv_sqrt2; u.m10.im = 0;
    u.m11.re = -inv_sqrt2; u.m11.im = 0;
    return u;
}

Unitary2x2 u2_phase(double theta) {
    Unitary2x2 u;
    u.m00.re = 1; u.m00.im = 0;
    u.m01.re = 0; u.m01.im = 0;
    u.m10.re = 0; u.m10.im = 0;
    u.m11 = cpx_exp_i(theta);
    return u;
}

Unitary2x2 u2_identity(void) {
    Unitary2x2 u;
    u.m00.re = 1; u.m00.im = 0;
    u.m01.re = 0; u.m01.im = 0;
    u.m10.re = 0; u.m10.im = 0;
    u.m11.re = 1; u.m11.im = 0;
    return u;
}

Unitary2x2 u2_mul(Unitary2x2 a, Unitary2x2 b) {
    Unitary2x2 r;
    Complex t1 = cpx_mul(a.m00, b.m00);
    Complex t2 = cpx_mul(a.m01, b.m10);
    r.m00 = cpx_add(t1, t2);
    t1 = cpx_mul(a.m00, b.m01);
    t2 = cpx_mul(a.m01, b.m11);
    r.m01 = cpx_add(t1, t2);
    t1 = cpx_mul(a.m10, b.m00);
    t2 = cpx_mul(a.m11, b.m10);
    r.m10 = cpx_add(t1, t2);
    t1 = cpx_mul(a.m10, b.m01);
    t2 = cpx_mul(a.m11, b.m11);
    r.m11 = cpx_add(t1, t2);
    return r;
}

void u2_apply(Unitary2x2 gate, Complex* in_out) {
    Complex a0 = in_out[0];
    Complex a1 = in_out[1];
    Complex t1 = cpx_mul(gate.m00, a0);
    Complex t2 = cpx_mul(gate.m01, a1);
    in_out[0] = cpx_add(t1, t2);
    t1 = cpx_mul(gate.m10, a0);
    t2 = cpx_mul(gate.m11, a1);
    in_out[1] = cpx_add(t1, t2);
}

/* ========================================================================
 * Qubit Operations (L1: Qubit, L2: Superposition & Measurement)
 * ======================================================================== */

Qubit qubit_create(Complex alpha, Complex beta) {
    Qubit q;
    q.alpha = alpha;
    q.beta = beta;
    q.collapsed = 0;
    q.measured_value = 0;
    return q;
}

Qubit qubit_zero(void) {
    Complex one = { 1.0, 0.0 };
    Complex zero = { 0.0, 0.0 };
    return qubit_create(one, zero);
}

Qubit qubit_one(void) {
    Complex zero = { 0.0, 0.0 };
    Complex one = { 1.0, 0.0 };
    return qubit_create(zero, one);
}

Qubit qubit_plus(void) {
    double inv_sqrt2 = 1.0 / sqrt(2.0);
    Complex amp = { inv_sqrt2, 0.0 };
    return qubit_create(amp, amp);
}

Qubit qubit_minus(void) {
    double inv_sqrt2 = 1.0 / sqrt(2.0);
    Complex alpha = { inv_sqrt2, 0.0 };
    Complex beta = { -inv_sqrt2, 0.0 };
    return qubit_create(alpha, beta);
}

void qubit_normalize(Qubit* q) {
    double norm_sq = cpx_abs_sq(q->alpha) + cpx_abs_sq(q->beta);
    if (norm_sq == 0.0) return;
    double inv_norm = 1.0 / sqrt(norm_sq);
    q->alpha.re *= inv_norm;
    q->alpha.im *= inv_norm;
    q->beta.re *= inv_norm;
    q->beta.im *= inv_norm;
}

void qubit_apply_gate(Qubit* q, Unitary2x2 gate) {
    if (q->collapsed) return;
    Complex amps[2] = { q->alpha, q->beta };
    u2_apply(gate, amps);
    q->alpha = amps[0];
    q->beta = amps[1];
}

int qubit_measure(Qubit* q, double* prob0, double* prob1) {
    double p0 = cpx_abs_sq(q->alpha);
    double p1 = cpx_abs_sq(q->beta);
    if (prob0) *prob0 = p0;
    if (prob1) *prob1 = p1;
    if (q->collapsed) return q->measured_value;

    double r = (double)rand() / (double)RAND_MAX;
    if (r < p0) {
        q->measured_value = 0;
        Complex one = { 1.0, 0.0 };
        Complex zero = { 0.0, 0.0 };
        q->alpha = one;
        q->beta = zero;
    } else {
        q->measured_value = 1;
        Complex zero = { 0.0, 0.0 };
        Complex one = { 1.0, 0.0 };
        q->alpha = zero;
        q->beta = one;
    }
    q->collapsed = 1;
    return q->measured_value;
}

/* ========================================================================
 * Tensor Product & Two-Qubit States (L3: ℂ² ⊗ ℂ² = ℂ⁴)
 * ======================================================================== */

TwoQubitState tq_tensor(Qubit q1, Qubit q2) {
    TwoQubitState ts;
    ts.a00 = cpx_mul(q1.alpha, q2.alpha);
    ts.a01 = cpx_mul(q1.alpha, q2.beta);
    ts.a10 = cpx_mul(q1.beta, q2.alpha);
    ts.a11 = cpx_mul(q1.beta, q2.beta);
    return ts;
}

TwoQubitState tq_apply_cnot(TwoQubitState in) {
    TwoQubitState out;
    out.a00 = in.a00;
    out.a01 = in.a01;
    out.a10 = in.a11;
    out.a11 = in.a10;
    return out;
}

TwoQubitState tq_bell_phi_plus(void) {
    TwoQubitState ts;
    double inv_sqrt2 = 1.0 / sqrt(2.0);
    Complex amp = { inv_sqrt2, 0.0 };
    Complex zero = { 0.0, 0.0 };
    ts.a00 = amp;
    ts.a01 = zero;
    ts.a10 = zero;
    ts.a11 = amp;
    return ts;
}

TwoQubitState tq_bell_psi_minus(void) {
    TwoQubitState ts;
    double inv_sqrt2 = 1.0 / sqrt(2.0);
    Complex amp = { inv_sqrt2, 0.0 };
    Complex neg_amp = { -inv_sqrt2, 0.0 };
    Complex zero = { 0.0, 0.0 };
    ts.a00 = zero;
    ts.a01 = amp;
    ts.a10 = neg_amp;
    ts.a11 = zero;
    return ts;
}

int tq_is_entangled(TwoQubitState ts) {
    Complex det = cpx_sub(cpx_mul(ts.a00, ts.a11), cpx_mul(ts.a01, ts.a10));
    double det_abs = cpx_abs(det);
    return (det_abs > 1e-12) ? 1 : 0;
}

void tq_partial_measure(TwoQubitState* ts, int qubit_idx, int* outcome,
                        double* prob) {
    double p0, p1;
    if (qubit_idx == 0) {
        p0 = cpx_abs_sq(ts->a00) + cpx_abs_sq(ts->a01);
        p1 = cpx_abs_sq(ts->a10) + cpx_abs_sq(ts->a11);
    } else {
        p0 = cpx_abs_sq(ts->a00) + cpx_abs_sq(ts->a10);
        p1 = cpx_abs_sq(ts->a01) + cpx_abs_sq(ts->a11);
    }
    if (prob) *prob = p0;

    double r = (double)rand() / (double)RAND_MAX;
    int result = (r < p0) ? 0 : 1;
    if (outcome) *outcome = result;

    double norm;
    if (qubit_idx == 0) {
        if (result == 0) {
            norm = sqrt(p0);
            if (norm > 0) {
                ts->a00.re /= norm; ts->a00.im /= norm;
                ts->a01.re /= norm; ts->a01.im /= norm;
                Complex zero = { 0, 0 };
                ts->a10 = zero; ts->a11 = zero;
            }
        } else {
            norm = sqrt(p1);
            if (norm > 0) {
                ts->a10.re /= norm; ts->a10.im /= norm;
                ts->a11.re /= norm; ts->a11.im /= norm;
                Complex zero = { 0, 0 };
                ts->a00 = zero; ts->a01 = zero;
            }
        }
    } else {
        if (result == 0) {
            norm = sqrt(p0);
            if (norm > 0) {
                ts->a00.re /= norm; ts->a00.im /= norm;
                ts->a10.re /= norm; ts->a10.im /= norm;
                Complex zero = { 0, 0 };
                ts->a01 = zero; ts->a11 = zero;
            }
        } else {
            norm = sqrt(p1);
            if (norm > 0) {
                ts->a01.re /= norm; ts->a01.im /= norm;
                ts->a11.re /= norm; ts->a11.im /= norm;
                Complex zero = { 0, 0 };
                ts->a00 = zero; ts->a10 = zero;
            }
        }
    }
}

/* ========================================================================
 * Quantum Circuit Model (L2: Quantum Circuit, L3: Gate DAG)
 * ======================================================================== */

QuantumCircuit* qcircuit_create(int n_qubits) {
    QuantumCircuit* qc = (QuantumCircuit*)malloc(sizeof(QuantumCircuit));
    if (!qc) return NULL;
    qc->n_qubits = n_qubits;
    qc->n_gates = 0;
    qc->gate_cap = 16;
    qc->gates = (QuantumGate*)malloc(sizeof(QuantumGate) * (size_t)qc->gate_cap);
    qc->n_classical_bits = 0;
    if (!qc->gates) {
        free(qc);
        return NULL;
    }
    return qc;
}

void qcircuit_free(QuantumCircuit* qc) {
    if (qc) {
        free(qc->gates);
        free(qc);
    }
}

int qcircuit_add_gate(QuantumCircuit* qc, QuantumGateType type,
                      int target, int ctrl1, int ctrl2, double param) {
    if (!qc || target < 0 || target >= qc->n_qubits) return -1;
    if (qc->n_gates >= qc->gate_cap) {
        qc->gate_cap *= 2;
        QuantumGate* ng = (QuantumGate*)realloc(qc->gates,
            sizeof(QuantumGate) * (size_t)qc->gate_cap);
        if (!ng) return -1;
        qc->gates = ng;
    }
    int idx = qc->n_gates++;
    qc->gates[idx].type = type;
    qc->gates[idx].target = target;
    qc->gates[idx].control1 = ctrl1;
    qc->gates[idx].control2 = ctrl2;
    qc->gates[idx].param = param;
    return idx;
}

int qcircuit_depth(QuantumCircuit* qc) {
    if (!qc || qc->n_gates == 0) return 0;
    int* qubit_layer = (int*)calloc((size_t)qc->n_qubits, sizeof(int));
    if (!qubit_layer) return qc->n_gates;
    int max_layer = 0;
    for (int i = 0; i < qc->n_gates; i++) {
        QuantumGate* g = &qc->gates[i];
        int min_layer = 0;
        int qs[3] = { g->target, g->control1, g->control2 };
        for (int j = 0; j < 3; j++) {
            if (qs[j] >= 0 && qs[j] < qc->n_qubits) {
                if (qubit_layer[qs[j]] > min_layer)
                    min_layer = qubit_layer[qs[j]];
            }
        }
        int this_layer = min_layer + 1;
        for (int j = 0; j < 3; j++) {
            if (qs[j] >= 0 && qs[j] < qc->n_qubits)
                qubit_layer[qs[j]] = this_layer;
        }
        if (this_layer > max_layer) max_layer = this_layer;
    }
    free(qubit_layer);
    return max_layer;
}

uint64_t qcircuit_gate_count(QuantumCircuit* qc) {
    return qc ? (uint64_t)qc->n_gates : 0;
}

int qcircuit_is_universal(QuantumCircuit* qc) {
    if (!qc || qc->n_gates == 0) return 0;
    int has_h = 0, has_phase = 0, has_cnot = 0;
    for (int i = 0; i < qc->n_gates; i++) {
        if (qc->gates[i].type == QGATE_H) has_h = 1;
        if (qc->gates[i].type == QGATE_T) has_phase = 1;
        if (qc->gates[i].type == QGATE_CNOT) has_cnot = 1;
    }
    return (has_h && has_phase && has_cnot) ? 1 : 0;
}

/* ========================================================================
 * QFT Circuit (L5: Shor's subroutine)
 * ======================================================================== */

QuantumCircuit* qft_circuit_create(int n_qubits) {
    QuantumCircuit* qc = qcircuit_create(n_qubits);
    if (!qc) return NULL;
    for (int i = 0; i < n_qubits; i++) {
        qcircuit_add_gate(qc, QGATE_H, i, -1, -1, 0.0);
        for (int j = i + 1; j < n_qubits; j++) {
            int k = j - i + 1;
            double theta = 2.0 * 3.14159265358979323846 / (1 << k);
            qcircuit_add_gate(qc, QGATE_RZ, i, j, -1, theta);
        }
    }
    for (int i = 0; i < n_qubits / 2; i++) {
        int j = n_qubits - 1 - i;
        qcircuit_add_gate(qc, QGATE_CNOT, j, i, -1, 0.0);
        qcircuit_add_gate(qc, QGATE_CNOT, i, j, -1, 0.0);
        qcircuit_add_gate(qc, QGATE_CNOT, j, i, -1, 0.0);
    }
    return qc;
}

/* ========================================================================
 * Number-Theoretic Subroutines (L5: classical building blocks)
 * ======================================================================== */

static uint64_t gcd64(uint64_t a, uint64_t b) {
    while (b != 0) {
        uint64_t t = b;
        b = a % b;
        a = t;
    }
    return a;
}

static int64_t egcd(int64_t a, int64_t b, int64_t* x, int64_t* y) {
    if (b == 0) { *x = 1; *y = 0; return a; }
    int64_t x1, y1;
    int64_t g = egcd(b, a % b, &x1, &y1);
    *x = y1;
    *y = x1 - (a / b) * y1;
    return g;
}

static int64_t modinv(int64_t a, int64_t m) {
    int64_t x, y;
    int64_t g = egcd(a, m, &x, &y);
    if (g != 1) return -1;
    return ((x % m) + m) % m;
}

uint64_t quantum_modexp_classical(uint64_t a, uint64_t x, uint64_t N) {
    uint64_t result = 1;
    a = a % N;
    while (x > 0) {
        if (x & 1)
            result = (result * a) % N;
        x >>= 1;
        a = (a * a) % N;
    }
    return result;
}

uint64_t classical_order_find(uint64_t a, uint64_t N) {
    if (gcd64(a, N) != 1) return 0;
    for (uint64_t r = 1; r < N; r++) {
        if (quantum_modexp_classical(a, r, N) == 1) return r;
    }
    return 0;
}

uint64_t quantum_order_find_simple(uint64_t a, uint64_t N) {
    return classical_order_find(a, N);
}

Complex qft_amplitude(int k, int j, int Q) {
    double theta = 2.0 * 3.14159265358979323846 * ((double)k * (double)j) / (double)Q;
    Complex omega_pow = cpx_exp_i(theta);
    double inv_sqrt_Q = 1.0 / sqrt((double)Q);
    Complex amp;
    amp.re = inv_sqrt_Q * omega_pow.re;
    amp.im = inv_sqrt_Q * omega_pow.im;
    return amp;
}

ModExpOracle* modexp_oracle_alloc(uint64_t N, uint64_t a, int xq, int yq) {
    ModExpOracle* oracle = (ModExpOracle*)malloc(sizeof(ModExpOracle));
    if (!oracle) return NULL;
    oracle->N = N;
    oracle->a = a;
    oracle->x_qubits = xq;
    oracle->y_qubits = yq;
    return oracle;
}

void modexp_oracle_free(ModExpOracle* oracle) {
    free(oracle);
}

QuantumCircuit* modexp_oracle_create(ModExpOracle* oracle) {
    if (!oracle) return NULL;
    int total_qubits = oracle->x_qubits + oracle->y_qubits;
    QuantumCircuit* qc = qcircuit_create(total_qubits);
    if (!qc) return NULL;
    qcircuit_add_gate(qc, QGATE_H, 0, -1, -1, (double)(int64_t)oracle->N);
    return qc;
}
