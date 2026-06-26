/* test_quantum.c — Tests for quantum primitives: Complex numbers, qubits, gates */
#include "quantum_primitives.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>

#define EPS 1e-10

static int dbl_eq(double a, double b) { return fabs(a - b) < EPS; }
static int cpx_eq(Complex a, Complex b) { return dbl_eq(a.re, b.re) && dbl_eq(a.im, b.im); }

int main(void) {
    printf("=== test_quantum ===\n");

    /* L1: Complex arithmetic */
    {
        Complex a = { 3.0, 4.0 };
        Complex b = { 1.0, -2.0 };
        Complex s = cpx_add(a, b);
        assert(dbl_eq(s.re, 4.0) && dbl_eq(s.im, 2.0));

        Complex m = cpx_mul(a, b);
        /* (3+4i)(1-2i) = 3 - 6i + 4i - 8i² = 3 - 2i + 8 = 11 - 2i */
        assert(dbl_eq(m.re, 11.0) && dbl_eq(m.im, -2.0));

        double abs_sq = cpx_abs_sq(a);
        assert(dbl_eq(abs_sq, 25.0));

        Complex ei_pi = cpx_exp_i(3.141592653589793);
        assert(dbl_eq(ei_pi.re, -1.0) || dbl_eq(ei_pi.re + 1.0, 0.0)); /* e^{iπ} = -1 */
        assert(dbl_eq(ei_pi.im, 0.0) || dbl_eq(ei_pi.im, 0.0));

        printf("  Complex arithmetic: PASS\n");
    }

    /* L1: Qubit states */
    {
        Qubit zero = qubit_zero();
        assert(dbl_eq(cpx_abs_sq(zero.alpha), 1.0));
        assert(dbl_eq(cpx_abs_sq(zero.beta), 0.0));

        Qubit plus = qubit_plus();
        assert(dbl_eq(cpx_abs_sq(plus.alpha), 0.5));
        assert(dbl_eq(cpx_abs_sq(plus.beta), 0.5));

        Qubit minus = qubit_minus();
        /* |-⟩ = (|0⟩-|1⟩)/√2: alpha = 1/√2, beta = -1/√2 */
        assert(dbl_eq(minus.alpha.re, 1.0/sqrt(2.0)));
        assert(dbl_eq(minus.beta.re, -1.0/sqrt(2.0)));

        printf("  Qubit states: PASS\n");
    }

    /* L3: Pauli matrices */
    {
        /* H|0⟩ = |+⟩ */
        Qubit q = qubit_zero();
        Unitary2x2 H = u2_hadamard();
        qubit_apply_gate(&q, H);
        assert(dbl_eq(q.alpha.re, 1.0/sqrt(2.0)));
        assert(dbl_eq(q.beta.re, 1.0/sqrt(2.0)));

        /* X|+⟩ = |+⟩ (X|0⟩=|1⟩, X|1⟩=|0⟩ → X|+⟩ = (|1⟩+|0⟩)/√2 = |+⟩) */
        Unitary2x2 X = u2_pauli_x();
        qubit_apply_gate(&q, X);
        assert(dbl_eq(q.alpha.re, 1.0/sqrt(2.0)));
        assert(dbl_eq(q.beta.re, 1.0/sqrt(2.0)));

        /* Z|+⟩ = |-⟩ */
        Qubit p = qubit_plus();
        Unitary2x2 Z = u2_pauli_z();
        qubit_apply_gate(&p, Z);
        assert(dbl_eq(p.alpha.re, 1.0/sqrt(2.0)));
        assert(dbl_eq(p.beta.re, -1.0/sqrt(2.0)));

        /* H² = I: H·H|0⟩ = |0⟩ */
        Qubit r = qubit_zero();
        qubit_apply_gate(&r, H);
        qubit_apply_gate(&r, H);
        assert(dbl_eq(cpx_abs_sq(r.alpha), 1.0));
        assert(dbl_eq(cpx_abs_sq(r.beta), 0.0));

        printf("  Pauli matrices: PASS\n");
    }

    /* L3: Unitary multiplication (closure of SU(2)) */
    {
        /* HXH = Z */
        Unitary2x2 H = u2_hadamard();
        Unitary2x2 X = u2_pauli_x();
        Unitary2x2 Z = u2_pauli_z();
        Unitary2x2 HX = u2_mul(H, X);
        Unitary2x2 HXH = u2_mul(HX, H);
        assert(dbl_eq(HXH.m00.re, Z.m00.re) && dbl_eq(HXH.m00.im, Z.m00.im));
        assert(dbl_eq(HXH.m11.re, Z.m11.re) && dbl_eq(HXH.m11.im, Z.m11.im));

        printf("  Unitary multiplication: PASS\n");
    }

    /* L3: Two-qubit entanglement */
    {
        TwoQubitState bell = tq_bell_phi_plus();
        /* Bell state must be entangled */
        assert(tq_is_entangled(bell) == 1);

        /* Separable state: |+⟩⊗|0⟩ = (|00⟩+|10⟩)/√2 */
        TwoQubitState sep = tq_tensor(qubit_plus(), qubit_zero());
        assert(tq_is_entangled(sep) == 0);

        /* CNOT creates entanglement */
        Qubit q0 = qubit_plus();
        Qubit q1 = qubit_zero();
        TwoQubitState ts = tq_tensor(q0, q1);
        TwoQubitState cnot_out = tq_apply_cnot(ts);
        /* CNOT(H|0⟩⊗|0⟩) = Bell state |Φ⁺⟩ */
        assert(tq_is_entangled(cnot_out) == 1);

        printf("  Two-qubit entanglement: PASS\n");
    }

    /* L4: Number-theoretic subroutines */
    {
        /* Modular exponentiation: 5^3 mod 7 = 125 mod 7 = 6 */
        uint64_t me = quantum_modexp_classical(5, 3, 7);
        assert(me == 6);

        /* Order finding: order of 2 mod 7 is 3 (2^3=8≡1 mod 7) */
        uint64_t ord = classical_order_find(2, 7);
        assert(ord == 3);

        /* Order of 3 mod 7 is 6 (3^6=729≡1 mod 7) */
        ord = classical_order_find(3, 7);
        assert(ord == 6);

        printf("  Number theory: PASS\n");
    }

    /* L5: QFT amplitude */
    {
        /* QFT for N=2 (1 qubit): QFT|0⟩ = (|0⟩+|1⟩)/√2 */
        Complex amp00 = qft_amplitude(0, 0, 2);
        assert(dbl_eq(amp00.re, 1.0/sqrt(2.0)));

        /* QFT for N=4 (2 qubits) */
        Complex amp01 = qft_amplitude(0, 1, 4);
        assert(dbl_eq(amp01.re, 0.5)); /* (1/√4) · e^0 = 0.5 */

        printf("  QFT amplitude: PASS\n");
    }

    /* L2: Quantum circuit construction */
    {
        QuantumCircuit* qc = qcircuit_create(3);
        assert(qc != NULL);
        assert(qcircuit_gate_count(qc) == 0);

        qcircuit_add_gate(qc, QGATE_H, 0, -1, -1, 0.0);
        qcircuit_add_gate(qc, QGATE_T, 0, -1, -1, 0.0);
        qcircuit_add_gate(qc, QGATE_CNOT, 0, 1, -1, 0.0);

        assert(qcircuit_gate_count(qc) == 3);
        assert(qcircuit_depth(qc) == 3);
        assert(qcircuit_is_universal(qc) == 1);

        qcircuit_free(qc);
        printf("  Circuit construction: PASS\n");
    }

    printf("\nAll quantum primitive tests PASSED.\n");
    return 0;
}
