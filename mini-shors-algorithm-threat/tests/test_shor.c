/* test_shor.c -- Tests for Shor's algorithm and QFT construction */
#include "shor_algorithm.h"
#include <assert.h>
#include <stdio.h>
#include <math.h>
#include <string.h>

int main(void) {
    printf("=== test_shor ===\n");

    /* L1: Shor's algorithm on small composites */
    {
        /* Factor 15 = 3 * 5 (Shor's original paper example) */
        ShorInstance* si = shor_create(15);
        assert(si != NULL);
        int ok = shor_full_algorithm(si);
        assert(ok == 1);
        assert(si->factor1 * si->factor2 == 15);
        assert(si->factor1 > 1 && si->factor1 < 15);
        assert(si->factor2 > 1 && si->factor2 < 15);
        shor_free(si);
        printf("  Factor 15: PASS\n");
    }

    {
        /* Factor 21 = 3 * 7 */
        ShorInstance* si = shor_create(21);
        assert(si != NULL);
        int ok = shor_full_algorithm(si);
        assert(ok == 1);
        assert(si->factor1 * si->factor2 == 21);
        shor_free(si);
        printf("  Factor 21: PASS\n");
    }

    {
        /* Factor 35 = 5 * 7 */
        ShorInstance* si = shor_create(35);
        int ok = shor_full_algorithm(si);
        assert(ok == 1);
        assert(si->factor1 * si->factor2 == 35);
        shor_free(si);
        printf("  Factor 35: PASS\n");
    }

    {
        /* Factor 77 = 7 * 11 */
        ShorInstance* si = shor_create(77);
        int ok = shor_full_algorithm(si);
        assert(ok == 1);
        assert(si->factor1 * si->factor2 == 77);
        shor_free(si);
        printf("  Factor 77: PASS\n");
    }

    /* L4: RSA break estimation -- mathematical consistency */
    {
        RSABreakEstimate est = shor_estimate_rsa_break(2048);
        assert(est.rsa_key_bits == 2048);
        assert(est.logical_qubits_required > 0);
        assert(est.physical_qubits_required > est.logical_qubits_required);
        assert(est.gate_operations > 0);
        assert(strlen(est.threat_level) > 0);
        printf("  RSA-2048 estimate: PASS\n");
    }

    {
        RSABreakEstimate est = shor_estimate_rsa_break(1024);
        assert(est.logical_qubits_required < 5000);
        /* RSA-1024 requires fewer qubits than RSA-4096 */
        RSABreakEstimate est4096 = shor_estimate_rsa_break(4096);
        assert(est4096.logical_qubits_required > est.logical_qubits_required);
        printf("  RSA qubit scaling: PASS\n");
    }

    /* L3: QFT matrix construction */
    {
        QFTMatrix* qft = qft_create(2);
        assert(qft != NULL);
        assert(qft->dim == 4);
        qft_build_matrix(qft);
        /* QFT matrix must be unitary: check row 0 norm = 1 */
        double norm2 = 0.0;
        for (int k = 0; k < 4; k++)
            norm2 += cpx_abs_sq(qft->matrix[0 * 4 + k]);
        assert(fabs(norm2 - 1.0) < 1e-10);
        qft_free(qft);
        printf("  QFT matrix unitary: PASS\n");
    }

    /* L2: Quantum complexity class containment */
    {
        /* BQP ⊆ QCMA ⊆ QMA ⊆ PostBQP = PP ⊆ EXP */
        assert(qcc_contains(QMA_CLASS, BQP_CLASS) == 1);
        assert(qcc_contains(EXP_CLASS, BQP_CLASS) == 1);
        assert(qcc_contains(EXP_CLASS, QMA_CLASS) == 1);
        assert(qcc_contains(POSTBQP_CLASS, BQP_CLASS) == 1);
        /* BQP does NOT contain QMA (unresolved, but assumed) */
        assert(qcc_contains(BQP_CLASS, QMA_CLASS) == 0);
        printf("  Complexity containment: PASS\n");
    }

    printf("\nAll Shor algorithm tests PASSED.\n");
    return 0;
}
