/* test_dlp.c -- Tests for discrete logarithm and elliptic curve operations */
#include "discrete_log_threat.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    printf("=== test_dlp ===\n");

    /* L3: Elliptic curve point operations */
    {
        /* Curve y² = x³ + 2x + 3 over F_97 */
        EllipticCurve E = { 2, 3, 97, 0, {1, 0, 0} }; /* G=O (infinity) for testing */
        /* Point P = (3, 6) */
        ECPoint P = ec_point_create(3, 6);
        assert(ec_point_on_curve(P, E) == 1);
        /* 3²=9, 6²=36. RHS: 3³+2*3+3=27+6+3=36 mod 97=36. LHS=RHS. */

        /* Point addition: P + O = P */
        ECPoint O = ec_point_zero();
        ECPoint sum = ec_point_add(P, O, E);
        assert(ec_point_equal(sum, P) == 1);

        /* P + (-P) = O */
        ECPoint negP = ec_point_neg(P, E);
        ECPoint po = ec_point_add(P, negP, E);
        assert(po.is_infinity == 1);

        /* 2P = P + P via double */
        ECPoint dbl = ec_point_double(P, E);
        assert(dbl.is_infinity == 0);

        printf("  Elliptic curve operations: PASS\n");
    }

    /* L5: DLP Baby-step Giant-step */
    {
        /* DLP: 2^x = 8 mod 13 → x=3 */
        DLPInstance dlp;
        dlp.prime_modulus = 13;
        dlp.generator = 2;
        dlp.target = 8;
        dlp.solved = 0;

        DLPInstance result = dlp_solve_bsgs(dlp);
        assert(result.solved == 1);
        assert(result.solution == 3);
        printf("  DLP BSGS (2^x=8 mod 13): PASS\n");
    }

    {
        /* DLP: 2^x = 3 mod 13 → 2^4=16≡3 mod 13, x=4 */
        DLPInstance dlp;
        dlp.prime_modulus = 13;
        dlp.generator = 2;
        dlp.target = 3;
        dlp.solved = 0;

        DLPInstance result = dlp_solve_pollard_rho(dlp);
        assert(result.solved == 1);
        assert(result.solution == 4);
        printf("  DLP Pollard rho (2^x=3 mod 13): PASS\n");
    }

    /* L7: DLP threat assessment */
    {
        DLPThreatAssessment t = assess_dlp_threat("DH", 2048);
        assert(strcmp(t.scheme, "DH") == 0);
        assert(t.key_bits == 2048);
        /* Classical security is approximately key_bits/2 */
        assert(t.classical_security > 0);
        /* Quantum security is 0 (Shor breaks it completely) */
        assert(t.quantum_security == 0);
        assert(t.quantum_broken == 1);
        printf("  DLP threat: PASS\n");
    }

    /* L7: Curve threat assessment */
    {
        CurveThreat ct = assess_curve_threat("secp256k1");
        assert(ct.field_bits > 0);
        assert(ct.quantum_broken == 1);
        printf("  Curve threat (secp256k1): PASS\n");
    }

    {
        CurveThreat ct = assess_curve_threat("P-256");
        assert(ct.field_bits == 256);
        assert(ct.classical_security == 128);
        assert(ct.shor_qubits_needed > 0);
        printf("  Curve threat (P-256): PASS\n");
    }

    /* L4: HSP classification */
    {
        HSPInstance hsp = hsp_classify_problem("IFP");
        assert(hsp.group_type == 0); /* ℤ is cyclic */
        assert(hsp.solvable_by_shor == 1);

        hsp = hsp_classify_problem("ECDLP");
        assert(hsp.group_type == 1); /* E(F_p) is abelian */
        assert(hsp.solvable_by_shor == 1);

        hsp = hsp_classify_problem("LATTICE_SVP");
        assert(hsp.solvable_by_shor == 0); /* Non-abelian HSP → Shor doesn't apply */

        printf("  HSP classification: PASS\n");
    }

    printf("\nAll DLP tests PASSED.\n");
    return 0;
}
