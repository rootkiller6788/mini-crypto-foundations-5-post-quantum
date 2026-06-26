/* test_grover.c -- Tests for Grover's algorithm and symmetric crypto threat */
#include "grover_threat.h"
#include <assert.h>
#include <stdio.h>
#include <math.h>
#include <string.h>

int main(void) {
    printf("=== test_grover ===\n");

    /* L5: Grover search simulation */
    {
        /* Search for target in 8-element set (3 qubits) */
        GroverSearch gs = grover_search_simulate(3, 5);
        assert(gs.n_bits == 3);
        assert(gs.N == 8);
        /* Optimal iterations = floor(pi/4 * sqrt(8)) = floor(0.785 * 2.828) = 2 */
        assert(gs.iterations == 2);
        assert(gs.success == 1);
        assert(gs.found_index == 5);
        printf("  Grover search (n=3): PASS\n");
    }

    {
        /* Search in 4-element set (2 qubits) */
        GroverSearch gs = grover_search_simulate(2, 2);
        assert(gs.N == 4);
        assert(gs.iterations == 1);
        assert(gs.success == 1);
        assert(gs.found_index == 2);
        printf("  Grover search (n=2): PASS\n");
    }

    /* L8: Amplitude amplification */
    {
        AmplitudeAmplification aa = amp_amplify_analyze(8, 1);
        /* 8-qubit space has 256 states, 1 is good → initial amp = 1/16 = 0.0625 */
        assert(aa.initial_amplitude > 0.0 && aa.initial_amplitude < 1.0);
        assert(aa.amplified_amplitude > aa.initial_amplitude);
        assert(aa.optimal_iterations > 0);
        printf("  Amplitude amplification: PASS\n");
    }

    /* L7: Symmetric crypto threat */
    {
        SymmetricThreat st128 = assess_symmetric_threat("AES-128");
        assert(st128.key_bits == 128);
        assert(st128.quantum_security_bits == 64.0);
        assert(st128.quantum_broken == 1); /* 64-bit security is insufficient */
        assert(st128.doubling_recommended == 1);

        SymmetricThreat st256 = assess_symmetric_threat("AES-256");
        assert(st256.key_bits == 256);
        assert(st256.quantum_security_bits == 128.0);
        assert(st256.quantum_broken == 0); /* 128-bit quantum security is safe */
        assert(st256.doubling_recommended == 0);

        printf("  Symmetric threat: PASS\n");
    }

    /* L7: Hash function threat */
    {
        HashThreat ht = assess_hash_threat("SHA-256");
        assert(ht.output_bits == 256);
        assert(ht.grover_preimage_ops > 0);
        /* Classical preimage: 256 bits, quantum: 128 bits */
        assert(fabs(ht.quantum_preimage_security - 128.0) < 1.0);

        HashThreat ht512 = assess_hash_threat("SHA-512");
        assert(ht512.output_bits == 512);
        assert(fabs(ht512.quantum_preimage_security - 256.0) < 1.0);

        printf("  Hash threat: PASS\n");
    }

    /* L7: Security level translation */
    {
        SecurityTranslation st = translate_security_requirement(128);
        assert(st.target_classical_bits == 128);
        assert(st.recommended_aes_bits >= 256);
        assert(st.recommended_sha_bits >= 256);
        /* RSA and ECC are broken by Shor → 0 recommendation */
        assert(st.recommended_rsa_bits == 0);
        assert(st.recommended_ecc_bits == 0);
        printf("  Security translation: PASS\n");
    }

    /* L8: Multi-encryption quantum analysis */
    {
        /* Use small key sizes to avoid uint64 overflow */
        MultiEncryptionThreat met = assess_multi_encryption(2, 16);
        /* 2 keys of 16 bits: classical 2^32, quantum 2^16 */
        assert(met.n_key == 2);
        assert(met.classical_security > 0);
        assert(met.quantum_security > 0);
        assert(met.quantum_security < met.classical_security);
        printf("  Multi-encryption: PASS\n");
    }

    printf("\nAll Grover tests PASSED.\n");
    return 0;
}
