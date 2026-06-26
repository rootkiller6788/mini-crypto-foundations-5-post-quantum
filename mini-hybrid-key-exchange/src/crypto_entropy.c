/*
 * crypto_entropy.c — Entropy Estimation and Analysis
 *
 * L4: Entropy measurement for cryptographic key material.
 *      Shared secrets from KEM must have high min-entropy
 *      to resist brute-force attacks.
 *
 * Three entropy measures (L3 Mathematical Structures):
 *   1. Shannon entropy: H(X) = -sum p(x) log2(p(x))
 *      Expected information content (average case).
 *   2. Min-entropy:    H_inf(X) = -log2(max_x p(x))
 *      Worst-case unpredictability (cryptographic measure).
 *   3. Collision entropy: H_2(X) = -log2(sum_x p(x)^2)
 *      Renyi entropy of order 2 (collision probability).
 *
 * For cryptographic keys: min-entropy >= security_bits is required.
 * A 256-bit key with 128 bits of min-entropy is NOT 256-bit secure.
 *
 * Reference:
 *   NIST SP 800-90B, "Recommendation for the Entropy Sources
 *     Used for Random Bit Generation"
 *   Dodis et al., "Randomness Extraction and Key Derivation
 *     Using the CBC, Cascade, and HMAC Modes", CRYPTO 2004.
 *   Renyi, "On Measures of Entropy and Information", 1961.
 *
 * Courses: MIT 6.875, Stanford CS355, ETH 263-4650
 */

#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdio.h>
#include <math.h>

/*
 * entropy_shannon_byte
 *
 * Estimate Shannon entropy of a byte sequence by counting
 * byte frequencies.
 *
 * H(X) = -sum_{b=0}^{255} p(b) * log2(p(b))
 *
 * where p(b) = count[b] / total_bytes
 *
 * L3: Shannon entropy measures the expected information content.
 *     For uniformly random bytes, H = 8 bits/byte.
 *     For constant bytes (all same), H = 0 bits/byte.
 */
double entropy_shannon_byte(const uint8_t* data, int len) {
    int counts[256];
    int i;
    double entropy;

    if (!data || len <= 0) return 0.0;

    memset(counts, 0, sizeof(counts));
    for (i = 0; i < len; i++) {
        counts[data[i]]++;
    }

    entropy = 0.0;
    for (i = 0; i < 256; i++) {
        if (counts[i] > 0) {
            double p = (double)counts[i] / (double)len;
            entropy -= p * log2(p);
        }
    }

    return entropy;
}

/*
 * entropy_min_byte
 *
 * Estimate min-entropy of a byte sequence.
 *
 * H_inf(X) = -log2(max_{b} p(b))
 *
 * L4: Min-entropy is the cryptographic gold standard.
 *     It measures the probability of the most likely outcome.
 *     A key with 128 bits of min-entropy requires 2^128
 *     guesses in the worst case (optimal attacker).
 */
double entropy_min_byte(const uint8_t* data, int len) {
    int counts[256];
    int i, max_count;

    if (!data || len <= 0) return 0.0;

    memset(counts, 0, sizeof(counts));
    for (i = 0; i < len; i++) {
        counts[data[i]]++;
    }

    max_count = 0;
    for (i = 0; i < 256; i++) {
        if (counts[i] > max_count) max_count = counts[i];
    }

    if (max_count == 0) return 0.0;
    return -log2((double)max_count / (double)len);
}

/*
 * entropy_collision_byte
 *
 * Estimate collision entropy (Renyi entropy of order 2).
 *
 * H_2(X) = -log2(sum_{b} p(b)^2)
 *
 * Collision entropy is related to the probability that two
 * independent samples from X are equal:
 *   Pr[X = X'] = sum_b p(b)^2 = 2^{-H_2(X)}
 *
 * L3: Collision entropy is intermediate between Shannon and
 *     min-entropy: H_inf <= H_2 <= H_Shannon.
 */
double entropy_collision_byte(const uint8_t* data, int len) {
    int counts[256];
    int i;
    double collision_prob;

    if (!data || len <= 0) return 0.0;

    memset(counts, 0, sizeof(counts));
    for (i = 0; i < len; i++) {
        counts[data[i]]++;
    }

    collision_prob = 0.0;
    for (i = 0; i < 256; i++) {
        double p = (double)counts[i] / (double)len;
        collision_prob += p * p;
    }

    if (collision_prob <= 0.0) return 0.0;
    return -log2(collision_prob);
}

/*
 * entropy_estimate_security_bits
 *
 * Estimate the effective security level of key material.
 *
 * The effective security is min_entropy * key_length / 8.
 * This is a conservative estimate:
 *   - For uniform keys:   min_entropy = 8 bits/byte, so 256-bit key
 *   - For biased keys:    effective_bits < key_length
 *
 * L4: NIST SP 800-57 Part 1 requires that keys have
 *     min-entropy >= claimed security strength.
 *     A 256-bit key with only 200 bits of min-entropy
 *     provides at most 200-bit security, not 256-bit.
 */
int entropy_estimate_security_bits(const uint8_t* data, int len) {
    double min_entropy_per_byte;
    if (!data || len <= 0) return 0;
    min_entropy_per_byte = entropy_min_byte(data, len);
    return (int)(min_entropy_per_byte * (double)len);
}

/*
 * entropy_chi_squared_test
 *
 * Chi-squared goodness-of-fit test for uniformity.
 *
 * chi^2 = sum_{b=0}^{255} (O_b - E_b)^2 / E_b
 *
 * where O_b = observed frequency, E_b = expected frequency (len/256).
 *
 * For uniform data: chi^2 ~ 255 (expected value for 255 DOF).
 * Large chi^2 indicates non-uniformity.
 *
 * L4: Statistical testing for RNG output quality.
 *     Used in NIST SP 800-22 for randomness validation.
 */
double entropy_chi_squared(const uint8_t* data, int len) {
    int counts[256];
    double expected, chi2;
    int i;

    if (!data || len <= 0) return -1.0;

    memset(counts, 0, sizeof(counts));
    for (i = 0; i < len; i++) {
        counts[data[i]]++;
    }

    expected = (double)len / 256.0;
    chi2 = 0.0;
    for (i = 0; i < 256; i++) {
        double diff = (double)counts[i] - expected;
        chi2 += (diff * diff) / expected;
    }

    return chi2;
}

/*
 * entropy_print_report
 *
 * Print comprehensive entropy analysis of a data sample.
 */
void entropy_print_report(FILE* fp, const uint8_t* data, int len,
                           const char* label) {
    double shannon, min_ent, collision, chi2;
    int sec_bits;

    if (!fp || !data || len <= 0) return;

    shannon   = entropy_shannon_byte(data, len);
    min_ent   = entropy_min_byte(data, len);
    collision = entropy_collision_byte(data, len);
    chi2      = entropy_chi_squared(data, len);
    sec_bits  = entropy_estimate_security_bits(data, len);

    fprintf(fp, "=== Entropy Report: %s ===\n", label ? label : "data");
    fprintf(fp, "  Sample size:     %d bytes\n", len);
    fprintf(fp, "  Shannon entropy: %.4f bits/byte (%.1f bits total)\n",
            shannon, shannon * len);
    fprintf(fp, "  Min-entropy:     %.4f bits/byte (%.1f bits total)\n",
            min_ent, min_ent * len);
    fprintf(fp, "  Collision ent:   %.4f bits/byte\n", collision);
    fprintf(fp, "  Chi-squared:     %.2f (expected ~255 for uniform)\n", chi2);
    fprintf(fp, "  Eff. security:   %d bits\n", sec_bits);
}
