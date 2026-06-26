/*
 * example_combiner_demo.c — KEM Combiner Comparison Demo
 *
 * L6: Demonstrates and compares all 6 combiner types on sample inputs,
 *      measuring output diffusion and entropy preservation.
 */
#include "combiner.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static void print_hex(const char* label, const uint8_t* data, int len) {
    printf("  %-12s: ", label);
    for (int i = 0; i < (len < 16 ? len : 16); i++) printf("%02x", data[i]);
    if (len > 16) printf("...");
    printf(" (%d bytes)\n", len);
}

static void demo_combiner(Combiner_Type type, const char* name,
                           const uint8_t* s1, const uint8_t* s2, int len) {
    const uint8_t* inputs[2] = {s1, s2};
    int lens[2] = {len, len};
    uint8_t output[64];
    memset(output, 0, sizeof(output));

    int r = combiner_apply(type, inputs, lens, 2, output, len, NULL);
    if (r != 0) {
        printf("  %-20s: ERROR (code %d)\n", name, r);
        return;
    }

    int sym = combiner_is_symmetric(type);
    const char* sym_str = (sym == 1) ? "Symmetric" :
                          (sym == 0) ? "Asymmetric" : "Unknown";

    printf("  %-20s: %s | diffusion bits: ", name, sym_str);
    /* Compute approximate diffusion by counting changed bits vs zero */
    int bits_set = 0;
    for (int i = 0; i < len; i++) {
        uint8_t b = output[i];
        bits_set += (b & 1) + ((b>>1)&1) + ((b>>2)&1) + ((b>>3)&1) +
                    ((b>>4)&1) + ((b>>5)&1) + ((b>>6)&1) + ((b>>7)&1);
    }
    printf("%d/%d\n", bits_set, len * 8);
}

int main(void) {
    printf("=== KEM Combiner Comparison ===\n\n");

    uint8_t s1[32], s2[32];
    for (int i = 0; i < 32; i++) {
        s1[i] = (uint8_t)((i * 73 + 1) & 0xFF);
        s2[i] = (uint8_t)((i * 137 + 7) & 0xFF);
    }

    printf("Input secrets:\n");
    print_hex("s1 (ECDH ss)",  s1, 32);
    print_hex("s2 (ML-KEM ss)", s2, 32);
    printf("\n");

    printf("Combiner outputs (32 bytes each):\n");
    printf("  %-20s  %-12s  %s\n", "Name", "Symmetry", "Diffusion (bits set)");
    printf("  %-20s  %-12s  %s\n", "--------------------", "------------",
           "-------------------");

    demo_combiner(COMBINER_XOR,           "XOR",           s1, s2, 32);
    demo_combiner(COMBINER_TRIPLE_XOR,    "Triple-XOR",    s1, s2, 32);
    demo_combiner(COMBINER_HKDF_SHA256,   "HKDF-SHA256",   s1, s2, 32);
    demo_combiner(COMBINER_DUAL_PRF,      "Dual-PRF",      s1, s2, 32);
    demo_combiner(COMBINER_CONCATENATION, "Concatenation", s1, s2, 32);
    demo_combiner(COMBINER_CASCADE,       "Cascade",       s1, s2, 32);

    printf("\n=== Combiner Catalog ===\n\n");
    combiner_print_info(stdout);

    printf("\nRecommendation:\n");
    printf("  For robust hybrid security (NIST SP 800-56C):\n");
    printf("    1st choice: Dual-PRF or HKDF-SHA256\n");
    printf("    2nd choice: XOR (information-theoretic, simple)\n");
    printf("    3rd choice: Cascade (only if inner KEM is stronger)\n");
    printf("    Avoid:      Concatenation without subsequent KDF\n");

    return 0;
}
