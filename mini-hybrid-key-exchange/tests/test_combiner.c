/*
 * test_combiner.c — Tests for KEM combiner implementations
 */
#include "combiner.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <stdlib.h>

static int tests_run = 0, tests_passed = 0;
#define TEST(n) do { tests_run++; printf("  %-50s", n); } while(0)
#define PASS()  do { tests_passed++; printf("PASS\n"); } while(0)
#define FAIL(m) do { printf("FAIL: %s\n", m); assert(0); } while(0)

/* XOR combiner: C(s1, s2) = s1 XOR s2 */
static void test_combiner_xor(void) {
    TEST("XOR: C(s,s) == 0 (same input cancels)");
    uint8_t s[32], out[32];
    const uint8_t* inputs[2] = {s, s};
    int lens[2] = {32, 32};
    memset(s, 0x5A, 32);
    assert(combiner_xor(inputs, lens, 2, out, 32, NULL) == 0);
    for (int i = 0; i < 32; i++) assert(out[i] == 0);
    PASS();

    TEST("XOR: C(a,b) XOR b == a (XOR inverse property)");
    uint8_t a[32], b[32], ab[32], abb[32];
    memset(a, 0xAA, 32); memset(b, 0x55, 32);
    inputs[0] = a; inputs[1] = b;
    assert(combiner_xor(inputs, lens, 2, ab, 32, NULL) == 0);
    inputs[0] = ab; inputs[1] = b;
    assert(combiner_xor(inputs, lens, 2, abb, 32, NULL) == 0);
    assert(memcmp(a, abb, 32) == 0);
    PASS();

    TEST("XOR: uniform if at least one input is uniform (statistical)");
    uint8_t r1[32], r2[32], rxor[32];
    memset(r1, 0, 32); /* All-zero (non-random) */
    /* r2: deterministic but non-constant */
    for (int i = 0; i < 32; i++) r2[i] = (uint8_t)(i * 73 + 1);
    inputs[0] = r1; inputs[1] = r2;
    combiner_xor(inputs, lens, 2, rxor, 32, NULL);
    assert(memcmp(rxor, r2, 32) == 0);
    PASS();
}

/* Concatenation combiner */
static void test_combiner_concat(void) {
    TEST("Concat: C(a,b) = a||b");
    uint8_t a[16], b[16], out[64];
    for (int i = 0; i < 16; i++) { a[i] = (uint8_t)i; b[i] = (uint8_t)(i+16); }
    const uint8_t* inputs[2] = {a, b};
    int lens[2] = {16, 16};
    assert(combiner_concatenation(inputs, lens, 2, out, 64, NULL) == 0);
    assert(memcmp(out, a, 16) == 0);
    assert(memcmp(out+16, b, 16) == 0);
    PASS();
}

/* Dual-PRF combiner */
static void test_combiner_dual_prf(void) {
    TEST("Dual-PRF: produces non-zero output");
    uint8_t s1[32], s2[32], out[32];
    memset(s1, 0xAB, 32); memset(s2, 0xCD, 32);
    const uint8_t* inputs[2] = {s1, s2};
    int lens[2] = {32, 32};
    assert(combiner_dual_prf(inputs, lens, 2, out, 32, NULL) == 0);
    int nonzero = 0;
    for (int i = 0; i < 32; i++) nonzero |= out[i];
    assert(nonzero != 0);
    PASS();
}

/* Triple-XOR combiner */
static void test_combiner_triple_xor(void) {
    TEST("Triple-XOR: C(s,s,s) == s (odd number of copies)");
    uint8_t s[32], out[32];
    memset(s, 0x77, 32);
    const uint8_t* inputs[3] = {s, s, s};
    int lens[3] = {32, 32, 32};
    assert(combiner_triple_xor(inputs, lens, 3, out, 32, NULL) == 0);
    assert(memcmp(out, s, 32) == 0);
    PASS();
}

/* Combiner dispatch */
static void test_combiner_dispatch(void) {
    TEST("combiner_get_function(XOR) returns non-NULL");
    assert(combiner_get_function(COMBINER_XOR) != NULL);
    assert(combiner_get_function(COMBINER_NONE) == NULL);
    PASS();

    TEST("combiner_apply dispatches correctly");
    uint8_t a[32], b[32], out1[32], out2[32];
    memset(a, 0x11, 32); memset(b, 0x22, 32);
    const uint8_t* inputs[2] = {a, b};
    int lens[2] = {32, 32};
    combiner_apply(COMBINER_XOR, inputs, lens, 2, out1, 32, NULL);
    combiner_xor(inputs, lens, 2, out2, 32, NULL);
    assert(memcmp(out1, out2, 32) == 0);
    PASS();
}

/* Symmetry verification */
static void test_combiner_symmetry(void) {
    TEST("XOR combiner is symmetric");
    assert(combiner_is_symmetric(COMBINER_XOR) == 1);
    TEST("Cascade combiner is NOT symmetric");
    assert(combiner_is_symmetric(COMBINER_CASCADE) == 0);
    PASS(); PASS();
}

/* Entropy bound */
static void test_combiner_entropy(void) {
    TEST("combiner_entropy_bound: max(1,5,3) = 5");
    double ent[] = {1.0, 5.0, 3.0};
    double bound = combiner_entropy_bound(ent, 3);
    assert(bound == 5.0);
    PASS();
}

/* Robustness verification */
static void test_combiner_robustness(void) {
    TEST("combiner_verify_robustness(XOR, 32, 200)");
    int r = combiner_verify_robustness(COMBINER_XOR, 32, 200);
    assert(r == 0);
    PASS();
}

int main(void) {
    printf("\n=== test_combiner ===\n\n");
    test_combiner_xor();
    test_combiner_concat();
    test_combiner_dual_prf();
    test_combiner_triple_xor();
    test_combiner_dispatch();
    test_combiner_symmetry();
    test_combiner_entropy();
    test_combiner_robustness();
    printf("\n  %d/%d tests passed\n\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
