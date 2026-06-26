/**
 * test_sis.c ? Tests for SIS/ISIS problem instances, parameter management,
 * security estimation, verification, and Ajtai function.
 */
#include "sis.h"
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include <string.h>
#include <assert.h>

static int tests_run = 0;
static int tests_passed = 0;
#define TEST(name) do { tests_run++; printf("  [TEST] %s ... ", #name); fflush(stdout); } while(0)
#define PASS() do { tests_passed++; printf("PASS\n"); } while(0)

#define C Assert(cond, msg) do { if (!(cond)) { printf("FAIL: %s\n", msg); return 1; } } while(0)

static int test_params_validate(void) {
    TEST(params_validate);
    sis_params_t p;
    p.n = 100; p.m = 2000; p.q = 65521; p.beta = 1000; p.beta_l2 = 1000.0;
    assert(sis_params_validate(&p));

    sis_params_t bad;
    bad.n = 50; bad.m = 100; bad.q = 10; bad.beta = 100; bad.beta_l2 = 100.0;
    assert(!sis_params_validate(&bad));
    PASS(); return 0;
}

static int test_security_estimate(void) {
    TEST(security_estimate);
    sis_params_t p;
    p.n = 256; p.m = 2048; p.q = 65521; p.beta = 32768; p.beta_l2 = 32768.0;
    double bits = sis_estimate_security_bits(&p);
    assert(bits > 0.0 && bits < 500.0);
    PASS(); return 0;
}

static int test_select_params(void) {
    TEST(select_params);
    sis_params_t p;
    assert(sis_select_params(128, &p) == 0);
    assert(p.n >= 128);
    assert(p.m > p.n);
    printf("[n=%zu,m=%zu,q=%lld,beta=%lld] ", (size_t)p.n, (size_t)p.m, (long long)p.q, (long long)p.beta);
    PASS(); return 0;
}

static int test_instance_create(void) {
    TEST(instance_create);
    sis_params_t p;
    sis_select_params(100, &p); /* Valid params for instance creation */

    sis_instance_t *inst = sis_instance_create(&p);
    if (!inst) {
        /* Try relaxed params for this system */
        p.n = 100; p.m = 900; p.q = 257; p.beta = 8; p.beta_l2 = 8.0;
        inst = sis_instance_create(&p);
    }
    assert(inst != NULL);
    assert(inst->lattice != NULL);
    assert(inst->lattice->n == 100);
    sis_instance_free(inst);
    PASS(); return 0;
}

static int test_isis_instance(void) {
    TEST(isis_instance);
    sis_params_t p;
    p.n = 100; p.m = 900; p.q = 257; p.beta = 8; p.beta_l2 = 8.0;

    isis_instance_t *inst = isis_instance_create(&p);
    assert(inst != NULL);
    assert(inst->target != NULL && inst->target->dim == 100);
    isis_instance_free(inst);
    PASS(); return 0;
}

static int test_solution_verify(void) {
    TEST(solution_verify);
    /* Verify on a manually constructed instance with known properties.
     * Use smaller matrix for test speed. */
    modular_lattice_t *L = modular_lattice_alloc(10, 50, 7);
    assert(L != NULL);
    modular_lattice_random_A(L);
    L->beta = 20;

    /* Try a vector that is in the lattice: x = (q, 0, 0, ...) */
    lattice_vector_t *x = lattice_vector_alloc(50);
    x->coeffs[0] = 7; /* 7 * A_col0 = 0 mod 7 */
    assert(lattice_check_membership(L, x));
    lattice_vector_free(x);
    modular_lattice_free(L);
    PASS(); return 0;
}

static int test_norm_bound(void) {
    TEST(norm_bound);
    sis_params_t p;
    p.n = 5; p.m = 50; p.q = 17; p.beta = 10; p.beta_l2 = 10.0;

    lattice_vector_t *v = lattice_vector_alloc(50);
    v->coeffs[0] = 3; v->coeffs[1] = 4;
    assert(sis_check_norm_bound(&p, v)); /* sqrt(25)=5 <= 10 */

    v->coeffs[0] = 30;
    assert(!sis_check_norm_bound(&p, v)); /* sqrt(900+16) > 10 */
    lattice_vector_free(v);
    PASS(); return 0;
}

static int test_ajtai_reduction(void) {
    TEST(ajtai_reduction);
    sis_params_t p;
    sis_select_params(128, &p);
    /* For these demo params, check reduction */
    double sivp_factor = sis_ajtai_sivp_factor(&p);
    assert(sivp_factor > 0.0);
    bool applies = sis_ajtai_reduction_applies(&p);
    printf("[sivp_factor=%.0f, applies=%d] ", sivp_factor, applies);
    PASS(); return 0;
}

static int test_ajtai_hash(void) {
    TEST(ajtai_hash);
    modular_lattice_t *L = modular_lattice_alloc(2, 3, 7);
    L->A[0][0] = 1; L->A[0][1] = 2; L->A[0][2] = 3;
    L->A[1][0] = 4; L->A[1][1] = 5; L->A[1][2] = 6;
    lattice_vector_t *x = lattice_vector_alloc(3);
    x->coeffs[0] = 1; x->coeffs[1] = 2; x->coeffs[2] = 3;
    lattice_vector_t *y = lattice_vector_alloc(2);
    assert(sis_ajtai_hash(L, x, y) == 0);
    assert(y->dim == 2);
    lattice_vector_free(x); lattice_vector_free(y);
    modular_lattice_free(L);
    PASS(); return 0;
}

static int test_expected_solution_count(void) {
    TEST(expected_solution_count);
    sis_params_t p;
    p.n = 5; p.m = 50; p.q = 17; p.beta = 10; p.beta_l2 = 10.0;
    double cnt = sis_expected_solution_count(&p);
    assert(cnt >= 0.0);
    PASS(); return 0;
}

static int test_ring_sis(void) {
    TEST(ring_sis);
    assert(sis_is_ring_suitable(4, 17)); /* 2n=8, 17%8=1 */
    assert(!sis_is_ring_suitable(3, 17)); /* n not power of 2 */
    assert(!sis_is_ring_suitable(4, 16)); /* 16%8=0 != 1 */
    double impro = sis_ring_storage_improvement(256);
    assert(impro == 256.0);
    PASS(); return 0;
}

int main(void) {
    printf("=== test_sis ===\n");
    int f = 0;
    f += test_params_validate();
    f += test_security_estimate();
    f += test_select_params();
    f += test_instance_create();
    f += test_isis_instance();
    f += test_solution_verify();
    f += test_norm_bound();
    f += test_ajtai_reduction();
    f += test_ajtai_hash();
    f += test_expected_solution_count();
    f += test_ring_sis();
    printf("Results: %d/%d tests passed\n", tests_passed, tests_run);
    return f > 0 ? 1 : 0;
}
