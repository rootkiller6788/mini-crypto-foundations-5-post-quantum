/**
 * test_lattice.c ? Tests for lattice vector/basis/modular lattice operations.
 */

#include "lattice.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <assert.h>

static int tests_run = 0;
static int tests_passed = 0;

#define TEST(name) do { tests_run++; printf("  [TEST] %s ... ", #name); fflush(stdout); } while(0)
#define PASS() do { tests_passed++; printf("PASS\n"); } while(0)
#define FAIL(msg) do { printf("FAIL: %s\n", msg); return 1; } while(0)

static int test_vector_alloc_free(void) {
    TEST(vector_alloc_free);
    lattice_vector_t *v = lattice_vector_alloc(10);
    assert(v != NULL && v->dim == 10);
    for (size_t i = 0; i < 10; i++) assert(v->coeffs[i] == 0);
    lattice_vector_free(v);
    lattice_vector_free(NULL);
    PASS(); return 0;
}

static int test_vector_copy(void) {
    TEST(vector_copy);
    lattice_vector_t *src = lattice_vector_alloc(5);
    lattice_vector_t *dst = lattice_vector_alloc(5);
    src->coeffs[0] = 3; src->coeffs[1] = -5; src->coeffs[4] = 10;
    assert(lattice_vector_copy(dst, src) == 0);
    for (size_t i = 0; i < 5; i++) assert(dst->coeffs[i] == src->coeffs[i]);
    lattice_vector_free(src); lattice_vector_free(dst);
    PASS(); return 0;
}

static int test_vector_norms(void) {
    TEST(vector_norms);
    lattice_vector_t *v = lattice_vector_alloc(3);
    v->coeffs[0] = 3; v->coeffs[1] = 4; v->coeffs[2] = 0;
    double l2 = lattice_vector_norm_l2(v);
    assert(fabs(l2 - 5.0) < 1e-6);
    int64_t linf = lattice_vector_norm_linf(v);
    assert(linf == 4);
    lattice_vector_free(v);
    PASS(); return 0;
}

static int test_vector_dot(void) {
    TEST(vector_dot);
    lattice_vector_t *u = lattice_vector_alloc(3);
    lattice_vector_t *v = lattice_vector_alloc(3);
    u->coeffs[0] = 1; u->coeffs[1] = 2; u->coeffs[2] = 3;
    v->coeffs[0] = 4; v->coeffs[1] = -5; v->coeffs[2] = 6;
    int64_t dot = lattice_vector_dot(u, v);
    assert(dot == (1*4 + 2*(-5) + 3*6));
    lattice_vector_free(u); lattice_vector_free(v);
    PASS(); return 0;
}

static int test_vector_add_and_scale(void) {
    TEST(vector_add_scale);
    lattice_vector_t *u = lattice_vector_alloc(3);
    lattice_vector_t *v = lattice_vector_alloc(3);
    lattice_vector_t *res = lattice_vector_alloc(3);
    u->coeffs[0] = 7; u->coeffs[1] = 8; u->coeffs[2] = 9;
    v->coeffs[0] = 1; v->coeffs[1] = -2; v->coeffs[2] = 3;
    assert(lattice_vector_add(res, u, v) == 0);
    assert(res->coeffs[0] == 8 && res->coeffs[1] == 6 && res->coeffs[2] == 12);
    assert(lattice_vector_scale(res, 3, u) == 0);
    assert(res->coeffs[0] == 21 && res->coeffs[1] == 24 && res->coeffs[2] == 27);
    lattice_vector_free(u); lattice_vector_free(v); lattice_vector_free(res);
    PASS(); return 0;
}

static int test_basis_basics(void) {
    TEST(basis_basics);
    lattice_basis_t *b = lattice_basis_alloc(2, 3);
    assert(b != NULL && b->n == 2 && b->m == 3);
    lattice_basis_free(b);
    lattice_basis_free(NULL);
    PASS(); return 0;
}

static int test_gram_schmidt_all(void) {
    TEST(gram_schmidt_both_cases);
    size_t n = 2, m = 2;
    /* Identity (already orthogonal) */
    lattice_basis_t *b1 = lattice_basis_alloc(n, m);
    b1->basis_vectors[0]->coeffs[0] = 1;
    b1->basis_vectors[0]->coeffs[1] = 0;
    b1->basis_vectors[1]->coeffs[0] = 0;
    b1->basis_vectors[1]->coeffs[1] = 1;
    double **mu1 = calloc(n, sizeof(double *));
    double *nsq1 = calloc(n, sizeof(double));
    for (size_t i = 0; i < n; i++) mu1[i] = calloc(n, sizeof(double));
    lattice_gram_schmidt(b1, mu1, nsq1);
    assert(fabs(mu1[1][0]) < 1e-6);
    assert(fabs(nsq1[0] - 1.0) < 1e-6);
    for (size_t i = 0; i < n; i++) free(mu1[i]);
    free(mu1); free(nsq1); lattice_basis_free(b1);

    /* Non-orthogonal */
    lattice_basis_t *b2 = lattice_basis_alloc(n, m);
    b2->basis_vectors[0]->coeffs[0] = 1;
    b2->basis_vectors[0]->coeffs[1] = 0;
    b2->basis_vectors[1]->coeffs[0] = 1;
    b2->basis_vectors[1]->coeffs[1] = 1;
    double **mu2 = calloc(n, sizeof(double *));
    double *nsq2 = calloc(n, sizeof(double));
    for (size_t i = 0; i < n; i++) mu2[i] = calloc(n, sizeof(double));
    lattice_gram_schmidt(b2, mu2, nsq2);
    assert(fabs(mu2[1][0] - 1.0) < 1e-6);
    for (size_t i = 0; i < n; i++) free(mu2[i]);
    free(mu2); free(nsq2); lattice_basis_free(b2);
    PASS(); return 0;
}

static int test_determinant_and_hadamard(void) {
    TEST(determinant_hadamard);
    size_t n = 2, m = 2;
    lattice_basis_t *b = lattice_basis_alloc(n, m);
    b->basis_vectors[0]->coeffs[0] = 3; b->basis_vectors[0]->coeffs[1] = 7;
    b->basis_vectors[1]->coeffs[0] = 2; b->basis_vectors[1]->coeffs[1] = 5;
    double det = lattice_determinant(b);
    assert(fabs(det - 1.0) < 1e-6);
    double h = lattice_hadamard_ratio(b);
    assert(h > 0.0 && h <= 1.0);
    lattice_basis_free(b);
    PASS(); return 0;
}

static int test_modular_lattice_ops(void) {
    TEST(modular_lattice_ops);
    modular_lattice_t *L = modular_lattice_alloc(2, 3, 7);
    assert(L != NULL);
    L->A[0][0] = 1; L->A[0][1] = 2; L->A[0][2] = 3;
    L->A[1][0] = 4; L->A[1][1] = 5; L->A[1][2] = 6;
    L->beta = 10;

    lattice_vector_t *x_good = lattice_vector_alloc(3);
    x_good->coeffs[1] = 7;
    assert(lattice_check_membership(L, x_good));
    lattice_vector_free(x_good);

    lattice_vector_t *x_bad = lattice_vector_alloc(3);
    x_bad->coeffs[0] = 1;
    assert(!lattice_check_membership(L, x_bad));
    lattice_vector_free(x_bad);

    modular_lattice_t *L2 = lattice_generate_random(5, 20, 17, 0);
    double lambda1 = lattice_gaussian_heuristic_lambda1(L2);
    assert(lambda1 > 0.0);
    modular_lattice_free(L2);
    modular_lattice_free(L);
    PASS(); return 0;
}

static int test_minkowski_and_sivp(void) {
    TEST(minkowski_sivp);
    size_t n = 2, m = 2;
    lattice_basis_t *b = lattice_basis_alloc(n, m);
    b->basis_vectors[0]->coeffs[0] = 2; b->basis_vectors[0]->coeffs[1] = 0;
    b->basis_vectors[1]->coeffs[0] = 0; b->basis_vectors[1]->coeffs[1] = 2;
    double bound = lattice_minkowski_bound(b);
    assert(bound > 2.0 && bound < 3.0);
    assert(lattice_minkowski_guarantee(b, 3.0));
    assert(!lattice_minkowski_guarantee(b, 2.0));

    lattice_vector_t *out[2];
    assert(lattice_sivp_solve(b, 10.0, out));
    assert(out[0] != NULL && out[1] != NULL);
    lattice_vector_free(out[0]); lattice_vector_free(out[1]);
    lattice_basis_free(b);
    PASS(); return 0;
}

static int test_babai_nearest_plane(void) {
    TEST(babai_nearest_plane);
    size_t n = 2, m = 2;
    lattice_basis_t *b = lattice_basis_alloc(n, m);
    b->basis_vectors[0]->coeffs[0] = 1; b->basis_vectors[0]->coeffs[1] = 0;
    b->basis_vectors[1]->coeffs[0] = 0; b->basis_vectors[1]->coeffs[1] = 1;
    double **mu = calloc(n, sizeof(double *));
    double *norms_sq = calloc(n, sizeof(double));
    for (size_t i = 0; i < n; i++) mu[i] = calloc(n, sizeof(double));
    lattice_basis_t *copy = lattice_basis_alloc(n, m);
    for (size_t i = 0; i < n; i++)
        memcpy(copy->basis_vectors[i]->coeffs, b->basis_vectors[i]->coeffs, m*sizeof(int64_t));
    lattice_gram_schmidt(copy, mu, norms_sq);
    lattice_vector_t *target = lattice_vector_alloc(m);
    target->coeffs[0] = 3; target->coeffs[1] = 7;
    lattice_vector_t *result = lattice_vector_alloc(m);
    assert(lattice_babai_nearest_plane(b, target, result, norms_sq, (const double **)mu) == 0);
    assert(result->coeffs[0] == 3 && result->coeffs[1] == 7);
    lattice_vector_free(target); lattice_vector_free(result);
    for (size_t i = 0; i < n; i++) free(mu[i]);
    free(mu); free(norms_sq);
    lattice_basis_free(b); lattice_basis_free(copy);
    PASS(); return 0;
}

int main(void) {
    printf("=== test_lattice ===\n");
    int f = 0;
    f += test_vector_alloc_free();
    f += test_vector_copy();
    f += test_vector_norms();
    f += test_vector_dot();
    f += test_vector_add_and_scale();
    f += test_basis_basics();
    f += test_gram_schmidt_all();
    f += test_determinant_and_hadamard();
    f += test_modular_lattice_ops();
    f += test_minkowski_and_sivp();
    f += test_babai_nearest_plane();
    printf("Results: %d/%d tests passed\n", tests_passed, tests_run);
    return f > 0 ? 1 : 0;
}
