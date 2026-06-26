/**
 * test_gaussian.c ? Tests for Gaussian distributions over lattices.
 */
#include "gaussian.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <assert.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static int tests_run = 0;
static int tests_passed = 0;
#define TEST(name) do { tests_run++; printf("  [TEST] %s ... ", #name); fflush(stdout); } while(0)
#define PASS() do { tests_passed++; printf("PASS\n"); } while(0)

static int test_params_init(void) {
    TEST(params_init);
    gaussian_params_t p = gaussian_params_init(5.0, 12.0);
    assert(p.s == 5.0);
    assert(fabs(p.sigma - 5.0/sqrt(2.0*M_PI)) < 0.01);
    assert(p.tau == 12.0);
    PASS(); return 0;
}

static int test_sample_1d(void) {
    TEST(sample_1d);
    gaussian_params_t p = gaussian_params_init(5.0, 12.0);
    int64_t count_small = 0, total = 100;
    for (int i = 0; i < total; i++) {
        int64_t x = gaussian_sample_1d(&p);
        if (llabs(x) < 50) count_small++;
    }
    assert(count_small > 50); /* Most samples should be in range */
    PASS(); return 0;
}

static int test_sample_zm(void) {
    TEST(sample_zm);
    gaussian_params_t p = gaussian_params_init(3.0, 12.0);
    gaussian_sample_t *s = gaussian_sample_zm(&p, 5, NULL);
    assert(s != NULL && s->x != NULL);
    assert(s->x->dim == 5);
    double norm = lattice_vector_norm_l2(s->x);
    assert(norm > 0.0);
    gaussian_sample_free(s);
    PASS(); return 0;
}

static int test_sample_zm_with_center(void) {
    TEST(sample_zm_centered);
    gaussian_params_t p = gaussian_params_init(3.0, 12.0);
    lattice_vector_t *c = lattice_vector_alloc(5);
    c->coeffs[0] = 100; c->coeffs[1] = -50;
    gaussian_sample_t *s = gaussian_sample_zm(&p, 5, c);
    assert(s != NULL);
    assert(llabs(s->x->coeffs[0] - 100) < 100);
    assert(llabs(s->x->coeffs[1] + 50) < 100);
    gaussian_sample_free(s);
    lattice_vector_free(c);
    PASS(); return 0;
}

static int test_smoothing_parameter(void) {
    TEST(smoothing_parameter);
    size_t n = 2, m = 2;
    lattice_basis_t *b = lattice_basis_alloc(n, m);
    b->basis_vectors[0]->coeffs[0] = 5; b->basis_vectors[0]->coeffs[1] = 0;
    b->basis_vectors[1]->coeffs[0] = 0; b->basis_vectors[1]->coeffs[1] = 5;
    double eta = gaussian_smoothing_parameter(b, 0.01);
    assert(eta > 0.0);
    assert(gaussian_is_smoothing(b, eta * 2.0, 0.01));
    assert(!gaussian_is_smoothing(b, eta * 0.1, 0.01));
    lattice_basis_free(b);
    PASS(); return 0;
}

static int test_smoothing_qary(void) {
    TEST(smoothing_qary);
    modular_lattice_t *L = lattice_generate_random(5, 20, 17, 0);
    assert(L != NULL);
    double eta = gaussian_smoothing_qary(L, 0.01);
    assert(eta > 0.0);
    modular_lattice_free(L);
    PASS(); return 0;
}

static int test_tail_bound(void) {
    TEST(tail_bound);
    double bound = gaussian_tail_bound(12.0);
    assert(bound > 0.0 && bound < 0.001);
    bound = gaussian_tail_bound(0.0);
    assert(bound == 1.0);
    PASS(); return 0;
}

static int test_statistical_distance(void) {
    TEST(statistical_distance);
    double dist = gaussian_statistical_distance(5.0, 0.0, 5.0, 0.0, 0.0);
    assert(fabs(dist) < 0.01);
    dist = gaussian_statistical_distance(5.0, 0.0, 10.0, 0.0, 0.0);
    assert(dist > 0.0 && dist <= 1.0);
    PASS(); return 0;
}

static int test_gpv_sampling(void) {
    TEST(gpv_lattice_sampling);
    size_t n = 2, m = 2;
    lattice_basis_t *b = lattice_basis_alloc(n, m);
    b->basis_vectors[0]->coeffs[0] = 5; b->basis_vectors[0]->coeffs[1] = 0;
    b->basis_vectors[1]->coeffs[0] = 0; b->basis_vectors[1]->coeffs[1] = 5;

    double **mu = calloc(n, sizeof(double *));
    double *norms_sq = calloc(n, sizeof(double));
    for (size_t i = 0; i < n; i++) mu[i] = calloc(n, sizeof(double));

    lattice_basis_t *copy = lattice_basis_alloc(n, m);
    for (size_t i = 0; i < n; i++)
        memcpy(copy->basis_vectors[i]->coeffs, b->basis_vectors[i]->coeffs, m*sizeof(int64_t));
    lattice_gram_schmidt(copy, mu, norms_sq);

    gaussian_params_t gp = gaussian_params_init(25.0, 12.0);
    gaussian_sample_t *s = gaussian_sample_lattice(b, (const double **)mu, norms_sq, &gp, NULL);
    assert(s != NULL);
    assert(s->x->dim == 2);
    double norm = lattice_vector_norm_l2(s->x);
    assert(norm > 0.0);

    gaussian_sample_free(s);
    for (size_t i = 0; i < n; i++) free(mu[i]);
    free(mu); free(norms_sq);
    lattice_basis_free(b); lattice_basis_free(copy);
    PASS(); return 0;
}

static int test_convolution_sampling(void) {
    TEST(convolution_sampling);
    modular_lattice_t *L = lattice_generate_random(5, 20, 17, 0);
    assert(L != NULL);
    gaussian_params_t gp = gaussian_params_init(5.0, 12.0);
    gaussian_sample_t *s = gaussian_sample_convolution(L, &gp, false);
    assert(s != NULL);
    gaussian_sample_free(s);
    s = gaussian_sample_convolution(L, &gp, true);
    assert(s != NULL);
    gaussian_sample_free(s);
    modular_lattice_free(L);
    PASS(); return 0;
}

int main(void) {
    printf("=== test_gaussian ===\n");
    int f = 0;
    f += test_params_init();
    f += test_sample_1d();
    f += test_sample_zm();
    f += test_sample_zm_with_center();
    f += test_smoothing_parameter();
    f += test_smoothing_qary();
    f += test_tail_bound();
    f += test_statistical_distance();
    f += test_gpv_sampling();
    f += test_convolution_sampling();
    printf("Results: %d/%d tests passed\n", tests_passed, tests_run);
    return f > 0 ? 1 : 0;
}
