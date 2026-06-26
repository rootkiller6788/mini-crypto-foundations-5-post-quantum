/*
 * test_mq.c — Comprehensive Tests for Multivariate Cryptography Module
 *
 * Tests cover: GF(256) field operations, MQ polynomials, polynomial maps,
 * UOV keygen/sign/verify, Rainbow keygen/sign/verify, HFE encrypt/decrypt,
 * Gröbner basis computation, XL algorithm, MQ problem hardness measures.
 *
 * L4: Validates core theorems through mathematical assertions
 * L5: Tests algorithmic correctness
 * L6: Tests canonical problem solving
 */

#include "gf256.h"
#include "multivariate_poly.h"
#include "mq_problem.h"
#include "oil_vinegar.h"
#include "rainbow.h"
#include "hfe.h"
#include "xl_grobner.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <assert.h>

static int tests_run = 0;
static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) do { \
    tests_run++; \
    printf("  TEST %3d: %-55s ", tests_run, name); \
} while(0)

#define PASS() do { \
    printf("PASS\n"); \
    tests_passed++; \
} while(0)

#define FAIL(msg) do { \
    printf("FAIL: %s\n", msg); \
    tests_failed++; \
} while(0)

#define ASSERT(cond, msg) do { \
    if (!(cond)) { FAIL(msg); return; } \
} while(0)

/* ── GF(256) Field Axiom Tests (L3, L4) ──────────────────── */

static void test_gf256_field_axioms(void) {
    TEST("GF(256) field axioms (commutativity, associativity, distributivity)");
    gf256 a = 0x3f, b = 0x7a, c = 0x91, d = 0x55;

    /* Addition commutativity: a + b = b + a */
    ASSERT(gf256_add(a, b) == gf256_add(b, a), "add commutativity");

    /* Addition associativity: (a+b)+c = a+(b+c) */
    ASSERT(gf256_add(gf256_add(a, b), c) == gf256_add(a, gf256_add(b, c)),
           "add associativity");

    /* Multiplication commutativity: a * b = b * a */
    ASSERT(gf256_mul(a, b) == gf256_mul(b, a), "mul commutativity");

    /* Multiplication associativity: (a*b)*c = a*(b*c) */
    ASSERT(gf256_mul(gf256_mul(a, b), c) == gf256_mul(a, gf256_mul(b, c)),
           "mul associativity");

    /* Distributivity: a*(b+c) = a*b + a*c */
    ASSERT(gf256_mul(a, gf256_add(b, c)) ==
           gf256_add(gf256_mul(a, b), gf256_mul(a, c)),
           "distributivity");

    /* Additive identity: a + 0 = a */
    ASSERT(gf256_add(a, 0) == a, "additive identity");

    /* Multiplicative identity: a * 1 = a */
    ASSERT(gf256_mul(a, 1) == a, "multiplicative identity");

    /* Inverse: a * a^{-1} = 1 for a ≠ 0 */
    ASSERT(gf256_mul(a, gf256_inv(a)) == 1, "multiplicative inverse");

    /* Fermat's little theorem: a^255 = 1 for a ≠ 0 */
    ASSERT(gf256_pow(d, 255) == 1, "Fermat a^{255}=1");

    PASS();
}

static void test_gf256_operations(void) {
    TEST("GF(256) field operations (sub, div, sqrt, trace, norm)");
    gf256 a = 0x3f, b = 0x7a;

    /* Subtraction = addition in characteristic 2 */
    ASSERT(gf256_sub(a, b) == gf256_add(a, b), "sub = add in char 2");

    /* Division: (a / b) * b = a */
    ASSERT(gf256_mul(gf256_div(a, b), b) == a, "div inverse");

    /* Square root: sqrt(a^2) = a */
    ASSERT(gf256_sqrt(gf256_square(a)) == a, "sqrt of square");

    /* Squaring is GF(2)-linear: (a+b)^2 = a^2 + b^2 */
    ASSERT(gf256_square(gf256_add(a, b)) ==
           gf256_add(gf256_square(a), gf256_square(b)),
           "Freshman's dream");

    /* Trace ∈ {0, 1} in GF(2) embedding */
    gf256 tr = gf256_trace(a);
    ASSERT(tr == 0 || tr == 1, "trace in {0,1}");

    /* Norm of any nonzero element is 1 (Fermat's little theorem) */
    ASSERT(gf256_norm(a) == 1, "norm(a)=1 for a≠0");

    /* Power: a^3 = a*a*a */
    gf256 a3 = gf256_pow(a, 3);
    ASSERT(a3 == gf256_mul(gf256_mul(a, a), a), "a^3 check");

    PASS();
}

static void test_gf256_matrix_ops(void) {
    TEST("GF(256) matrix operations (mul, inv, det, transpose)");
    /* Create 3x3 matrix */
    gf256_matrix* A = gf256_matrix_alloc(3, 3);
    ASSERT(A != NULL, "matrix alloc");

    /* A = [[1, 2, 3], [0, 1, 4], [0, 0, 1]] (upper triangular, invertible) */
    A->data[0] = 1; A->data[1] = 2; A->data[2] = 3;
    A->data[3] = 0; A->data[4] = 1; A->data[5] = 4;
    A->data[6] = 0; A->data[7] = 0; A->data[8] = 1;

    /* Determinant of triangular = product of diagonal = 1 */
    ASSERT(gf256_matrix_det(A) == 1, "det(triangular)=1");

    /* Inverse exists */
    gf256_matrix* A_inv = gf256_matrix_inv(A);
    ASSERT(A_inv != NULL, "matrix inversible");

    /* A * A^{-1} = I */
    gf256_matrix* I = gf256_matrix_mul(A, A_inv);
    ASSERT(I != NULL, "A*A^{-1} computed");
    for (size_t i = 0; i < 3; i++) {
        for (size_t j = 0; j < 3; j++) {
            gf256 expected = (i == j) ? 1 : 0;
            ASSERT(I->data[i * 3 + j] == expected, "A*A^{-1}=I");
        }
    }

    /* Transpose */
    gf256_matrix* At = gf256_matrix_transpose(A);
    ASSERT(At != NULL, "transpose");
    ASSERT(At->data[1 * 3 + 0] == 2, "A^T[1][0]=A[0][1]");

    gf256_matrix_free(A);
    gf256_matrix_free(A_inv);
    gf256_matrix_free(I);
    gf256_matrix_free(At);
    PASS();
}

static void test_gf256_poly_ops(void) {
    TEST("GF(256) univariate polynomial (add, mul, div, gcd, eval)");
    /* p1 = x^2 + x + 1 */
    gf256_poly* p1 = gf256_poly_alloc(2);
    p1->coeffs[0] = 1; p1->coeffs[1] = 1; p1->coeffs[2] = 1;

    /* p2 = x + 2 */
    gf256_poly* p2 = gf256_poly_alloc(1);
    p2->coeffs[0] = 2; p2->coeffs[1] = 1;

    /* Evaluate p1 at x=0 */
    ASSERT(gf256_poly_eval(p1, 0) == 1, "p1(0)=1");

    /* Evaluate p1 at x=1 */
    /* In GF(256): 1^2 + 1 + 1 = 1+1+1 = 1 */
    ASSERT(gf256_poly_eval(p1, 1) == 1, "p1(1)=1 (char 2)");

    /* p1 * p2 = x^3 + 3x^2 + 3x + 2 (but in GF(256), 3 = 3, 2 = 2) */
    gf256_poly* p3 = gf256_poly_alloc(3);
    gf256_poly_mul(p3, p1, p2);
    ASSERT(p3->coeffs[3] == 1, "deg(p1*p2)=3 lead coeff");
    ASSERT(p3->coeffs[0] == 2, "p3[0]=2");

    /* Division: p3 / p2 = p1 with remainder 0 */
    gf256_poly* q = gf256_poly_alloc(3);
    gf256_poly* r = gf256_poly_alloc(3);
    gf256_poly_div(q, r, p3, p2);
    if (q->coeffs[2] != 1) {
        printf("debug: p3 coeffs=[%02x,%02x,%02x,%02x] deg=%zu\n",
               p3->coeffs[0], p3->coeffs[1], p3->coeffs[2], p3->coeffs[3], p3->degree);
        printf("debug: q coeffs=[%02x,%02x,%02x,%02x] deg=%zu\n",
               q->coeffs[0], q->coeffs[1], q->coeffs[2], q->coeffs[3], q->degree);
    }
    ASSERT(q->coeffs[2] == 1, "quotient deg 2");
    ASSERT(r->degree == 0 && r->coeffs[0] == 0, "remainder=0");

    /* GCD of p1 and p2 (irreducible over GF(2)) should be 1 */
    gf256_poly* g = gf256_poly_gcd(p1, p2);
    ASSERT(g->degree == 0 && g->coeffs[0] == 1, "gcd(p1,p2)=1");

    gf256_poly_free(p1);
    gf256_poly_free(p2);
    gf256_poly_free(p3);
    gf256_poly_free(q);
    gf256_poly_free(r);
    gf256_poly_free(g);
    PASS();
}

/* ── Multivariate Polynomial Tests (L3) ──────────────────── */

static void test_mq_poly_basic(void) {
    TEST("MQ polynomial evaluation and arithmetic");
    /* f(x, y) = x*y + x + y + 1 */
    mq_poly_t* f = mq_poly_alloc(2);
    mq_poly_set_quadratic(f, 0, 1, 1);
    mq_poly_set_linear(f, 0, 1);
    mq_poly_set_linear(f, 1, 1);
    mq_poly_set_constant(f, 1);

    /* f(0, 0) = 1 */
    gf256 x0[2] = {0, 0};
    ASSERT(mq_poly_eval(f, x0) == 1, "f(0,0)=1");

    /* f(1, 0) = 1*0 + 1 + 0 + 1 = 0 (in char 2: 1+0+1+0+1 = 1? Let's compute)
     * Actually: 1*0=0, L_0*x_0=1, L_1*x_1=0, c=1 → 0+1+0+1 = 0 in XOR */
    gf256 x1[2] = {1, 0};
    ASSERT(mq_poly_eval(f, x1) == 0, "f(1,0)=0 in GF(256)");

    /* f(1, 1) = 1*1 + 1 + 1 + 1 = 0 in char 2 */
    gf256 x2[2] = {1, 1};
    ASSERT(mq_poly_eval(f, x2) == 0, "f(1,1)=0");

    /* Polynomial addition */
    mq_poly_t* g = mq_poly_alloc(2);
    mq_poly_set_constant(g, 2);
    mq_poly_t* h = mq_poly_alloc(2);
    mq_poly_add(h, f, g);
    /* h = f + 2; h(0,0) = 1+2 = 3 */
    ASSERT(mq_poly_eval(h, x0) == gf256_add(1, 2), "polynomial add");

    mq_poly_free(f);
    mq_poly_free(g);
    mq_poly_free(h);
    PASS();
}

static void test_affine_roundtrip(void) {
    TEST("Affine transform round-trip (apply then inverse-apply)");
    /* Manually constructed affine transform (identity + row op) */
    affine_transform_t* S = affine_alloc(4);
    for (size_t i = 0; i < 4; i++)
        for (size_t j = 0; j < 4; j++)
            S->A->data[i * 4 + j] = (i == j) ? 1 : 0;
    S->A->data[0] ^= S->A->data[4];  /* row0 += row1 */
    S->b[0] = 3; S->b[1] = 7; S->b[2] = 1; S->b[3] = 5;

    gf256 x[4] = {0x42, 0x13, 0xab, 0xcd};
    gf256 y[4], z[4];
    affine_apply(y, S, x);
    affine_inv_apply(z, S, y);
    for (size_t i = 0; i < 4; i++) {
        ASSERT(z[i] == x[i], "affine round-trip");
    }
    affine_free(S);
    PASS();
}

static void test_affine_random_roundtrip(void) {
    TEST("Random affine transform round-trip (via affine_random_invertible)");
    affine_transform_t* S = affine_alloc(6);
    affine_random_invertible(S);

    gf256 x[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    gf256 y[6], z[6];
    affine_apply(y, S, x);
    affine_inv_apply(z, S, y);
    for (size_t i = 0; i < 6; i++) {
        if (z[i] != x[i]) {
            printf("debug random: x[%zu]=%02x z[%zu]=%02x\n", i, x[i], i, z[i]);
        }
        ASSERT(z[i] == x[i], "random affine round-trip");
    }
    affine_free(S);
    PASS();
}

static void test_map_compose_verify(void) {
    TEST("Map composition: linear-only, then quadratic");
    /* Test 1: Linear-only map F(x) = [x0+2*x1, 3*x2+5] */
    mq_map_t* F = mq_map_alloc(2, 3);
    mq_poly_set_linear(F->polys[0], 0, 1);
    mq_poly_set_linear(F->polys[0], 1, 2);
    mq_poly_set_linear(F->polys[1], 2, 3);
    mq_poly_set_constant(F->polys[1], 5);

    affine_transform_t* R = affine_alloc(3);
    affine_random_invertible(R);
    mq_map_t* H = mq_map_compose_affine(F, R);

    gf256 x[3] = {0x42, 0x13, 0xab};
    gf256 Rx[3];
    affine_apply(Rx, R, x);
    gf256 yFR[2], yH[2];
    mq_map_eval(yFR, F, Rx);
    mq_map_eval(yH, H, x);
    if (yFR[0] != yH[0] || yFR[1] != yH[1]) {
        printf("debug LIN: F(R(x))=[%02x,%02x] H(x)=[%02x,%02x]\n", yFR[0], yFR[1], yH[0], yH[1]);
        printf("debug LIN: x=[%02x,%02x,%02x] Rx=[%02x,%02x,%02x]\n", x[0], x[1], x[2], Rx[0], Rx[1], Rx[2]);
        /* Diagnose further: check linear coeffs of H */
        printf("debug LIN: H0 lin=[%02x,%02x,%02x] const=%02x\n",
               H->polys[0]->linear[0], H->polys[0]->linear[1], H->polys[0]->linear[2], H->polys[0]->constant);
        printf("debug LIN: A[0]=[%02x,%02x,%02x] A[1]=[%02x,%02x,%02x] A[2]=[%02x,%02x,%02x], b=[%02x,%02x,%02x]\n",
               R->A->data[0], R->A->data[1], R->A->data[2],
               R->A->data[3], R->A->data[4], R->A->data[5],
               R->A->data[6], R->A->data[7], R->A->data[8],
               R->b[0], R->b[1], R->b[2]);
    }
    ASSERT(yFR[0] == yH[0] && yFR[1] == yH[1], "linear compose matches");

    mq_map_free(F); mq_map_free(H); affine_free(R);
    PASS();
}

static void test_map_compose_1var_quadratic(void) {
    /* 1-variable quadratic: f(x) = 5*x^2 + 3*x + 7, R(x) = a*x + b */
    TEST("Map composition: 1-var quadratic F(R(x))");
    mq_map_t* F = mq_map_alloc(1, 1);
    mq_poly_set_quadratic(F->polys[0], 0, 0, 5);
    mq_poly_set_linear(F->polys[0], 0, 3);
    mq_poly_set_constant(F->polys[0], 7);

    affine_transform_t* R = affine_alloc(1);
    R->A->data[0] = 0x2a;  /* a = 0x2a */
    R->b[0] = 0x17;        /* b = 0x17 */

    mq_map_t* H = mq_map_compose_affine(F, R);

    gf256 x1 = 0x42;
    gf256 Rx1;
    affine_apply(&Rx1, R, &x1);
    gf256 yFR, yH;
    mq_map_eval(&yFR, F, &Rx1);
    mq_map_eval(&yH, H, &x1);
    if (yFR != yH) {
        gf256 a = 0x2a, b = 0x17;
        gf256 a2 = gf256_mul(a, a);
        gf256 b2 = gf256_mul(b, b);
        printf("debug 1var: F(R(x))=%02x H(x)=%02x\n", yFR, yH);
        printf("debug 1var: expected Q'=%02x L'=%02x c'=%02x\n",
               gf256_mul(5, a2), gf256_mul(3, a),
               (gf256)(gf256_mul(5, b2) ^ gf256_mul(3, b) ^ 7));
        printf("debug 1var: actual Q=%02x L=%02x c=%02x\n",
               H->polys[0]->quadratic[0], H->polys[0]->linear[0], H->polys[0]->constant);
    }
    ASSERT(yFR == yH, "1-var quadratic compose matches");

    mq_map_free(F); mq_map_free(H); affine_free(R);
    PASS();
}

static void test_map_compose_2var_cross(void) {
    /* 2-variable off-diagonal only: f(x) = x0*x1, R(x) = A*x + b */
    TEST("Map composition: 2-var cross-term F(R(x))");
    mq_map_t* F = mq_map_alloc(1, 2);
    mq_poly_set_quadratic(F->polys[0], 0, 1, 1);  /* f = x0*x1 */

    /* Manual affine: A = [[2, 3], [5, 7]], b = [11, 13] */
    affine_transform_t* R = affine_alloc(2);
    R->A->data[0] = 2;  R->A->data[1] = 3;  /* row 0 */
    R->A->data[2] = 5;  R->A->data[3] = 7;  /* row 1 */
    R->b[0] = 11;  R->b[1] = 13;

    mq_map_t* H = mq_map_compose_affine(F, R);

    /* Manual computation: F(Ax+b) = (Σ A[0][k]x_k + b0) * (Σ A[1][l]x_l + b1)
     * = (A[0][0]x0 + A[0][1]x1 + b0) * (A[1][0]x0 + A[1][1]x1 + b1)
     * Expand:
     * x0*x0: A[0][0]*A[1][0]
     * x0*x1: A[0][0]*A[1][1] + A[0][1]*A[1][0]
     * x1*x1: A[0][1]*A[1][1]
     * x0: A[0][0]*b1 + A[1][0]*b0
     * x1: A[0][1]*b1 + A[1][1]*b0
     * const: b0*b1
     */
    gf256 x[2] = {0x42, 0xab};
    gf256 Rx[2];
    affine_apply(Rx, R, x);
    gf256 yFR, yH;
    mq_map_eval(&yFR, F, Rx);
    mq_map_eval(&yH, H, x);
    if (yFR != yH) {
        printf("debug 2var: F(R(x))=%02x H(x)=%02x\n", yFR, yH);
        printf("debug 2var: H quad=[%02x,%02x,%02x] lin=[%02x,%02x] const=%02x\n",
               H->polys[0]->quadratic[0], H->polys[0]->quadratic[1], H->polys[0]->quadratic[2],
               H->polys[0]->linear[0], H->polys[0]->linear[1], H->polys[0]->constant);
        /* Compute expected manually */
        gf256 a00=2,a01=3,a10=5,a11=7,b0=11,b1=13;
        printf("debug 2var: expected quad=[%02x,%02x,%02x] lin=[%02x,%02x] const=%02x\n",
               gf256_mul(a00,a10), /* x0*x0 */
               (gf256)(gf256_mul(a00,a11) ^ gf256_mul(a01,a10)), /* x0*x1 */
               gf256_mul(a01,a11), /* x1*x1 */
               (gf256)(gf256_mul(a00,b1) ^ gf256_mul(a10,b0)), /* x0 */
               (gf256)(gf256_mul(a01,b1) ^ gf256_mul(a11,b0)), /* x1 */
               gf256_mul(b0,b1)); /* const */
    }
    ASSERT(yFR == yH, "2-var cross-term compose matches");

    mq_map_free(F); mq_map_free(H); affine_free(R);
    PASS();
}

static void test_map_compose_large(void) {
    TEST("Map composition: 8-var quadratic F(R(x)) random check");
    size_t n = 8;
    mq_map_t* F = mq_map_alloc(4, n);
    mq_map_random(F);

    affine_transform_t* R = affine_alloc(n);
    affine_random_invertible(R);
    mq_map_t* H = mq_map_compose_affine(F, R);

    /* Check on several random points */
    for (int trial = 0; trial < 5; trial++) {
        gf256 x[8];
        for (size_t i = 0; i < n; i++) x[i] = (gf256)(i * 13 + trial * 37 + 7);
        gf256 Rx[8];
        affine_apply(Rx, R, x);
        gf256 yFR[4], yH[4];
        mq_map_eval(yFR, F, Rx);
        mq_map_eval(yH, H, x);
        for (size_t k = 0; k < 4; k++) {
            if (yFR[k] != yH[k]) {
                printf("debug L%d: F(R(x))[%zu]=%02x H(x)[%zu]=%02x\n", trial, k, yFR[k], k, yH[k]);
                goto fail_large;
            }
        }
    }
    mq_map_free(F); mq_map_free(H); affine_free(R);
    PASS();
    return;
fail_large:
    mq_map_free(F); mq_map_free(H); affine_free(R);
    FAIL("large compose mismatch");
}

static void test_mq_map_composition(void) {
    TEST("MQ map composition (affine transforms)");

    /* Create simple map F: GF^2 → GF^2 */
    mq_map_t* F = mq_map_alloc(2, 2);
    /* f0(x,y) = x */
    mq_poly_set_linear(F->polys[0], 0, 1);
    /* f1(x,y) = y */
    mq_poly_set_linear(F->polys[1], 1, 1);

    /* Create affine S: S(x) = x + b where b = (1, 2)
     * and A = I (identity matrix) */
    affine_transform_t* S = affine_alloc(2);
    S->A->data[0] = 1; S->A->data[3] = 1;  /* identity */
    S->b[0] = 1; S->b[1] = 2;

    /* G = F ∘ S: G(x) = F(x + b) = (x_0 + 1, x_1 + 2) */
    mq_map_t* G = mq_map_compose_affine(F, S);
    ASSERT(G != NULL, "composition success");

    /* G(0,0) should be (1, 2) */
    gf256 y[2];
    gf256 x0[2] = {0, 0};
    mq_map_eval(y, G, x0);
    ASSERT(y[0] == 1 && y[1] == 2, "G(0)=(1,2)");

    /* Full composition P = T ∘ F ∘ S with T = identity */
    affine_transform_t* T = affine_alloc(2);
    T->A->data[0] = 1; T->A->data[3] = 1;
    mq_map_t* P = mq_map_full_compose(T, F, S);
    ASSERT(P != NULL, "full composition");

    mq_map_free(F);
    mq_map_free(G);
    mq_map_free(P);
    affine_free(S);
    affine_free(T);
    PASS();
}

/* ── MQ Problem Tests (L1, L4) ──────────────────────────── */

static void test_mq_system(void) {
    TEST("MQ system construction and brute-force");

    /* Create known solution system: x^2 + y = 0, y^2 + x = 0 over GF(256)
     * Solution: x=0, y=0 (trivial), also x=y could work. */
    gf256 sol[2] = {0, 0};
    mq_system_t* sys = mq_system_with_solution(2, 2, sol);
    ASSERT(sys != NULL, "system created");

    /* Verify solution */
    ASSERT(mq_system_verify(sys, sol), "solution verifies");

    /* Brute-force search (n=2, 256^2=65536, feasible) */
    gf256 found[2];
    int bf_result = mq_search_bruteforce(found, sys);
    ASSERT(bf_result == 1, "brute-force found solution");

    /* Decision problem */
    ASSERT(mq_decision_bruteforce(sys) == 1, "MQ decision SAT");

    /* Density and overdetermination */
    double density = mq_system_density(sys);
    ASSERT(density >= 0.0 && density <= 1.0, "density in [0,1]");

    double overdet = mq_system_overdetermination(sys);
    ASSERT(overdet == 1.0, "m=n → ratio=1");

    mq_system_free(sys);
    PASS();
}

static void test_3sat_to_mq(void) {
    TEST("3SAT-to-MQ reduction (Cook-Levin for MQ)");

    /* Simple SAT instance: (x1 ∨ x2 ∨ x3) with one clause */
    sat3_instance_t sat;
    sat.num_vars = 3;
    sat.num_clauses = 1;
    sat.clause_vars = (int*)malloc(3 * sizeof(int));
    sat.clause_vars[0] = 1;   /* x1 */
    sat.clause_vars[1] = 2;   /* x2 */
    sat.clause_vars[2] = 3;   /* x3 */

    mq_system_t* mq = mq_from_3sat(&sat);
    ASSERT(mq != NULL, "3SAT→MQ converted");
    /* Total vars: 3 original + 1 auxiliary = 4 */
    ASSERT(mq->n == 4, "n = orig+aux");
    /* Total eqns: 2 per clause = 2 */
    ASSERT(mq->m == 2, "m = 2*clauses");

    /* Check that satisfying assignment exists
     * (x1=1, x2=0, x3=0) satisfies the clause */
    /* We won't do full brute force for n=4 (256^4 too large) */
    /* But Jacobian should be computable */
    gf256 dummy[4] = {0, 0, 0, 0};
    size_t rank = mq_jacobian_rank(mq, dummy);
    ASSERT(rank <= mq->m, "Jacobian rank ≤ m");

    free(sat.clause_vars);
    mq_system_free(mq);
    PASS();
}

static void test_complexity_estimates(void) {
    TEST("MQ complexity estimation (Gröbner and XL)");
    mq_system_t* sys = mq_system_random(10, 8);
    ASSERT(sys != NULL, "random system created");

    double grobner_bits = mq_estimate_grobner_complexity(sys);
    ASSERT(grobner_bits > 0, "Gröbner bits > 0");

    double xl_bits = mq_estimate_xl_complexity(sys);
    ASSERT(xl_bits > 0, "XL bits > 0");

    mq_system_free(sys);
    PASS();
}

/* ── UOV Tests (L5, L6) ──────────────────────────────────── */

static void test_uov_keygen_sign_verify(void) {
    TEST("UOV key generation, signing, and verification");

    /* Use tiny parameters for fast testing */
    uov_params_t params;
    params.o = 4;
    params.v = 8;
    params.m = 4;

    uov_keypair_t* kp = uov_keygen(&params);
    ASSERT(kp != NULL, "UOV key generated");

    /* Check key sizes */
    size_t pk_size = uov_public_key_size(&params);
    ASSERT(pk_size > 0, "public key size > 0");
    size_t sig_size = uov_signature_size(&params);
    ASSERT(sig_size == uov_n(params), "sig size = n");

    /* Create a message hash */
    gf256 message[4];
    for (size_t i = 0; i < 4; i++) message[i] = (gf256)(i * 17 + 42);

    /* Sign */
    gf256* sig = uov_sign(kp, message, 20);
    ASSERT(sig != NULL, "signature created");

    /* Verify */
    int valid = uov_verify(kp, message, sig);
    if (!valid) {
        gf256* pk_eval = (gf256*)malloc(kp->params.m * sizeof(gf256));
        mq_map_eval(pk_eval, kp->P, sig);
        /* Also check: does T(T^{-1}(msg)) = msg? */
        gf256* h_prime = (gf256*)malloc(kp->params.m * sizeof(gf256));
        affine_inv_apply(h_prime, kp->T, message);
        gf256* t_h_prime = (gf256*)malloc(kp->params.m * sizeof(gf256));
        affine_apply(t_h_prime, kp->T, h_prime);
        printf("debug UOV: P(sig)=[%02x,%02x,%02x,%02x] msg=[%02x,%02x,%02x,%02x] T(Tinv(msg))=[%02x,%02x,%02x,%02x]\n",
               pk_eval[0], pk_eval[1], pk_eval[2], pk_eval[3],
               message[0], message[1], message[2], message[3],
               t_h_prime[0], t_h_prime[1], t_h_prime[2], t_h_prime[3]);
        /* Check S(sig) → should give preimage x, then F(x) should = h' */
        size_t n_s = uov_n(kp->params);
        gf256* x_rec = (gf256*)malloc(n_s * sizeof(gf256));
        affine_apply(x_rec, kp->S, sig);
        gf256* f_of_s = (gf256*)malloc(kp->params.m * sizeof(gf256));
        mq_map_eval(f_of_s, kp->F->F, x_rec);
        printf("debug UOV: F(S(sig))=[%02x,%02x,%02x,%02x] h'=[%02x,%02x,%02x,%02x]\n",
               f_of_s[0], f_of_s[1], f_of_s[2], f_of_s[3],
               h_prime[0], h_prime[1], h_prime[2], h_prime[3]);
        /* Direct computation: T(F(S(sig))) should equal P(sig) */
        gf256* f_s = (gf256*)malloc(kp->params.m * sizeof(gf256));
        mq_map_eval(f_s, kp->F->F, x_rec);
        gf256* t_f_s = (gf256*)malloc(kp->params.m * sizeof(gf256));
        affine_apply(t_f_s, kp->T, f_s);
        printf("debug UOV2: T(F(S(sig)))=[%02x,%02x,%02x,%02x] P(sig)=[%02x,%02x,%02x,%02x]\n",
               t_f_s[0], t_f_s[1], t_f_s[2], t_f_s[3],
               pk_eval[0], pk_eval[1], pk_eval[2], pk_eval[3]);
        /* Also test on random x: P(x) vs T(F(S(x))) */
        gf256 test_x[12];
        for (size_t ti = 0; ti < 12; ti++) test_x[ti] = (gf256)(ti * 7 + 13);
        gf256 test_sx[12];
        affine_apply(test_sx, kp->S, test_x);
        gf256 test_fsx[4];
        mq_map_eval(test_fsx, kp->F->F, test_sx);
        gf256 test_tfsx[4];
        affine_apply(test_tfsx, kp->T, test_fsx);
        gf256 test_px[4];
        mq_map_eval(test_px, kp->P, test_x);
        printf("debug UOV3: T(F(S(x)))=[%02x,%02x,%02x,%02x] P(x)=[%02x,%02x,%02x,%02x]\n",
               test_tfsx[0], test_tfsx[1], test_tfsx[2], test_tfsx[3],
               test_px[0], test_px[1], test_px[2], test_px[3]);
        free(f_s); free(t_f_s);
    }
    ASSERT(valid == 1, "signature verifies");

    /* Verify wrong signature fails (flip a byte) */
    sig[0] ^= 1;
    int invalid = uov_verify(kp, message, sig);
    ASSERT(invalid == 0, "tampered signature rejected");

    free(sig);

    /* Check NIST parameter recommendations */
    uov_params_t nist_p;
    uov_nist_params(128, &nist_p);
    ASSERT(nist_p.o >= 40, "NIST-128 has reasonable o");
    ASSERT(nist_p.v >= nist_p.o * 2, "UOV: v ≥ 2o");

    uov_keypair_free(kp);
    PASS();
}

/* ── Rainbow Tests (L5, L6, L8) ──────────────────────────── */

static void test_rainbow_small(void) {
    TEST("Rainbow (2-layer) keygen, sign, verify");

    /* Minimal parameters for testing */
    rainbow_params_t params;
    params.u = 2;
    params.o = (size_t*)malloc(2 * sizeof(size_t));
    params.v = (size_t*)malloc(2 * sizeof(size_t));
    params.o[0] = 3;
    params.o[1] = 2;
    params.v[0] = 6;
    params.v[1] = 6 + 3;  /* = 9 */

    size_t n = rainbow_n_vars(&params);
    size_t m = rainbow_n_eqns(&params);
    ASSERT(n == 6 + 3 + 2, "n = v1 + o1 + o2 = 11");
    ASSERT(m == 3 + 2, "m = o1 + o2 = 5");

    rainbow_keypair_t* kp = rainbow_keygen(&params);
    ASSERT(kp != NULL, "Rainbow key generated");

    /* Message hash (m = 5 bytes) */
    gf256 message[5];
    for (size_t i = 0; i < 5; i++) message[i] = (gf256)(i * 31 + 7);

    /* Sign */
    gf256* sig = rainbow_sign(kp, message, 25);
    ASSERT(sig != NULL, "Rainbow signature created");

    /* Verify */
    int valid = rainbow_verify(kp, message, sig);
    ASSERT(valid == 1, "Rainbow signature verifies");

    free(sig);

    /* Beullens attack simulation */
    affine_transform_t* recovered = NULL;
    int attacked = rainbow_beullens_attack(kp, &recovered);
    /* For Rainbow, the OV structure should be detectable */
    ASSERT(attacked == 1, "Beullens attack detects structure");

    if (recovered) affine_free(recovered);

    rainbow_keypair_free(kp);
    free(params.o);
    free(params.v);
    PASS();
}

static void test_rainbow_default_params(void) {
    TEST("Rainbow SL1 default parameters");
    rainbow_params_t params;
    rainbow_params_default(&params);
    ASSERT(params.u == 2, "2 layers");
    ASSERT(params.o[0] == 68, "o1=68");
    ASSERT(params.o[1] == 48, "o2=48");
    ASSERT(params.v[0] == 100, "v1=100");
    ASSERT(params.v[1] == 168, "v2 = v1+o1 = 168");

    size_t n = rainbow_n_vars(&params);
    ASSERT(n == 216, "SL1 n=216");

    size_t m = rainbow_n_eqns(&params);
    ASSERT(m == 116, "SL1 m=116");

    int security = rainbow_security_bits(&params);
    ASSERT(security > 60, "SL1 security > 60 bits");

    free(params.o);
    free(params.v);
    PASS();
}

/* ── HFE Tests (L5) ──────────────────────────────────────── */

static void test_hfe_small(void) {
    TEST("HFE extension field arithmetic");

    /* Extension field GF(256^2) */
    ext_field_t* E2 = ext_field_alloc(2);
    ASSERT(E2 != NULL, "ext field GF(256^2) allocated");

    /* Elements: a = (1, 0) = 1, b = (0, 1) = x */
    gf256 a[2] = {1, 0};
    gf256 b[2] = {0, 1};
    gf256 result[2];

    /* a + b = (1, 1) */
    ext_field_add(result, a, b, E2);
    ASSERT(result[0] == 1 && result[1] == 1, "ext add");

    /* a * b = (1) * (x) = x = (0, 1) */
    ext_field_mul(result, a, b, E2);
    ASSERT(result[0] == 0 && result[1] == 1, "ext mul by 1");

    /* b * b = x^2 mod modulus (x^2 + x + 1 for n=2)
     * x^2 ≡ x + 1 (mod x^2 + x + 1), so x^2 = x + 1 in this field.
     * Our modulus is x^2+x+1, so x^2 = x+1 → result = (1, 1) */
    ext_field_mul(result, b, b, E2);
    /* With modulus x^2+x+1: x^2 = x + 1 = (1, 1) */
    ASSERT(result[0] == 1 && result[1] == 1, "x^2 = x + 1 in GF(256^2)");

    /* Inverse of b = (0,1): b^{-1} = x^{-1} = x + 1
     * Check: x * (x+1) = x^2 + x = (x+1) + x = 1 ✓ */
    ext_field_inv(result, b, E2);
    if (result[0] != 1 || result[1] != 1) {
        printf("debug: inv(x) = [%02x, %02x], expected [01, 01]\n", result[0], result[1]);
        /* Check: b * result should = 1 */
        gf256 check[2];
        ext_field_mul(check, b, result, E2);
        printf("debug: x * inv(x) = [%02x, %02x]\n", check[0], check[1]);
    }
    ASSERT(result[0] == 1 && result[1] == 1, "inv(x)=x+1");

    ext_field_free(E2);

    TEST("HFE keygen and encrypt/decrypt (tiny n=1, D=1)");
    hfe_keypair_t* kp = hfe_keygen(1, 1);
    ASSERT(kp != NULL, "HFE key generated");

    gf256 plaintext[1] = {0x42};
    gf256 ciphertext[1];
    hfe_encrypt(ciphertext, kp, plaintext);

    gf256 decrypted[1] = {0};
    int success = hfe_decrypt(decrypted, kp, ciphertext);
    ASSERT(success == 1, "HFE decryption succeeded");
    ASSERT(decrypted[0] == plaintext[0], "round-trip correct");

    hfe_keypair_free(kp);
    PASS();
}

static void test_hfe_gemss_params(void) {
    TEST("GeMSS-128 parameter recommendation");
    size_t n, D, r;
    hfe_gemss_128_params(&n, &D, &r);
    ASSERT(n == 128, "GeMSS-128 n=128");
    ASSERT(D == 513, "GeMSS-128 D=513");
    ASSERT(r == 64, "GeMSS-128 minus=64");
    PASS();
}

/* ── Gröbner Basis Tests (L5) ────────────────────────────── */

static void test_sparse_poly(void) {
    TEST("Sparse polynomial monomial operations");

    /* Create polynomial f = x1*x2 + x1 + 1 */
    sparse_poly_t* f = sparse_poly_alloc(2, MONO_GRLEX);
    size_t exps_12[2] = {1, 1};
    sparse_poly_add_term(f, 1, exps_12);
    size_t exps_10[2] = {1, 0};
    sparse_poly_add_term(f, 1, exps_10);
    size_t exps_00[2] = {0, 0};
    sparse_poly_add_term(f, 1, exps_00);
    ASSERT(f->n_terms >= 1, "sparse poly has terms");

    /* Evaluate at x1=1, x2=0: f(1,0) = 0 + 1 + 1 = 0 */
    gf256 x1[2] = {1, 0};
    gf256 val = sparse_poly_eval(f, x1);
    ASSERT(val == 0, "sparse eval f(1,0)=0");

    /* Evaluate at x1=0, x2=0: f(0,0) = 0 + 0 + 1 = 1 */
    gf256 x0[2] = {0, 0};
    val = sparse_poly_eval(f, x0);
    ASSERT(val == 1, "sparse eval f(0,0)=1");

    sparse_poly_free(f);
    PASS();
}

static void test_grobner_buchberger(void) {
    TEST("Buchberger's algorithm (simple system)");

    /* Solve: x1 + x2 = 1, x1*x2 = 0 over GF(256)
     * Create as sparse polynomials:
     * f1 = x1 + x2 + 1
     * f2 = x1*x2
     */
    sparse_poly_t* f1 = sparse_poly_alloc(2, MONO_GRLEX);
    size_t e10[2] = {1, 0}; sparse_poly_add_term(f1, 1, e10);
    size_t e01[2] = {0, 1}; sparse_poly_add_term(f1, 1, e01);
    size_t e00[2] = {0, 0}; sparse_poly_add_term(f1, 1, e00);

    sparse_poly_t* f2 = sparse_poly_alloc(2, MONO_GRLEX);
    size_t e11[2] = {1, 1}; sparse_poly_add_term(f2, 1, e11);

    sparse_poly_t* gens[2] = {f1, f2};
    size_t bsize = 0;
    sparse_poly_t** G = grobner_buchberger(gens, 2, 2, MONO_GRLEX, &bsize);

    ASSERT(G != NULL, "Buchberger produced basis");
    ASSERT(bsize >= 2, "basis has ≥2 elements");

    /* Check ideal membership: f1 and f2 should be in the ideal */
    ASSERT(grobner_ideal_membership(f1, G, bsize), "f1 in ⟨G⟩");
    ASSERT(grobner_ideal_membership(f2, G, bsize), "f2 in ⟨G⟩");

    for (size_t i = 0; i < bsize; i++) sparse_poly_free(G[i]);
    free(G);
    sparse_poly_free(f1);
    sparse_poly_free(f2);
    PASS();
}

static void test_f4_simple(void) {
    TEST("F4-style Gröbner basis");
    sparse_poly_t* f1 = sparse_poly_alloc(2, MONO_GREVLEX);
    size_t e10[2] = {1, 0}; sparse_poly_add_term(f1, 1, e10);
    size_t e01[2] = {0, 1}; sparse_poly_add_term(f1, 1, e01);

    sparse_poly_t* f2 = sparse_poly_alloc(2, MONO_GREVLEX);
    size_t e11[2] = {1, 1}; sparse_poly_add_term(f2, 1, e11);

    sparse_poly_t* gens[2] = {f1, f2};
    size_t bsize = 0;
    sparse_poly_t** G = grobner_f4(gens, 2, 2, MONO_GREVLEX, &bsize);
    ASSERT(G != NULL, "F4 produced basis");
    ASSERT(bsize >= 2, "F4 basis ≥ 2 elements");

    for (size_t i = 0; i < bsize; i++) sparse_poly_free(G[i]);
    free(G);
    sparse_poly_free(f1);
    sparse_poly_free(f2);
    PASS();
}

/* ── XL Algorithm Tests (L5) ─────────────────────────────── */

static void test_xl_small(void) {
    TEST("XL algorithm on small system");

    /* System: x1 + x2 = 1, x1*x2 = 0 over GF(256) */
    mq_poly_t* eq0 = mq_poly_alloc(2);
    mq_poly_set_linear(eq0, 0, 1);
    mq_poly_set_linear(eq0, 1, 1);
    mq_poly_set_constant(eq0, 1);

    mq_poly_t* eq1 = mq_poly_alloc(2);
    mq_poly_set_quadratic(eq1, 0, 1, 1);

    const mq_poly_t* eqs[2] = {eq0, eq1};
    gf256 sol[2];

    int found = xl_solve(sol, eqs, 2, 2, 3);
    /* The system has 2 solutions: (0,1) and (1,0) */
    ASSERT(found == 1, "XL found solution");

    /* Verify solution */
    gf256 val0 = mq_poly_eval(eq0, sol);
    gf256 val1 = mq_poly_eval(eq1, sol);
    ASSERT(val0 == 0 && val1 == 0, "XL solution correct");

    mq_poly_free(eq0);
    mq_poly_free(eq1);
    PASS();
}

/* ── Degree of Regularity and Hilbert Series (L8) ────────── */

static void test_regularity_hilbert(void) {
    TEST("Degree of regularity and Hilbert series");

    /* For m=n=10: d_reg ≈ 10/2+2 = 7 */
    size_t dreg = degree_of_regularity(10, 10);
    ASSERT(dreg >= 4 && dreg <= 10, "reasonable d_reg for m=n=10");

    /* For m=12, n=10: d_reg ≈ 10/2 + 2 = 7 */
    dreg = degree_of_regularity(10, 12);
    ASSERT(dreg >= 3 && dreg <= 10, "reasonable d_reg for m=12, n=10");

    /* Hilbert series coefficient at degree 0 should be 1 */
    double coeff;
    int ok = hilbert_series_coeff(10, 10, 0, &coeff);
    ASSERT(ok == 1, "Hilbert series computed");
    ASSERT(fabs(coeff - 1.0) < 0.01, "HS[0] = 1");

    PASS();
}

static void test_hybrid_approach(void) {
    TEST("Hybrid approach optimal k");

    size_t k1 = hybrid_optimal_k(20, 20);
    ASSERT(k1 >= 1 && k1 <= 20, "optimal k for balanced system");

    size_t k2 = hybrid_optimal_k(20, 40);
    ASSERT(k2 >= 1 && k2 <= 20, "optimal k for overdetermined");

    ASSERT(k2 <= k1, "less guessing needed for overdetermined");
    PASS();
}

/* ── Vector and Linear Algebra Tests ──────────────────────── */

static void test_vector_ops(void) {
    TEST("GF(256) vector operations");
    gf256 a[4] = {1, 2, 3, 4};
    gf256 b[4] = {5, 6, 7, 8};
    gf256 dst[4];

    gf256_vec_add(dst, a, b, 4);
    for (int i = 0; i < 4; i++) ASSERT(dst[i] == gf256_add(a[i], b[i]), "vec add");

    gf256 dot = gf256_vec_dot(a, b, 4);
    gf256 expected_dot = 0;
    for (int i = 0; i < 4; i++) expected_dot ^= gf256_mul(a[i], b[i]);
    ASSERT(dot == expected_dot, "dot product");

    gf256_vec_scalar_mul(dst, a, 3, 4);
    for (int i = 0; i < 4; i++) ASSERT(dst[i] == gf256_mul(a[i], 3), "scalar mul");
    PASS();
}

static void test_gaussian_elim(void) {
    TEST("Gaussian elimination over GF(256)");

    /* 3x3 system:
     *   x + 2y + 3z = 5
     *   4x + y + 6z = 7
     *   x + y + z = 1
     * (coefficients are in GF(256)) */
    gf256_matrix* A = gf256_matrix_alloc(3, 3);
    A->data[0] = 1; A->data[1] = 2; A->data[2] = 3;
    A->data[3] = 4; A->data[4] = 1; A->data[5] = 6;
    A->data[6] = 1; A->data[7] = 1; A->data[8] = 1;

    gf256 b[3] = {5, 7, 1};
    gf256* b_copy = (gf256*)malloc(3 * sizeof(gf256));
    memcpy(b_copy, b, 3 * sizeof(gf256));

    gf256_matrix* A_copy = gf256_matrix_alloc(3, 3);
    memcpy(A_copy->data, A->data, 9 * sizeof(gf256));

    size_t rank = gf256_gaussian_elim(A_copy, b_copy, 3, 3);
    ASSERT(rank == 3, "rank = 3 (full rank)");

    /* After GE, solve by back-substitution */
    gf256 sol[3];
    for (int i = 2; i >= 0; i--) {
        gf256 sum = b_copy[i];
        for (size_t j = (size_t)(i + 1); j < 3; j++) {
            sum ^= gf256_mul(A_copy->data[(size_t)i * 3 + j], sol[j]);
        }
        sol[i] = gf256_div(sum, A_copy->data[(size_t)i * 3 + (size_t)i]);
    }

    /* Verify solution */
    gf256 check[3];
    gf256_mat_vec_mul(check, A, sol);
    ASSERT(check[0] == b[0], "row 0 correct");
    ASSERT(check[1] == b[1], "row 1 correct");
    ASSERT(check[2] == b[2], "row 2 correct");

    free(b_copy);
    gf256_matrix_free(A);
    gf256_matrix_free(A_copy);
    PASS();
}

/* ── OV Structure Detection Tests ────────────────────────── */

static void test_ov_structure(void) {
    TEST("Oil-Vinegar structure detection");

    uov_params_t params;
    params.o = 3;
    params.v = 5;
    params.m = 3;

    uov_central_map_t* cm = uov_central_map_random(&params);
    ASSERT(cm != NULL, "central map created");

    /* The central map should have detectable OV structure */
    double confidence = uov_detect_structure(cm->F, 3, 5);
    ASSERT(confidence > 0.5, "OV structure detected (conf > 0.5)");

    uov_central_map_free(cm);
    PASS();
}

/* ── Main ────────────────────────────────────────────────── */

int main(void) {
    printf("\n");
    printf("╔══════════════════════════════════════════════════════════╗\n");
    printf("║  mini-multivariate-crypto — Test Suite                   ║\n");
    printf("║  Multivariate Public-Key Cryptography                    ║\n");
    printf("╚══════════════════════════════════════════════════════════╝\n");
    printf("\n");

    /* L3: GF(256) Field */
    printf("── GF(256) Finite Field ──\n");
    test_gf256_field_axioms();
    test_gf256_operations();
    test_gf256_matrix_ops();
    test_gf256_poly_ops();

    /* L3: Multivariate Polynomials */
    printf("\n── Multivariate Polynomials ──\n");
    test_affine_roundtrip();
    test_affine_random_roundtrip();
    test_map_compose_verify();
    test_map_compose_1var_quadratic();
    test_map_compose_2var_cross();
    test_mq_poly_basic();
    test_mq_map_composition();

    /* L1, L4: MQ Problem */
    printf("\n── MQ Problem ──\n");
    test_mq_system();
    test_3sat_to_mq();
    test_complexity_estimates();

    /* L5, L6: UOV */
    printf("\n── UOV Signature Scheme ──\n");
    test_uov_keygen_sign_verify();

    /* L5, L6, L8: Rainbow */
    printf("\n── Rainbow Signature Scheme ──\n");
    test_rainbow_small();
    test_rainbow_default_params();

    /* L5: HFE */
    printf("\n── HFE Encryption ──\n");
    test_hfe_small();
    test_hfe_gemss_params();

    /* L5: Gröbner and XL */
    printf("\n── Gröbner Basis & XL ──\n");
    test_sparse_poly();
    test_grobner_buchberger();
    test_f4_simple();
    test_xl_small();

    /* L8: Advanced */
    printf("\n── Advanced (Complexity, D_reg, Hybrid) ──\n");
    test_regularity_hilbert();
    test_hybrid_approach();

    /* Additional tests */
    printf("\n── Linear Algebra ──\n");
    test_vector_ops();
    test_gaussian_elim();

    printf("\n── OV Structure ──\n");
    test_ov_structure();

    /* Summary */
    printf("\n");
    printf("╔══════════════════════════════════════════════════════════╗\n");
    printf("║  Results: %3d run, %3d passed, %3d failed                  ║\n",
           tests_run, tests_passed, tests_failed);
    printf("╚══════════════════════════════════════════════════════════╝\n");
    printf("\n");

    if (tests_failed > 0) {
        printf("❌ SOME TESTS FAILED\n");
        return 1;
    }
    printf("✅ ALL TESTS PASSED (%d/%d)\n", tests_passed, tests_run);
    return 0;
}
