/** test_gf2.c -- Tests for GF(2) binary field operations */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <assert.h>
#include "gf2.h"

static int tests_passed = 0;
static int tests_failed = 0;
#define TEST(name) do { tests_passed++; printf("  TEST %s... ", name); } while(0)
#define PASS() do { printf("PASS\n"); } while(0)
#define FAIL(msg) do { printf("FAIL: %s\n", msg); tests_failed++; } while(0)
#define CHECK(cond, msg) do { if (!(cond)) { FAIL(msg); return; } } while(0)

void test_gf2_element_ops(void) {
    TEST("GF(2) addition");
    CHECK(gf2_add(0, 0) == 0, "0+0");
    CHECK(gf2_add(0, 1) == 1, "0+1");
    CHECK(gf2_add(1, 0) == 1, "1+0");
    CHECK(gf2_add(1, 1) == 0, "1+1");
    PASS();

    TEST("GF(2) multiplication");
    CHECK(gf2_mul(0, 0) == 0, "0*0");
    CHECK(gf2_mul(0, 1) == 0, "0*1");
    CHECK(gf2_mul(1, 0) == 0, "1*0");
    CHECK(gf2_mul(1, 1) == 1, "1*1");
    PASS();

    TEST("GF(2) inverse");
    CHECK(gf2_inv(1) == 1, "1^(-1)=1");
    CHECK(gf2_inv(0) == 0, "0 has no inverse");
    PASS();
}

void test_gf2vec_operations(void) {
    TEST("Vector alloc/free");
    gf2vec_t *v = gf2vec_alloc(10);
    CHECK(v != NULL, "alloc 10");
    CHECK(v->length == 10, "length");
    gf2vec_free(v);
    PASS();

    TEST("Vector set/get");
    gf2vec_t *v2 = gf2vec_alloc(8);
    CHECK(v2 != NULL, "alloc");
    gf2vec_set(v2, 0, 1);
    gf2vec_set(v2, 7, 1);
    CHECK(gf2vec_get(v2, 0) == 1, "get 0");
    CHECK(gf2vec_get(v2, 7) == 1, "get 7");
    CHECK(gf2vec_get(v2, 3) == 0, "get 3");
    gf2vec_free(v2);
    PASS();

    TEST("Vector addition (XOR)");
    gf2vec_t *a = gf2vec_alloc(4);
    gf2vec_t *b = gf2vec_alloc(4);
    gf2vec_set(a, 0, 1); gf2vec_set(a, 1, 0);
    gf2vec_set(b, 0, 1); gf2vec_set(b, 1, 1);
    gf2vec_t *c = gf2vec_add(a, b);
    CHECK(c != NULL, "add result");
    CHECK(gf2vec_get(c, 0) == 0, "0+0 bit");  /* 1^1=0 */
    CHECK(gf2vec_get(c, 1) == 1, "1+0 bit");  /* 0^1=1 */
    gf2vec_free(a); gf2vec_free(b); gf2vec_free(c);
    PASS();

    TEST("Dot product");
    gf2vec_t *u = gf2vec_alloc(3);
    gf2vec_t *v3 = gf2vec_alloc(3);
    gf2vec_set(u, 0, 1); gf2vec_set(u, 1, 1);
    gf2vec_set(v3, 0, 1); gf2vec_set(v3, 1, 1);
    CHECK(gf2vec_dot(u, v3) == 0, "1*1+1*1 = 0 mod 2");
    gf2vec_free(u); gf2vec_free(v3);
    PASS();

    TEST("Hamming weight");
    gf2vec_t *w = gf2vec_alloc(8);
    for (int i = 0; i < 5; i++) gf2vec_set(w, i, 1);
    CHECK(gf2vec_weight(w) == 5, "wt=5");
    gf2vec_free(w);
    PASS();

    TEST("Hamming distance");
    gf2vec_t *x = gf2vec_alloc(4);
    gf2vec_t *y = gf2vec_alloc(4);
    gf2vec_set(x, 0, 1); gf2vec_set(x, 1, 0);
    gf2vec_set(y, 0, 0); gf2vec_set(y, 1, 1);
    CHECK(gf2vec_distance(x, y) == 2, "d=2");
    gf2vec_free(x); gf2vec_free(y);
    PASS();

    TEST("Is zero");
    gf2vec_t *z = gf2vec_alloc(5);
    CHECK(gf2vec_is_zero(z), "zero vector");
    gf2vec_set(z, 2, 1);
    CHECK(!gf2vec_is_zero(z), "nonzero vector");
    gf2vec_free(z);
    PASS();

    TEST("Vector copy and equal");
    gf2vec_t *orig = gf2vec_alloc(6);
    gf2vec_set(orig, 0, 1); gf2vec_set(orig, 5, 1);
    gf2vec_t *cpy = gf2vec_copy(orig);
    CHECK(gf2vec_equal(orig, cpy), "copy equal");
    gf2vec_set(cpy, 3, 1);
    CHECK(!gf2vec_equal(orig, cpy), "modified unequal");
    gf2vec_free(orig); gf2vec_free(cpy);
    PASS();
}

void test_gf2mat_operations(void) {
    TEST("Matrix alloc/free");
    gf2mat_t *M = gf2mat_alloc(4, 5);
    CHECK(M != NULL, "alloc 4x5");
    CHECK(M->rows == 4, "rows");
    CHECK(M->cols == 5, "cols");
    gf2mat_free(M);
    PASS();

    TEST("Matrix set/get");
    gf2mat_t *M2 = gf2mat_alloc(3, 3);
    gf2mat_set(M2, 0, 0, 1);
    gf2mat_set(M2, 1, 1, 1);
    gf2mat_set(M2, 2, 2, 1);
    CHECK(gf2mat_get(M2, 0, 0) == 1, "diag (0,0)");
    CHECK(gf2mat_get(M2, 0, 1) == 0, "off-diag (0,1)");
    CHECK(gf2mat_get(M2, 2, 2) == 1, "diag (2,2)");
    gf2mat_free(M2);
    PASS();

    TEST("Matrix-vector multiply");
    gf2mat_t *A = gf2mat_alloc(2, 3);
    gf2mat_set(A, 0, 0, 1); gf2mat_set(A, 0, 1, 1);
    gf2mat_set(A, 1, 1, 1); gf2mat_set(A, 1, 2, 1);
    gf2vec_t *v = gf2vec_alloc(3);
    gf2vec_set(v, 0, 1);
    gf2vec_t *res = gf2mat_mul_vec(A, v);
    CHECK(res != NULL, "result");
    CHECK(gf2vec_get(res, 0) == 1, "row0");  /* 1*1+1*0 = 1 */
    CHECK(gf2vec_get(res, 1) == 0, "row1");  /* 0*1+1*0+1*0 = 0 */
    gf2mat_free(A); gf2vec_free(v); gf2vec_free(res);
    PASS();

    TEST("Identity matrix");
    gf2mat_t *I = gf2mat_identity(5);
    for (size_t i = 0; i < 5; i++) {
        CHECK(gf2mat_get(I, i, i) == 1, "diagonal 1");
        if (i > 0) CHECK(gf2mat_get(I, i, i-1) == 0, "off-diagonal 0");
    }
    gf2mat_free(I);
    PASS();

    TEST("Transpose");
    gf2mat_t *B = gf2mat_alloc(2, 3);
    gf2mat_set(B, 0, 2, 1);
    gf2mat_t *BT = gf2mat_transpose(B);
    CHECK(BT != NULL, "transpose exists");
    CHECK(BT->rows == 3, "BT rows=3");
    CHECK(BT->cols == 2, "BT cols=2");
    CHECK(gf2mat_get(BT, 2, 0) == 1, "transposed entry");
    gf2mat_free(B); gf2mat_free(BT);
    PASS();

    TEST("Matrix multiplication");
    gf2mat_t *C = gf2mat_alloc(2, 3);
    gf2mat_t *D = gf2mat_alloc(3, 2);
    gf2mat_set(C, 0, 0, 1); gf2mat_set(C, 0, 1, 1);
    gf2mat_set(D, 0, 0, 1); gf2mat_set(D, 1, 1, 1);
    gf2mat_t *CD = gf2mat_mul(C, D);
    CHECK(CD != NULL, "product");
    CHECK(CD->rows == 2, "product rows");
    CHECK(CD->cols == 2, "product cols");
    gf2mat_free(C); gf2mat_free(D); gf2mat_free(CD);
    PASS();

    TEST("Rank computation");
    gf2mat_t *R = gf2mat_alloc(3, 3);
    gf2mat_set(R, 0, 0, 1); gf2mat_set(R, 1, 1, 1); gf2mat_set(R, 2, 2, 1);
    gf2mat_t *Rcopy = gf2mat_copy(R);
    size_t rank_val = gf2mat_rank(Rcopy);
    CHECK(rank_val == 3, "identity rank 3");
    gf2mat_free(R); gf2mat_free(Rcopy);
    PASS();

    TEST("Matrix inverse");
    gf2mat_t *Minv = gf2mat_alloc(3, 3);
    gf2mat_set(Minv, 0, 0, 1); gf2mat_set(Minv, 1, 1, 1); gf2mat_set(Minv, 2, 2, 1);
    gf2mat_t *inv = gf2mat_inverse(Minv);
    CHECK(inv != NULL, "invertible");
    CHECK(gf2mat_equal(Minv, inv), "identity self-inverse");
    gf2mat_free(Minv); gf2mat_free(inv);
    PASS();

    TEST("Permutation matrix");
    gf2mat_t *P = gf2mat_permutation(5);
    CHECK(P != NULL, "permuted");
    /* Each row and column should have exactly one 1 */
    for (size_t i = 0; i < 5; i++) {
        int row_ones = 0, col_ones = 0;
        for (size_t j = 0; j < 5; j++) {
            if (gf2mat_get(P, i, j)) row_ones++;
            if (gf2mat_get(P, j, i)) col_ones++;
        }
        CHECK(row_ones == 1, "one 1 per row");
        CHECK(col_ones == 1, "one 1 per column");
    }
    gf2mat_free(P);
    PASS();

    TEST("Systematic form");
    gf2mat_t *Sys = gf2mat_alloc(2, 4);
    gf2mat_set(Sys, 0, 0, 1); gf2mat_set(Sys, 0, 1, 0);
    gf2mat_set(Sys, 0, 2, 1); gf2mat_set(Sys, 0, 3, 1);
    gf2mat_set(Sys, 1, 0, 0); gf2mat_set(Sys, 1, 1, 1);
    gf2mat_set(Sys, 1, 2, 1); gf2mat_set(Sys, 1, 3, 0);
    int rc = gf2mat_systematic_form(Sys);
    CHECK(rc == 0, "systematic form success");
    gf2mat_free(Sys);
    PASS();

    TEST("Concatenation");
    gf2mat_t *A2 = gf2mat_identity(2);
    gf2mat_t *B2 = gf2mat_alloc(2, 2);
    gf2mat_set(B2, 0, 0, 1); gf2mat_set(B2, 0, 1, 1);
    gf2mat_t *AB = gf2mat_concatenate(A2, B2);
    CHECK(AB != NULL, "concat");
    CHECK(AB->cols == 4, "concat cols=4");
    gf2mat_free(A2); gf2mat_free(B2); gf2mat_free(AB);
    PASS();
}

int main(void) {
    srand((unsigned)time(NULL));
    printf("=== GF(2) Binary Field Tests ===\n");

    test_gf2_element_ops();
    test_gf2vec_operations();
    test_gf2mat_operations();

    printf("\n=== Results: %d passed, %d failed ===\n", tests_passed, tests_failed);
    return tests_failed > 0 ? 1 : 0;
}