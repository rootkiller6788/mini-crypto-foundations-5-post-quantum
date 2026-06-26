/**
 * gf2.c ? Binary Field GF(2) Operations Implementation
 *
 * Implements all arithmetic over GF(2), the binary field that forms
 * the algebraic foundation of all code-based cryptography.
 *
 * Mathematical properties of GF(2):
 *   - characteristic 2: a + a = 0, so subtraction = addition
 *   - only two elements: {0, 1}
 *   - multiplication = AND, addition = XOR
 *   - every non-zero element (1) is its own inverse: 1^(-1) = 1
 *
 * Vector space F_2^n:
 *   - Dimension n over GF(2), contains 2^n elements
 *   - Hamming metric d(x,y) = wt(x XOR y) is the natural metric
 *   - Standard bilinear form: <x,y> = sum x_i y_i mod 2
 *
 * Reference: MacWilliams & Sloane, "The Theory of Error-Correcting
 *   Codes", North-Holland, 1977, Chapter 1.
 *
 * Knowledge coverage:
 *   L1: GF(2) element, gf2vec_t (F_2^n vector), gf2mat_t types
 *   L2: Binary arithmetic, vector space operations, matrix algebra
 *   L3: Field axioms verification over GF(2), Gaussian elimination,
 *       permutation matrices via Fisher-Yates, systematic form
 *   L4: Rank-nullity theorem: rank(M)+nullity(M)=cols
 *       Invertibility criterion: square M invertible iff rank(M)=n
 */

#include "gf2.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

/* ===================================================================
 * L2-L3: GF(2) Element Operations
 *
 * GF(2) = ({0,1}, +, *) with + = XOR, * = AND.
 * Characteristic 2: a = -a (self-inverse under addition).
 * Only non-zero element 1 has 1^(-1) = 1.
 * =================================================================== */

gf2_t gf2_add(gf2_t a, gf2_t b) {
    return (a ^ b) & 1;
}

gf2_t gf2_mul(gf2_t a, gf2_t b) {
    return (a & b) & 1;
}

gf2_t gf2_inv(gf2_t a) {
    /* In GF(2): 1^(-1)=1, 0 has no inverse (returns 0 as error sentinel) */
    return (a & 1);
}

/* ===================================================================
 * L3: GF(2) Vector Operations ? the vector space F_2^n
 *
 * Bits are packed LSB-first per byte:
 *   v->bits[b] holds bits [8b .. 8b+7]
 *   bit i is at byte i/8, position i%8 within that byte
 * =================================================================== */

gf2vec_t* gf2vec_alloc(size_t n) {
    if (n == 0) return NULL;
    gf2vec_t *v = (gf2vec_t*)malloc(sizeof(gf2vec_t));
    if (!v) return NULL;
    v->length = n;
    size_t nbytes = (n + 7) / 8;
    v->bits = (uint8_t*)calloc(nbytes, 1);
    if (!v->bits) { free(v); return NULL; }
    return v;
}

void gf2vec_free(gf2vec_t *v) {
    if (!v) return;
    free(v->bits);
    free(v);
}

gf2_t gf2vec_get(const gf2vec_t *v, size_t i) {
    if (!v || i >= v->length) return 0;
    return (v->bits[i / 8] >> (i % 8)) & 1;
}

void gf2vec_set(gf2vec_t *v, size_t i, gf2_t val) {
    if (!v || i >= v->length) return;
    if (val & 1)
        v->bits[i / 8] |= (1u << (i % 8));
    else
        v->bits[i / 8] &= ~(1u << (i % 8));
}

/* Vector addition (XOR): w = u XOR v element-wise.
 * F_2^n is an elementary abelian 2-group of exponent 2.
 * Complexity: O(n/wordsize). */
gf2vec_t* gf2vec_add(const gf2vec_t *u, const gf2vec_t *v) {
    if (!u || !v || u->length != v->length) return NULL;
    gf2vec_t *w = gf2vec_alloc(u->length);
    if (!w) return NULL;
    size_t nbytes = (w->length + 7) / 8;
    for (size_t i = 0; i < nbytes; i++)
        w->bits[i] = u->bits[i] ^ v->bits[i];
    if (w->length % 8) {
        uint8_t mask = (1u << (w->length % 8)) - 1;
        w->bits[nbytes - 1] &= mask;
    }
    return w;
}

/* Dot product over GF(2): <x,y> = sum x_i*y_i mod 2.
 * The standard bilinear form defining the dual code C^T.
 * Complexity: O(n/wordsize). */
gf2_t gf2vec_dot(const gf2vec_t *u, const gf2vec_t *v) {
    if (!u || !v || u->length != v->length) return 0;
    gf2_t sum = 0;
    size_t nbytes = (u->length + 7) / 8;
    for (size_t i = 0; i < nbytes; i++) {
        uint8_t b = u->bits[i] & v->bits[i];
        b ^= b >> 4; b ^= b >> 2; b ^= b >> 1;
        sum ^= (b & 1);
    }
    return sum;
}

/* Hamming weight: wt(v) = |{i : v_i = 1}|.
 * Defines the Hamming metric d(u,v) = wt(u XOR v).
 * For linear code C: minimum distance d = min{wt(c): c in C, c != 0}.
 * Complexity: O(n/wordsize). */
size_t gf2vec_weight(const gf2vec_t *v) {
    if (!v) return 0;
    size_t w = 0;
    size_t nbytes = (v->length + 7) / 8;
    for (size_t i = 0; i < nbytes; i++) {
        uint8_t b = v->bits[i];
        while (b) { w++; b &= b - 1; }  /* Kernighan popcount */
    }
    return w;
}

/* Hamming distance: d(u,v) = wt(u XOR v).
 * Sphere volume: V(n,t) = sum_{i=0}^{t} C(n,i).
 * Gilbert-Varshamov bound: maximum code size for given n,d. */
size_t gf2vec_distance(const gf2vec_t *u, const gf2vec_t *v) {
    if (!u || !v || u->length != v->length) return 0;
    size_t d = 0;
    size_t nbytes = (u->length + 7) / 8;
    for (size_t i = 0; i < nbytes; i++) {
        uint8_t diff = u->bits[i] ^ v->bits[i];
        while (diff) { d++; diff &= diff - 1; }
    }
    return d;
}

int gf2vec_is_zero(const gf2vec_t *v) {
    if (!v) return 1;
    size_t nbytes = (v->length + 7) / 8;
    for (size_t i = 0; i < nbytes; i++)
        if (v->bits[i]) return 0;
    return 1;
}

gf2vec_t* gf2vec_copy(const gf2vec_t *v) {
    if (!v) return NULL;
    gf2vec_t *cpy = gf2vec_alloc(v->length);
    if (!cpy) return NULL;
    size_t nbytes = (v->length + 7) / 8;
    memcpy(cpy->bits, v->bits, nbytes);
    return cpy;
}

/* Generate random vector uniformly from F_2^n.
 * Uses rand() for simplicity. Not cryptographically secure. */
gf2vec_t* gf2vec_random(size_t n) {
    gf2vec_t *v = gf2vec_alloc(n);
    if (!v) return NULL;
    size_t nbytes = (n + 7) / 8;
    for (size_t i = 0; i < nbytes; i++)
        v->bits[i] = (uint8_t)(rand() & 0xFF);
    if (n % 8) {
        uint8_t mask = (1u << (n % 8)) - 1;
        v->bits[nbytes - 1] &= mask;
    }
    return v;
}

int gf2vec_equal(const gf2vec_t *u, const gf2vec_t *v) {
    if (!u || !v) return (u == v);
    if (u->length != v->length) return 0;
    size_t nbytes = (u->length + 7) / 8;
    return memcmp(u->bits, v->bits, nbytes) == 0;
}

void gf2vec_print(const gf2vec_t *v) {
    if (!v) { printf("NULL\n"); return; }
    printf("F2^{%zu}: [", v->length);
    size_t lim = (v->length < 64) ? v->length : 64;
    for (size_t i = 0; i < lim; i++)
        printf("%d", gf2vec_get(v, i));
    if (v->length > 64) printf("...");
    printf("]\n");
}

/* ===================================================================
 * L3-L4: GF(2) Matrix Operations ? linear algebra over F_2
 *
 * Stored row-major as array of row pointers, each row = packed bits.
 * =================================================================== */

gf2mat_t* gf2mat_alloc(size_t rows, size_t cols) {
    if (rows == 0 || cols == 0) return NULL;
    gf2mat_t *M = (gf2mat_t*)malloc(sizeof(gf2mat_t));
    if (!M) return NULL;
    M->rows = rows;
    M->cols = cols;
    size_t row_bytes = (cols + 7) / 8;
    M->data = (uint8_t**)malloc(rows * sizeof(uint8_t*));
    if (!M->data) { free(M); return NULL; }
    int ok = 1;
    for (size_t i = 0; i < rows; i++) {
        M->data[i] = (uint8_t*)calloc(row_bytes, 1);
        if (!M->data[i]) { ok = 0; break; }
    }
    if (!ok) {
        for (size_t i = 0; i < rows; i++) free(M->data[i]);
        free(M->data); free(M);
        return NULL;
    }
    return M;
}

void gf2mat_free(gf2mat_t *M) {
    if (!M) return;
    if (M->data) {
        for (size_t i = 0; i < M->rows; i++) free(M->data[i]);
        free(M->data);
    }
    free(M);
}

gf2_t gf2mat_get(const gf2mat_t *M, size_t i, size_t j) {
    if (!M || i >= M->rows || j >= M->cols) return 0;
    return (M->data[i][j / 8] >> (j % 8)) & 1;
}

void gf2mat_set(gf2mat_t *M, size_t i, size_t j, gf2_t val) {
    if (!M || i >= M->rows || j >= M->cols) return;
    if (val & 1)
        M->data[i][j / 8] |= (1u << (j % 8));
    else
        M->data[i][j / 8] &= ~(1u << (j % 8));
}

const uint8_t* gf2mat_get_row(const gf2mat_t *M, size_t i) {
    if (!M || i >= M->rows) return NULL;
    return M->data[i];
}

void gf2mat_set_row(gf2mat_t *M, size_t i, const gf2vec_t *row) {
    if (!M || i >= M->rows || !row || row->length != M->cols) return;
    size_t row_bytes = (M->cols + 7) / 8;
    memcpy(M->data[i], row->bits, row_bytes);
}

/* Matrix-vector product: y = M * v over GF(2).
 * y_i = parity(M->row_i AND v). This is the encoding function:
 *   encode(m) = m * G  (row vector convention).
 * Complexity: O(rows*cols/wordsize). */
gf2vec_t* gf2mat_mul_vec(const gf2mat_t *M, const gf2vec_t *v) {
    if (!M || !v || M->cols != v->length) return NULL;
    gf2vec_t *y = gf2vec_alloc(M->rows);
    if (!y) return NULL;
    size_t row_bytes = (M->cols + 7) / 8;
    for (size_t i = 0; i < M->rows; i++) {
        gf2_t dot = 0;
        for (size_t b = 0; b < row_bytes; b++) {
            uint8_t x = M->data[i][b] & v->bits[b];
            x ^= x >> 4; x ^= x >> 2; x ^= x >> 1;
            dot ^= (x & 1);
        }
        gf2vec_set(y, i, dot);
    }
    return y;
}

/* Matrix multiplication: C = A * B over GF(2).
 * Uses B^T for efficient column access (O(1) per bit instead of O(cols)).
 * Complexity: O(rows*cols*result_cols/wordsize). */
gf2mat_t* gf2mat_mul(const gf2mat_t *A, const gf2mat_t *B) {
    if (!A || !B || A->cols != B->rows) return NULL;
    size_t r = A->rows, c = A->cols, k = B->cols;
    gf2mat_t *C = gf2mat_alloc(r, k);
    if (!C) return NULL;
    gf2mat_t *BT = gf2mat_transpose(B);
    if (!BT) { gf2mat_free(C); return NULL; }
    size_t c_bytes = (c + 7) / 8;
    for (size_t i = 0; i < r; i++) {
        for (size_t j = 0; j < k; j++) {
            gf2_t sum = 0;
            for (size_t b = 0; b < c_bytes; b++) {
                uint8_t x = A->data[i][b] & BT->data[j][b];
                x ^= x >> 4; x ^= x >> 2; x ^= x >> 1;
                sum ^= (x & 1);
            }
            gf2mat_set(C, i, j, sum);
        }
    }
    gf2mat_free(BT);
    return C;
}

/* Matrix addition over GF(2): C = A XOR B element-wise. */
gf2mat_t* gf2mat_add(const gf2mat_t *A, const gf2mat_t *B) {
    if (!A || !B || A->rows != B->rows || A->cols != B->cols) return NULL;
    gf2mat_t *C = gf2mat_alloc(A->rows, A->cols);
    if (!C) return NULL;
    size_t nbyte = (A->cols + 7) / 8;
    for (size_t i = 0; i < A->rows; i++)
        for (size_t b = 0; b < nbyte; b++)
            C->data[i][b] = A->data[i][b] ^ B->data[i][b];
    return C;
}

/* Matrix transpose: B = A^T. O(rows*cols). */
gf2mat_t* gf2mat_transpose(const gf2mat_t *A) {
    if (!A) return NULL;
    gf2mat_t *AT = gf2mat_alloc(A->cols, A->rows);
    if (!AT) return NULL;
    for (size_t i = 0; i < A->rows; i++)
        for (size_t j = 0; j < A->cols; j++)
            gf2mat_set(AT, j, i, gf2mat_get(A, i, j));
    return AT;
}

/* Horizontal concatenation: C = [A | B], requires matching row counts.
 * Used to build augmented matrices [M | I] for Gauss-Jordan inversion,
 * and to form systematic generator matrices G = [I_k | P]. */
gf2mat_t* gf2mat_concatenate(const gf2mat_t *A, const gf2mat_t *B) {
    if (!A || !B || A->rows != B->rows) return NULL;
    gf2mat_t *C = gf2mat_alloc(A->rows, A->cols + B->cols);
    if (!C) return NULL;
    for (size_t i = 0; i < A->rows; i++) {
        for (size_t j = 0; j < A->cols; j++)
            gf2mat_set(C, i, j, gf2mat_get(A, i, j));
        for (size_t j = 0; j < B->cols; j++)
            gf2mat_set(C, i, A->cols + j, gf2mat_get(B, i, j));
    }
    return C;
}

/* Extract submatrix from specified row and column ranges. */
gf2mat_t* gf2mat_submatrix(const gf2mat_t *M,
                           size_t r_start, size_t r_end,
                           size_t c_start, size_t c_end) {
    if (!M || r_start >= r_end || c_start >= c_end ||
        r_end > M->rows || c_end > M->cols) return NULL;
    size_t nr = r_end - r_start, nc = c_end - c_start;
    gf2mat_t *S = gf2mat_alloc(nr, nc);
    if (!S) return NULL;
    for (size_t i = 0; i < nr; i++)
        for (size_t j = 0; j < nc; j++)
            gf2mat_set(S, i, j,
                gf2mat_get(M, r_start + i, c_start + j));
    return S;
}

/* ===================================================================
 * L4: Gaussian elimination over GF(2) ? compute rank.
 *
 * Forward elimination with partial pivoting:
 *   For each column j = 0..c-1:
 *     1. Find pivot row i >= prow with M[i][j] = 1
 *     2. If found, swap row i with row prow
 *     3. XOR row prow into all other rows that have 1 in column j
 *
 * Rank = number of non-zero rows after elimination.
 *
 * Theorem (Rank-Nullity): For linear map T: F_2^n -> F_2^m
 * with matrix A (m*n), rank(A) + dim(ker A) = n.
 *
 * Corollary: n*n matrix invertible iff rank(M) = n.
 *
 * Complexity: O(rows*cols*min(rows,cols)).
 * Reference: Golub & Van Loan, Matrix Computations, 4th ed., Sec 2.4
 *   (adapted for GF(2) with XOR instead of scaling). */
size_t gf2mat_rank(gf2mat_t *M) {
    if (!M) return 0;
    size_t r = M->rows, c = M->cols;
    size_t rank_val = 0, prow = 0;
    for (size_t col = 0; col < c && prow < r; col++) {
        size_t pivot = prow;
        while (pivot < r && gf2mat_get(M, pivot, col) == 0) pivot++;
        if (pivot == r) continue;  /* 0-column, skip */
        if (pivot != prow) {
            uint8_t *tmp = M->data[prow];
            M->data[prow] = M->data[pivot];
            M->data[pivot] = tmp;
        }
        size_t rb = (c + 7) / 8;
        for (size_t i = 0; i < r; i++) {
            if (i != prow && gf2mat_get(M, i, col)) {
                for (size_t bb = 0; bb < rb; bb++)
                    M->data[i][bb] ^= M->data[prow][bb];
            }
        }
        prow++; rank_val++;
    }
    return rank_val;
}

/* ===================================================================
 * L4: Transform to systematic form [I_k | P].
 *
 * Gauss-Jordan elimination with column swaps for GF(2).
 * Returns 0 on success, -1 if matrix not full row rank.
 *
 * In McEliece: G is transformed to systematic form [I_k | P]
 * so that H = [P^T | I_{n-k}] is the parity-check matrix.
 *
 * Theorem: Every linear [n,k] code has an equivalent systematic
 * generator matrix (up to column permutation).
 * Reference: MacWilliams & Sloane (1977), Ch.5, Sec.3. */
int gf2mat_systematic_form(gf2mat_t *M) {
    if (!M) return -1;
    size_t rows = M->rows, cols = M->cols;
    size_t rb = (cols + 7) / 8;
    size_t prow = 0;
    for (size_t col = 0; col < cols && prow < rows; col++) {
        size_t pivot = prow;
        while (pivot < rows && gf2mat_get(M, pivot, col) == 0) pivot++;
        if (pivot == rows) {
            /* Try column swap with a later column that has a 1 in some row */
            int found = 0;
            for (size_t ac = col + 1; ac < cols; ac++) {
                size_t ap = prow;
                while (ap < rows && gf2mat_get(M, ap, ac) == 0) ap++;
                if (ap < rows) {
                    for (size_t i = 0; i < rows; i++) {
                        gf2_t t = gf2mat_get(M, i, col);
                        gf2mat_set(M, i, col, gf2mat_get(M, i, ac));
                        gf2mat_set(M, i, ac, t);
                    }
                    pivot = ap;
                    found = 1;
                    break;
                }
            }
            if (!found) return -1; /* rank < rows */
        }
        if (pivot != prow) {
            uint8_t *tmp = M->data[prow];
            M->data[prow] = M->data[pivot];
            M->data[pivot] = tmp;
        }
        for (size_t i = 0; i < rows; i++) {
            if (i != prow && gf2mat_get(M, i, col)) {
                for (size_t bb = 0; bb < rb; bb++)
                    M->data[i][bb] ^= M->data[prow][bb];
            }
        }
        prow++;
    }
    return (prow == rows) ? 0 : -1;
}

/* ===================================================================
 * L4: Inverse of square GF(2) matrix via [M | I_n] augmentation.
 *
 * Algorithm (Gauss-Jordan):
 *   1. Build augmented matrix [M | I_n]
 *   2. Forward elimination to get [I_n | M^(-1)]
 *   3. Extract right half as inverse
 *
 * Theorem: n*n matrix over GF(2) invertible <=> rank(M) = n.
 * Complexity: O(n^3).
 * Reference: Golub & Van Loan, Matrix Computations, 4th ed., Sec 3. */
gf2mat_t* gf2mat_inverse(const gf2mat_t *M) {
    if (!M || M->rows != M->cols) return NULL;
    size_t n = M->rows;
    gf2mat_t *I = gf2mat_identity(n);
    if (!I) return NULL;
    gf2mat_t *aug = gf2mat_concatenate(M, I);
    gf2mat_free(I);
    if (!aug) return NULL;
    size_t rb = (2 * n + 7) / 8;
    for (size_t col = 0; col < n; col++) {
        size_t pivot = col;
        while (pivot < n && gf2mat_get(aug, pivot, col) == 0) pivot++;
        if (pivot == n) { gf2mat_free(aug); return NULL; } /* singular */
        if (pivot != col) {
            uint8_t *tmp = aug->data[col];
            aug->data[col] = aug->data[pivot];
            aug->data[pivot] = tmp;
        }
        for (size_t i = 0; i < n; i++) {
            if (i != col && gf2mat_get(aug, i, col)) {
                for (size_t bb = 0; bb < rb; bb++)
                    aug->data[i][bb] ^= aug->data[col][bb];
            }
        }
    }
    gf2mat_t *inv = gf2mat_submatrix(aug, 0, n, n, 2 * n);
    gf2mat_free(aug);
    return inv;
}

gf2mat_t* gf2mat_copy(const gf2mat_t *M) {
    if (!M) return NULL;
    gf2mat_t *cpy = gf2mat_alloc(M->rows, M->cols);
    if (!cpy) return NULL;
    size_t rb = (M->cols + 7) / 8;
    for (size_t i = 0; i < M->rows; i++)
        memcpy(cpy->data[i], M->data[i], rb);
    return cpy;
}

int gf2mat_is_zero(const gf2mat_t *M) {
    if (!M) return 1;
    size_t rb = (M->cols + 7) / 8;
    for (size_t i = 0; i < M->rows; i++)
        for (size_t bb = 0; bb < rb; bb++)
            if (M->data[i][bb]) return 0;
    return 1;
}

gf2mat_t* gf2mat_random(size_t rows, size_t cols) {
    gf2mat_t *M = gf2mat_alloc(rows, cols);
    if (!M) return NULL;
    size_t rb = (cols + 7) / 8;
    for (size_t i = 0; i < rows; i++) {
        for (size_t b = 0; b < rb; b++)
            M->data[i][b] = (uint8_t)(rand() & 0xFF);
        if (cols % 8) {
            uint8_t mask = (1u << (cols % 8)) - 1;
            M->data[i][rb - 1] &= mask;
        }
    }
    return M;
}

gf2mat_t* gf2mat_identity(size_t n) {
    gf2mat_t *I = gf2mat_alloc(n, n);
    if (!I) return NULL;
    for (size_t i = 0; i < n; i++)
        gf2mat_set(I, i, i, 1);
    return I;
}

/* ===================================================================
 * L3-L5: Random n*n permutation matrix via Fisher-Yates shuffle.
 *
 * Permutation matrix P represents sigma: {0..n-1} -> {0..n-1}
 * where P[i][j] = 1 iff sigma(i) = j.
 *
 * Properties:
 *   - P^(-1) = P^T  (orthogonal)
 *   - Multiplication by P permutes columns: (A*P)[:,j] = A[:,sigma^(-1)(j)]
 *   - In GF(2), P^T has same effect as inverse permutation
 *
 * In McEliece: P scrambles column positions to hide the Goppa code
 * structure from an attacker who sees only G_pub = S*G*P.
 *
 * Fisher-Yates produces uniform random permutation.
 * Complexity: O(n) shuffle + O(n^2) matrix construction.
 * Reference: Knuth, TAOCP Vol.2, Algorithm P (Shuffling). */
gf2mat_t* gf2mat_permutation(size_t n) {
    gf2mat_t *P = gf2mat_alloc(n, n);
    if (!P) return NULL;
    size_t *sigma = (size_t*)malloc(n * sizeof(size_t));
    if (!sigma) { gf2mat_free(P); return NULL; }
    for (size_t i = 0; i < n; i++) sigma[i] = i;
    /* Fisher-Yates: for i from n-1 down to 1, swap sigma[i] with sigma[rand(i+1)] */
    for (size_t i = n - 1; i > 0; i--) {
        size_t j = (size_t)rand() % (i + 1);
        size_t t = sigma[i]; sigma[i] = sigma[j]; sigma[j] = t;
    }
    for (size_t i = 0; i < n; i++)
        gf2mat_set(P, i, sigma[i], 1);
    free(sigma);
    return P;
}

void gf2mat_print(const gf2mat_t *M) {
    if (!M) { printf("NULL matrix\n"); return; }
    printf("GF(2)^{%zux%zu}:\n", M->rows, M->cols);
    size_t mr = (M->rows < 16) ? M->rows : 16;
    size_t mc = (M->cols < 32) ? M->cols : 32;
    for (size_t i = 0; i < mr; i++) {
        printf("  ");
        for (size_t j = 0; j < mc; j++)
            printf("%d", gf2mat_get(M, i, j));
        if (mr < M->rows || mc < M->cols) printf("...");
        printf("\n");
    }
}

int gf2mat_equal(const gf2mat_t *A, const gf2mat_t *B) {
    if (!A || !B) return (A == B);
    if (A->rows != B->rows || A->cols != B->cols) return 0;
    size_t rb = (A->cols + 7) / 8;
    for (size_t i = 0; i < A->rows; i++)
        if (memcmp(A->data[i], B->data[i], rb) != 0) return 0;
    return 1;
}
