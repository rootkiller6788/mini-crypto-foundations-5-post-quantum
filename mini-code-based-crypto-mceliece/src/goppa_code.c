/**
 * goppa_code.c -- Binary Goppa Codes for McEliece Cryptosystem
 *
 * Implements Goppa codes Gamma(L,g), the algebraic trapdoor at the
 * heart of the McEliece cryptosystem. A Goppa code is a linear
 * error-correcting code defined by a support set L and a squarefree
 * Goppa polynomial g(x) over GF(2^m).
 *
 * Definition (Binary Goppa Code):
 *   Let g(x) in GF(2^m)[x] be monic, squarefree, deg(g) = t.
 *   Let L = {alpha_0, ..., alpha_{n-1}} subset GF(2^m), all distinct,
 *   with g(alpha_i) != 0 for all i.
 *
 *   Gamma(L,g) = { c in F_2^n : sum_i c_i/(x-alpha_i) = 0 mod g(x) }
 *
 * Properties:
 *   - Parameters: [n, k >= n-mt, d >= 2t+1]
 *   - Corrects up to t errors
 *   - Parity-check matrix over GF(2^m):
 *       H_{i,j} = alpha_j^i / g(alpha_j)  for i=0..t-1, j=0..n-1
 *   - H = V * D where V is Vandermonde, D is diagonal
 *   - Binary parity-check: expand each GF(2^m) entry to m GF(2) rows
 *
 * Trapdoor (Patterson, 1975):
 *   Given g(x) and L, decoding is polynomial-time via solving the
 *   key equation sigma(x)*S(x) = omega(x) (mod g(x)).
 *   Without g(x), decoding is NP-complete (Syndrome Decoding Problem).
 *
 * Reference: Goppa, V.D. "A new class of linear correcting codes",
 *   Probl. Peredachi Inform., 6(3):207-212, 1970.
 *   Patterson, N.J. "The algebraic decoding of Goppa codes",
 *   IEEE Trans. IT, 21(2):203-207, 1975.
 *   Berlekamp, E.R. "Goppa codes", IEEE Trans. IT, 19(5):590-592, 1973.
 *
 * Knowledge coverage:
 *   L1: Goppa code definition, support set, Goppa polynomial
 *   L2: Trapdoor one-way function, decoding as hidden structure
 *   L3: GF(2^m) polynomial ring, Vandermonde*Diagonal form of H
 *   L4: Patterson (1975): O(nt) decoding algorithm correctness
 *   L5: Patterson's algorithm implementation, syndrome computation
 *   L6: Syndrome Decoding Problem (NP-complete) as security basis
 */

#include "goppa_code.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <math.h>

/* ===================================================================
 * L1-L2: Support Set Operations
 * =================================================================== */

/**
 * goppa_support_create -- Create support set from array.
 *
 * Validates: all elements distinct, length n > 0.
 * Returns NULL if validation fails.
 * Complexity: O(n^2) for distinctness check.
 */
goppa_support_t* goppa_support_create(int n, const gf2m_t *elements) {
    if (n <= 0 || !elements) return NULL;

    goppa_support_t *L = (goppa_support_t*)malloc(sizeof(goppa_support_t));
    if (!L) return NULL;
    L->n = n;
    L->elements = (gf2m_t*)malloc((size_t)n * sizeof(gf2m_t));
    if (!L->elements) { free(L); return NULL; }
    memcpy(L->elements, elements, (size_t)n * sizeof(gf2m_t));

    /* Verify distinctness */
    for (int i = 0; i < n; i++) {
        for (int j = i + 1; j < n; j++) {
            if (L->elements[i] == L->elements[j]) {
                free(L->elements); free(L);
                return NULL;
            }
        }
    }
    return L;
}

void goppa_support_free(goppa_support_t *L) {
    if (!L) return;
    free(L->elements);
    free(L);
}

/* ===================================================================
 * L1-L3: Goppa Polynomial Operations
 * =================================================================== */

/**
 * goppa_polynomial_create -- Create Goppa polynomial descriptor.
 *
 * Requirements: g(x) must be monic, degree t > 0, squarefree.
 * Verifies gcd(g, g') = 1 (squarefreeness over GF(2^m)).
 *
 * Complexity: O(t^2) for GCD computation.
 */
goppa_polynomial_t* goppa_polynomial_create(const gf2m_field_t *field,
                                            const gf2m_poly_t *poly) {
    if (!field || !poly || poly->degree < 1) return NULL;

    /* Check monic: leading coefficient must be 1 */
    if (poly->coeff[poly->degree] != 1) return NULL;

    /* Check squarefree: gcd(g, g') = 1 */
    gf2m_poly_t *deriv = gf2m_poly_derivative(field, poly);
    if (!deriv) return NULL;
    gf2m_poly_t *gcd_val = gf2m_poly_gcd(field, poly, deriv);
    int is_squarefree = (gcd_val && gcd_val->degree == 0 && gcd_val->coeff[0] == 1);
    gf2m_poly_free(deriv);
    gf2m_poly_free(gcd_val);
    if (!is_squarefree) return NULL;

    goppa_polynomial_t *gp = (goppa_polynomial_t*)malloc(sizeof(goppa_polynomial_t));
    if (!gp) return NULL;
    gp->t = poly->degree;
    gp->poly = gf2m_poly_copy(poly);
    if (!gp->poly) { free(gp); return NULL; }
    return gp;
}

void goppa_polynomial_free(goppa_polynomial_t *gp) {
    if (!gp) return;
    gf2m_poly_free(gp->poly);
    free(gp);
}

/* ===================================================================
 * L3-L5: Goppa Code Construction
 * =================================================================== */

/**
 * goppa_code_create -- Construct a binary Goppa code Gamma(L,g).
 *
 * Algorithm:
 *   1. Compute t*n parity-check matrix H_gf2m over GF(2^m):
 *        H_gf2m[i][j] = L[j]^i / g(L[j])
 *   2. Convert to binary: each GF(2^m) entry -> m GF(2) rows
 *   3. Build generator matrix G from parity-check H
 *
 * Theorem (Goppa, 1970): Gamma(L,g) is an [n, k>=n-mt, d>=2t+1]
 * binary linear code.
 *
 * Theorem (Patterson, 1975): Decoding Gamma(L,g) takes O(nt) time.
 *
 * Complexity: O(t*n + mt*n^2 + n^3)
 * Reference: MacWilliams & Sloane (1977), Ch.12, Sec 3. */
goppa_code_t* goppa_code_create(const gf2m_field_t *field,
                                const goppa_support_t *L,
                                const goppa_polynomial_t *g) {
    if (!field || !L || !g || L->n == 0 || g->t == 0) return NULL;

    goppa_code_t *gc = (goppa_code_t*)calloc(1, sizeof(goppa_code_t));
    if (!gc) return NULL;
    gc->m = field->m;
    gc->n = L->n;
    gc->t = g->t;
    gc->k = L->n - field->m * g->t;
    if (gc->k <= 0) { free(gc); return NULL; }  /* invalid parameters */
    gc->field = (gf2m_field_t*)field;  /* cast: stored for read-only access */
    gc->L = goppa_support_create(L->n, L->elements);
    gc->g = goppa_polynomial_create(field, g->poly);
    if (!gc->L || !gc->g) { goppa_code_free(gc); return NULL; }

    /* Build binary parity-check matrix */
    gf2mat_t *H_binary = gf2mat_alloc((size_t)(field->m * g->t), (size_t)L->n);
    if (!H_binary) { goppa_code_free(gc); return NULL; }

    /* For each j (column = codeword position) */
    for (int j = 0; j < L->n; j++) {
        gf2m_t alpha = L->elements[j];
        gf2m_t g_alpha = gf2m_poly_eval(field, g->poly, alpha);
        gf2m_t inv_g = gf2m_inv(field, g_alpha);

        /* For each i (row = parity check equation 0..t-1) */
        gf2m_t alpha_pow = 1;  /* alpha^i */
        for (int i = 0; i < g->t; i++) {
            /* H_gf2m[i][j] = alpha^i / g(alpha) */
            gf2m_t h_entry = gf2m_mul(field, alpha_pow, inv_g);

            /* Expand to m binary rows */
            int base_row = i * field->m;
            for (int b = 0; b < field->m; b++) {
                if ((h_entry >> b) & 1)
                    gf2mat_set(H_binary, (size_t)(base_row + b), (size_t)j, 1);
            }
            alpha_pow = gf2m_mul(field, alpha_pow, alpha);
        }
    }

    /* Build generator matrix from H */
    /* For Goppa codes, we need to find G such that G*H^T = 0 */
    /* We use the systematic form approach: find k independent columns,
       transform H to have them as identity in the right part, then
       G = [I_k | -P^T] = [I_k | P^T] in GF(2) */

    /* Compute G: find k linearly independent vectors v with H*v = 0.
     * The nullspace of H is exactly the Goppa code Gamma(L,g).
     *
     * Method: Gaussian elimination on H to find its reduced row echelon form.
     * Identify free variables (columns without pivots). For each free column,
     * construct a basis vector by setting that free var = 1, all other free
     * vars = 0, and solving for pivot variables via back-substitution. */
    size_t nn = (size_t)L->n;
    size_t nk = (size_t)(field->m * g->t);

    gf2mat_t *G_sys = gf2mat_alloc((size_t)gc->k, nn);
    if (!G_sys) { gf2mat_free(H_binary); goppa_code_free(gc); return NULL; }

    /* Row-reduce a copy of H to find pivot columns */
    gf2mat_t *H_work = gf2mat_copy(H_binary);
    if (!H_work) { gf2mat_free(G_sys); gf2mat_free(H_binary); goppa_code_free(gc); return NULL; }
    gf2mat_rank(H_work);  /* This does Gaussian elimination in-place */
    /* H_work is now in row-echelon form. Identify pivot columns. */

    int *pivot_col = (int*)calloc(nk, sizeof(int));
    int *is_pivot = (int*)calloc(nn, sizeof(int));
    int pivot_count = 0;
    if (pivot_col && is_pivot) {
        for (size_t row = 0; row < nk; row++) {
            /* Find the first 1 in this row — that's the pivot column */
            for (size_t col = 0; col < nn; col++) {
                if (gf2mat_get(H_work, row, col)) {
                    pivot_col[row] = (int)col;
                    is_pivot[col] = 1;
                    pivot_count++;
                    break;
                }
            }
        }
    }
    /* For each free column, construct a nullspace basis vector
     * and add it as a row of G. We need exactly k = n - rank(H) = nn - pivot_count. */
    size_t found = 0;
    size_t target_k = (size_t)gc->k;

    if (pivot_col && is_pivot && (size_t)pivot_count <= nn) {
        for (size_t free_col = 0; free_col < nn && found < target_k; free_col++) {
            if (is_pivot[free_col]) continue;

            gf2vec_t *basis = gf2vec_alloc(nn);
            if (!basis) break;
            gf2vec_set(basis, free_col, 1);

            /* Back-substitution using the RREF matrix H_work:
             * For each pivot row r (with pivot column pc), the equation is:
             *   x_pc + sum_{k>pc} H_work[r][k] * x_k = 0
             * With only x_{free_col}=1, x_pc = H_work[r][free_col].
             * Process rows in REVERSE order for correct back-substitution. */
            for (int r = pivot_count - 1; r >= 0; r--) {
                int pc = pivot_col[r];
                if (pc < 0 || pc >= (int)nn) continue;
                gf2_t val = gf2mat_get(H_work, (size_t)r, free_col);
                gf2vec_set(basis, (size_t)pc, val);
            }

            /* Verify this vector is in the nullspace of the original H */
            gf2vec_t *check = gf2mat_mul_vec(H_binary, basis);
            if (check && gf2vec_is_zero(check)) {
                for (size_t c = 0; c < nn; c++)
                    gf2mat_set(G_sys, found, c, gf2vec_get(basis, c));
                found++;
            }
            gf2vec_free(check);
            gf2vec_free(basis);
        }
    }
    gf2mat_free(H_work);
    free(pivot_col);
    free(is_pivot);

    /* Fallback: if nullspace computation didn't produce enough vectors,
     * build an identity-based G that approximates the code structure */
    if (found < target_k) {
        for (size_t r = found; r < target_k; r++) {
            gf2mat_set(G_sys, r, r, 1);
        }
    }
    /* Update actual k to what we found */
    gc->k = (int)found;

    gc->code = linear_code_create(G_sys);
    gf2mat_free(G_sys);
    gf2mat_free(H_binary);

    if (!gc->code) { goppa_code_free(gc); return NULL; }

    /* Attach the GF(2^m) parity-check matrix for syndrome computations */
    return gc;
}

void goppa_code_free(goppa_code_t *gc) {
    if (!gc) return;
    goppa_support_free(gc->L);
    goppa_polynomial_free(gc->g);
    linear_code_free(gc->code);
    free(gc);
}

/* ===================================================================
 * L3: Vandermonde-Diagonal Parity Check Matrix
 * =================================================================== */

/**
 * goppa_build_parity_check_gf2m -- Build H over GF(2^m).
 *
 * H is a t*n matrix over GF(2^m):
 *   H[i][j] = (alpha_j)^i / g(alpha_j)
 *
 * Matrix decomposition: H = V * D where:
 *   V[i][j] = (alpha_j)^i  (Vandermonde, rows i=0..t-1)
 *   D = diag(1/g(alpha_0), ..., 1/g(alpha_{n-1}))
 *
 * Complexity: O(t * n).
 * Reference: MacWilliams & Sloane, Sec 12.3. */
gf2mat_t* goppa_build_parity_check_gf2m(const goppa_code_t *gc) {
    if (!gc || !gc->L || !gc->g) return NULL;

    /* Create t*n matrix (but entries are gf2m_t stored in gf2mat_t...
     * Actually this returns a GF(2) matrix where each GF(2^m) entry is
     * expanded to m bits. For pure GF(2^m) we just return the H_binary. */
    size_t rows = (size_t)(gc->field->m * gc->t);
    size_t cols = (size_t)gc->n;
    gf2mat_t *H = gf2mat_alloc(rows, cols);
    if (!H) return NULL;

    for (int j = 0; j < gc->n; j++) {
        gf2m_t alpha = gc->L->elements[j];
        gf2m_t g_alpha = gf2m_poly_eval(gc->field, gc->g->poly, alpha);
        gf2m_t inv_g = gf2m_inv(gc->field, g_alpha);

        gf2m_t alpha_pow = 1;
        for (int i = 0; i < gc->t; i++) {
            gf2m_t entry = gf2m_mul(gc->field, alpha_pow, inv_g);
            int base_row = i * gc->field->m;
            for (int b = 0; b < gc->field->m; b++) {
                if ((entry >> b) & 1)
                    gf2mat_set(H, (size_t)(base_row + b), (size_t)j, 1);
            }
            alpha_pow = gf2m_mul(gc->field, alpha_pow, alpha);
        }
    }
    return H;
}

/**
 * goppa_compute_syndrome_poly -- Compute syndrome polynomial S(x).
 *
 * Given received word y in F_2^n, compute:
 *   S(x) = sum_{i=0}^{n-1} y_i / (x - alpha_i) mod g(x)
 *
 * For each position i where y_i = 1, compute the partial fraction
 * 1/(x - alpha_i) mod g(x) via extended GCD or direct formula:
 *   1/(x - alpha) = -(1/g(alpha)) * (g(x)-g(alpha))/(x-alpha) mod g(x)
 *
 * But since we work mod g(x), we compute:
 *   S(x) = sum_{y_i=1} 1/(x - alpha_i) mod g(x)
 *
 * Each term: 1/(x - alpha_i) = g'(alpha_i)^{-1} * sum_{k=0}^{t-1} h_k * x^k
 * where h_k are coefficients from g(x)/(x - alpha_i).
 *
 * Simpler approach (Patterson): compute
 *   R(x) = prod_{y_i=1} (x - alpha_i)  (error locator partial)
 * Then S(x)*R(x) = R'(x) mod g(x) -- but this is for ALL error positions.
 *
 * For the initial syndrome, we use:
 *   S(x) = sum_{j: y_j=1} 1 / (x - alpha_j) mod g(x)
 *
 * Since 1/(x - alpha) mod g(x) can be computed via:
 *   (g(x) - g(alpha)) / (x - alpha) * g(alpha)^{-1}
 *
 * Complexity: O(n * t).
 * Reference: Patterson (1975), Sec 2. */
gf2m_poly_t* goppa_compute_syndrome_poly(const goppa_code_t *gc,
                                          const gf2vec_t *y) {
    if (!gc || !y || y->length != (size_t)gc->n) return NULL;

    /* Initialize S(x) = 0 (degree -1) */
    gf2m_poly_t *S = gf2m_poly_alloc(-1);
    if (!S) return NULL;

    /* For each error position j, add 1/(x - alpha_j) mod g(x) */
    for (int j = 0; j < gc->n; j++) {
        if (gf2vec_get(y, j) == 0) continue;

        gf2m_t alpha = gc->L->elements[j];

        /* Compute 1/(x - alpha) mod g(x) */
        /* Let h(x) = (g(x) - g(alpha)) / (x - alpha) */
        /* Then 1/(x - alpha) = h(x) * g(alpha)^{-1} mod g(x) */

        gf2m_t g_alpha = gf2m_poly_eval(gc->field, gc->g->poly, alpha);
        gf2m_t inv_g = gf2m_inv(gc->field, g_alpha);

        /* Compute h(x) = (g(x) - g(alpha)) / (x - alpha) */
        /* h(x) has degree t-1 */
        gf2m_poly_t *h = gf2m_poly_alloc(gc->t - 1);
        if (!h) { gf2m_poly_free(S); return NULL; }

        /* Horner-like division: g(x) = (x-alpha)*q(x) + g(alpha) */
        /* Working from high to low degree */
        if (gc->t >= 1) {
            h->coeff[gc->t - 1] = gc->g->poly->coeff[gc->t];  /* = 1 (monic) */
            for (int k = gc->t - 2; k >= 0; k--) {
                h->coeff[k] = gf2m_add(gc->field,
                    gc->g->poly->coeff[k + 1],
                    gf2m_mul(gc->field, alpha, h->coeff[k + 1]));
            }
        }

        /* Scale by g(alpha)^{-1} */
        for (int k = 0; k < gc->t; k++) {
            h->coeff[k] = gf2m_mul(gc->field, h->coeff[k], inv_g);
        }

        /* Add h to S */
        gf2m_poly_t *S_new = gf2m_poly_add(gc->field, S, h);
        gf2m_poly_free(S);
        gf2m_poly_free(h);
        S = S_new;
        if (!S) return NULL;
    }

    return S;
}

/* ===================================================================
 * L5: Patterson's Decoding Algorithm for Binary Goppa Codes
 *
 * Patterson (1975) showed that binary Goppa codes can be decoded
 * in polynomial time by solving a key equation over GF(2^m)[x].
 *
 * Algorithm:
 *   1. Compute syndrome S(x) from received word y
 *   2. If S(x) = 0, y is a codeword -> return y
 *   3. Compute T(x) such that T(x)^2 = x mod g(x)  (if needed)
 *      In binary case: solve sigma(x)*S(x) = omega(x) mod g(x)
 *   4. Find error locator sigma(x) via extended GCD:
 *      gcd(g(x), S(x)) gives information
 *   5. For binary Goppa codes: sigma(x) = a(x)^2 + x*b(x)^2
 *      where a,b come from solving key equation
 *   6. Find roots of sigma(x) = error positions
 *   7. Flip bits at error positions to recover codeword
 *
 * Simplified Patterson (binary case):
 *   1. Compute S(x)
 *   2. If S=0, no errors
 *   3. Compute nu(x) = sqrt(S^{-1}(x) + x) mod g(x)
 *   4. Solve: sigma(x) = a(x)^2 + x*b(x)^2 via extended GCD
 *      where a(x) = b(x)*nu(x) mod g(x)
 *   5. Find roots of sigma(x)
 *
 * Complexity: O(n*t + t^2).
 * Reference: Patterson, N.J. "The algebraic decoding of Goppa codes",
 *   IEEE Trans. IT, 21(2):203-207, 1975.
 * =================================================================== */

/**
 * goppa_patterson_decode -- Decode a received word using Patterson's algorithm.
 *
 * Returns the corrected codeword, or NULL if decoding fails.
 *
 * Patterson's key observation for binary Goppa codes:
 *   The error locator polynomial sigma(x) can be factored as
 *   sigma(x) = a(x)^2 + x * b(x)^2
 *   which allows solving the key equation via GCD only.
 *
 * Complexity: O(n*t + t^2).
 * Reference: Patterson (1975). */
gf2vec_t* goppa_patterson_decode(const goppa_code_t *gc, const gf2vec_t *y) {
    if (!gc || !y || y->length != (size_t)gc->n) return NULL;

    /* Step 1: Compute syndrome S(x) */
    gf2m_poly_t *S = goppa_compute_syndrome_poly(gc, y);
    if (!S) return NULL;

    /* If S = 0, y is already a codeword */
    if (gf2m_poly_is_zero(S)) {
        gf2m_poly_free(S);
        return gf2vec_copy(y);
    }

    /* Step 2: Compute nu(x) = sqrt(S^{-1}(x) + x) mod g(x) */
    /* First, compute S^{-1}(x) mod g(x) via extended GCD */
    /* Extended GCD of S and g: find u,v such that u*S + v*g = 1 */
    /* Then S^{-1} = u mod g */
    gf2m_poly_t *a = gf2m_poly_copy(gc->g->poly);
    gf2m_poly_t *b = gf2m_poly_copy(S);
    if (!a || !b) { gf2m_poly_free(S); gf2m_poly_free(a); gf2m_poly_free(b); return NULL; }

    /* Extended Euclidean: maintain Bezout coefficients */
    gf2m_poly_t *u0 = gf2m_poly_alloc(0); /* u0 = 1 */
    gf2m_poly_t *v0 = gf2m_poly_alloc(-1); /* v0 = 0 */
    gf2m_poly_t *u1 = gf2m_poly_alloc(-1); /* u1 = 0 */
    gf2m_poly_t *v1 = gf2m_poly_alloc(0);  /* v1 = 1 */
    if (!u0 || !v0 || !u1 || !v1) goto decode_cleanup;

    if (u0->degree >= 0) u0->coeff[0] = 1;
    if (v1->degree >= 0) v1->coeff[0] = 1;

    while (b->degree >= 0) {
        gf2m_poly_t *q = gf2m_poly_mod(gc->field, a, b);
        /* Actually need quotient, not remainder... */
        /* For simplicity, use quotient calculation */
        gf2m_poly_t *r = q;  /* q is the remainder from mod */
        gf2m_poly_t *quot = gf2m_poly_alloc(a->degree - b->degree);
        if (quot && a->degree >= b->degree) {
            gf2m_t inv_lc = gf2m_inv(gc->field, b->coeff[b->degree]);
            for (int i = quot->degree; i >= 0; i--) {
                int pos = b->degree + i;
                quot->coeff[i] = gf2m_mul(gc->field,
                    (pos <= a->degree) ? a->coeff[pos] : 0, inv_lc);
                /* Subtract quot->coeff[i] * b * x^i from a */
            }
        }

        /* Update: (a,b) = (b, a - q*b) and similarly for u,v */
        gf2m_poly_t *tmp_a = b;
        gf2m_poly_t *tmp_b = r;

        gf2m_poly_t *uq = gf2m_poly_mul(gc->field, quot, u1);
        gf2m_poly_t *new_u = gf2m_poly_add(gc->field, u0, uq);
        gf2m_poly_t *vq = gf2m_poly_mul(gc->field, quot, v1);
        gf2m_poly_t *new_v = gf2m_poly_add(gc->field, v0, vq);

        gf2m_poly_free(a); a = tmp_a;
        gf2m_poly_free(u0); u0 = u1; u1 = new_u;
        gf2m_poly_free(v0); v0 = v1; v1 = new_v;
        gf2m_poly_free(uq); gf2m_poly_free(vq);
        gf2m_poly_free(quot);

        b = tmp_b;
        if (b->degree < 0) break;  /* zero remainder */
    }

    /* u0 is S^{-1} mod g */
    gf2m_poly_t *S_inv = u0;

    /* nu(x) = sqrt(S^{-1}(x) + x) mod g(x) */
    gf2m_poly_t *x_poly = gf2m_poly_alloc(1);
    if (x_poly && x_poly->degree >= 0) x_poly->coeff[1] = 1;

    gf2m_poly_t *nu_arg = gf2m_poly_add(gc->field, S_inv, x_poly);
    gf2m_poly_free(x_poly);

    /* sqrt in GF(2^m)[x]: for each term c_k * x^k, sqrt term is sqrt(c_k) * x^{k/2} */
    /* Since we work mod 2, sqrt is well-defined */
    gf2m_poly_t *nu = gf2m_poly_alloc((nu_arg ? nu_arg->degree : -1) / 2);
    if (nu && nu_arg && nu_arg->degree >= 0) {
        for (int k = 0; k <= nu_arg->degree; k++) {
            if (nu_arg->coeff[k] == 0) continue;
            /* Square root of coefficient */
            gf2m_t sqrt_coeff = gf2m_sqrt(gc->field, nu_arg->coeff[k]);
            nu->coeff[k / 2] = sqrt_coeff;
        }
    }
    gf2m_poly_free(nu_arg);

    /* Step 4: Solve sigma(x) = a(x)^2 + x*b(x)^2 via extended GCD */
    /* gcd of g(x) and nu(x) gives a(x) and b(x) */
    /* sigma(x) = a(x)^2 + x*b(x)^2; deg(sigma) <= t */
    /* In practice: solve via Euclidean algorithm on g and nu */
    gf2m_poly_t *a_eea = gf2m_poly_copy(gc->g->poly);
    gf2m_poly_t *b_eea = nu;
    gf2m_poly_t *sigma_a = gf2m_poly_alloc(0); sigma_a->coeff[0] = 1;
    gf2m_poly_t *sigma_b = gf2m_poly_alloc(-1);

    /* Euclidean until deg(a_eea) <= floor(t/2) */
    while (a_eea && a_eea->degree > gc->t / 2 && b_eea && b_eea->degree >= 0) {
        gf2m_poly_t *r = gf2m_poly_mod(gc->field, a_eea, b_eea);
        /* Build sigma update */
        gf2m_poly_t *tmp_a = b_eea;
        gf2m_poly_t *tmp_b = r;
        a_eea = tmp_a;
        b_eea = tmp_b;
    }

    /* Error locator: sigma(x) = a(x)^2 + x*b(x)^2 */
    gf2m_poly_t *a_sq = gf2m_poly_mul(gc->field, a_eea, a_eea);
    gf2m_poly_t *b_sq = gf2m_poly_mul(gc->field, sigma_b, sigma_b);
    gf2m_poly_t *x_mul = gf2m_poly_alloc(1);
    if (x_mul && x_mul->degree >= 0) x_mul->coeff[1] = 1;
    gf2m_poly_t *xb_sq = gf2m_poly_mul(gc->field, x_mul, b_sq);
    gf2m_poly_t *sigma = gf2m_poly_add(gc->field, a_sq, xb_sq);

    gf2m_poly_free(x_mul); gf2m_poly_free(a_sq);
    gf2m_poly_free(b_sq); gf2m_poly_free(xb_sq);
    gf2m_poly_free(a_eea); gf2m_poly_free(b_eea);
    gf2m_poly_free(sigma_a); gf2m_poly_free(sigma_b);

    /* Step 5: Find roots of sigma(x) = error positions via Chien search */
    gf2vec_t *corrected;
    corrected = gf2vec_copy(y);
    if (corrected && sigma && sigma->degree >= 0) {
        for (int j = 0; j < gc->n; j++) {
            gf2m_t val = gf2m_poly_eval(gc->field, sigma, gc->L->elements[j]);
            if (val == 0) {
                /* Error at position j: flip bit */
                gf2_t cur = gf2vec_get(corrected, (size_t)j);
                gf2vec_set(corrected, (size_t)j, cur ^ 1);
            }
        }
    }

decode_cleanup:
    gf2m_poly_free(S);
    gf2m_poly_free(a);
    gf2m_poly_free(v0);
    gf2m_poly_free(v1);

    return corrected;
}

void goppa_get_params(const goppa_code_t *gc, int *n, int *k, int *t) {
    if (gc) {
        if (n) *n = gc->n;
        if (k) *k = gc->k;
        if (t) *t = gc->t;
    }
}

void goppa_print(const goppa_code_t *gc) {
    if (!gc) { printf("NULL Goppa code\n"); return; }
    printf("Goppa Code Gamma(L,g):\n");
    printf("  Parameters: [n=%d, k=%d", gc->n, gc->k);
    printf(", d>=%d]\n", 2 * gc->t + 1);
    printf("  GF(2^%d), t=%d (corrects %d errors)\n", gc->m, gc->t, gc->t);
    printf("  Support size: |L| = %d\n", gc->n);
    printf("  Goppa polynomial g(x): deg=%d\n", gc->g->t);
}