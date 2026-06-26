/**
 * @file field_arithmetic_demo.c
 * @brief Demonstrates F_p and F_{p^2} arithmetic
 *
 * Shows all field operations used in SIKE:
 * - Modular arithmetic: add, sub, mul, sqr, inv, div
 * - Barrett and Montgomery reduction
 * - F_{p^2} operations: the quadratic extension field
 *
 * Build: make examples
 * Run:   ./build/field_arithmetic_demo
 */

#include "../include/fp2.h"
#include <stdio.h>

int main(void) {
    fp_t p = 431;
    printf("=== F_p Arithmetic (p = 431) ===\n\n");

    /* Basic operations */
    printf("Addition:  200 + 300 = %llu mod 431\n",
           (unsigned long long)fp_add(200, 300, p));
    printf("Subtraction: 10 - 20 = %llu mod 431\n",
           (unsigned long long)fp_sub(10, 20, p));
    printf("Multiplication: 50 * 20 = %llu mod 431\n",
           (unsigned long long)fp_mul(50, 20, p));
    printf("Square: 17^2 = %llu mod 431\n",
           (unsigned long long)fp_sqr(17, p));

    /* Exponentiation */
    printf("\nExponentiation:\n");
    printf("2^0 = %llu\n", (unsigned long long)fp_pow(2, 0, p));
    printf("2^8 = %llu\n", (unsigned long long)fp_pow(2, 8, p));
    printf("Fermat check: 5^430 ≡ %llu (should be 1)\n",
           (unsigned long long)fp_pow(5, p - 1, p));

    /* Modular inverse */
    printf("\nModular Inverse:\n");
    fp_t inv_3 = fp_inv(3, p);
    printf("inv(3) = %llu  → 3 * %llu mod 431 = %llu (should be 1)\n",
           (unsigned long long)inv_3, (unsigned long long)inv_3,
           (unsigned long long)fp_mul(3, inv_3, p));

    /* Modular division */
    printf("\nModular Division: 10/3 = 10 * inv(3) = %llu mod 431\n",
           (unsigned long long)fp_div(10, 3, p));

    /* Euler's criterion and square roots */
    printf("\nQuadratic Residuosity:\n");
    printf("Is 4 a square? %s\n", fp_is_square(4, p) ? "yes" : "no");
    printf("Is 9 a square? %s\n", fp_is_square(9, p) ? "yes" : "no");
    fp_t r;
    fp_sqrt(&r, 4, p);
    printf("sqrt(4) = ±%llu (check: %llu^2 = %llu mod 431)\n",
           (unsigned long long)r, (unsigned long long)r,
           (unsigned long long)fp_sqr(r, p));

    /* Barrett reduction */
    printf("\nBarrett Reduction:\n");
    barrett_ctx_t bctx;
    barrett_init(&bctx, p);
    printf("100000 mod 431 = %llu (via Barrett)\n",
           (unsigned long long)barrett_reduce(&bctx, 100000));

    /* Extended GCD */
    printf("\nExtended GCD:\n");
    fp_t s, t;
    fp_t g = fp_xgcd(&s, &t, 240, 46);
    printf("gcd(240,46) = %llu,  coefficients: %llu*240 + %llu*46 = %llu\n",
           (unsigned long long)g, (unsigned long long)s, (unsigned long long)t,
           (unsigned long long)(s*240 + t*46));

    /* ===== F_{p^2} Arithmetic ===== */
    printf("\n=== F_{p^2} Arithmetic (Extension F_p[i]/(i^2+1)) ===\n\n");

    fp2_t a = fp2_make(10, 20);  /* 10 + 20i */
    fp2_t b = fp2_make(30, 40);  /* 30 + 40i */
    fp2_t result;

    fp2_add(&result, &a, &b, p);
    printf("(10+20i) + (30+40i) = (%llu + %llu*i)\n",
           (unsigned long long)result.re, (unsigned long long)result.im);

    fp2_mul(&result, &a, &b, p);
    printf("(10+20i) * (30+40i) = (%llu + %llu*i)\n",
           (unsigned long long)result.re, (unsigned long long)result.im);

    fp2_t c = fp2_make(2, 0);
    fp2_inv(&result, &c, p);
    printf("inv(2+0i) = (%llu + %llu*i)\n",
           (unsigned long long)result.re, (unsigned long long)result.im);

    fp2_frob(&result, &a, p);
    printf("Frobenius(10+20i) = (%llu + %llu*i) = conjugate\n",
           (unsigned long long)result.re, (unsigned long long)result.im);

    fp2_sqr(&result, &a, p);
    printf("(10+20i)^2 = (%llu + %llu*i)\n",
           (unsigned long long)result.re, (unsigned long long)result.im);

    fp_t norm = fp2_norm(&a, p);
    printf("Norm(10+20i) = 10^2 + 20^2 ≡ %llu mod 431\n",
           (unsigned long long)norm);

    printf("\n=== Done ===\n");
    return 0;
}
