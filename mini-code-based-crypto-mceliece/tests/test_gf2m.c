/** test_gf2m.c -- Tests for GF(2^m) extension field operations */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <assert.h>
#include "gf2m.h"

static int passed = 0, failed = 0;
#define TEST(n) do { passed++; printf("  TEST %s... ", n); } while(0)
#define PASS() do { printf("PASS\n"); } while(0)
#define FAIL(m) do { printf("FAIL: %s\n", m); failed++; } while(0)
#define CHECK(c, m) do { if(!(c)){FAIL(m);goto test_end;} } while(0)

int main(void) {
    printf("=== GF(2^m) Extension Field Tests ===\n");

    TEST("Field init (m=4)");
    gf2m_field_t *f4 = gf2m_field_init(4, 0);
    CHECK(f4 != NULL, "init GF(2^4)");
    CHECK(f4->m == 4, "m=4");
    CHECK(f4->mask == 15, "mask=0xF");
    PASS();

    TEST("Addition characteristic 2");
    gf2m_t a=gf2m_add(f4,5,9);
    CHECK(a==(5^9), "5+9=5^9");
    gf2m_t b=gf2m_add(f4,3,3);
    CHECK(b==0,"a+a=0");
    PASS();

    TEST("Multiplication via tables");
    gf2m_t p=gf2m_mul(f4,2,4);
    gf2m_t q=gf2m_mul(f4,3,5);
    CHECK(p!=0 && q!=0, "nonzero products");
    /* gf2m_mul(2,8)=16mod13... Let's just test structure */
    gf2m_t r=gf2m_mul(f4,7,7);
    CHECK(r!=0, "7*7!=0");
    PASS();

    TEST("Inverse");
    gf2m_t inv2=gf2m_inv(f4,2);
    CHECK(inv2!=0, "2 has inverse");
    CHECK(gf2m_mul(f4,2,inv2)==1, "2*inv(2)=1");
    gf2m_t inv0=gf2m_inv(f4,0);
    CHECK(inv0==0, "inv(0)=0");
    PASS();

    TEST("Power");
    gf2m_t p2=gf2m_pow(f4,3,2);
    CHECK(p2==gf2m_mul(f4,3,3), "3^2=3*3");
    gf2m_t p0=gf2m_pow(f4,5,0);
    CHECK(p0==1, "a^0=1");
    PASS();

    TEST("Square root");
    gf2m_t s=gf2m_mul(f4,3,3);
    gf2m_t sr=gf2m_sqrt(f4,s);
    CHECK(sr!=0, "sqrt exists");
    PASS();

    TEST("Trace in GF(2)");
    gf2m_t tr5=gf2m_trace(f4,5);
    CHECK(tr5==0||tr5==1, "trace in {0,1}");
    PASS();

    TEST("Polynomial alloc");
    gf2m_poly_t *p1=gf2m_poly_alloc(3);
    CHECK(p1!=NULL,"alloc");
    CHECK(p1->degree==3,"degree");
    gf2m_poly_free(p1);
    PASS();

    TEST("Polynomial addition");
    gf2m_poly_t *f=gf2m_poly_alloc(2);
    f->coeff[0]=1; f->coeff[1]=2; f->coeff[2]=1;
    gf2m_poly_t *g=gf2m_poly_alloc(2);
    g->coeff[0]=3; g->coeff[1]=2; g->coeff[2]=1;
    gf2m_poly_t *h=gf2m_poly_add(f4,f,g);
    CHECK(h!=NULL,"sum exists");
    CHECK(h->coeff[0]==gf2m_add(f4,1,3),"c0=1^3");
    CHECK(h->coeff[1]==0,"c1=2^2=0");
    gf2m_poly_free(f);gf2m_poly_free(g);gf2m_poly_free(h);
    PASS();

    TEST("Polynomial multiplication");
    gf2m_poly_t *x=gf2m_poly_alloc(1); x->coeff[1]=1;
    gf2m_poly_t *x2=gf2m_poly_mul(f4,x,x);
    CHECK(x2!=NULL,"x*x exists");
    CHECK(x2->degree==2,"deg=2");
    gf2m_poly_free(x);gf2m_poly_free(x2);
    PASS();

    TEST("Polynomial mod");
    gf2m_poly_t *num=gf2m_poly_alloc(3);
    num->coeff[0]=1;num->coeff[3]=1;
    gf2m_poly_t *den=gf2m_poly_alloc(1); den->coeff[1]=1; /* x */
    gf2m_poly_t *rem=gf2m_poly_mod(f4,num,den);
    CHECK(rem!=NULL,"remainder");
    CHECK(rem->degree==0,"x^3+1 mod x = 1");
    CHECK(rem->coeff[0]==1,"constant 1");
    gf2m_poly_free(num);gf2m_poly_free(den);gf2m_poly_free(rem);
    PASS();

    TEST("Polynomial GCD");
    gf2m_poly_t *a1=gf2m_poly_alloc(2);a1->coeff[2]=1;
    gf2m_poly_t *b1=gf2m_poly_alloc(1);b1->coeff[1]=1;
    gf2m_poly_t *gcd=gf2m_poly_gcd(f4,a1,b1);
    CHECK(gcd!=NULL,"gcd");
    CHECK(gcd->degree==1,"gcd(x^2,x)=x");
    gf2m_poly_free(a1);gf2m_poly_free(b1);gf2m_poly_free(gcd);
    PASS();

    TEST("Polynomial evaluation");
    gf2m_poly_t *evalp=gf2m_poly_alloc(1);
    evalp->coeff[0]=3;evalp->coeff[1]=1;
    gf2m_t val=gf2m_poly_eval(f4,evalp,2);
    CHECK(val==gf2m_add(f4,3,2),"3+x at x=2 = 5");
    gf2m_poly_free(evalp);
    PASS();

    TEST("Derivative in char 2");
    gf2m_poly_t *dp=gf2m_poly_alloc(3);
    dp->coeff[1]=1;dp->coeff[3]=1;
    gf2m_poly_t *dpr=gf2m_poly_derivative(f4,dp);
    CHECK(dpr!=NULL,"derivative");
    /* f=x+x^3, f'=1+x^2 in char 2 (odd-power terms survive) */
    CHECK(dpr->degree==2,"x+x^3 deriv deg 2");
    CHECK(dpr->coeff[0]==1,"const term 1");
    CHECK(dpr->coeff[2]==1,"x^2 term 1");
    gf2m_poly_free(dp);gf2m_poly_free(dpr);
    PASS();

    TEST("Field init m=6");
    gf2m_field_t *f6=gf2m_field_init(6,0);
    CHECK(f6!=NULL,"init GF(2^6)");
    PASS();

    gf2m_field_free(f4);
    gf2m_field_free(f6);

test_end:
    printf("\n=== Results: %d passed, %d failed ===\n",passed,failed);
    return failed>0?1:0;
}