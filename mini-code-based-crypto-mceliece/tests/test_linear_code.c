/** test_linear_code.c -- Tests for binary linear codes */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <assert.h>
#include "linear_code.h"

static int passed=0,failed=0;
#define TEST(n) do{passed++;printf("  TEST %s... ",n);}while(0)
#define PASS() do{printf("PASS\n");}while(0)
#define FAIL(m) do{printf("FAIL: %s\n",m);failed++;}while(0)
#define CHECK(c,m) do{if(!(c)){FAIL(m);goto test_end;}}while(0)

int main(void){
    srand((unsigned)time(NULL));
    printf("=== Linear Code Tests ===\n");

    TEST("Create systematic [4,2] code");
    gf2mat_t *G=gf2mat_alloc(2,4);
    gf2mat_set(G,0,0,1); gf2mat_set(G,0,2,1); gf2mat_set(G,0,3,1);
    gf2mat_set(G,1,1,1); gf2mat_set(G,1,2,1); gf2mat_set(G,1,3,0);
    linear_code_t *code=linear_code_create(G);
    CHECK(code!=NULL,"code created");
    CHECK(code->n==4,"n=4");
    CHECK(code->k==2,"k=2");
    PASS();

    TEST("Encode message");
    gf2vec_t *msg=gf2vec_alloc(2);
    gf2vec_set(msg,0,1);
    gf2vec_t *cw=linear_code_encode(code,msg);
    CHECK(cw!=NULL,"codeword");
    CHECK(cw->length==4,"length 4");
    gf2vec_free(msg); gf2vec_free(cw);
    PASS();

    TEST("Codeword verification");
    gf2vec_t *msg2=gf2vec_alloc(2);
    gf2vec_t *cw2=linear_code_encode(code,msg2);
    CHECK(linear_code_is_codeword(code,cw2),"zero msg -> zero cw is codeword");
    gf2vec_free(msg2); gf2vec_free(cw2);
    PASS();

    TEST("Syndrome computation");
    gf2vec_t *msg3=gf2vec_alloc(2); gf2vec_set(msg3,0,1);
    gf2vec_t *cw3=linear_code_encode(code,msg3);
    syndrome_t *s=linear_code_syndrome(code,cw3);
    CHECK(s!=NULL,"syndrome computed");
    CHECK(s->is_zero,"codeword syndrome = 0");
    gf2vec_free(msg3);gf2vec_free(cw3);
    free(s->value); free(s);
    PASS();

    TEST("Minimum distance (exhaustive)");
    size_t d=linear_code_minimum_distance(code);
    CHECK(d>=1,"d>=1");
    printf("d=%zu ",d);
    PASS();

    TEST("Code from parity-check matrix");
    gf2mat_t *H=gf2mat_alloc(2,4);
    gf2mat_set(H,0,2,1); gf2mat_set(H,1,3,1);
    linear_code_t *code2=linear_code_create_from_H(H);
    CHECK(code2!=NULL,"code from H");
    linear_code_free(code2);
    gf2mat_free(H);
    PASS();

    gf2mat_free(G);
    linear_code_free(code);

test_end:
    printf("\n=== Results: %d passed, %d failed ===\n",passed,failed);
    return failed>0?1:0;
}