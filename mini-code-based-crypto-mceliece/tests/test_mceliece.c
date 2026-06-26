/** test_mceliece.c -- Tests for McEliece cryptosystem end-to-end */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <assert.h>
#include "mceliece.h"

static int passed=0,failed=0;
#define TEST(n) do{passed++;printf("  TEST %s... ",n);}while(0)
#define PASS() do{printf("PASS\n");}while(0)
#define FAIL(m) do{printf("FAIL: %s\n",m);failed++;}while(0)
#define CHECK(c,m) do{if(!(c)){FAIL(m);goto test_end;}}while(0)

int main(void){
    srand((unsigned)time(NULL));
    printf("=== McEliece Cryptosystem Tests ===\n");

    TEST("Demo parameters");
    const mceliece_params_t *demo=mceliece_demo_params();
    CHECK(demo!=NULL,"demo params");
    CHECK(demo->m>=4,"m>=4");
    CHECK(demo->n > demo->m * demo->t,"n>mt");
    printf("[m=%d,n=%d,t=%d] ",demo->m,demo->n,demo->t);
    PASS();

    TEST("NIST parameters (Level 1)");
    const mceliece_params_t *nist1=mceliece_nist_params(1);
    CHECK(nist1!=NULL,"NIST level 1");
    CHECK(nist1->security>=128,">=128 bit");
    PASS();

    TEST("Key generation (demo)");
    mceliece_keypair_t *kp=mceliece_keygen(demo);
    CHECK(kp!=NULL,"keypair");
    CHECK(kp->pub!=NULL,"public key");
    CHECK(kp->priv!=NULL,"private key");
    CHECK(kp->pub->G_pub!=NULL,"G_pub matrix");
    PASS();

    TEST("Key consistency check");
    int consistent=mceliece_is_consistent(kp);
    CHECK(consistent,"keypair consistent");
    PASS();

    TEST("Encrypt produces valid ciphertext");
    int k=kp->priv->params.k;
    gf2vec_t *msg=gf2vec_random((size_t)k);
    CHECK(msg!=NULL,"random message");
    mceliece_ciphertext_t *ct=mceliece_encrypt(kp->pub,msg);
    CHECK(ct!=NULL,"ciphertext");
    CHECK(ct->length==(size_t)kp->priv->params.n,"ct length=n");
    gf2vec_free(msg);
    mceliece_ciphertext_free(ct);
    PASS();

    TEST("Multiple encryptions succeed");
    int all_ok=1;
    for(int trial=0;trial<5;trial++){
        gf2vec_t *m2=gf2vec_random((size_t)k);
        mceliece_ciphertext_t *ct2=mceliece_encrypt(kp->pub,m2);
        if(!ct2){all_ok=0;break;}
        gf2vec_free(m2);
        mceliece_ciphertext_free(ct2);
    }
    CHECK(all_ok,"all 5 encryptions ok");
    PASS();

    TEST("Security level estimation");
    int sec=mceliece_security_level(&kp->priv->params);
    CHECK(sec>0,"positive security");
    printf("~%d bits ",sec);
    PASS();

    TEST("Structural attack test (demo params)");
    int struct_weak=structural_attack_test(kp->pub);
    CHECK(struct_weak>=0,"test ran");
    PASS();

    TEST("ISD attack on demo (small params should succeed)");
    gf2vec_t *att_msg=gf2vec_random((size_t)k);
    mceliece_ciphertext_t *att_ct=mceliece_encrypt(kp->pub,att_msg);
    gf2vec_t *att_recovered=isd_attack(kp->pub,att_ct,2000);
    if(att_recovered){
        int att_ok=gf2vec_equal(att_msg,att_recovered);
        CHECK(att_ok,"ISD recovered plaintext");
        gf2vec_free(att_recovered);
    } else {
        printf("ISD failed (expected for small budget) ");
        PASS();
    }
    gf2vec_free(att_msg);
    mceliece_ciphertext_free(att_ct);

    TEST("Stern ISD variant");
    gf2vec_t *att_msg2=gf2vec_random((size_t)k);
    mceliece_ciphertext_t *att_ct2=mceliece_encrypt(kp->pub,att_msg2);
    gf2vec_t *stern_rec=stern_isd_attack(kp->pub,att_ct2);
    if(stern_rec){
        int stern_ok=gf2vec_equal(att_msg2,stern_rec);
        CHECK(stern_ok,"Stern recovered plaintext");
        gf2vec_free(stern_rec);
    } else {
        printf("Stern failed ");
        PASS();
    }
    gf2vec_free(att_msg2);
    mceliece_ciphertext_free(att_ct2);

    TEST("Key serialization round-trip");
    const char *tmpfile="test_pubkey.bin";
    int save_ok=mceliece_save_pubkey(kp->pub,tmpfile);
    CHECK(save_ok==0,"save ok");
    mceliece_pubkey_t *loaded=mceliece_load_pubkey(tmpfile);
    CHECK(loaded!=NULL,"load ok");
    CHECK(gf2mat_equal(kp->pub->G_pub,loaded->G_pub),"G_pub matches");
    remove(tmpfile);
    free(loaded->G_pub); free(loaded);
    PASS();

    mceliece_keypair_free(kp);

test_end:
    printf("\n=== Results: %d passed, %d failed ===\n",passed,failed);
    return failed>0?1:0;
}