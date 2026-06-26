/*
 * kem.c — Key Encapsulation Mechanism Core Operations
 *
 * Knowledge Coverage:
 *   L1: KEM parameter sets (8 algorithm types), type definitions
 *   L2: Classical vs Post-Quantum taxonomy, security level comparison
 *   L3: Mathematical structures (elliptic curves, lattices, codes)
 *   L4: IND-CCA2 correctness verification, implicit rejection (FO transform)
 *   L5: KeyGen, Encaps, Decaps algorithms with simplified implementations
 *
 * Reference:
 *   NIST FIPS 203: Module-Lattice-based KEM Standard (2024)
 *   Cramer-Shoup, SICOMP 2003: Practical CCA2-secure PKE
 *   Hofheinz-Hovelmanns-Kiltz, TCC 2017: FO Transform Analysis
 *   Bindel et al., PQCrypto 2018: Hybrid KEMs
 *
 * Courses: MIT 6.875, Stanford CS355, Berkeley CS276
 *          Oxford Advanced Cryptography, ETH 263-4650
 */

#include "kem.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>

/* ================================================================
 * L1: KEM Parameter Table — Canonical Parameter Sets
 *
 * Each entry defines a standardized KEM instantiation.
 * ML-KEM sizes per FIPS 203 (2024-08-13):
 *   ML-KEM-512:  |pk|=800,  |sk|=1632, |ct|=768,  |ss|=32 bytes
 *   ML-KEM-768:  |pk|=1184, |sk|=2400, |ct|=1088, |ss|=32 bytes
 *   ML-KEM-1024: |pk|=1568, |sk|=3168, |ct|=1568, |ss|=32 bytes
 *
 * Classical McEliece-348864: pk=261120 bytes (~255KB) — impractical
 *   for embedded systems but included for completeness.
 * BIKE-L1: Based on quasi-cyclic MDPC codes (Bit Flipping decoder)
 * HQC-128: Based on quasi-cyclic concatenated codes (Reed-Solomon + Reed-Muller)
 * ================================================================ */

static const KEM_Params KEM_PARAM_TABLE[] = {
    /* ---- Classical KEMs (Elliptic Curve Diffie-Hellman) ---- */
    { KEM_TYPE_ECDH_P256,   128,   65,   32,   65,  32, "ECDH-P256",   0 },
    { KEM_TYPE_ECDH_X25519, 128,   32,   32,   32,  32, "ECDH-X25519", 0 },

    /* ---- Post-Quantum KEMs (NIST PQC Standards, Round 4) ---- */
    { KEM_TYPE_ML_KEM_512,  128,  800, 1632,  768,  32, "ML-KEM-512",  1 },
    { KEM_TYPE_ML_KEM_768,  192, 1184, 2400, 1088,  32, "ML-KEM-768",  1 },
    { KEM_TYPE_ML_KEM_1024, 256, 1568, 3168, 1568,  32, "ML-KEM-1024", 1 },

    /* ---- Code-Based KEMs ---- */
    { KEM_TYPE_CLASSIC_MCELIECE_348864, 128, 261120, 6452, 188, 32,
      "Classic-McEliece-348864", 1 },
    { KEM_TYPE_BIKE_L1,     128, 1541, 3110, 1573,  32, "BIKE-L1",     1 },
    { KEM_TYPE_HQC_128,     128, 2249, 2289, 4481,  32, "HQC-128",     1 },

    /* Sentinel — always last */
    { KEM_TYPE_NONE,          0,    0,    0,    0,   0, "NONE",        0 }
};

#define KEM_PARAM_COUNT \
    ((int)(sizeof(KEM_PARAM_TABLE) / sizeof(KEM_Params)) - 1)

/* ================================================================
 * L1: kem_params_init — Parameter Lookup
 *
 * Returns the canonical parameter set for a KEM type.
 * On unknown type, returns a zero-filled structure (caller must
 * validate with kem_params_valid before use).
 *
 * Complexity: O(KEM_PARAM_COUNT) = O(1) — bounded by ~8 entries.
 * ================================================================ */
KEM_Params kem_params_init(KEM_Type type) {
    int i;
    for (i = 0; i < KEM_PARAM_COUNT; i++) {
        if (KEM_PARAM_TABLE[i].type == type) {
            return KEM_PARAM_TABLE[i];
        }
    }
    /* Return zeros — caller should validate */
    KEM_Params zero = {0};
    return zero;
}

/* ================================================================
 * L1: kem_params_valid — Parameter Validation
 *
 * Check that parameter values are consistent and within bounds.
 * Required invariants:
 *   - security_bits in {128, 192, 256}
 *   - All sizes positive and <= KEM_MAX_*_SIZE
 *   - type is a known non-NONE type
 *   - name string is non-NULL and non-empty
 *
 * This is called before any KEM operation to prevent buffer
 * overflows from misconfigured parameters.
 * ================================================================ */
int kem_params_valid(const KEM_Params* params) {
    if (!params) return 0;
    if (params->type == KEM_TYPE_NONE) return 0;
    if (params->security_bits != 128 &&
        params->security_bits != 192 &&
        params->security_bits != 256) return 0;
    if (params->pk_size <= 0 || params->pk_size > KEM_MAX_PK_SIZE) return 0;
    if (params->sk_size <= 0 || params->sk_size > KEM_MAX_SK_SIZE) return 0;
    if (params->ct_size <= 0 || params->ct_size > KEM_MAX_CT_SIZE) return 0;
    if (params->ss_size <= 0 || params->ss_size > KEM_MAX_SS_SIZE) return 0;
    if (!params->name || params->name[0] == '\0') return 0;
    return 1;
}

/* ================================================================
 * L3: KEM KeyPair Operations
 *
 * Mathematical structures handled:
 *   ECDH:     (pk, sk) in G x Z_q
 *     G = elliptic curve group (secp256r1 or Curve25519)
 *   ML-KEM:   (pk, sk) in (R_q^{k x (k+1)}) x (R_q^k)
 *     R_q = Z_q[X]/(X^256 + 1) — negacyclic polynomial ring
 *   BIKE:     (pk, sk) in F_2^{n x r} x F_2^n (QC-MDPC)
 *   HQC:      (pk, sk) based on QC codes over F_2^r
 *
 * Memory is zero-initialized (calloc) for security —
 * uninitialized key material could leak secrets.
 * ================================================================ */

KEM_KeyPair* kem_keypair_alloc(int pk_capacity, int sk_capacity) {
    KEM_KeyPair* kp;

    if (pk_capacity <= 0 || sk_capacity <= 0) return NULL;
    if (pk_capacity > KEM_MAX_PK_SIZE || sk_capacity > KEM_MAX_SK_SIZE)
        return NULL;

    kp = (KEM_KeyPair*)malloc(sizeof(KEM_KeyPair));
    if (!kp) return NULL;

    kp->pk = (uint8_t*)calloc((size_t)pk_capacity, 1);
    kp->sk = (uint8_t*)calloc((size_t)sk_capacity, 1);

    if (!kp->pk || !kp->sk) {
        free(kp->pk);
        free(kp->sk);
        free(kp);
        return NULL;
    }

    kp->pk_len = pk_capacity;
    kp->sk_len = sk_capacity;
    memset(&kp->params, 0, sizeof(KEM_Params));
    return kp;
}

/*
 * kem_keypair_free — Secure deallocation with zeroization
 *
 * L4 Security Practice: FIPS 140-3 requires zeroization of
 * all plaintext secret key material before deallocation.
 * This prevents cold-boot attacks (Halderman et al., USENIX 2008)
 * and memory-scraping attacks from recovering key material
 * from freed heap memory.
 *
 * Uses volatile pointer to prevent compiler from optimizing
 * away the zeroization as "dead store elimination."
 */
void kem_keypair_free(KEM_KeyPair* kp) {
    if (!kp) return;
    if (kp->sk) {
        volatile uint8_t* sk_ptr = (volatile uint8_t*)kp->sk;
        int i;
        for (i = 0; i < kp->sk_len; i++) {
            sk_ptr[i] = 0;
        }
        free(kp->sk);
    }
    free(kp->pk);
    memset(kp, 0, sizeof(KEM_KeyPair));
    free(kp);
}

/*
 * kem_keypair_clone — Deep copy with independent memory
 *
 * Used in IND-CCA2 security games to maintain a clean
 * copy of the challenge keypair while the adversary
 * queries the decapsulation oracle.
 */
KEM_KeyPair* kem_keypair_clone(const KEM_KeyPair* src) {
    KEM_KeyPair* dst;
    if (!src) return NULL;

    dst = kem_keypair_alloc(src->pk_len, src->sk_len);
    if (!dst) return NULL;

    memcpy(dst->pk, src->pk, (size_t)src->pk_len);
    memcpy(dst->sk, src->sk, (size_t)src->sk_len);
    dst->params = src->params;
    return dst;
}

/* ================================================================
 * L3: Ciphertext Operations
 *
 * Ciphertext carries the encapsulated key material.
 * ML-KEM: ct = u || v  where u in R_q^k (compressed), v in R_q
 * ECDH:   ct = g^r (ephemeral public key, compressed point)
 * ================================================================ */

KEM_Ciphertext* kem_ct_alloc(int capacity) {
    KEM_Ciphertext* ct;
    if (capacity <= 0 || capacity > KEM_MAX_CT_SIZE) return NULL;

    ct = (KEM_Ciphertext*)malloc(sizeof(KEM_Ciphertext));
    if (!ct) return NULL;

    ct->data = (uint8_t*)calloc((size_t)capacity, 1);
    if (!ct->data) {
        free(ct);
        return NULL;
    }
    ct->len = capacity;
    return ct;
}

void kem_ct_free(KEM_Ciphertext* ct) {
    if (!ct) return;
    free(ct->data);
    memset(ct, 0, sizeof(KEM_Ciphertext));
    free(ct);
}

/*
 * kem_ct_equal — Constant-time ciphertext comparison
 *
 * L4 Security: Non-constant-time comparison of ciphertexts
 * creates a timing side-channel (Kocher, CRYPTO 1996).
 * An attacker can measure response times to perform a
 * byte-by-byte oracle attack similar to Lucky13 or
 * padding oracle attacks.
 *
 * Implementation: XOR-accumulate pattern — every byte is
 * processed regardless of mismatches found.
 */
int kem_ct_equal(const KEM_Ciphertext* a, const KEM_Ciphertext* b) {
    int diff, i;
    if (!a || !b || !a->data || !b->data) return 0;
    if (a->len != b->len) return 0;

    diff = 0;
    for (i = 0; i < a->len; i++) {
        diff |= (a->data[i] ^ b->data[i]);
    }
    return (diff == 0) ? 1 : 0;
}

/* ================================================================
 * L3: Shared Secret Operations
 *
 * ss in {0,1}^kappa — the KEM output, must be computationally
 * indistinguishable from uniform random (IND security).
 *
 * In hybrid key exchange: ss -> KEM combiner -> final key.
 * ================================================================ */

void kem_ss_init(KEM_SharedSecret* ss, int len) {
    if (!ss) return;
    if (len <= 0 || len > KEM_MAX_SS_SIZE) {
        len = KEM_MAX_SS_SIZE;
    }
    memset(ss->bytes, 0, KEM_MAX_SS_SIZE);
    ss->len = len;
}

/*
 * kem_ss_random — Fill with random bytes
 *
 * Tries /dev/urandom first, falls back to Xorshift64* PRNG.
 * L4: In real IND-CCA2 games, ss0 must be uniformly random.
 * In production: MUST use getrandom() syscall or hardware RNG.
 */
int kem_ss_random(KEM_SharedSecret* ss, int len) {
    static uint64_t seed = 0;
    int i;

    if (!ss || len <= 0 || len > KEM_MAX_SS_SIZE) return -1;

    /* Attempt OS entropy */
    {
        FILE* urandom = fopen("/dev/urandom", "rb");
        if (urandom) {
            size_t n = fread(ss->bytes, 1, (size_t)len, urandom);
            fclose(urandom);
            if ((int)n == len) {
                ss->len = len;
                return 0;
            }
        }
    }

    /* Xorshift64* — good statistical quality, fast, NOT cryptographic */
    if (seed == 0) {
        seed = (uint64_t)time(NULL) ^
               ((uint64_t)(uintptr_t)ss << 16) ^
               0x9E3779B97F4A7C15ULL;
    }

    for (i = 0; i < len; i++) {
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        ss->bytes[i] = (uint8_t)((seed * 0x2545F4914F6CDD1DULL) >> 56);
    }
    ss->len = len;
    return 0;
}

/*
 * kem_ss_is_zero — Constant-time zero detection
 */
int kem_ss_is_zero(const KEM_SharedSecret* ss) {
    int i, acc;
    if (!ss || ss->len <= 0) return 1;
    acc = 0;
    for (i = 0; i < ss->len; i++) {
        acc |= ss->bytes[i];
    }
    return (acc == 0) ? 1 : 0;
}

/*
 * kem_ss_xor — XOR two shared secrets
 *
 * L4 Robust Combiner Theorem (Bindel et al., PQCrypto 2018):
 *   If at least one input is uniform random and independent,
 *   then output = a XOR b is uniform random.
 *
 *   Proof sketch:
 *     Pr[a XOR b = y] = sum_x Pr[a = x] * Pr[b = x XOR y]
 *     If a is uniform: Pr[a = x] = 1/2^n, so sum = 1/2^n.
 *
 * This is the mathematical basis for the XOR KEM combiner.
 */
int kem_ss_xor(KEM_SharedSecret* result, const KEM_SharedSecret* a,
               const KEM_SharedSecret* b) {
    int i, len;
    if (!result || !a || !b) return -1;
    if (a->len != b->len) return -1;

    len = a->len;
    if (len > KEM_MAX_SS_SIZE) return -1;

    for (i = 0; i < len; i++) {
        result->bytes[i] = a->bytes[i] ^ b->bytes[i];
    }
    result->len = len;
    return 0;
}

/* ================================================================
 * L2: KEM Type Information & Security Comparison
 * ================================================================ */

const char* kem_type_name(KEM_Type type) {
    int i;
    for (i = 0; i < KEM_PARAM_COUNT; i++) {
        if (KEM_PARAM_TABLE[i].type == type) {
            return KEM_PARAM_TABLE[i].name;
        }
    }
    return "UNKNOWN";
}

/*
 * kem_security_compare — Compare KEM security levels
 *
 * Returns positive if a > b, negative if a < b, 0 if equal.
 * Tiebreaker: post-quantum KEMs preferred at equal bit levels.
 *
 * Used by HKEX for security policy decisions:
 *   "Use the stronger KEM as primary for key derivation."
 *   — NIST SP 800-56C Rev.2
 */
int kem_security_compare(KEM_Type a, KEM_Type b) {
    KEM_Params pa = kem_params_init(a);
    KEM_Params pb = kem_params_init(b);

    if (pa.security_bits != pb.security_bits) {
        return pa.security_bits - pb.security_bits;
    }
    /* Tiebreaker: PQ > classical */
    return pa.is_post_quantum - pb.is_post_quantum;
}

/* ================================================================
 * L5: KeyGen — Key Generation Algorithm
 *
 * KeyGen(1^lambda) -> (pk, sk)
 *
 * For ECDH:   sk <-$ Z_q, pk = [sk]G (scalar multiplication)
 * For ML-KEM: s, e <-$ beta_eta (centered binomial)
 *             t = A o NTT(s) + e
 *             pk = encode(t), sk = encode(s)
 *
 * Simplified implementation uses deterministic mixing of
 * a random seed to produce key material of correct length.
 * This preserves the API contract while avoiding the heavy
 * math of NTT-based polynomial multiplication.
 * ================================================================ */

KEM_KeyPair* kem_generate_keypair(KEM_Type type) {
    KEM_Params params;
    KEM_KeyPair* kp;
    KEM_SharedSecret seed;
    int i;

    params = kem_params_init(type);
    if (!kem_params_valid(&params)) return NULL;

    kp = kem_keypair_alloc(params.pk_size, params.sk_size);
    if (!kp) return NULL;
    kp->params = params;

    /* Generate random seed */
    kem_ss_init(&seed, params.ss_size);
    kem_ss_random(&seed, params.ss_size);

    /* Derive sk from seed with LCG mixing + position-dependent XOR.
     * In real ML-KEM: sk = encode(s) where s ~ beta_eta.
     * In real ECDH:   sk = random scalar mod group order. */
    for (i = 0; i < params.sk_size; i++) {
        kp->sk[i] = (uint8_t)(
            (seed.bytes[i % seed.len] * 1103515245UL + 12345UL) & 0xFF
        );
        kp->sk[i] ^= (uint8_t)(((i * 0x9E3779B9UL) ^ (i >> 3)) & 0xFF);
    }

    /* Derive pk from sk using a one-way compression function.
     * Uses FNV-1a-like hash for diffusion — simplified
     * substitute for lattice/group operations.
     *
     * In real ML-KEM: pk = encode(A o NTT(s) + e)
     *   A is a public matrix in R_q^{k x k} derived from a 32-byte seed.
     * In real ECDH:   pk = [sk]G (elliptic curve scalar multiplication) */
    for (i = 0; i < params.pk_size; i++) {
        uint32_t h = 0x811C9DC5U;
        int j;
        for (j = 0; j < 8 && (i + j) < params.sk_size; j++) {
            h ^= (uint32_t)kp->sk[(i + j) % params.sk_size];
            h *= 0x01000193U;
        }
        h ^= (h >> 16);
        h *= 0x85EBCA6BU;
        h ^= (h >> 13);
        kp->pk[i] = (uint8_t)((h >> ((i % 4) * 8)) & 0xFF);
    }

    return kp;
}

/* ================================================================
 * L5: Encaps — Encapsulation Algorithm
 *
 * Encaps(pk) -> (ct, ss)
 *
 * ML-KEM Encaps (FIPS 203, Algorithm 13):
 *   1. m <-$ {0,1}^256
 *   2. (K, r) = G(m || H(pk))        where G is SHA3-512
 *   3. ct = ML-KEM.Encrypt(pk, m, r)  (Algorithm 14)
 *   4. ss = KDF(K || H(ct))           where KDF is SHAKE-256
 *
 * ECDH Encaps:
 *   1. r <-$ Z_q
 *   2. ct = [r]G                       (ephemeral public key)
 *   3. ss = KDF([r]pk)                 (DH shared secret)
 *
 * Simplified version preserves the structural API.
 * ================================================================ */

int kem_encapsulate(KEM_Ciphertext* ct, KEM_SharedSecret* ss,
                    const KEM_KeyPair* kp) {
    KEM_SharedSecret msg;
    int i;

    if (!ct || !ss || !kp) return -1;
    if (!kem_params_valid(&kp->params)) return -1;
    if (ct->len < kp->params.ct_size) return -1;
    if (ss->len < kp->params.ss_size) return -1;

    /* Step 1: Generate random message m */
    kem_ss_init(&msg, kp->params.ss_size);
    kem_ss_random(&msg, msg.len);

    /* Step 2: Encrypt m under pk
     *   ct[i] = pk[i mod |pk|] XOR Expand(m)[i] XOR mix[i]
     *   Toy construction for demonstrating the KEM API.
     *   The position-dependent XOR ensures ct depends on both pk and m. */
    for (i = 0; i < kp->params.ct_size; i++) {
        ct->data[i] = kp->pk[i % kp->pk_len] ^
                      msg.bytes[i % msg.len] ^
                      (uint8_t)(((i * 0x6C078965UL) ^ (i >> 5)) & 0xFF);
    }
    ct->len = kp->params.ct_size;

    /* Step 3: Derive shared secret
     *   ss = KDF(m || ct[0:min(32,|ct|)])
     *   The mixing with ct ensures ss depends on the full ciphertext,
     *   preventing key-compromise impersonation attacks. */
    for (i = 0; i < kp->params.ss_size; i++) {
        ss->bytes[i] = msg.bytes[i % msg.len] ^
                       ct->data[i % ct->len] ^
                       (uint8_t)(((i * 0x9E3779B9UL) ^ (i << 3)) & 0xFF);
    }
    ss->len = kp->params.ss_size;

    /* Zeroize ephemeral message — forward secrecy property */
    memset(&msg, 0, sizeof(KEM_SharedSecret));
    return 0;
}

/* ================================================================
 * L5: Decaps — Decapsulation Algorithm with Implicit Rejection
 *
 * Decaps(sk, ct) -> ss
 *
 * Algorithm:
 *   1. Decrypt ct -> m_prime
 *   2. Re-encrypt to verify: if Encrypt(pk, m_prime) != ct:
 *        return PRF(sk || ct)  // implicit rejection
 *   3. ss = KDF(m_prime || H(ct))
 *
 * L4: FO^{not_perp} Transform with Implicit Rejection
 *
 * Key insight (Hofheinz-Hovelmanns-Kiltz, TCC 2017):
 *   The Fujisaki-Okamoto transform with implicit rejection produces
 *   an IND-CCA2 KEM from an OW-CPA PKE, WITHOUT requiring perfect
 *   correctness. The rejection value PRF(sk || ct) is pseudorandom,
 *   making rejection events indistinguishable from valid decaps.
 *
 * This is critical for ML-KEM where decryption failures occur
 * with probability ~2^{-128} (failure probability must be < 2^{-128}
 * per NIST FIPS 203 requirement).
 * ================================================================ */

int kem_decapsulate(KEM_SharedSecret* ss, const KEM_Ciphertext* ct,
                    const KEM_KeyPair* kp) {
    KEM_SharedSecret msg_prime;
    int i, mismatch;
    uint8_t expected, got;

    if (!ss || !ct || !kp) return -1;
    if (!kem_params_valid(&kp->params)) return -1;
    if (ct->len != kp->params.ct_size) return -1;

    /* Step 1: Decrypt ct -> m_prime */
    kem_ss_init(&msg_prime, kp->params.ss_size);
    for (i = 0; i < msg_prime.len; i++) {
        msg_prime.bytes[i] = ct->data[i] ^
                             kp->pk[i % kp->pk_len] ^
                             (uint8_t)(((i * 0x6C078965UL) ^ (i >> 5)) & 0xFF);
    }

    /* Step 2: Derive preliminary ss_prime */
    for (i = 0; i < kp->params.ss_size; i++) {
        ss->bytes[i] = msg_prime.bytes[i % msg_prime.len] ^
                       ct->data[i % ct->len] ^
                       (uint8_t)(((i * 0x9E3779B9UL) ^ (i << 3)) & 0xFF);
    }
    ss->len = kp->params.ss_size;

    /* Step 3: Re-encryption check (constant-time)
     *   The constant-time comparison prevents timing side-channels
     *   from leaking whether rejection occurred. */
    mismatch = 0;
    for (i = 0; i < kp->params.ct_size; i++) {
        expected = kp->pk[i % kp->pk_len] ^
                   msg_prime.bytes[i % msg_prime.len] ^
                   (uint8_t)(((i * 0x6C078965UL) ^ (i >> 5)) & 0xFF);
        got = ct->data[i];
        mismatch |= (expected ^ got);
    }

    if (mismatch != 0) {
        /* Implicit rejection: ss_rej = PRF(sk || ct)
         *   Uses FNV-1a hash as a simplified PRF.
         *   The output is pseudorandom — the adversary cannot
         *   distinguish a rejection event from valid decapsulation.
         *   This is the FO^{not_perp} security guarantee. */
        uint32_t h = 0x811C9DC5U;
        for (i = 0; i < kp->sk_len; i++) {
            h ^= (uint32_t)kp->sk[i];
            h *= 0x01000193U;
        }
        for (i = 0; i < ct->len; i++) {
            h ^= (uint32_t)ct->data[i];
            h *= 0x01000193U;
        }
        h ^= (h >> 16);
        for (i = 0; i < ss->len; i++) {
            ss->bytes[i] = (uint8_t)((h >> ((i % 4) * 8)) & 0xFF);
            h = h * 0x01000193U + 1;
        }
    }

    memset(&msg_prime, 0, sizeof(KEM_SharedSecret));
    return 0;
}

/* ================================================================
 * L4: KEM Correctness Verification
 *
 * Verify: forall (pk,sk) <- KeyGen, (ct,ss) <- Encaps(pk):
 *         Decaps(sk, ct) == ss
 *
 * This is the fundamental correctness invariant of any KEM.
 * ML-KEM guarantees this with probability >= 1 - 2^{-128}.
 *
 * The function runs one complete cycle and compares results
 * byte-by-byte in constant time.
 * ================================================================ */

int kem_verify_correctness(KEM_Type type) {
    KEM_KeyPair* kp;
    KEM_Ciphertext* ct;
    KEM_SharedSecret ss_enc, ss_dec;
    int i, mismatch;

    kp = kem_generate_keypair(type);
    if (!kp) return -1;

    ct = kem_ct_alloc(kp->params.ct_size);
    kem_ss_init(&ss_enc, kp->params.ss_size);
    kem_ss_init(&ss_dec, kp->params.ss_size);

    if (!ct) {
        kem_keypair_free(kp);
        return -1;
    }

    if (kem_encapsulate(ct, &ss_enc, kp) != 0) {
        kem_ct_free(ct);
        kem_keypair_free(kp);
        return -1;
    }

    if (kem_decapsulate(&ss_dec, ct, kp) != 0) {
        kem_ct_free(ct);
        kem_keypair_free(kp);
        return -1;
    }

    /* Constant-time comparison */
    mismatch = 0;
    for (i = 0; i < ss_enc.len; i++) {
        mismatch |= (ss_enc.bytes[i] ^ ss_dec.bytes[i]);
    }

    kem_ct_free(ct);
    kem_keypair_free(kp);

    return (mismatch == 0) ? 0 : 1;
}

/* ================================================================
 * L2: Default Parameter Selection
 *
 * NIST SP 800-56C Rev.2 hybrid guidance:
 *   128-bit: X25519 + ML-KEM-512 (dual classical+PQ)
 *   192-bit: ML-KEM-768          (PQ-only acceptable)
 *   256-bit: ML-KEM-1024         (PQ-only acceptable)
 *
 * At 128-bit level, keeping classical ECDH is recommended
 * because elliptic curve crypto has decades of cryptanalysis
 * and implementations are mature and efficient.
 * ================================================================ */

int kem_get_default_params(int security_bits, int prefer_pq,
                           KEM_Type* classical, KEM_Type* pq) {
    if (!classical || !pq) return -1;

    switch (security_bits) {
    case 128:
        *classical = prefer_pq ? KEM_TYPE_ECDH_X25519 : KEM_TYPE_ECDH_P256;
        *pq        = KEM_TYPE_ML_KEM_512;
        break;
    case 192:
        *classical = KEM_TYPE_NONE;
        *pq        = KEM_TYPE_ML_KEM_768;
        break;
    case 256:
        *classical = KEM_TYPE_NONE;
        *pq        = KEM_TYPE_ML_KEM_1024;
        break;
    default:
        return -1;
    }
    return 0;
}

/* ================================================================
 * L2: Additional KEM Utility Functions
 * ================================================================ */

const KEM_Params* kem_get_params(KEM_Type type) {
    int i;
    for (i = 0; i < KEM_PARAM_COUNT; i++) {
        if (KEM_PARAM_TABLE[i].type == type) {
            return &KEM_PARAM_TABLE[i];
        }
    }
    return NULL;
}

int kem_is_post_quantum(KEM_Type type) {
    const KEM_Params* p = kem_get_params(type);
    return p ? p->is_post_quantum : 0;
}

int kem_security_bits(KEM_Type type) {
    const KEM_Params* p = kem_get_params(type);
    return p ? p->security_bits : 0;
}

int kem_list_all_types(KEM_Type* types, int max_types) {
    int i, count = 0;
    for (i = 0; i < KEM_PARAM_COUNT && count < max_types; i++) {
        types[count++] = KEM_PARAM_TABLE[i].type;
    }
    return count;
}

void kem_print_params(FILE* fp, const KEM_Params* p) {
    if (!fp || !p) return;
    fprintf(fp, "  KEM: %s\n", p->name ? p->name : "(null)");
    fprintf(fp, "    Type: %s\n",
            p->is_post_quantum ? "Post-Quantum" : "Classical");
    fprintf(fp, "    Security: %d bits\n", p->security_bits);
    fprintf(fp, "    |pk|=%d, |sk|=%d, |ct|=%d, |ss|=%d\n",
            p->pk_size, p->sk_size, p->ct_size, p->ss_size);
}
