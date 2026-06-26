/*
 * sha256.c — SHA-256 Hash Function (FIPS 180-4)
 *
 * L1 Definition:
 *   SHA-256 is a cryptographic hash function mapping arbitrary-length
 *   input to a fixed 256-bit (32-byte) output. It belongs to the
 *   SHA-2 family specified in NIST FIPS PUB 180-4.
 *
 * L2 Core Concepts:
 *   - Merkle-Damgård construction: Pad message to multiple of block size,
 *     then iterate compression function over blocks.
 *   - Davies-Meyer compression: H_i = H_{i-1} + E(H_{i-1}, M_i) mod 2^32
 *   - One-wayness: Given hash h, infeasible to find preimage m: SHA-256(m)=h
 *   - Avalanche effect: 1-bit change in input → ~50% output bits change
 *
 * L3 Mathematical Structures:
 *   Input: m ∈ {0,1}*
 *   Padding: m || 1 || 0^k || len64 (k minimal for |m|+1+k+64 ≡ 0 mod 512)
 *   Compression function f(H, M):
 *     W[t] = M_t for t=0..15, W[t] = σ1(W[t-2])+W[t-7]+σ0(W[t-15])+W[t-16]
 *     (a,b,c,d,e,f,g,h) = H
 *     for t=0..63: T1=h+Σ1(e)+Ch(e,f,g)+K[t]+W[t]; T2=Σ0(a)+Maj(a,b,c)
 *                  h=g; g=f; f=e; e=d+T1; d=c; c=b; b=a; a=T1+T2
 *     H = (H[0]+a, ..., H[7]+h) mod 2^32
 *
 * L4 Fundamental Law:
 *   No proof of collision resistance, but after 20+ years of
 *   cryptanalysis, best attack is ~2^126 against reduced rounds.
 *   Post-quantum: Grover reduces preimage search from 2^256 to 2^128.
 *
 * Reference:
 *   FIPS PUB 180-4: Secure Hash Standard (SHS), August 2015.
 *   NIST. https://doi.org/10.6028/NIST.FIPS.180-4
 *
 * Courses: MIT 6.875, Stanford CS255, Princeton COS 433, ETH 263-4660
 */

#include "../include/hbs_common.h"
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------
 * SHA-256 Constants
 * ------------------------------------------------------------------ */

/* Initial hash values: first 32 bits of fractional parts of
 * square roots of first 8 primes (2..19) */
static const uint32_t H_INIT[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
};

/* Round constants: first 32 bits of fractional parts of
 * cube roots of first 64 primes (2..311) */
static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

/* ------------------------------------------------------------------
 * Basic SHA-256 Operations (FIPS 180-4 §4.1.2)
 * ------------------------------------------------------------------ */

/* Right rotate a 32-bit value */
static inline uint32_t rotr32(uint32_t x, int n) {
    return (x >> n) | (x << (32 - n));
}

/* Right shift a 32-bit value */
static inline uint32_t shr32(uint32_t x, int n) {
    return x >> n;
}

/* Logical functions: Ch, Maj, Σ0, Σ1, σ0, σ1 */
static inline uint32_t Ch(uint32_t x, uint32_t y, uint32_t z) {
    return (x & y) ^ ((~x) & z);
}

static inline uint32_t Maj(uint32_t x, uint32_t y, uint32_t z) {
    return (x & y) ^ (x & z) ^ (y & z);
}

static inline uint32_t Sigma0(uint32_t x) {
    return rotr32(x, 2) ^ rotr32(x, 13) ^ rotr32(x, 22);
}

static inline uint32_t Sigma1(uint32_t x) {
    return rotr32(x, 6) ^ rotr32(x, 11) ^ rotr32(x, 25);
}

static inline uint32_t sigma0(uint32_t x) {
    return rotr32(x, 7) ^ rotr32(x, 18) ^ shr32(x, 3);
}

static inline uint32_t sigma1(uint32_t x) {
    return rotr32(x, 17) ^ rotr32(x, 19) ^ shr32(x, 10);
}

/* ------------------------------------------------------------------
 * SHA-256 Compression Function
 * ------------------------------------------------------------------ */

/**
 * sha256_transform — Process one 64-byte block through the SHA-256
 * compression function.
 *
 * Implements the Davies-Meyer construct:
 *   H_i = H_{i-1} + compress(H_{i-1}, block_i)  (word-wise mod 2^32)
 *
 * @param state  current 8-word hash state (updated in place)
 * @param block  64-byte message block
 */
static void sha256_transform(uint32_t state[8], const uint8_t block[64]) {
    uint32_t W[64];
    uint32_t a, b, c, d, e, f, g, h;
    uint32_t T1, T2;
    int t;

    /* Step 1: Prepare message schedule W[0..63] */
    /* W[t] = M_t (as big-endian 32-bit word) for t=0..15 */
    for (t = 0; t < 16; t++) {
        W[t] = ((uint32_t)block[t * 4 + 0] << 24) |
               ((uint32_t)block[t * 4 + 1] << 16) |
               ((uint32_t)block[t * 4 + 2] << 8)  |
               ((uint32_t)block[t * 4 + 3]);
    }
    /* W[t] = σ1(W[t-2]) + W[t-7] + σ0(W[t-15]) + W[t-16] for t=16..63 */
    for (t = 16; t < 64; t++) {
        W[t] = sigma1(W[t - 2]) + W[t - 7] +
               sigma0(W[t - 15]) + W[t - 16];
    }

    /* Step 2: Initialize working variables */
    a = state[0]; b = state[1]; c = state[2]; d = state[3];
    e = state[4]; f = state[5]; g = state[6]; h = state[7];

    /* Step 3: 64 rounds of compression */
    for (t = 0; t < 64; t++) {
        T1 = h + Sigma1(e) + Ch(e, f, g) + K[t] + W[t];
        T2 = Sigma0(a) + Maj(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + T1;
        d = c;
        c = b;
        b = a;
        a = T1 + T2;
    }

    /* Step 4: Compute intermediate hash value H^{(i)} */
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

/* ------------------------------------------------------------------
 * SHA-256 Streaming API
 * ------------------------------------------------------------------ */

/**
 * sha256_init — Initialize SHA-256 context.
 *
 * Sets the initial hash values H^{(0)} from FIPS 180-4 §5.3.3.
 */
static void sha256_init(hbs_sha256_ctx_t *ctx) {
    ctx->state[0] = H_INIT[0];
    ctx->state[1] = H_INIT[1];
    ctx->state[2] = H_INIT[2];
    ctx->state[3] = H_INIT[3];
    ctx->state[4] = H_INIT[4];
    ctx->state[5] = H_INIT[5];
    ctx->state[6] = H_INIT[6];
    ctx->state[7] = H_INIT[7];
    ctx->bitlen = 0;
    ctx->block_idx = 0;
    memset(ctx->block, 0, 64);
}

/**
 * sha256_update — Feed data into SHA-256 context.
 *
 * Processes complete blocks immediately. Partial blocks are buffered
 * in ctx->block for later processing.
 *
 * @param ctx   SHA-256 context
 * @param data  input bytes
 * @param len   input length
 */
static void sha256_update(hbs_sha256_ctx_t *ctx,
                          const uint8_t *data, size_t len) {
    size_t i;

    for (i = 0; i < len; i++) {
        ctx->block[ctx->block_idx] = data[i];
        ctx->block_idx++;

        if (ctx->block_idx == 64) {
            sha256_transform(ctx->state, ctx->block);
            ctx->bitlen += 512;
            ctx->block_idx = 0;
        }
    }
}

/**
 * sha256_final — Finalize SHA-256 and produce the hash.
 *
 * Performs Merkle-Damgård padding:
 *   1. Append bit '1' (0x80 byte)
 *   2. Append '0' bits until |message| ≡ 448 mod 512
 *   3. Append 64-bit big-endian message length
 * Then process the final block(s) and output the hash.
 *
 * @param ctx   SHA-256 context
 * @param out   32-byte output buffer
 */
static void sha256_final(hbs_sha256_ctx_t *ctx, uint8_t out[HBS_N]) {
    uint64_t total_bits;
    int i;

    /* Compute total message length in bits */
    total_bits = ctx->bitlen + (uint64_t)ctx->block_idx * 8;

    /* Step 1: Append the bit '1' (0x80 byte) */
    ctx->block[ctx->block_idx++] = 0x80;

    /* Step 2: Pad with zeros until 56 bytes in block (448 bits) */
    if (ctx->block_idx > 56) {
        /* Not enough room in current block: pad and process */
        while (ctx->block_idx < 64) {
            ctx->block[ctx->block_idx++] = 0x00;
        }
        sha256_transform(ctx->state, ctx->block);
        ctx->block_idx = 0;
    }
    while (ctx->block_idx < 56) {
        ctx->block[ctx->block_idx++] = 0x00;
    }

    /* Step 3: Append message length in bits as 64-bit big-endian */
    ctx->block[56] = (uint8_t)(total_bits >> 56);
    ctx->block[57] = (uint8_t)(total_bits >> 48);
    ctx->block[58] = (uint8_t)(total_bits >> 40);
    ctx->block[59] = (uint8_t)(total_bits >> 32);
    ctx->block[60] = (uint8_t)(total_bits >> 24);
    ctx->block[61] = (uint8_t)(total_bits >> 16);
    ctx->block[62] = (uint8_t)(total_bits >> 8);
    ctx->block[63] = (uint8_t)(total_bits);

    sha256_transform(ctx->state, ctx->block);

    /* Output the hash as big-endian bytes */
    for (i = 0; i < 8; i++) {
        out[i * 4 + 0] = (uint8_t)(ctx->state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(ctx->state[i]);
    }
}

/* ------------------------------------------------------------------
 * Public API
 * ------------------------------------------------------------------ */

/**
 * hbs_sha256 — One-shot SHA-256 hash computation.
 *
 * Computes H = SHA-256(data) in a single call.
 *
 * Complexity: O(len) — linear in input length.
 *
 * Test vectors (FIPS 180-4 §B.1):
 *   SHA-256("")      = e3b0c44298fc1c149afbf4c8996fb924...
 *   SHA-256("abc")   = ba7816bf8f01cfea414140de5dae2223...
 *   SHA-256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")
 *                    = 248d6a61d20638b8e5c026930c3e6039...
 */
void hbs_sha256(uint8_t out[HBS_N], const uint8_t *data, size_t len) {
    hbs_sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, out);
}

/**
 * hbs_sha256_prefixed — SHA-256 with domain separation byte.
 *
 * Hash = SHA-256(prefix_byte || data)
 *
 * Domain separation prevents cross-protocol collision attacks:
 *   - 0x00: Leaf hashing in Merkle tree
 *   - 0x01: Internal node hashing
 *   - 0x02: Message hashing for signing
 *   - 0x03: Key derivation / PRF
 */
void hbs_sha256_prefixed(uint8_t out[HBS_N], uint8_t prefix,
                         const uint8_t *data, size_t len) {
    hbs_sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, &prefix, 1);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, out);
}

/**
 * hbs_sha256_cat — SHA-256 of concatenation of two byte strings.
 *
 * Hash = SHA-256(a || b)
 * Used for Merkle tree internal nodes: H(left_child || right_child).
 */
void hbs_sha256_cat(uint8_t out[HBS_N],
                    const uint8_t *a, size_t a_len,
                    const uint8_t *b, size_t b_len) {
    hbs_sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, a, a_len);
    sha256_update(&ctx, b, b_len);
    sha256_final(&ctx, out);
}

/**
 * hbs_sha256_cat3 — SHA-256 of three-way concatenation.
 *
 * Hash = SHA-256(a || b || c)
 * Used in WOTS+ chain step with address encoding.
 */
void hbs_sha256_cat3(uint8_t out[HBS_N],
                     const uint8_t *a, size_t a_len,
                     const uint8_t *b, size_t b_len,
                     const uint8_t *c, size_t c_len) {
    hbs_sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, a, a_len);
    sha256_update(&ctx, b, b_len);
    sha256_update(&ctx, c, c_len);
    sha256_final(&ctx, out);
}

/**
 * hbs_hmac_sha256 — Simplified HMAC-SHA-256.
 *
 * HMAC(k, m) = H((k ^ opad) || H((k ^ ipad) || m))
 *
 * For fixed key size = 32 bytes (SHA-256 block size = 64 bytes):
 *   If key > 64 bytes: replace k with SHA-256(k)
 *   ipad = 0x36 repeated, opad = 0x5c repeated
 *
 * Complexity: O(|k| + |m|) — two hash passes.
 *
 * Reference: RFC 2104 (Krawczyk, Bellare, Canetti, 1997)
 */
void hbs_hmac_sha256(uint8_t out[HBS_N],
                     const uint8_t *key, size_t key_len,
                     const uint8_t *msg, size_t msg_len) {
    uint8_t key_block[64];
    uint8_t inner_hash[HBS_N];
    hbs_sha256_ctx_t ctx;
    int i;

    /* Prepare key block (64 bytes = SHA-256 block size) */
    memset(key_block, 0, 64);
    if (key_len > 64) {
        /* Hash the key if too long */
        hbs_sha256(key_block, key, key_len);
    } else {
        memcpy(key_block, key, key_len);
    }

    /* Inner hash: H((key ^ ipad) || message) */
    sha256_init(&ctx);
    for (i = 0; i < 64; i++) {
        key_block[i] ^= 0x36;  /* XOR with ipad */
    }
    sha256_update(&ctx, key_block, 64);
    sha256_update(&ctx, msg, msg_len);
    sha256_final(&ctx, inner_hash);

    /* Restore key block */
    for (i = 0; i < 64; i++) {
        key_block[i] ^= 0x36;  /* undo ipad */
        key_block[i] ^= 0x5c;  /* XOR with opad */
    }

    /* Outer hash: H((key ^ opad) || inner_hash) */
    sha256_init(&ctx);
    sha256_update(&ctx, key_block, 64);
    sha256_update(&ctx, inner_hash, HBS_N);
    sha256_final(&ctx, out);

    /* Zero sensitive key material */
    memset(key_block, 0, 64);
    memset(inner_hash, 0, HBS_N);
}
