/*
 * crypto_hash.c — Cryptographic Hash Function Implementations
 *
 * L5: SHA-256 and HMAC implementations. These are the fundamental
 *      building blocks for HKDF (RFC 5869) and transcript hashing
 *      in security proofs.
 *
 * SHA-256 (FIPS 180-4):
 *   Merkle-Damgard construction with 256-bit output.
 *   Processes 512-bit blocks through 64 rounds of compression.
 *
 * HMAC (RFC 2104):
 *   HMAC(K, m) = H((K XOR opad) || H((K XOR ipad) || m))
 *   where ipad = 0x36, opad = 0x5C repeated to block size.
 *
 * Reference:
 *   NIST FIPS 180-4, "Secure Hash Standard (SHS)"
 *   NIST FIPS 198-1, "The Keyed-Hash Message Authentication Code (HMAC)"
 *   IETF RFC 2104, "HMAC: Keyed-Hashing for Message Authentication"
 *   IETF RFC 5869, "HMAC-based Extract-and-Expand KDF (HKDF)"
 *
 * Courses: MIT 6.875, Stanford CS355, Berkeley CS276
 */

#include "kem.h"
#include "hkex.h"
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdio.h>

/* ================================================================
 * L5: SHA-256 Constants
 *
 * H[0..7]: Initial hash values (first 32 bits of fractional
 *          parts of square roots of first 8 primes 2..19).
 * K[0..63]: Round constants (first 32 bits of fractional parts
 *           of cube roots of first 64 primes 2..311).
 * ================================================================ */

static const uint32_t SHA256_H0[8] = {
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19
};

static const uint32_t SHA256_K[64] = {
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
    0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
    0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2
};

#define SHA256_BLOCK_SIZE  64
#define SHA256_DIGEST_SIZE 32

typedef struct {
    uint32_t state[8];
    uint64_t count;       /* Total bits processed */
    uint8_t  buffer[SHA256_BLOCK_SIZE];
    int      buf_idx;     /* Bytes in buffer */
} SHA256_CTX;

/* Right rotation */
static uint32_t ROTR(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32 - n));
}

/* SHA-256 logical functions */
#define CH(x, y, z)  (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define BSIG0(x)     (ROTR(x,  2) ^ ROTR(x, 13) ^ ROTR(x, 22))
#define BSIG1(x)     (ROTR(x,  6) ^ ROTR(x, 11) ^ ROTR(x, 25))
#define SSIG0(x)     (ROTR(x,  7) ^ ROTR(x, 18) ^ ((x) >> 3))
#define SSIG1(x)     (ROTR(x, 17) ^ ROTR(x, 19) ^ ((x) >> 10))

/*
 * sha256_init
 *
 * Initialize SHA-256 context with standard initial hash values.
 * L5: This sets up the Merkle-Damgard construction with the
 *     fixed IV derived from square roots of primes.
 */
static void sha256_init(SHA256_CTX* ctx) {
    int i;
    for (i = 0; i < 8; i++) {
        ctx->state[i] = SHA256_H0[i];
    }
    ctx->count = 0;
    ctx->buf_idx = 0;
    memset(ctx->buffer, 0, SHA256_BLOCK_SIZE);
}

/*
 * sha256_transform
 *
 * Process one 512-bit block through the SHA-256 compression function.
 * This is the core of SHA-256 — 64 rounds of message expansion
 * and state update.
 */
static void sha256_transform(SHA256_CTX* ctx, const uint8_t block[]) {
    uint32_t W[64];
    uint32_t a, b, c, d, e, f, g, h, T1, T2;
    int t;

    /* Message expansion: W[t] = M[t] for t<16,
     *   W[t] = SSIG1(W[t-2]) + W[t-7] + SSIG0(W[t-15]) + W[t-16] for t>=16 */
    for (t = 0; t < 16; t++) {
        W[t] = ((uint32_t)block[t * 4] << 24) |
               ((uint32_t)block[t * 4 + 1] << 16) |
               ((uint32_t)block[t * 4 + 2] << 8) |
               ((uint32_t)block[t * 4 + 3]);
    }
    for (t = 16; t < 64; t++) {
        W[t] = SSIG1(W[t - 2]) + W[t - 7] +
               SSIG0(W[t - 15]) + W[t - 16];
    }

    /* Initialize working variables */
    a = ctx->state[0]; b = ctx->state[1];
    c = ctx->state[2]; d = ctx->state[3];
    e = ctx->state[4]; f = ctx->state[5];
    g = ctx->state[6]; h = ctx->state[7];

    /* 64 rounds of compression */
    for (t = 0; t < 64; t++) {
        T1 = h + BSIG1(e) + CH(e, f, g) + SHA256_K[t] + W[t];
        T2 = BSIG0(a) + MAJ(a, b, c);
        h = g; g = f; f = e; e = d + T1;
        d = c; c = b; b = a; a = T1 + T2;
    }

    /* Update state */
    ctx->state[0] += a; ctx->state[1] += b;
    ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f;
    ctx->state[6] += g; ctx->state[7] += h;
}

/*
 * sha256_update
 *
 * Feed data into the SHA-256 hash. Data is buffered until
 * a full 64-byte block is accumulated, then transformed.
 */
static void sha256_update(SHA256_CTX* ctx, const uint8_t* data, int len) {
    int i;

    for (i = 0; i < len; i++) {
        ctx->buffer[ctx->buf_idx++] = data[i];
        if (ctx->buf_idx == SHA256_BLOCK_SIZE) {
            sha256_transform(ctx, ctx->buffer);
            ctx->count += 512;
            ctx->buf_idx = 0;
        }
    }
}

/*
 * sha256_final
 *
 * Finalize SHA-256 hash: pad with 1 bit, zeros, and 64-bit length,
 * then process final block(s) and output digest.
 */
static void sha256_final(SHA256_CTX* ctx, uint8_t digest[SHA256_DIGEST_SIZE]) {
    uint64_t total_bits;
    int i;

    /* Total bits processed so far */
    total_bits = ctx->count + (uint64_t)ctx->buf_idx * 8;

    /* Padding: append 0x80 (single 1 bit followed by zeros) */
    ctx->buffer[ctx->buf_idx++] = 0x80;

    /* If not enough room for 8-byte length, pad and transform */
    if (ctx->buf_idx > 56) {
        while (ctx->buf_idx < SHA256_BLOCK_SIZE) {
            ctx->buffer[ctx->buf_idx++] = 0;
        }
        sha256_transform(ctx, ctx->buffer);
        ctx->buf_idx = 0;
    }

    /* Pad with zeros until 8 bytes from end */
    while (ctx->buf_idx < 56) {
        ctx->buffer[ctx->buf_idx++] = 0;
    }

    /* Append length in bits (big-endian) */
    for (i = 7; i >= 0; i--) {
        ctx->buffer[ctx->buf_idx++] = (uint8_t)(total_bits >> (i * 8));
    }

    sha256_transform(ctx, ctx->buffer);

    /* Output digest (big-endian) */
    for (i = 0; i < 8; i++) {
        digest[i * 4]     = (uint8_t)((ctx->state[i] >> 24) & 0xFF);
        digest[i * 4 + 1] = (uint8_t)((ctx->state[i] >> 16) & 0xFF);
        digest[i * 4 + 2] = (uint8_t)((ctx->state[i] >> 8) & 0xFF);
        digest[i * 4 + 3] = (uint8_t)(ctx->state[i] & 0xFF);
    }
}

/*
 * crypto_sha256
 *
 * Compute SHA-256 hash of arbitrary data.
 * Convenience function for single-shot hashing.
 *
 * Returns: 0 on success, -1 on error
 */
int crypto_sha256(const uint8_t* data, int data_len,
                   uint8_t digest[SHA256_DIGEST_SIZE]) {
    SHA256_CTX ctx;
    if (!data || data_len < 0 || !digest) return -1;
    sha256_init(&ctx);
    sha256_update(&ctx, data, data_len);
    sha256_final(&ctx, digest);
    return 0;
}

/* ================================================================
 * L5: HMAC-SHA256 (RFC 2104)
 *
 * HMAC(K, m) = H((K' XOR opad) || H((K' XOR ipad) || m))
 *
 * where:
 *   K' = K if |K| <= block_size, else H(K)
 *   ipad = 0x36 repeated block_size times
 *   opad = 0x5C repeated block_size times
 *
 * L5 Knowledge Point: HMAC Construction
 *   HMAC resists length extension attacks (unlike H(K||m))
 *   because the outer hash processes the inner hash result,
 *   preventing an attacker from extending the message.
 *
 *   The ipad/opad values are chosen to have large Hamming
 *   distance (0x36 XOR 0x5C = 0x6A = hamming weight 4 per byte).
 *
 * Security: HMAC is a PRF under the assumption that the
 * compression function is a PRF (Bellare, 2006).
 * ================================================================ */

#define HMAC_IPAD 0x36
#define HMAC_OPAD 0x5C

int crypto_hmac_sha256(const uint8_t* key, int key_len,
                        const uint8_t* msg, int msg_len,
                        uint8_t mac[SHA256_DIGEST_SIZE]) {
    uint8_t key_block[SHA256_BLOCK_SIZE];
    uint8_t inner_hash[SHA256_DIGEST_SIZE];
    SHA256_CTX ctx;
    int i;

    if (!key || key_len < 0 || !msg || msg_len < 0 || !mac) return -1;

    /* Step 1: Prepare key block (pad or hash) */
    memset(key_block, 0, SHA256_BLOCK_SIZE);
    if (key_len > SHA256_BLOCK_SIZE) {
        /* Hash the key if it's longer than block size */
        SHA256_CTX key_ctx;
        sha256_init(&key_ctx);
        sha256_update(&key_ctx, key, key_len);
        sha256_final(&key_ctx, key_block);
    } else {
        memcpy(key_block, key, (size_t)key_len);
    }

    /* Step 2: Inner hash = H((K' XOR ipad) || message) */
    sha256_init(&ctx);
    for (i = 0; i < SHA256_BLOCK_SIZE; i++) {
        uint8_t ipad_byte = key_block[i] ^ HMAC_IPAD;
        sha256_update(&ctx, &ipad_byte, 1);
    }
    sha256_update(&ctx, msg, msg_len);
    sha256_final(&ctx, inner_hash);

    /* Step 3: Outer hash = H((K' XOR opad) || inner_hash) */
    sha256_init(&ctx);
    for (i = 0; i < SHA256_BLOCK_SIZE; i++) {
        uint8_t opad_byte = key_block[i] ^ HMAC_OPAD;
        sha256_update(&ctx, &opad_byte, 1);
    }
    sha256_update(&ctx, inner_hash, SHA256_DIGEST_SIZE);
    sha256_final(&ctx, mac);

    /* Zeroize key block */
    memset(key_block, 0, SHA256_BLOCK_SIZE);
    memset(inner_hash, 0, SHA256_DIGEST_SIZE);

    return 0;
}

/* ================================================================
 * L5: HKDF (RFC 5869) — Extract-and-Expand
 *
 * HKDF-Extract(salt, IKM) -> PRK
 *   PRK = HMAC(salt, IKM)
 *
 * HKDF-Expand(PRK, info, L) -> OKM
 *   T(0) = empty
 *   T(i) = HMAC(PRK, T(i-1) || info || i)  for i = 1..N
 *   OKM = T(1) || T(2) || ... || T(N)  (truncated to L bytes)
 *
 * L5: This is the NIST-approved KDF for hybrid key establishment
 *     (NIST SP 800-56C Rev. 2). It provides:
 *     - Extract: Concentrate entropy from IKM into a fixed-size PRK
 *     - Expand: Derive multiple keys from PRK
 * ================================================================ */

/*
 * crypto_hkdf_extract
 *
 * HKDF Extract step: PRK = HMAC(salt, IKM).
 * If salt is NULL or salt_len==0, uses a zero-filled salt.
 *
 * Returns: 0 on success, -1 on error
 */
int crypto_hkdf_extract(const uint8_t* salt, int salt_len,
                         const uint8_t* ikm, int ikm_len,
                         uint8_t prk[SHA256_DIGEST_SIZE]) {
    uint8_t zero_salt[SHA256_DIGEST_SIZE];

    if (!ikm || ikm_len < 0 || !prk) return -1;

    if (!salt || salt_len <= 0) {
        memset(zero_salt, 0, SHA256_DIGEST_SIZE);
        salt = zero_salt;
        salt_len = SHA256_DIGEST_SIZE;
    }

    return crypto_hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
}

/*
 * crypto_hkdf_expand
 *
 * HKDF Expand step: OKM = HMAC(PRK, T(1) || info || 0x01) || ...
 *
 * For simplicity, this implementation produces a single
 * SHA256_DIGEST_SIZE output block. For longer outputs,
 * iterate with increasing counter values.
 *
 * Returns: 0 on success, -1 on error
 */
int crypto_hkdf_expand(const uint8_t* prk, int prk_len,
                        const uint8_t* info, int info_len,
                        uint8_t* okm, int okm_len) {
    uint8_t T[SHA256_DIGEST_SIZE];
    uint8_t counter;
    int offset, copy_len;

    if (!prk || prk_len <= 0 || !okm || okm_len <= 0) return -1;

    memset(T, 0, SHA256_DIGEST_SIZE);
    offset = 0;
    counter = 1;

    while (offset < okm_len) {
        SHA256_CTX ctx;
        uint8_t mac[SHA256_DIGEST_SIZE];
        uint8_t hmac_key[SHA256_DIGEST_SIZE];
        int key_len;

        /* Use prk as HMAC key */
        key_len = (prk_len > SHA256_DIGEST_SIZE)
                  ? SHA256_DIGEST_SIZE : prk_len;
        memcpy(hmac_key, prk, (size_t)key_len);

        /* T(counter) = HMAC(PRK, previous_T || info || counter) */
        sha256_init(&ctx);

        if (counter > 1) {
            sha256_update(&ctx, T, SHA256_DIGEST_SIZE);
        }

        if (info && info_len > 0) {
            sha256_update(&ctx, info, info_len);
        }

        sha256_update(&ctx, &counter, 1);

        sha256_final(&ctx, T);

        /* Actually compute HMAC: H((K XOR opad) || H((K XOR ipad) || data)) */
        crypto_hmac_sha256(hmac_key, key_len, T, SHA256_DIGEST_SIZE, mac);

        copy_len = okm_len - offset;
        if (copy_len > SHA256_DIGEST_SIZE) copy_len = SHA256_DIGEST_SIZE;
        memcpy(okm + offset, mac, (size_t)copy_len);

        /* Prepare T for next iteration */
        memcpy(T, mac, SHA256_DIGEST_SIZE);

        offset += copy_len;
        counter++;
    }

    return 0;
}

/*
 * crypto_hkdf_full
 *
 * Complete HKDF: Extract + Expand in one call.
 * Convenience for the common case.
 */
int crypto_hkdf_full(const uint8_t* salt, int salt_len,
                      const uint8_t* ikm, int ikm_len,
                      const uint8_t* info, int info_len,
                      uint8_t* okm, int okm_len) {
    uint8_t prk[SHA256_DIGEST_SIZE];
    int ret;

    ret = crypto_hkdf_extract(salt, salt_len, ikm, ikm_len, prk);
    if (ret != 0) return ret;

    ret = crypto_hkdf_expand(prk, SHA256_DIGEST_SIZE, info, info_len,
                              okm, okm_len);

    memset(prk, 0, SHA256_DIGEST_SIZE);
    return ret;
}

/*
 * crypto_constant_time_compare
 *
 * Compare two byte arrays in constant time.
 * Used for MAC verification to prevent timing attacks.
 */
int crypto_constant_time_compare(const uint8_t* a, const uint8_t* b, int len) {
    int i, diff;
    if (!a || !b || len <= 0) return 0;

    diff = 0;
    for (i = 0; i < len; i++) {
        diff |= (a[i] ^ b[i]);
    }
    return (diff == 0) ? 1 : 0;
}

/*
 * crypto_hash_print_hex
 *
 * Print a byte array as hex to a string buffer.
 */
int crypto_hash_print_hex(const uint8_t* data, int len,
                           char* buf, int buf_len) {
    int i, off;
    if (!data || !buf || buf_len <= 0) return -1;

    off = 0;
    for (i = 0; i < len && off < buf_len - 3; i++) {
        off += snprintf(buf + off, (size_t)(buf_len - off),
                        "%02x", data[i]);
    }
    return off;
}
