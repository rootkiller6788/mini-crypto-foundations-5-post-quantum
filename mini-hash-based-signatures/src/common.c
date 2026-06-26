
/*
 * common.c - Common Utility Functions for Hash-Based Signatures
 *
 * L2 Core Concepts:
 *   - Constant-time comparison: Timing side-channel resistance
 *   - Secure memory clearing: Prevent compiler optimization of zeroing
 *   - Domain separation via address encoding
 *   - Base-w representation for Winternitz digit decomposition
 *
 * L3 Mathematical Structures:
 *   - Big-endian byte encoding
 *   - Address-to-bytes serialization
 *   - Base-w digit decomposition with power-of-two w
 *   - WOTS+ checksum: C = Sum (w-1 - M_i)
 *
 * Courses: MIT 6.875, Stanford CS255, Princeton COS 551, ETH 263-4660
 */

#include "../include/hbs_common.h"
#include <stdlib.h>
#include <string.h>

int hbs_ct_compare(const uint8_t *a, const uint8_t *b, size_t len) {
    int res = 0;
    size_t i;
    for (i = 0; i < len; i++) {
        res |= (int)(a[i] ^ b[i]);
    }
    return (res != 0);
}

void hbs_xor_bytes(uint8_t *out, const uint8_t *a, const uint8_t *b, size_t len) {
    size_t i;
    for (i = 0; i < len; i++) {
        out[i] = a[i] ^ b[i];
    }
}

void hbs_secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    size_t i;
    for (i = 0; i < len; i++) {
        p[i] = 0;
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(p) : "memory");
#endif
}

void hbs_uint32_to_bytes(uint8_t out[4], uint32_t val) {
    out[0] = (uint8_t)(val >> 24);
    out[1] = (uint8_t)(val >> 16);
    out[2] = (uint8_t)(val >> 8);
    out[3] = (uint8_t)(val);
}

void hbs_address_to_bytes(uint8_t out[32], const hbs_address_t *addr) {
    out[0] = (uint8_t)(addr->layer >> 24);
    out[1] = (uint8_t)(addr->layer >> 16);
    out[2] = (uint8_t)(addr->layer >> 8);
    out[3] = (uint8_t)(addr->layer);

    out[4] = (uint8_t)(addr->type >> 24);
    out[5] = (uint8_t)(addr->type >> 16);
    out[6] = (uint8_t)(addr->type >> 8);
    out[7] = (uint8_t)(addr->type);

    out[8]  = (uint8_t)(addr->tree >> 40);
    out[9]  = (uint8_t)(addr->tree >> 32);
    out[10] = (uint8_t)(addr->tree >> 24);
    out[11] = (uint8_t)(addr->tree >> 16);
    out[12] = (uint8_t)(addr->tree >> 8);
    out[13] = (uint8_t)(addr->tree);

    out[14] = (uint8_t)(addr->key_and_mask >> 24);
    out[15] = (uint8_t)(addr->key_and_mask >> 16);
    out[16] = (uint8_t)(addr->key_and_mask >> 8);
    out[17] = (uint8_t)(addr->key_and_mask);

    out[18] = (uint8_t)(addr->chain_addr >> 24);
    out[19] = (uint8_t)(addr->chain_addr >> 16);
    out[20] = (uint8_t)(addr->chain_addr >> 8);
    out[21] = (uint8_t)(addr->chain_addr);

    out[22] = (uint8_t)(addr->hash_addr >> 24);
    out[23] = (uint8_t)(addr->hash_addr >> 16);
    out[24] = (uint8_t)(addr->hash_addr >> 8);
    out[25] = (uint8_t)(addr->hash_addr);

    out[26] = (uint8_t)(addr->tree_height >> 8);
    out[27] = (uint8_t)(addr->tree_height);

    out[28] = (uint8_t)(addr->tree_index >> 24);
    out[29] = (uint8_t)(addr->tree_index >> 16);
    out[30] = (uint8_t)(addr->tree_index >> 8);
    out[31] = (uint8_t)(addr->tree_index);
}

void hbs_base_w(uint8_t *out, size_t out_len,
                const uint8_t *in, size_t in_len, int w) {
    int log_w = 0;
    int wcopy = w;
    size_t i;

    while (wcopy > 1) { wcopy >>= 1; log_w++; }

    uint32_t accumulator = 0;
    int bits_in_acc = 0;
    size_t out_idx = 0;

    for (i = 0; i < in_len && out_idx < out_len; i++) {
        accumulator = (accumulator << 8) | in[i];
        bits_in_acc += 8;
        while (bits_in_acc >= log_w && out_idx < out_len) {
            bits_in_acc -= log_w;
            out[out_idx++] = (uint8_t)((accumulator >> bits_in_acc) & (uint32_t)(w - 1));
        }
    }
    while (out_idx < out_len) {
        out[out_idx++] = 0;
    }
}

void hbs_wots_checksum(const uint8_t *base_w_msg, int w,
                       uint8_t *checksum_out, size_t checksum_len) {
    int sum = 0;
    size_t i;
    int wm1 = w - 1;

    for (i = 0; i < WOTS_LEN1; i++) {
        sum += wm1 - (int)base_w_msg[i];
    }
    for (i = 0; i < checksum_len; i++) {
        checksum_out[checksum_len - 1 - i] = (uint8_t)(sum % w);
        sum /= w;
    }
}

void hbs_prf(uint8_t out[HBS_N], const hbs_seed_t *seed,
             const hbs_address_t *addr) {
    uint8_t addr_bytes[32];
    uint8_t domain = 0x03;
    hbs_address_to_bytes(addr_bytes, addr);
    hbs_sha256_cat3(out, &domain, 1, seed->seed, HBS_SEED_LEN,
                    addr_bytes, 32);
}
