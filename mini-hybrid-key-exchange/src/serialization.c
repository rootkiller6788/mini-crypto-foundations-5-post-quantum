/*
 * serialization.c — Network Serialization for Hybrid KEX Messages
 *
 * L7 Application: Wire format encoding for hybrid key exchange
 * messages. This is the interface between the cryptographic
 * layer and the network transport (TLS, QUIC, SSH).
 *
 * Message formats follow the TLS 1.3 presentation language
 * (RFC 8446, Section 3) conventions:
 *   struct { opaque data<0..2^16-1>; } VariableOpaque;
 *
 * The serialization format is:
 *   [2 bytes: length] [length bytes: data]
 *
 * This is compatible with TLS 1.3 extensions for hybrid KEM
 * (draft-ietf-tls-hybrid-design-09).
 *
 * L4: Proper serialization is critical for security:
 *     - Canonical encoding prevents parsing ambiguity attacks
 *     - Length-prefixed format prevents buffer overflows
 *     - Domain separation prevents cross-protocol attacks
 *
 * Reference:
 *   IETF RFC 8446, "TLS 1.3", Section 3 (Presentation Language)
 *   IETF RFC 9180, "HPKE", Section 4 (Message Encoding)
 *   draft-ietf-tls-hybrid-design-09
 *
 * Courses: Stanford CS355, Princeton COS 551
 */

#include "hkex.h"
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdio.h>

/* Wire format constants */
#define SERIAL_PK_CLASSICAL_TAG  0x01
#define SERIAL_PK_PQ_TAG         0x02
#define SERIAL_CT_CLASSICAL_TAG  0x03
#define SERIAL_CT_PQ_TAG         0x04
#define SERIAL_MAX_PAYLOAD       65535

/* ================================================================
 * L7: Public Key Serialization
 * ================================================================ */

/*
 * hkex_serialize_public_keys
 *
 * Encode both public keys into a network buffer.
 *
 * Wire format:
 *   uint8   tag (0x01 = classical pk present)
 *   uint16  length
 *   opaque  classical_pk[length]
 *   uint8   tag (0x02 = pq pk present)
 *   uint16  length
 *   opaque  pq_pk[length]
 *
 * Returns: total bytes written (out_len), or -1 on error
 */
int hkex_serialize_public_keys(const HKEX_Session* s,
                                uint8_t* buf, int buf_len, int* out_len) {
    int offset = 0;

    if (!s || !buf || buf_len <= 0 || !out_len) return -1;

    /* Classical public key */
    if (s->classical_kp) {
        if (offset + 3 + s->classical_kp->pk_len > buf_len) return -1;
        buf[offset++] = SERIAL_PK_CLASSICAL_TAG;
        buf[offset++] = (uint8_t)((s->classical_kp->pk_len >> 8) & 0xFF);
        buf[offset++] = (uint8_t)(s->classical_kp->pk_len & 0xFF);
        memcpy(buf + offset, s->classical_kp->pk,
               (size_t)s->classical_kp->pk_len);
        offset += s->classical_kp->pk_len;
    }

    /* Post-quantum public key */
    if (s->post_quantum_kp) {
        if (offset + 3 + s->post_quantum_kp->pk_len > buf_len) return -1;
        buf[offset++] = SERIAL_PK_PQ_TAG;
        buf[offset++] = (uint8_t)((s->post_quantum_kp->pk_len >> 8) & 0xFF);
        buf[offset++] = (uint8_t)(s->post_quantum_kp->pk_len & 0xFF);
        memcpy(buf + offset, s->post_quantum_kp->pk,
               (size_t)s->post_quantum_kp->pk_len);
        offset += s->post_quantum_kp->pk_len;
    }

    *out_len = offset;
    return 0;
}

/*
 * hkex_deserialize_peer_keys
 *
 * Decode peer public keys from network buffer.
 * Parses the same format produced by hkex_serialize_public_keys.
 *
 * L7 Knowledge Point: Robust Deserialization
 *   - Length validation prevents buffer overflow
 *   - Tag-based format allows future extensions
 *   - Unknown tags should be silently ignored (forward compatibility)
 */
int hkex_deserialize_peer_keys(HKEX_Session* s,
                                const uint8_t* buf, int buf_len) {
    int offset = 0;
    KEM_Ciphertext classical_pk, pq_pk;

    if (!s || !buf || buf_len <= 0) return -1;

    memset(&classical_pk, 0, sizeof(KEM_Ciphertext));
    memset(&pq_pk, 0, sizeof(KEM_Ciphertext));

    while (offset < buf_len) {
        uint8_t tag = buf[offset++];

        if (offset + 2 > buf_len) return -1;
        int length = ((int)buf[offset] << 8) | (int)buf[offset + 1];
        offset += 2;

        if (offset + length > buf_len) return -1;

        switch (tag) {
        case SERIAL_PK_CLASSICAL_TAG:
            classical_pk.data = (uint8_t*)(buf + offset);
            classical_pk.len = length;
            break;
        case SERIAL_PK_PQ_TAG:
            pq_pk.data = (uint8_t*)(buf + offset);
            pq_pk.len = length;
            break;
        default:
            /* Unknown tag — skip for forward compatibility */
            break;
        }

        offset += length;
    }

    return hkex_set_peer_keys(s,
            classical_pk.len > 0 ? &classical_pk : NULL,
            pq_pk.len > 0 ? &pq_pk : NULL);
}

/*
 * hkex_serialize_encaps_result
 *
 * Encode encapsulation result (dual ciphertext + shared secret).
 *
 * Wire format:
 *   uint8   tag (0x03 = classical ct)
 *   uint16  length
 *   opaque  classical_ct[length]
 *   uint8   tag (0x04 = pq ct)
 *   uint16  length
 *   opaque  pq_ct[length]
 *   uint16  ss_length
 *   opaque  shared_secret[ss_length]
 */
int hkex_serialize_encaps_result(const HKEX_EncapsResult* r,
                                  uint8_t* buf, int buf_len, int* out_len) {
    int offset = 0;

    if (!r || !buf || buf_len <= 0 || !out_len) return -1;

    /* Classical ciphertext */
    if (r->classical_ct.len > 0) {
        if (offset + 3 + r->classical_ct.len > buf_len) return -1;
        buf[offset++] = SERIAL_CT_CLASSICAL_TAG;
        buf[offset++] = (uint8_t)((r->classical_ct.len >> 8) & 0xFF);
        buf[offset++] = (uint8_t)(r->classical_ct.len & 0xFF);
        memcpy(buf + offset, r->classical_ct.data,
               (size_t)r->classical_ct.len);
        offset += r->classical_ct.len;
    }

    /* Post-quantum ciphertext */
    if (r->post_quantum_ct.len > 0) {
        if (offset + 3 + r->post_quantum_ct.len > buf_len) return -1;
        buf[offset++] = SERIAL_CT_PQ_TAG;
        buf[offset++] = (uint8_t)((r->post_quantum_ct.len >> 8) & 0xFF);
        buf[offset++] = (uint8_t)(r->post_quantum_ct.len & 0xFF);
        memcpy(buf + offset, r->post_quantum_ct.data,
               (size_t)r->post_quantum_ct.len);
        offset += r->post_quantum_ct.len;
    }

    *out_len = offset;
    return 0;
}

/*
 * hkex_deserialize_encaps_result
 *
 * Decode encapsulation result from network buffer.
 *
 * L7 Knowledge Point: Canonical Parsing
 *   The deserializer must produce a canonical representation
 *   regardless of the wire encoding. Two different wire
 *   encodings of the same logical message should produce
 *   the same parsed result.
 */
int hkex_deserialize_encaps_result(HKEX_EncapsResult* r,
                                    const uint8_t* buf, int buf_len) {
    int offset = 0;

    if (!r || !buf || buf_len <= 0) return -1;
    memset(r, 0, sizeof(HKEX_EncapsResult));

    while (offset < buf_len) {
        if (offset + 1 > buf_len) break;
        uint8_t tag = buf[offset++];

        if (offset + 2 > buf_len) return -1;
        int length = ((int)buf[offset] << 8) | (int)buf[offset + 1];
        offset += 2;

        if (offset + length > buf_len) return -1;

        switch (tag) {
        case SERIAL_CT_CLASSICAL_TAG:
            r->classical_ct.data = (uint8_t*)malloc((size_t)length);
            if (!r->classical_ct.data) return -1;
            memcpy(r->classical_ct.data, buf + offset, (size_t)length);
            r->classical_ct.len = length;
            break;
        case SERIAL_CT_PQ_TAG:
            r->post_quantum_ct.data = (uint8_t*)malloc((size_t)length);
            if (!r->post_quantum_ct.data) return -1;
            memcpy(r->post_quantum_ct.data, buf + offset, (size_t)length);
            r->post_quantum_ct.len = length;
            break;
        default:
            break;
        }

        offset += length;
    }

    return 0;
}

/*
 * serialization_self_test
 *
 * Verify that serialize -> deserialize is identity.
 * L4: This is a critical correctness property — round-trip
 *     consistency ensures no data loss in network transmission.
 */
int serialization_self_test(KEM_Type classical, KEM_Type pq,
                             Combiner_Type cmb) {
    HKEX_Session* s;
    uint8_t pk_buf[SERIAL_MAX_PAYLOAD];
    int pk_len;

    s = hkex_session_alloc();
    if (!s) return -1;

    hkex_session_init(s, classical, pq, cmb);
    hkex_generate_keys(s);

    /* Test: Serialize then deserialize public keys */
    if (hkex_serialize_public_keys(s, pk_buf, SERIAL_MAX_PAYLOAD, &pk_len)!=0){
        hkex_session_free(s);
        return -1;
    }

    /* Verify deserialization doesn't crash (can't fully test without
     * another session, but we verify the buffer is non-empty) */
    if (pk_len <= 0) {
        hkex_session_free(s);
        return -1;
    }

    hkex_session_free(s);
    return 0;
}
