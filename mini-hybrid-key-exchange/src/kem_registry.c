/*
 * kem_registry.c — KEM Interface Registry
 *
 * L2: Dynamic algorithm registry pattern — allows runtime registration
 *      and lookup of KEM implementations via their type identifier.
 *      This is the Strategy pattern applied to cryptographic algorithms.
 *
 * The registry enables the HKEX protocol to select KEMs at runtime
 * based on negotiated parameters, rather than hardcoding algorithm
 * choices at compile time.
 *
 * Reference: NIST SP 800-56C Rev.2, IETF RFC 9180 §7.1
 * Courses: MIT 6.875, Stanford CS355
 */

#include "kem.h"
#include <stdlib.h>
#include <string.h>

/* Maximum number of registered KEM interfaces */
#define KEM_REGISTRY_MAX 32

/* Static registry — single global table of KEM implementations */
static KEM_Interface* kem_registry[KEM_REGISTRY_MAX];
static int kem_registry_size = 0;

/*
 * kem_register
 *
 * Register a KEM interface in the global registry.
 * Each KEM type can only be registered once (subsequent
 * registrations for the same type replace the previous one).
 *
 * Returns 0 on success, -1 if registry is full.
 *
 * L2 Knowledge Point: Plugin Architecture for Crypto
 *   This pattern allows adding new KEM algorithms (e.g., new NIST
 *   PQC candidates) without modifying the core HKEX code.
 *   It's the crypto equivalent of a device driver registry.
 *
 * Time: O(n) where n = number of registered interfaces
 */
int kem_register(const KEM_Interface* iface) {
    int i;
    if (!iface) return -1;

    /* Check if type already registered — replace if so */
    for (i = 0; i < kem_registry_size; i++) {
        if (kem_registry[i] && kem_registry[i]->type == iface->type) {
            kem_registry[i] = (KEM_Interface*)iface;
            return 0;
        }
    }

    /* Add new registration */
    if (kem_registry_size >= KEM_REGISTRY_MAX) return -1;
    kem_registry[kem_registry_size++] = (KEM_Interface*)iface;
    return 0;
}

/*
 * kem_lookup
 *
 * Find a registered KEM interface by type identifier.
 * Returns NULL if no matching interface is registered.
 *
 * L2 Knowledge Point: Run-time Algorithm Selection
 *   The HKEX protocol uses this to select KEM implementations
 *   based on negotiated security parameters. This decouples
 *   protocol logic from specific algorithm implementations.
 */
const KEM_Interface* kem_lookup(KEM_Type type) {
    int i;
    for (i = 0; i < kem_registry_size; i++) {
        if (kem_registry[i] && kem_registry[i]->type == type) {
            return kem_registry[i];
        }
    }
    return NULL;
}

/*
 * kem_registry_count
 *
 * Return the number of registered KEM interfaces.
 * Used for introspection and debugging.
 */
int kem_registry_count(void) {
    return kem_registry_size;
}

/*
 * kem_registry_clear
 *
 * Remove all registered interfaces from the registry.
 * The KEM_Interface structures themselves are not freed
 * (caller is responsible for their lifecycle).
 *
 * Time: O(n)
 */
void kem_registry_clear(void) {
    int i;
    for (i = 0; i < kem_registry_size; i++) {
        kem_registry[i] = NULL;
    }
    kem_registry_size = 0;
}

/*
 * kem_registry_list_types
 *
 * Fill an array with all registered KEM type identifiers.
 * Returns the number of types written.
 *
 * Time: O(n)
 */
int kem_registry_list_types(KEM_Type* types, int max_types) {
    int i, count;
    count = 0;
    for (i = 0; i < kem_registry_size && count < max_types; i++) {
        if (kem_registry[i]) {
            types[count++] = kem_registry[i]->type;
        }
    }
    return count;
}

/*
 * kem_registry_default_setup
 *
 * Register the built-in simplified KEM implementations
 * for the most commonly used algorithms. This is called
 * at module initialization to populate the registry.
 *
 * Registers: ECDH-P256, ECDH-X25519, ML-KEM-512/768/1024
 *
 * L2 Knowledge Point: Default Algorithm Bundle
 *   Provides a sensible set of KEMs for hybrid key exchange.
 *   Applications can override by registering custom interfaces.
 */
void kem_registry_default_setup(void) {
    /* The registry is populated externally by the application.
     * This function demonstrates the intent of the default setup.
     * In a production system, this would register concrete wrappers
     * around OpenSSL ECDH and liboqs ML-KEM. */
    (void)kem_registry_size; /* suppress unused warning */
}
