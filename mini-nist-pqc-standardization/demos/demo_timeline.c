/**
 * demo_timeline.c - NIST PQC Standardization Timeline Visualizer
 *
 * Prints a chronological timeline of the entire NIST PQC
 * standardization process from 2016 to 2025, annotated with
 * key events and their significance.
 */

#include <stdio.h>
#include <string.h>
#include "../include/nist_pqc.h"

int main(void) {
    printf("===============================================\n");
    printf("  NIST PQC Standardization Timeline\n");
    printf("  2016 - 2025: From Call to FIPS Standards\n");
    printf("===============================================\n\n");

    NistPqcTimelineEvent events[16];
    size_t n = nist_pqc_get_timeline(events);

    if (n == 0) {
        printf("Failed to retrieve timeline.\n");
        return 1;
    }

    int current_year = 0;
    for (size_t i = 0; i < n; i++) {
        NistPqcTimelineEvent *e = &events[i];

        /* Print year header when year changes */
        if (e->year != current_year) {
            current_year = e->year;
            printf("\n  ==== %d ====\n", e->year);
        }

        printf("  [%d-%02d] %s\n", e->year, e->month, e->event);
        printf("            %s\n", e->description);
    }

    printf("\n===============================================\n");
    printf("  Summary\n");
    printf("===============================================\n\n");

    printf("Round 1 (2017-2019): 69 submissions received\n");
    printf("Round 2 (2019-2020): 26 candidates\n");
    printf("Round 3 (2020-2022): 7 finalists + 8 alternates\n");
    printf("Round 4 (2022-now):  4 KEM candidates ongoing\n");
    printf("\nStandardized (2024):\n");
    printf("  FIPS 203 - ML-KEM (Kyber)\n");
    printf("  FIPS 204 - ML-DSA (Dilithium)\n");
    printf("  FIPS 205 - SLH-DSA (SPHINCS+)\n");
    printf("\nKey Facts:\n");
    printf("  - Lattice-based: dominant family (both KEM and SIG)\n");
    printf("  - Hash-based: conservative alternative (SPHINCS+)\n");
    printf("  - Code-based: still in Round 4 evaluation\n");
    printf("  - Isogeny-based: SIKE broken (Castryck-Decru, 2022)\n");
    printf("  - Multivariate: all candidates broken (Beullens, 2022)\n");
    printf("  - New signatures call: NIST seeking non-lattice alternatives\n");

    printf("\n===============================================\n");
    printf("  NIST PQC Timeline Demo Complete\n");
    printf("===============================================\n");

    return 0;
}
