# Makefile -- mini-shors-algorithm-threat
# Shor's Algorithm Threat: Quantum Cryptanalysis Module

CC       = gcc
CFLAGS   = -Wall -Wextra -std=c99 -O2 -g
LDFLAGS  = -lm
AR       = ar
ARFLAGS  = rcs

SRCDIR   = src
INCDIR   = include
TESTDIR  = tests
EXAMDIR  = examples
BUILDDIR = build

SRCS     = src/quantum_primitives.c src/shor_algorithm.c src/factoring_threat.c src/discrete_log_threat.c src/grover_threat.c src/key_analysis.c src/crypto_inventory.c
OBJS     = build/quantum_primitives.o build/shor_algorithm.o build/factoring_threat.o build/discrete_log_threat.o build/grover_threat.o build/key_analysis.o build/crypto_inventory.o

INCLUDES = -Iinclude

.PHONY: all clean test examples

all: $(OBJS)
	$(AR) $(ARFLAGS) build/libshorthreat.a $(OBJS)

build:
	mkdir -p build

build/%.o: src/%.c | build
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

test: all
	$(CC) $(CFLAGS) $(INCLUDES) tests/test_shor.c -Lbuild -lshorthreat $(LDFLAGS) -o build/test_shor
	$(CC) $(CFLAGS) $(INCLUDES) tests/test_quantum.c -Lbuild -lshorthreat $(LDFLAGS) -o build/test_quantum
	$(CC) $(CFLAGS) $(INCLUDES) tests/test_factoring.c -Lbuild -lshorthreat $(LDFLAGS) -o build/test_factoring
	$(CC) $(CFLAGS) $(INCLUDES) tests/test_dlp.c -Lbuild -lshorthreat $(LDFLAGS) -o build/test_dlp
	$(CC) $(CFLAGS) $(INCLUDES) tests/test_grover.c -Lbuild -lshorthreat $(LDFLAGS) -o build/test_grover
	$(CC) $(CFLAGS) $(INCLUDES) tests/test_crypto.c -Lbuild -lshorthreat $(LDFLAGS) -o build/test_crypto
	build/test_quantum
	build/test_shor
	build/test_factoring
	build/test_dlp
	build/test_grover
	build/test_crypto
	@echo "All tests passed."

examples: all
	$(CC) $(CFLAGS) $(INCLUDES) examples/example_shor_factor.c -Lbuild -lshorthreat $(LDFLAGS) -o build/example_shor_factor
	$(CC) $(CFLAGS) $(INCLUDES) examples/example_rsa_threat.c -Lbuild -lshorthreat $(LDFLAGS) -o build/example_rsa_threat
	$(CC) $(CFLAGS) $(INCLUDES) examples/example_grover_search.c -Lbuild -lshorthreat $(LDFLAGS) -o build/example_grover_search

clean:
	rm -rf build
