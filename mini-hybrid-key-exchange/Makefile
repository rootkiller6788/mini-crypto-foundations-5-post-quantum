# Mini Hybrid Key Exchange — Makefile
# Post-Quantum + Classical Hybrid KEM Framework
# Reference: NIST SP 800-56C, RFC 9180, PQCrypto 2018

CC       := gcc
CFLAGS   := -std=c11 -Wall -Wextra -O2 -g
INC      := -Iinclude
AR       := ar rcs

# ── Source Files ─────────────────────────────────────────────
SRC := src/kem.c \
       src/kem_registry.c \
       src/kem_game.c \
       src/combiner.c \
       src/combiner_analysis.c \
       src/hkex.c \
       src/crypto_hash.c \
       src/crypto_prf.c \
       src/crypto_entropy.c \
       src/crypto_rand.c \
       src/serialization.c

OBJ := $(SRC:.c=.o)

# ── Test Files ───────────────────────────────────────────────
TEST_SRC := tests/test_kem.c \
            tests/test_combiner.c \
            tests/test_hkex.c \
            tests/test_security.c \
            tests/test_crypto.c

TEST_BIN := $(TEST_SRC:.c=.exe)

# ── Example Files ────────────────────────────────────────────
EXAMPLE_SRC := examples/example_hybrid_exchange.c \
               examples/example_combiner_demo.c \
               examples/example_security_game.c \
               examples/example_forward_secrecy.c

EXAMPLE_BIN := $(EXAMPLE_SRC:.c=.exe)

# ── Library ──────────────────────────────────────────────────
LIB := libhkex.a

# ── Targets ──────────────────────────────────────────────────
.PHONY: all clean test examples lib build-info

all: lib examples test

build-info:
	@echo "=== mini-hybrid-key-exchange ==="
	@echo "Library: Post-Quantum + Classical Hybrid KEM"
	@echo "Modules: KEM, Combiner, HKEX, Crypto Hash/PRF/Entropy"
	@echo "Tests: $(words $(TEST_BIN)) | Examples: $(words $(EXAMPLE_BIN))"
	@wc -l include/*.h src/*.c | tail -1

lib: $(LIB)

$(LIB): $(OBJ)
	$(AR) $@ $^

%.o: %.c
	$(CC) $(CFLAGS) $(INC) -c $< -o $@

# ── Test Targets ─────────────────────────────────────────────
test: build-info $(TEST_BIN)
	@echo ""
	@echo "=== Running Tests ==="
	@for t in $(TEST_BIN); do \
		echo "--- $$t ---"; \
		./$$t || exit 1; \
	done
	@echo ""
	@echo "=== All Tests Passed ==="

tests/%.exe: tests/%.c $(LIB)
	$(CC) $(CFLAGS) $(INC) $< -L. -lhkex -o $@

# ── Example Targets ──────────────────────────────────────────
examples: $(EXAMPLE_BIN)

examples/%.exe: examples/%.c $(LIB)
	$(CC) $(CFLAGS) $(INC) $< -L. -lhkex -o $@

# ── Clean ────────────────────────────────────────────────────
clean:
	rm -f $(OBJ) $(LIB)
	rm -f $(TEST_BIN) $(EXAMPLE_BIN)
	rm -f tests/*.exe examples/*.exe

# ── Help ─────────────────────────────────────────────────────
help:
	@echo "Targets:"
	@echo "  all       — Build library, tests, and examples"
	@echo "  lib       — Build static library libhkex.a"
	@echo "  test      — Build and run all tests"
	@echo "  examples  — Build all examples"
	@echo "  clean     — Remove build artifacts"
	@echo "  build-info— Show module build statistics"
