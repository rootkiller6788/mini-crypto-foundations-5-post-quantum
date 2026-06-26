# Makefile — mini-multivariate-crypto
# Multivariate Cryptography: UOV, Rainbow, HFE, XL/Gröbner
#
# Reference: Ding, Gower & Schmidt (2006)
#            NIST PQC Standardization

CC = gcc
CFLAGS = -Wall -Wextra -std=c99 -O2 -g -I./include
LDFLAGS = -lm

SRC = src/gf256.c \
      src/multivariate_poly.c \
      src/mq_problem.c \
      src/oil_vinegar.c \
      src/rainbow.c \
      src/hfe.c \
      src/xl_grobner.c

OBJ = $(SRC:.c=.o)
HEADERS = $(wildcard include/*.h)

# Test files
TEST_SRC = tests/test_mq.c
TEST_OBJ = $(TEST_SRC:.c=.o)

# Example files
EXAMPLE_SRC = examples/example_uov_sign.c \
              examples/example_mq_solve.c \
              examples/example_grobner.c
EXAMPLE_BIN = $(EXAMPLE_SRC:.c=.exe)

.PHONY: all clean test examples

all: test

# Compile library objects
%.o: %.c $(HEADERS)
	@echo "  CC    $<"
	@$(CC) $(CFLAGS) -c $< -o $@

# Link test
tests/test_mq: $(OBJ) $(TEST_OBJ)
	@echo "  LINK  $@"
	@$(CC) $(CFLAGS) $^ $(LDFLAGS) -o $@

# Build and run tests
test: tests/test_mq
	@echo "=== Running Tests ==="
	@./tests/test_mq
	@echo "=== All Tests Passed ==="

# Build examples
examples: $(EXAMPLE_BIN)

examples/%.exe: examples/%.c $(OBJ)
	@echo "  LINK  $@"
	@$(CC) $(CFLAGS) $< $(OBJ) $(LDFLAGS) -o $@

# Clean
clean:
	@rm -f $(OBJ) $(TEST_OBJ) tests/test_mq$(EXT) $(EXAMPLE_BIN)
	@echo "Clean complete."

# Line count
count:
	@echo "include/ lines:"
	@cat include/*.h | wc -l
	@echo "src/ lines:"
	@cat src/*.c | wc -l
	@echo "Total include/ + src/:"
	@find . \( -path "*/include/*.h" -o -path "*/src/*.c" \) -exec cat {} + | wc -l

# Filler detection (SKILL.md §10.1)
audit-safe:
	@echo "=== Anti-Filler Scan ==="
	@grep -rn "_fn[0-9]" --include="*.c" --include="*.h" . || true
	@grep -rn "_aux[0-9]" --include="*.c" --include="*.h" . || true
	@grep -rn "_ext[0-9][^a-z]" --include="*.c" --include="*.h" . || true
	@grep -rn "algorithm variant" --include="*.c" . || true
	@grep -rn "auxiliary function" --include="*.c" . || true
	@grep -rn "extension point" --include="*.c" . || true
	@grep -rn "Module extension.*line" --include="*.c" . || true
	@grep -rn "supplemental assert" --include="*.c" . || true
	@echo "=== Scan Complete ==="
