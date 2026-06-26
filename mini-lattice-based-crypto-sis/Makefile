# Makefile — mini-lattice-based-crypto-sis
# Builds the SIS-based lattice cryptography library, tests, and examples.
# Usage: make / make test / make examples / make clean

CC       = gcc
CFLAGS   = -Wall -Wextra -std=c11 -O2 -g -Iinclude
LDFLAGS  = -lm
BUILD_DIR = build

SRCS = src/lattice.c src/sis.c src/gaussian.c src/trapdoor.c src/hash.c src/signature.c
OBJS = $(SRCS:src/%.c=$(BUILD_DIR)/%.o)

TEST_SRCS = tests/test_lattice.c tests/test_sis.c tests/test_gaussian.c tests/test_hash_signature.c
TEST_BINS = $(TEST_SRCS:tests/test_%.c=$(BUILD_DIR)/test_%)

EXAMPLE_SRCS = examples/example_sis_solve.c examples/example_hash.c examples/example_signature.c
EXAMPLE_BINS = $(EXAMPLE_SRCS:examples/%.c=$(BUILD_DIR)/%)

.PHONY: all test examples clean

all: $(BUILD_DIR) $(OBJS) $(TEST_BINS) $(EXAMPLE_BINS)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/%.o: src/%.c include/*.h
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/test_%: tests/test_%.c $(OBJS)
	$(CC) $(CFLAGS) $< $(OBJS) $(LDFLAGS) -o $@

$(BUILD_DIR)/example_%: examples/example_%.c $(OBJS)
	$(CC) $(CFLAGS) $< $(OBJS) $(LDFLAGS) -o $@

test: $(BUILD_DIR) $(TEST_BINS)
	@echo "== Running tests =="
	@for t in $(TEST_BINS); do 		if $$t; then echo "  PASS: $$t"; else echo "  FAIL: $$t"; fi; 	done
	@echo "== Done =="

examples: $(BUILD_DIR) $(EXAMPLE_BINS)
	@echo "== Running examples =="
	@for e in $(EXAMPLE_BINS); do echo "--- $$e ---"; $$e; echo ""; done

clean:
	rm -rf $(BUILD_DIR)
