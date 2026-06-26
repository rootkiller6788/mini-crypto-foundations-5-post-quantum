# Makefile for mini-isogeny-based-crypto-sike
# SIKE (Supersingular Isogeny Key Encapsulation) implementation
#
# Targets:
#   make          - Build library and all executables
#   make test     - Build and run tests
#   make examples - Build example programs
#   make clean    - Remove build artifacts
#   make all      - Build everything

CC       := gcc
CFLAGS   := -Wall -Wextra -std=c11 -O2 -g
CFLAGS   += -I./include

BUILD_DIR := build
SRC_DIR   := src
INC_DIR   := include
TEST_DIR  := tests
EX_DIR    := examples
DEMO_DIR  := demos
BENCH_DIR := benches

# Source files
SRC_FILES := $(wildcard $(SRC_DIR)/*.c)
OBJ_FILES := $(patsubst $(SRC_DIR)/%.c, $(BUILD_DIR)/%.o, $(SRC_FILES))

# Header files (for dependency tracking)
HDR_FILES := $(wildcard $(INC_DIR)/*.h)

# Test files
TEST_FILES := $(wildcard $(TEST_DIR)/*.c)
TEST_BINS  := $(patsubst $(TEST_DIR)/%.c, $(BUILD_DIR)/%, $(TEST_FILES))

# Example files
EX_FILES   := $(wildcard $(EX_DIR)/*.c)
EX_BINS    := $(patsubst $(EX_DIR)/%.c, $(BUILD_DIR)/%, $(EX_FILES))

# Demo files
DEMO_FILES := $(wildcard $(DEMO_DIR)/*.c)
DEMO_BINS  := $(patsubst $(DEMO_DIR)/%.c, $(BUILD_DIR)/%, $(DEMO_FILES))

# Bench files
BENCH_FILES := $(wildcard $(BENCH_DIR)/*.c)
BENCH_BINS  := $(patsubst $(BENCH_DIR)/%.c, $(BUILD_DIR)/%, $(BENCH_FILES))

.PHONY: all clean test examples demos benches

all: $(BUILD_DIR) $(OBJ_FILES) $(TEST_BINS) $(EX_BINS)

# Create build directory
$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

# Compile source files to object files
$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c $(HDR_FILES) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

# Link test binaries
$(BUILD_DIR)/%: $(TEST_DIR)/%.c $(OBJ_FILES) | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< $(OBJ_FILES) -o $@

# Link example binaries
$(BUILD_DIR)/%: $(EX_DIR)/%.c $(OBJ_FILES) | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< $(OBJ_FILES) -o $@

# Link demo binaries
$(BUILD_DIR)/%: $(DEMO_DIR)/%.c $(OBJ_FILES) | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< $(OBJ_FILES) -o $@

# Link bench binaries
$(BUILD_DIR)/%: $(BENCH_DIR)/%.c $(OBJ_FILES) | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< $(OBJ_FILES) -o $@

# Run tests
test: $(TEST_BINS)
	@echo "Running tests..."
	@for test in $(TEST_BINS); do \
		$$test || exit 1; \
	done
	@echo "All tests passed."

# Build examples
examples: $(EX_BINS)
	@echo "Examples built: $(EX_BINS)"

# Build demos
demos: $(DEMO_BINS)
	@echo "Demos built: $(DEMO_BINS)"

# Build benchmarks
benches: $(BENCH_BINS)
	@echo "Benchmarks built: $(BENCH_BINS)"

# Count lines in include/ and src/
count:
	@echo "include/ lines: $$(cat $(INC_DIR)/*.h | wc -l)"
	@echo "src/ lines:     $$(cat $(SRC_DIR)/*.c | wc -l)"
	@echo "Total:          $$(cat $(INC_DIR)/*.h $(SRC_DIR)/*.c | wc -l)"

# Clean build artifacts
clean:
	rm -rf $(BUILD_DIR)
	@echo "Cleaned build directory."

# Full rebuild
rebuild: clean all

# Help
help:
	@echo "mini-isogeny-based-crypto-sike Makefile"
	@echo ""
	@echo "Targets:"
	@echo "  make          - Build library and test/example binaries"
	@echo "  make test     - Build and run all tests"
	@echo "  make examples - Build example programs"
	@echo "  make demos    - Build demo programs"
	@echo "  make benches  - Build benchmark programs"
	@echo "  make clean    - Remove build artifacts"
	@echo "  make count    - Count lines of code"
	@echo "  make rebuild  - Clean rebuild"
	@echo "  make help     - Show this help"
