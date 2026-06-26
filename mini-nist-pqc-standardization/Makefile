# Makefile - mini-nist-pqc-standardization
CC       = gcc
CFLAGS   = -std=c11 -Wall -Wextra -O2 -g
LDFLAGS  = -lm
INC_DIR  = include
SRC_DIR  = src
BLD_DIR  = build
TST_DIR  = tests
EXM_DIR  = examples
BNC_DIR  = benches
DMO_DIR  = demos

SRCS = $(wildcard $(SRC_DIR)/*.c)
OBJS = $(patsubst $(SRC_DIR)/%.c,$(BLD_DIR)/%.o,$(SRCS))
TEST_SRC = $(TST_DIR)/test_all.c
TEST_BIN = $(BLD_DIR)/test_all
EXAMPLES = $(EXM_DIR)/example_registry $(EXM_DIR)/example_kem $(EXM_DIR)/example_security $(EXM_DIR)/example_sig $(EXM_DIR)/example_benchmark
EXE_BINS = $(patsubst $(EXM_DIR)/%,$(BLD_DIR)/%,$(EXAMPLES))
BENCH_BIN = $(BLD_DIR)/perf_bench
DEMO_BIN  = $(BLD_DIR)/demo_timeline
LIB = $(BLD_DIR)/libnistpqc.a

.PHONY: all clean test examples benches demos

all: $(LIB) $(EXE_BINS) $(TEST_BIN) $(BENCH_BIN) $(DEMO_BIN)

$(LIB): $(OBJS)
	@mkdir -p $(BLD_DIR)
	ar rcs $@ $^

$(BLD_DIR)/%.o: $(SRC_DIR)/%.c
	@mkdir -p $(BLD_DIR)
	$(CC) $(CFLAGS) -I$(INC_DIR) -c $< -o $@

$(TEST_BIN): $(TEST_SRC) $(LIB)
	@mkdir -p $(BLD_DIR)
	$(CC) $(CFLAGS) -I$(INC_DIR) $< -L$(BLD_DIR) -lnistpqc $(LDFLAGS) -o $@

test: $(TEST_BIN)
	@echo === Running Tests ===
	$(TEST_BIN)
	@echo === All Tests Passed ===

$(BLD_DIR)/example_registry: $(EXM_DIR)/example_registry.c $(LIB)
	@mkdir -p $(BLD_DIR)
	$(CC) $(CFLAGS) -I$(INC_DIR) $< -L$(BLD_DIR) -lnistpqc $(LDFLAGS) -o $@

$(BLD_DIR)/example_kem: $(EXM_DIR)/example_kem.c $(LIB)
	@mkdir -p $(BLD_DIR)
	$(CC) $(CFLAGS) -I$(INC_DIR) $< -L$(BLD_DIR) -lnistpqc $(LDFLAGS) -o $@

$(BLD_DIR)/example_security: $(EXM_DIR)/example_security.c $(LIB)
	@mkdir -p $(BLD_DIR)
	$(CC) $(CFLAGS) -I$(INC_DIR) $< -L$(BLD_DIR) -lnistpqc $(LDFLAGS) -o $@

$(BLD_DIR)/example_sig: $(EXM_DIR)/example_sig.c $(LIB)
	@mkdir -p $(BLD_DIR)
	$(CC) $(CFLAGS) -I$(INC_DIR) $< -L$(BLD_DIR) -lnistpqc $(LDFLAGS) -o $@

$(BLD_DIR)/example_benchmark: $(EXM_DIR)/example_benchmark.c $(LIB)
	@mkdir -p $(BLD_DIR)
	$(CC) $(CFLAGS) -I$(INC_DIR) $< -L$(BLD_DIR) -lnistpqc $(LDFLAGS) -o $@

examples: $(EXE_BINS)

$(BENCH_BIN): $(BNC_DIR)/perf_bench.c $(LIB)
	@mkdir -p $(BLD_DIR)
	$(CC) $(CFLAGS) -I$(INC_DIR) $< -L$(BLD_DIR) -lnistpqc $(LDFLAGS) -o $@

benches: $(BENCH_BIN)

$(DEMO_BIN): $(DMO_DIR)/demo_timeline.c $(LIB)
	@mkdir -p $(BLD_DIR)
	$(CC) $(CFLAGS) -I$(INC_DIR) $< -L$(BLD_DIR) -lnistpqc $(LDFLAGS) -o $@

demos: $(DEMO_BIN)

clean:
	rm -rf $(BLD_DIR)
