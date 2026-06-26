CC = gcc
CFLAGS = -std=c99 -Wall -Wextra -O2 -g -Wno-maybe-uninitialized
INCLUDES = -Iinclude
LDFLAGS = -lm
AR = ar
ARFLAGS = rcs

SRC_DIR = src
INC_DIR = include
TST_DIR = tests
EXA_DIR = examples
BLD_DIR = build
BNC_DIR = benches

SRCS = $(SRC_DIR)/gf2.c $(SRC_DIR)/gf2m.c $(SRC_DIR)/linear_code.c $(SRC_DIR)/goppa_code.c $(SRC_DIR)/mceliece.c
OBJS = $(SRCS:$(SRC_DIR)/%.c=$(BLD_DIR)/%.o)

TESTS = $(TST_DIR)/test_gf2 $(TST_DIR)/test_gf2m $(TST_DIR)/test_linear_code $(TST_DIR)/test_mceliece

EXAMPLES = $(EXA_DIR)/example_encrypt_decrypt $(EXA_DIR)/example_isd_attack $(EXA_DIR)/example_nist_params

LIB = $(BLD_DIR)/libmceliece.a

.PHONY: all clean test examples lib

all: lib test examples

$(BLD_DIR):
	mkdir -p $(BLD_DIR)

lib: $(BLD_DIR) $(LIB)

$(LIB): $(OBJS)
	$(AR) $(ARFLAGS) $@ $^

$(BLD_DIR)/%.o: $(SRC_DIR)/%.c | $(BLD_DIR)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

test: lib $(TESTS)
	@for t in $(TESTS); do echo "--- $$t ---"; ./$$t || exit 1; done
	@echo "All Tests Passed"

$(TST_DIR)/test_gf2: $(TST_DIR)/test_gf2.c $(LIB)
	$(CC) $(CFLAGS) $(INCLUDES) $< -L$(BLD_DIR) -lmceliece $(LDFLAGS) -o $@

$(TST_DIR)/test_gf2m: $(TST_DIR)/test_gf2m.c $(LIB)
	$(CC) $(CFLAGS) $(INCLUDES) $< -L$(BLD_DIR) -lmceliece $(LDFLAGS) -o $@

$(TST_DIR)/test_linear_code: $(TST_DIR)/test_linear_code.c $(LIB)
	$(CC) $(CFLAGS) $(INCLUDES) $< -L$(BLD_DIR) -lmceliece $(LDFLAGS) -o $@

$(TST_DIR)/test_mceliece: $(TST_DIR)/test_mceliece.c $(LIB)
	$(CC) $(CFLAGS) $(INCLUDES) $< -L$(BLD_DIR) -lmceliece $(LDFLAGS) -o $@

examples: lib $(EXAMPLES)

$(EXA_DIR)/example_encrypt_decrypt: $(EXA_DIR)/example_encrypt_decrypt.c $(LIB)
	$(CC) $(CFLAGS) $(INCLUDES) $< -L$(BLD_DIR) -lmceliece $(LDFLAGS) -o $@

$(EXA_DIR)/example_isd_attack: $(EXA_DIR)/example_isd_attack.c $(LIB)
	$(CC) $(CFLAGS) $(INCLUDES) $< -L$(BLD_DIR) -lmceliece $(LDFLAGS) -o $@

$(EXA_DIR)/example_nist_params: $(EXA_DIR)/example_nist_params.c $(LIB)
	$(CC) $(CFLAGS) $(INCLUDES) $< -L$(BLD_DIR) -lmceliece $(LDFLAGS) -o $@

bench: lib
	$(CC) $(CFLAGS) $(INCLUDES) $(BNC_DIR)/bench_mceliece.c -L$(BLD_DIR) -lmceliece $(LDFLAGS) -o $(BNC_DIR)/bench_mceliece
	./$(BNC_DIR)/bench_mceliece

clean:
	rm -rf $(BLD_DIR)
	rm -f $(TST_DIR)/test_gf2 $(TST_DIR)/test_gf2m $(TST_DIR)/test_linear_code $(TST_DIR)/test_mceliece
	rm -f $(EXA_DIR)/example_encrypt_decrypt $(EXA_DIR)/example_isd_attack $(EXA_DIR)/example_nist_params
	rm -f $(BNC_DIR)/bench_mceliece
