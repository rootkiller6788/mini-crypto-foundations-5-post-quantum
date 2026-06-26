# Makefile - mini-hash-based-signatures
# Hash-Based Signature Schemes: Lamport, WOTS+, MSS, XMSS, SPHINCS+
#
# L2 Core Concepts: Build system for post-quantum signature library
#
# Courses: MIT 6.875, Stanford CS255, Princeton COS 551, ETH 263-4660

CC       ?= gcc
CFLAGS   ?= -Wall -Wextra -O2 -std=c99 -I./include
LDFLAGS  ?=

SRCDIR   = src
INCDIR   = include
TSTDIR   = tests
EXDIR    = examples
BLDDIR   = build

SRCS     = $(wildcard $(SRCDIR)/*.c)
OBJS     = $(patsubst $(SRCDIR)/%.c, $(BLDDIR)/%.o, $(SRCS))

TEST_SRCS = $(wildcard $(TSTDIR)/*.c)
TEST_BINS = $(patsubst $(TSTDIR)/%.c, $(BLDDIR)/test_%, $(TEST_SRCS))

EXAMPLE_SRCS = $(wildcard $(EXDIR)/*.c)
EXAMPLE_BINS = $(patsubst $(EXDIR)/%.c, $(BLDDIR)/example_%, $(EXAMPLE_SRCS))

LIB = $(BLDDIR)/libhbs.a

.PHONY: all clean test examples run-examples help

all: $(LIB) test examples

$(BLDDIR):
	-mkdir $(BLDDIR) 2>/dev/null || true

$(BLDDIR)/%.o: $(SRCDIR)/%.c | $(BLDDIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(LIB): $(OBJS)
	ar rcs $@ $^

$(BLDDIR)/test_%: $(TSTDIR)/%.c $(LIB) | $(BLDDIR)
	$(CC) $(CFLAGS) $< -L$(BLDDIR) -lhbs -o $@

test: $(TEST_BINS)
	@echo "=== Running Tests ==="
	@for t in $(TEST_BINS); do echo "  Running $$(basename $$t)..."; $$t && echo "  PASS" || echo "  FAIL"; done

$(BLDDIR)/example_%: $(EXDIR)/%.c $(LIB) | $(BLDDIR)
	$(CC) $(CFLAGS) $< -L$(BLDDIR) -lhbs -o $@

examples: $(EXAMPLE_BINS)

run-examples: examples
	@echo "=== Running Examples ==="
	@for e in $(EXAMPLE_BINS); do echo "=== $$(basename $$e) ==="; $$e; echo; done

clean:
	rm -rf $(BLDDIR)

help:
	@echo "Targets: all test examples run-examples clean help"