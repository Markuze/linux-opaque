# blockbench: block <-> network opaque object benchmark & native baselines.
# Builds against UAPI headers exported from this kernel tree.

CC       ?= gcc
CFLAGS   ?= -O2 -g -std=c11 -Wall -Wextra -Werror
UAPI_INC ?= $(abspath ../.uapi-headers/include)
BUILD    ?= $(CURDIR)/build

NATIVE_SRC := \
	blockbench.c native_fixed.c native_engine.c native_write.c \
	native_sendfile.c bb_timing.c
NATIVE_HDR := \
	native_fixed.h native_engine.h native_write.h native_sendfile.h bb_timing.h

OPAQUE_SRC := opaque_read.c opaque_serve.c opaque_write.c opaque_wserve.c
OPAQUE_HDR := opaque_read.h opaque_serve.h opaque_write.h opaque_wserve.h

OPAQUE_OBJS := \
	$(BUILD)/opaque-obj/blockbench.o \
	$(BUILD)/opaque-obj/native_fixed.o \
	$(BUILD)/opaque-obj/native_engine.o \
	$(BUILD)/opaque-obj/native_write.o \
	$(BUILD)/opaque-obj/native_sendfile.o \
	$(BUILD)/opaque-obj/bb_timing.o \
	$(BUILD)/opaque-obj/opaque_read.o \
	$(BUILD)/opaque-obj/opaque_serve.o \
	$(BUILD)/opaque-obj/opaque_write.o \
	$(BUILD)/opaque-obj/opaque_wserve.o

UNIT_BINS := \
	$(BUILD)/core_test \
	$(BUILD)/receipt_test \
	$(BUILD)/native_fixed_test \
	$(BUILD)/native_write_test \
	$(BUILD)/native_sendfile_test \
	$(BUILD)/opaque_read_test \
	$(BUILD)/opaque_write_test

.PHONY: all check-uapi unit-binaries check clean

all: check-uapi blockbench blockbench-opaque

check-uapi:
	@if [ ! -f "$(UAPI_INC)/linux/io_uring/opaque.h" ]; then \
		$(MAKE) -C .. uapi; \
	fi

blockbench: $(NATIVE_SRC) $(NATIVE_HDR)
	$(CC) $(CFLAGS) -isystem "$(UAPI_INC)" -I. $(NATIVE_SRC) -o $@

$(BUILD)/opaque-obj:
	@mkdir -p $@

$(BUILD)/opaque-obj/blockbench.o: blockbench.c $(NATIVE_HDR) $(OPAQUE_HDR) | $(BUILD)/opaque-obj
	$(CC) $(CFLAGS) -isystem "$(UAPI_INC)" -I. -DBB_OPAQUE -c $< -o $@

$(BUILD)/opaque-obj/%.o: %.c $(NATIVE_HDR) $(OPAQUE_HDR) | $(BUILD)/opaque-obj
	$(CC) $(CFLAGS) -isystem "$(UAPI_INC)" -I. -c $< -o $@

blockbench-opaque: check-uapi $(OPAQUE_OBJS)
	$(CC) $(CFLAGS) $(OPAQUE_OBJS) -o $@

unit-binaries: check-uapi $(UNIT_BINS)

$(BUILD):
	@mkdir -p $@

$(BUILD)/core_test: bb_core.c bb_data.c tests/core_test.c tests/test_guard.c tests/test_guard.h bb.h | $(BUILD)
	$(CC) $(CFLAGS) -I. bb_core.c bb_data.c tests/test_guard.c tests/core_test.c -o $@

$(BUILD)/receipt_test: bb_core.c receipt.c tests/receipt_test.c tests/test_guard.c tests/test_guard.h receipt.h bb.h | $(BUILD)
	$(CC) $(CFLAGS) -I. bb_core.c receipt.c tests/test_guard.c tests/receipt_test.c -o $@

$(BUILD)/native_fixed_test: native_fixed.c native_engine.c native_write.c bb_timing.c tests/native_fixed_test.c tests/test_guard.c tests/test_guard.h $(NATIVE_HDR) | $(BUILD)
	$(CC) $(CFLAGS) -isystem "$(UAPI_INC)" -I. native_fixed.c native_engine.c native_write.c bb_timing.c tests/test_guard.c tests/native_fixed_test.c -o $@

$(BUILD)/native_write_test: native_fixed.c native_engine.c native_write.c bb_timing.c tests/native_write_test.c tests/test_guard.c tests/test_guard.h $(NATIVE_HDR) | $(BUILD)
	$(CC) $(CFLAGS) -isystem "$(UAPI_INC)" -I. native_fixed.c native_engine.c native_write.c bb_timing.c tests/test_guard.c tests/native_write_test.c -o $@

$(BUILD)/native_sendfile_test: native_fixed.c native_engine.c native_write.c native_sendfile.c bb_timing.c tests/native_sendfile_test.c tests/test_guard.c tests/test_guard.h $(NATIVE_HDR) | $(BUILD)
	$(CC) $(CFLAGS) -isystem "$(UAPI_INC)" -I. native_fixed.c native_engine.c native_write.c native_sendfile.c bb_timing.c tests/test_guard.c tests/native_sendfile_test.c -o $@

$(BUILD)/opaque_read_test: native_fixed.c native_engine.c native_write.c bb_timing.c opaque_read.c tests/opaque_read_test.c tests/test_guard.c tests/test_guard.h $(NATIVE_HDR) opaque_read.h | $(BUILD)
	$(CC) $(CFLAGS) -isystem "$(UAPI_INC)" -I. native_fixed.c native_engine.c native_write.c bb_timing.c opaque_read.c tests/test_guard.c tests/opaque_read_test.c -o $@

$(BUILD)/opaque_write_test: native_fixed.c native_engine.c native_write.c bb_timing.c opaque_read.c opaque_write.c tests/opaque_write_test.c tests/test_guard.c tests/test_guard.h $(NATIVE_HDR) opaque_read.h opaque_write.h | $(BUILD)
	$(CC) $(CFLAGS) -isystem "$(UAPI_INC)" -I. native_fixed.c native_engine.c native_write.c bb_timing.c opaque_read.c opaque_write.c tests/test_guard.c tests/opaque_write_test.c -o $@

check: unit-binaries
	$(BUILD)/core_test
	$(BUILD)/native_fixed_test
	$(BUILD)/native_write_test
	$(BUILD)/native_sendfile_test
	$(BUILD)/opaque_read_test
	$(BUILD)/opaque_write_test

clean:
	rm -rf $(BUILD) blockbench blockbench-opaque
