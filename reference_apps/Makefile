# Build all curated reference applications against UAPI headers exported
# directly from this kernel tree (..).
#
# Usage:
#   make              # export UAPI headers and build all reference apps
#   make check        # run offline C unit tests (blockbench + header check)
#   make clean        # remove all build artifacts and exported UAPI headers

KSRC      ?= $(abspath ..)
UAPI_BLD  := $(CURDIR)/.uapi-build
UAPI_DIR  := $(CURDIR)/.uapi-headers
UAPI_INC  := $(UAPI_DIR)/include
UAPI_STAMP := $(UAPI_DIR)/.stamp

UAPI_DEPS := \
	$(KSRC)/include/uapi/linux/io_uring.h \
	$(KSRC)/include/uapi/linux/io_uring/opaque.h \
	$(KSRC)/include/uapi/linux/io_uring/zcrx.h \
	$(KSRC)/include/uapi/linux/io_uring/query.h

CC        ?= gcc
CFLAGS    ?= -O2 -g -std=gnu11 -Wall -Wextra -Werror -D_GNU_SOURCE
CPPFLAGS  += -isystem $(UAPI_INC) -Ilibdp -DDP_HAVE_OPAQUE
LDLIBS    += -lpthread -lrt

ifneq ($(OPAQUE_RECV_STREAM),)
ifneq ($(OPAQUE_RECV_STREAM),1)
$(error OPAQUE_RECV_STREAM must be unset or 1)
endif
CPPFLAGS += -DDP_HAVE_OPAQUE_DISCARD_MULTISHOT
endif

ifdef SAN
CFLAGS   += -fsanitize=address,undefined -fno-omit-frame-pointer
LDFLAGS  += -fsanitize=address,undefined
endif

OBJDIR     := build/$(if $(SAN),san,obj)$(if $(OPAQUE_RECV_STREAM),-real15)
LIBDP_SRC  := libdp/ring.c libdp/dp.c libdp/dp_copy.c libdp/dp_opaque.c
OKVS_SRC   := okvs/okvs.c okvs/proto_mc.c okvs/index.c
OBENCH_SRC := obench/obench.c

LIBDP_OBJ  := $(patsubst %.c,$(OBJDIR)/%.o,$(LIBDP_SRC))
OKVS_OBJ   := $(patsubst %.c,$(OBJDIR)/%.o,$(OKVS_SRC))
OBENCH_OBJ := $(patsubst %.c,$(OBJDIR)/%.o,$(OBENCH_SRC))

SMOKE_BINS := \
	libdp/tests/dp_echo \
	libdp/tests/opaque_smoke \
	libdp/tests/maio_smoke

.PHONY: all uapi check-headers libdp smoke okvs obench blockbench fwdbase check clean

all: uapi check-headers libdp.a $(SMOKE_BINS) okvs/okvs obench/obench blockbench fwdbase

uapi: $(UAPI_STAMP)

$(UAPI_STAMP): $(UAPI_DEPS)
	@mkdir -p $(UAPI_BLD) $(UAPI_DIR)
	$(MAKE) -C $(KSRC) O=$(UAPI_BLD) INSTALL_HDR_PATH=$(UAPI_DIR) headers_install
	@touch $@

libdp: libdp.a

libdp.a: $(UAPI_STAMP) $(LIBDP_OBJ)
	rm -f $@
	$(AR) rcs $@ $(LIBDP_OBJ)

okvs: okvs/okvs
okvs/okvs: $(UAPI_STAMP) $(OKVS_OBJ) libdp.a
	$(CC) $(LDFLAGS) -o $@ $(OKVS_OBJ) libdp.a $(LDLIBS)

obench: obench/obench
obench/obench: $(UAPI_STAMP) $(OBENCH_OBJ) libdp.a
	$(CC) $(LDFLAGS) -o $@ $(OBENCH_OBJ) libdp.a $(LDLIBS)

smoke: $(SMOKE_BINS)

libdp/tests/dp_echo: $(UAPI_STAMP) libdp/tests/dp_echo.c libdp.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ libdp/tests/dp_echo.c libdp.a $(LDLIBS)

libdp/tests/opaque_smoke: $(UAPI_STAMP) libdp/tests/opaque_smoke.c libdp.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ libdp/tests/opaque_smoke.c libdp.a $(LDLIBS)

libdp/tests/maio_smoke: $(UAPI_STAMP) libdp/tests/maio_smoke.c libdp.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ libdp/tests/maio_smoke.c libdp.a $(LDLIBS)

$(OBJDIR)/%.o: %.c | $(UAPI_STAMP)
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -MP -MF $(@:.o=.d) -c -o $@ $<

check-headers: $(UAPI_STAMP) libdp/tests/hdr_check.c libdp/ring.h libdp/dp.h okvs/proto_mc.h okvs/index.h
	@mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -o build/hdr_check libdp/tests/hdr_check.c

blockbench: $(UAPI_STAMP)
	$(MAKE) -C blockbench CC="$(CC)" UAPI_INC="$(UAPI_INC)" all

fwdbase: $(UAPI_STAMP) libdp.a
	$(MAKE) -C fwdbase CC="$(CC)" UAPI_INC="$(UAPI_INC)" all

check: all
	$(MAKE) -C blockbench CC="$(CC)" UAPI_INC="$(UAPI_INC)" check
	./libdp/tests/dp_echo --backend copy --basic --pipelined --eof-mid --order

clean:
	$(MAKE) -C blockbench clean
	$(MAKE) -C fwdbase clean
	rm -rf build libdp.a okvs/okvs obench/obench $(SMOKE_BINS) $(UAPI_BLD) $(UAPI_DIR)

-include $(LIBDP_OBJ:.o=.d) $(OKVS_OBJ:.o=.d) $(OBENCH_OBJ:.o=.d)
