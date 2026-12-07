# fwdbase: standalone TCP/UDP forwarding & ZCRX probe tools.
# Builds against UAPI headers exported from this kernel tree.

CC       ?= gcc
CFLAGS   ?= -O2 -g -std=gnu11 -Wall -Wextra -Werror -D_GNU_SOURCE
UAPI_INC ?= $(abspath ../.uapi-headers/include)
LDLIBS   += -lpthread

FB_INPUTS        := fb.c fb_common.h fb_receive.h rrhist.h
FB_MULTI_INPUTS  := fb_maio_multi.h ../libdp/maio.h ../libdp/ring.h ../libdp/dp.h
FB_OPAQUE_INPUTS := fb_opaque.c fb_common.h fb_receive.h fb_zcrx.h $(FB_MULTI_INPUTS)
FB_URING_INPUTS  := fb_uring.c fb_otake_exact.h fb_discard.h fb_receive.h fb_common.h \
                    fb_obj_frag.h fb_zcrx.h $(FB_MULTI_INPUTS) ../libdp/dp_tx_wait_internal.h

BINS := fb fb_sockmap fb_opaque fb_uring fb_udp zcrx_probe

.PHONY: all check-uapi clean

all: check-uapi $(BINS)

check-uapi:
	@if [ ! -f "$(UAPI_INC)/linux/io_uring/opaque.h" ]; then \
		$(MAKE) -C .. uapi; \
	fi

../libdp.a:
	$(MAKE) -C .. libdp.a

fb: $(FB_INPUTS)
	$(CC) $(CFLAGS) -isystem "$(UAPI_INC)" -o $@ fb.c $(LDLIBS)

fb_sockmap: fb_sockmap.c fb_common.h
	$(CC) $(CFLAGS) -isystem "$(UAPI_INC)" -o $@ fb_sockmap.c $(LDLIBS)

fb_opaque: $(FB_OPAQUE_INPUTS) ../libdp.a
	$(CC) $(CFLAGS) -DDP_HAVE_OPAQUE -isystem "$(UAPI_INC)" -I../libdp -o $@ fb_opaque.c ../libdp.a $(LDLIBS)

fb_uring: $(FB_URING_INPUTS) ../libdp.a
	$(CC) $(CFLAGS) -DDP_HAVE_OPAQUE -isystem "$(UAPI_INC)" -I../libdp -o $@ fb_uring.c ../libdp.a $(LDLIBS)

fb_udp: fb_udp.c fb_udp.h fb_udp_copy.c fb_udp_copy.h fb_udp_named.c fb_udp_named.h fb_udp_relay.c fb_common.h ../libdp/ring.c ../libdp/ring.h
	$(CC) $(CFLAGS) -isystem "$(UAPI_INC)" -I../libdp -o $@ fb_udp.c fb_udp_copy.c fb_udp_named.c fb_udp_relay.c ../libdp/ring.c $(LDLIBS)

zcrx_probe: zcrx_probe.c
	$(CC) $(CFLAGS) -isystem "$(UAPI_INC)" -o $@ zcrx_probe.c

clean:
	rm -f $(BINS)
