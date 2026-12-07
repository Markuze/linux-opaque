/* SPDX-License-Identifier: MIT */
/* memcached text protocol: command lines and reply strings. No I/O here. */
#ifndef OKVS_PROTO_MC_H
#define OKVS_PROTO_MC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MC_KEY_MAX	250	/* bytes, memcached's limit */
#define MC_KEYS_MAX	128	/* keys per get/gets */
#define MC_LINE_MAX	2048	/* command line including the terminator */

enum mc_cmd {
	MC_GET, MC_GETS,
	MC_SET, MC_ADD, MC_REPLACE, MC_APPEND, MC_PREPEND, MC_CAS,
	MC_DELETE, MC_TOUCH, MC_INCR, MC_DECR,
	MC_FLUSH_ALL, MC_VERSION, MC_VERBOSITY, MC_STATS, MC_QUIT,
	MC_UNKNOWN,
};

enum mc_error {
	MC_OK = 0,
	MC_E_FORMAT,		/* CLIENT_ERROR bad command line format */
	MC_E_KEY,		/* key too long or contains control characters */
	MC_E_UNKNOWN,		/* ERROR */
};

struct mc_key {
	const char *p;		/* points into the caller's line */
	uint16_t len;
};

struct mc_cmdline {
	enum mc_cmd cmd;
	enum mc_error error;
	bool noreply;
	int nkeys;
	struct mc_key keys[MC_KEYS_MAX];
	uint32_t flags;
	int64_t exptime;	/* as given: 0 never, <= 30 days relative, else absolute, < 0 expired */
	uint32_t bytes;		/* storage commands */
	uint64_t cas;		/* cas command; gets replies */
	uint64_t delta;		/* incr/decr */
	int64_t delay;		/* flush_all */
};

/*
 * Parse one command line. line/len exclude the terminator ("\r\n" or "\n").
 * Returns 0 and fills out, or -1 with out->error set. Keys point into line.
 */
int mc_parse_line(const char *line, size_t len, struct mc_cmdline *out);

/* "VALUE <key> <flags> <bytes>[ <cas>]\r\n" into buf; returns the length or -1 if cap is too small. */
int mc_fmt_value_header(char *buf, size_t cap, const char *key, uint16_t klen,
			uint32_t flags, uint64_t bytes, bool with_cas, uint64_t cas);

/* Convert a protocol exptime to an absolute time in seconds (0 = never, -1 = expired). */
int64_t mc_exptime_abs(int64_t exptime, int64_t now);

/* Reply strings, each including "\r\n". */
extern const char MC_R_STORED[], MC_R_NOT_STORED[], MC_R_EXISTS[], MC_R_NOT_FOUND[],
	MC_R_DELETED[], MC_R_TOUCHED[], MC_R_END[], MC_R_OK[], MC_R_ERROR[],
	MC_R_CLIENT_ERROR_FORMAT[], MC_R_CLIENT_ERROR_CHUNK[], MC_R_CLIENT_ERROR_KEY[],
	MC_R_SERVER_ERROR_LARGE[], MC_R_SERVER_ERROR_UNSUPPORTED[], MC_R_SERVER_ERROR_MEMORY[],
	MC_R_SERVER_ERROR_STORING[];

#endif
