// SPDX-License-Identifier: MIT
/*
 * memcached text protocol: command line parsing and reply strings.
 * No I/O here (DESIGN.md section 4.2). Lines arrive without their terminator
 * ("\r\n" or "\n"); tokens are separated by single spaces. Nothing in the
 * caller's line is modified: keys and numbers are parsed with explicit
 * lengths, so keys point into the line exactly as the contract states.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "proto_mc.h"

const char MC_R_STORED[]			= "STORED\r\n";
const char MC_R_NOT_STORED[]			= "NOT_STORED\r\n";
const char MC_R_EXISTS[]			= "EXISTS\r\n";
const char MC_R_NOT_FOUND[]			= "NOT_FOUND\r\n";
const char MC_R_DELETED[]			= "DELETED\r\n";
const char MC_R_TOUCHED[]			= "TOUCHED\r\n";
const char MC_R_END[]				= "END\r\n";
const char MC_R_OK[]				= "OK\r\n";
const char MC_R_ERROR[]				= "ERROR\r\n";
const char MC_R_CLIENT_ERROR_FORMAT[]		= "CLIENT_ERROR bad command line format\r\n";
const char MC_R_CLIENT_ERROR_CHUNK[]		= "CLIENT_ERROR bad data chunk\r\n";
/* memcached answers an invalid key with the bad-command-line string. */
const char MC_R_CLIENT_ERROR_KEY[]		= "CLIENT_ERROR bad command line format\r\n";
const char MC_R_SERVER_ERROR_LARGE[]		= "SERVER_ERROR object too large for cache\r\n";
const char MC_R_SERVER_ERROR_UNSUPPORTED[]	= "SERVER_ERROR unsupported\r\n";
const char MC_R_SERVER_ERROR_MEMORY[]		= "SERVER_ERROR out of memory\r\n";
/* memcached's answer to a set it cannot store for want of memory; the block was dropped */
const char MC_R_SERVER_ERROR_STORING[]		= "SERVER_ERROR out of memory storing object\r\n";

#define MC_30_DAYS	(30ll * 24ll * 60ll * 60ll)	/* memcached REALTIME_MAXDELTA */
#define MC_BYTES_MAX	0x7ffffffeu			/* INT_MAX - 2, memcached's data cap */
#define MC_TOK_MAX	(1 + MC_KEYS_MAX + 4)		/* cmd + keys + numeric fields */

struct tok {
	const char *p;
	size_t len;
};

/* Decimal digits only, at least one digit, value <= limit, no overflow. */
static int parse_u64(const char *s, size_t len, uint64_t limit, uint64_t *out)
{
	uint64_t v = 0;
	size_t i;

	if (len == 0)
		return -1;
	for (i = 0; i < len; i++) {
		unsigned int d = (unsigned int)(unsigned char)s[i] - '0';

		if (d > 9 || v > (limit - d) / 10)
			return -1;
		v = v * 10 + d;
	}
	*out = v;
	return 0;
}

/* Optional '-', decimal, at least one digit, full int64_t range. */
static int parse_i64(const char *s, size_t len, int64_t *out)
{
	bool neg = len > 0 && s[0] == '-';
	uint64_t limit = neg ? (uint64_t)INT64_MAX + 1 : (uint64_t)INT64_MAX;
	uint64_t mag;

	if (neg) {
		s++;
		len--;
	}
	if (parse_u64(s, len, limit, &mag))
		return -1;
	*out = neg ? -(int64_t)(mag - 1) - 1 : (int64_t)mag;
	return 0;
}

static bool tok_eq(const struct tok *t, const char *s)
{
	size_t n = strlen(s);

	return t->len == n && memcmp(t->p, s, n) == 0;
}

/* A key: 1..MC_KEY_MAX bytes, no control characters, no space (the tokenizer
 * already split on spaces), no DEL. */
static int key_ok(const struct tok *t)
{
	size_t i;

	if (t->len == 0 || t->len > MC_KEY_MAX)
		return -1;
	for (i = 0; i < t->len; i++) {
		unsigned char c = (unsigned char)t->p[i];

		if (c <= ' ' || c == 0x7f)
			return -1;
	}
	return 0;
}

static enum mc_cmd cmd_from_name(const struct tok *t)
{
	static const struct { char name[10]; enum mc_cmd cmd; } names[] = {
		{ "get", MC_GET }, { "gets", MC_GETS },
		{ "set", MC_SET }, { "add", MC_ADD }, { "replace", MC_REPLACE },
		{ "append", MC_APPEND }, { "prepend", MC_PREPEND }, { "cas", MC_CAS },
		{ "delete", MC_DELETE }, { "touch", MC_TOUCH },
		{ "incr", MC_INCR }, { "decr", MC_DECR },
		{ "flush_all", MC_FLUSH_ALL }, { "version", MC_VERSION },
		{ "verbosity", MC_VERBOSITY }, { "stats", MC_STATS },
		{ "quit", MC_QUIT },
	};
	size_t i;

	for (i = 0; i < sizeof(names) / sizeof(names[0]); i++)
		if (tok_eq(t, names[i].name))
			return names[i].cmd;
	return MC_UNKNOWN;
}

/* Split on single spaces. Double spaces, leading or trailing spaces produce
 * an empty token and fail. Returns the token count or -1. */
static int tokenize(const char *line, size_t len, struct tok *tok, int max)
{
	int n = 0;
	size_t i = 0;

	while (i < len) {
		size_t start = i;

		if (n == max)
			return -1;
		while (i < len && line[i] != ' ')
			i++;
		if (i == start)
			return -1;	/* leading or double space */
		tok[n].p = &line[start];
		tok[n].len = i - start;
		n++;
		if (i < len) {
			i++;
			if (i == len)
				return -1;	/* trailing space */
		}
	}
	return n;
}

/* Strip a trailing "noreply" token: returns true when it was present. */
static bool take_noreply(struct tok *tok, int *ntok)
{
	if (*ntok > 1 && tok_eq(&tok[*ntok - 1], "noreply")) {
		(*ntok)--;
		return true;
	}
	return false;
}

static int bad(struct mc_cmdline *out, enum mc_error err)
{
	out->cmd = MC_UNKNOWN;
	out->error = err;
	return -1;
}

static int add_key(struct mc_cmdline *out, const struct tok *t)
{
	if (key_ok(t))
		return bad(out, MC_E_KEY);
	if (out->nkeys == MC_KEYS_MAX)
		return bad(out, MC_E_FORMAT);
	out->keys[out->nkeys].p = t->p;
	out->keys[out->nkeys].len = (uint16_t)t->len;
	out->nkeys++;
	return 0;
}

static void one_key(struct mc_cmdline *out, const struct tok *t)
{
	out->keys[0].p = t->p;
	out->keys[0].len = (uint16_t)t->len;
	out->nkeys = 1;
}

int mc_parse_line(const char *line, size_t len, struct mc_cmdline *out)
{
	struct tok tok[MC_TOK_MAX];
	int ntok, i;
	uint64_t u;

	memset(out, 0, sizeof(*out));
	if (len > MC_LINE_MAX)
		return bad(out, MC_E_FORMAT);
	if (len == 0)
		return bad(out, MC_E_UNKNOWN);

	ntok = tokenize(line, len, tok, MC_TOK_MAX);
	if (ntok < 0)
		return bad(out, MC_E_FORMAT);

	out->cmd = cmd_from_name(&tok[0]);
	if (out->cmd == MC_UNKNOWN)
		return bad(out, MC_E_UNKNOWN);

	switch (out->cmd) {
	case MC_GET:
	case MC_GETS:
		/* memcached treats a trailing "noreply" as a key; so does this. */
		for (i = 1; i < ntok; i++)
			if (add_key(out, &tok[i]) != 0)
				return -1;
		if (out->nkeys == 0)
			return bad(out, MC_E_FORMAT);
		return 0;
	case MC_SET:
	case MC_ADD:
	case MC_REPLACE:
	case MC_APPEND:
	case MC_PREPEND:
		out->noreply = take_noreply(tok, &ntok);
		if (ntok != 5)
			return bad(out, MC_E_FORMAT);
		if (key_ok(&tok[1]))
			return bad(out, MC_E_KEY);
		if (parse_u64(tok[2].p, tok[2].len, UINT32_MAX, &u))
			return bad(out, MC_E_FORMAT);
		out->flags = (uint32_t)u;
		if (parse_i64(tok[3].p, tok[3].len, &out->exptime))
			return bad(out, MC_E_FORMAT);
		if (parse_u64(tok[4].p, tok[4].len, MC_BYTES_MAX, &u))
			return bad(out, MC_E_FORMAT);
		out->bytes = (uint32_t)u;
		one_key(out, &tok[1]);
		return 0;
	case MC_CAS:
		out->noreply = take_noreply(tok, &ntok);
		if (ntok != 6)
			return bad(out, MC_E_FORMAT);
		if (key_ok(&tok[1]))
			return bad(out, MC_E_KEY);
		if (parse_u64(tok[2].p, tok[2].len, UINT32_MAX, &u))
			return bad(out, MC_E_FORMAT);
		out->flags = (uint32_t)u;
		if (parse_i64(tok[3].p, tok[3].len, &out->exptime))
			return bad(out, MC_E_FORMAT);
		if (parse_u64(tok[4].p, tok[4].len, MC_BYTES_MAX, &u))
			return bad(out, MC_E_FORMAT);
		out->bytes = (uint32_t)u;
		if (parse_u64(tok[5].p, tok[5].len, UINT64_MAX, &out->cas))
			return bad(out, MC_E_FORMAT);
		one_key(out, &tok[1]);
		return 0;
	case MC_DELETE:
		out->noreply = take_noreply(tok, &ntok);
		if (ntok != 2)
			return bad(out, MC_E_FORMAT);	/* "delete key time" is gone */
		if (key_ok(&tok[1]))
			return bad(out, MC_E_KEY);
		one_key(out, &tok[1]);
		return 0;
	case MC_TOUCH:
		out->noreply = take_noreply(tok, &ntok);
		if (ntok != 3)
			return bad(out, MC_E_FORMAT);
		if (key_ok(&tok[1]))
			return bad(out, MC_E_KEY);
		if (parse_i64(tok[2].p, tok[2].len, &out->exptime))
			return bad(out, MC_E_FORMAT);
		one_key(out, &tok[1]);
		return 0;
	case MC_INCR:
	case MC_DECR:
		out->noreply = take_noreply(tok, &ntok);
		if (ntok != 3)
			return bad(out, MC_E_FORMAT);
		if (key_ok(&tok[1]))
			return bad(out, MC_E_KEY);
		if (parse_u64(tok[2].p, tok[2].len, UINT64_MAX, &out->delta))
			return bad(out, MC_E_FORMAT);
		one_key(out, &tok[1]);
		return 0;
	case MC_FLUSH_ALL:
		out->noreply = take_noreply(tok, &ntok);
		if (ntok == 2) {
			if (parse_i64(tok[1].p, tok[1].len, &out->delay))
				return bad(out, MC_E_FORMAT);
		} else if (ntok != 1) {
			return bad(out, MC_E_FORMAT);
		}
		return 0;
	case MC_VERSION:
		if (ntok != 1)
			return bad(out, MC_E_FORMAT);
		return 0;
	case MC_VERBOSITY: {
		int64_t level;

		out->noreply = take_noreply(tok, &ntok);
		if (ntok != 2)
			return bad(out, MC_E_FORMAT);
		if (parse_i64(tok[1].p, tok[1].len, &level))
			return bad(out, MC_E_FORMAT);
		return 0;
	}
	case MC_STATS:
		if (ntok != 1)
			return bad(out, MC_E_UNKNOWN);	/* sub-stats: ERROR */
		return 0;
	case MC_QUIT:
		if (ntok != 1)
			return bad(out, MC_E_FORMAT);
		return 0;
	default:
		return bad(out, MC_E_UNKNOWN);
	}
}

int mc_fmt_value_header(char *buf, size_t cap, const char *key, uint16_t klen,
			uint32_t flags, uint64_t bytes, bool with_cas, uint64_t cas)
{
	int n;

	if (with_cas)
		n = snprintf(buf, cap, "VALUE %.*s %u %llu %llu\r\n",
			     (int)klen, key, flags,
			     (unsigned long long)bytes,
			     (unsigned long long)cas);
	else
		n = snprintf(buf, cap, "VALUE %.*s %u %llu\r\n",
			     (int)klen, key, flags, (unsigned long long)bytes);
	if (n < 0 || (size_t)n >= cap)
		return -1;
	return n;
}

int64_t mc_exptime_abs(int64_t exptime, int64_t now)
{
	if (exptime == 0)
		return 0;		/* never expires */
	if (exptime < 0)
		return -1;		/* already expired */
	if (exptime <= MC_30_DAYS)
		return now + exptime;	/* relative seconds */
	return exptime;		/* absolute unix time */
}
