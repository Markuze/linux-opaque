/* SPDX-License-Identifier: MIT */
/* Comparison-only owner-thread window. No ring ABI/probe, no polling throttle.
 * The directed timer wakes an atomic minimum-one wait via a sig_atomic_t flag.
 * All timestamps are receiver-local completion-observation boundaries. */
#ifndef FB_RECEIVE_H
#define FB_RECEIVE_H
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <sys/syscall.h>

struct fb_rx_window {
	uint64_t start, cutoff, observed_cutoff, end, bytes[2], objects[2];
	uint64_t enable_write, enable_ack, disable_write, disable_ack;
	unsigned int ms;
	uint32_t unit;
	int error, ctl, ack;
	bool timer_live, action_live, mask_live, cut, perf;
	timer_t timer;
	struct sigaction old_action;
	sigset_t old_mask;
};
static volatile sig_atomic_t fb_rx_wake;
static inline int fb_rx_signal(void) { return SIGRTMIN + 4; }
static void __attribute__((unused)) fb_rx_handler(int sig) { (void)sig; fb_rx_wake = 1; }

static inline const char *fb_rx_id(void)
{
	const char *id = getenv("FB_RUN_NONCE");
	if (!id || !*id || strlen(id) > 64) return "unknown";
	for (const char *p = id; *p; p++)
		if (!isalnum((unsigned char)*p) && *p != '-' && *p != '_' && *p != '.') return "unknown";
	return id;
}

static inline int fb_rx_alarm(struct fb_rx_window *w, uint64_t deadline)
{
	sigset_t set, old;
	struct timespec zero = { 0 };
	struct itimerspec when = { .it_value = { .tv_sec = deadline / 1000000000ULL,
		.tv_nsec = deadline % 1000000000ULL } };
	sigemptyset(&set); sigaddset(&set, fb_rx_signal());
	if (sigprocmask(SIG_BLOCK, &set, &old)) return -errno;
	/* Consume a pending notification from the previous phase before rearming.
	 * This signal is reserved to this one owner/window while installed. */
	while (sigtimedwait(&set, NULL, &zero) >= 0) { }
	fb_rx_wake = 0;
	int rc = timer_settime(w->timer, TIMER_ABSTIME, &when, NULL) ? -errno : 0;
	if (sigprocmask(SIG_SETMASK, &old, NULL) && !rc) rc = -errno;
	return rc;
}

static inline int fb_rx_timer(struct fb_rx_window *w, uint64_t deadline)
{
	struct sigaction action = { .sa_handler = fb_rx_handler };
	struct sigevent ev = { .sigev_notify = SIGEV_THREAD_ID, .sigev_signo = fb_rx_signal() };
	sigset_t set;
	ev._sigev_un._tid = (pid_t)syscall(SYS_gettid);
	sigemptyset(&action.sa_mask);
	if (sigaction(fb_rx_signal(), &action, &w->old_action)) return -errno;
	w->action_live = true;
	sigemptyset(&set); sigaddset(&set, fb_rx_signal());
	if (sigprocmask(SIG_UNBLOCK, &set, &w->old_mask)) return -errno;
	w->mask_live = true;
	if (timer_create(CLOCK_MONOTONIC, &ev, &w->timer)) return -errno;
	w->timer_live = true;
	return fb_rx_alarm(w, deadline);
}

static inline int fb_rx_timer_end(struct fb_rx_window *w)
{
	sigset_t set;
	struct timespec zero = { 0 };
	int rc = 0;
	sigemptyset(&set); sigaddset(&set, fb_rx_signal());
	if (w->mask_live && sigprocmask(SIG_BLOCK, &set, NULL)) rc = -errno;
	if (w->timer_live && timer_delete(w->timer) && !rc) rc = -errno;
	if (w->mask_live) while (sigtimedwait(&set, NULL, &zero) >= 0) { }
	if (w->action_live && sigaction(fb_rx_signal(), &w->old_action, NULL) && !rc) rc = -errno;
	if (w->mask_live && sigprocmask(SIG_SETMASK, &w->old_mask, NULL) && !rc) rc = -errno;
	w->timer_live = w->action_live = w->mask_live = false;
	return rc;
}

static inline int fb_rx_poll(int fd, short events, uint64_t until)
{
	for (;;) {
		uint64_t now = fb_mono_ns();
		if (now >= until) return -ETIMEDOUT;
		uint64_t ms = (until - now + 999999) / 1000000;
		struct pollfd p = { .fd = fd, .events = events };
		int rc = poll(&p, 1, ms > INT_MAX ? INT_MAX : (int)ms);
		if (rc < 0 && errno == EINTR) continue;
		if (rc < 0) return -errno;
		if (!rc) continue;
		if (p.revents & events) return 0;
		if ((events & POLLIN) && (p.revents & POLLHUP)) return 0; /* read EOF */
		return -EIO;
	}
}

static inline int fb_rx_perf(struct fb_rx_window *w, bool enable)
{
	if (!w->perf) return 0; /* final pairing must reject missing perf evidence */
	const char *command = enable ? "enable\n" : "disable\n";
	uint64_t before = fb_mono_ns(), until = before + 1000000000ULL;
	size_t sent = 0, length = strlen(command);
	char ack[4]; size_t got = 0;
	int oldctl = fcntl(w->ctl, F_GETFL), oldack = fcntl(w->ack, F_GETFL), rc = 0;
	if (oldctl < 0 || oldack < 0) return -errno;
	struct pollfd stale = { .fd = w->ack, .events = POLLIN };
	if (poll(&stale, 1, 0) > 0) return -EPROTO; /* stale/unsolicited ack cannot bracket this command */
	if (fcntl(w->ctl, F_SETFL, oldctl | O_NONBLOCK) || fcntl(w->ack, F_SETFL, oldack | O_NONBLOCK)) rc = -errno;
	while (!rc && sent < length) {
		rc = fb_rx_poll(w->ctl, POLLOUT, until);
		if (rc) break;
		ssize_t n = write(w->ctl, command + sent, length - sent);
		if (n > 0) sent += (size_t)n;
		else if (n < 0 && (errno == EAGAIN || errno == EINTR)) continue;
		else rc = n < 0 ? -errno : -EIO;
	}
	while (!rc && got < sizeof(ack)) {
		rc = fb_rx_poll(w->ack, POLLIN, until);
		if (rc) break;
		ssize_t n = read(w->ack, ack + got, sizeof(ack) - got);
		if (n > 0) got += (size_t)n;
		else if (n < 0 && (errno == EAGAIN || errno == EINTR)) continue;
		else rc = n < 0 ? -errno : -EPIPE;
	}
	if (!rc && memcmp(ack, "ack\n", 4)) rc = -EPROTO;
	uint64_t after = fb_mono_ns();
	if (enable) { w->enable_write = before; w->enable_ack = rc ? 0 : after; }
	else { w->disable_write = before; w->disable_ack = rc ? 0 : after; }
	if (fcntl(w->ctl, F_SETFL, oldctl) && !rc) rc = -errno;
	if (fcntl(w->ack, F_SETFL, oldack) && !rc) rc = -errno;
	printf("perf_control action=%s write_begin_ns=%llu ack_ns=%llu error=%d\n", enable ? "enable" : "disable",
	       (unsigned long long)before, (unsigned long long)(rc ? 0 : after), rc);
	return rc;
}

static inline int fb_rx_fd(const char *name)
{
	const char *s = getenv(name); char *end;
	if (!s || !*s) return -1;
	errno = 0; long n = strtol(s, &end, 10);
	return errno || *end || n < 3 || n > INT_MAX ? -2 : (int)n;
}

static inline int fb_rx_begin(struct fb_rx_window *w, unsigned int ms)
{
	w->ms = ms; w->ctl = fb_rx_fd("FB_PERF_CTL_FD"); w->ack = fb_rx_fd("FB_PERF_ACK_FD");
	if (w->ctl != -1 || w->ack != -1) {
		if (w->ctl < 3 || w->ack < 3 || w->ctl == w->ack) return -EINVAL;
		w->perf = true;
	}
	int rc = fb_rx_perf(w, true);
	if (rc) return rc;
	w->start = fb_mono_ns(); w->cutoff = w->start + (uint64_t)ms * 1000000;
	return w->timer_live ? fb_rx_alarm(w, w->cutoff) : fb_rx_timer(w, w->cutoff);
}

static inline int fb_rx_boundary(struct fb_rx_window *w)
{
	if (!w->cut && fb_mono_ns() >= w->cutoff) {
		w->cut = true; w->observed_cutoff = fb_mono_ns();
		int rc = fb_rx_perf(w, false);
		if (!rc) rc = fb_rx_alarm(w, w->cutoff + 5000000000ULL);
		if (rc && !w->error) w->error = rc;
	}
	return w->error;
}

static inline void fb_rx_count(struct fb_rx_window *w, uint64_t bytes, uint64_t objects)
{
	fb_rx_boundary(w);
	unsigned int phase = fb_mono_ns() >= w->cutoff;
	if (w->bytes[0] > UINT64_MAX - w->bytes[1] ||
	    w->bytes[0] + w->bytes[1] > UINT64_MAX - bytes || w->objects[phase] > UINT64_MAX - objects) {
		w->error = -EOVERFLOW; return;
	}
	w->bytes[phase] += bytes; w->objects[phase] += objects;
}

static inline int fb_rx_end(struct fb_rx_window *w)
{
	w->end = fb_mono_ns();
	if (!w->cut) {
		if (w->end >= w->cutoff) fb_rx_boundary(w);
		else { int rc = fb_rx_perf(w, false); if (!w->error) w->error = rc ? rc : -ENODATA; }
	}
	int rc = fb_rx_timer_end(w);
	if (rc && !w->error) w->error = rc;
	return w->error;
}

static inline void fb_rx_abort(struct fb_rx_window *w)
{
	if (w->perf && w->enable_write && !w->disable_write) (void)fb_rx_perf(w, false);
	if (w->timer_live || w->action_live) (void)fb_rx_timer_end(w);
}

static inline void fb_rx_report(const char *mode, const struct fb_rx_window *w, int error,
			       bool eof, uint64_t stream, uint64_t unread)
{
	/* No receiver-only record fabricates a source match or perf quality. */
	uint64_t measured_ns = w->start && w->end >= w->start ?
		(w->end < w->cutoff ? w->end : w->cutoff) - w->start : 0;
	printf("receive_result mode=%s id=%s valid=0 runtime_error=%d source_match=unknown perf_quality=unknown "
	       "window_ms=%u unit_bytes=%u start_ns=%llu cutoff_ns=%llu cutoff_observed_ns=%llu end_ns=%llu "
	       "bytes_start=0 bytes_cutoff=%llu bytes_end=%llu measured_bytes=%llu drain_bytes=%llu measured_objects=%llu drain_objects=%llu "
	       "measured_ns=%llu drain_ns=%llu "
	       "stream_known=%u stream_bytes=%llu unread_close_discard_bytes=%llu "
	       "enable_write_ns=%llu enable_ack_ns=%llu disable_write_ns=%llu disable_ack_ns=%llu checksum=not-computed\n",
	       mode, fb_rx_id(), error ? error : w->error, w->ms, w->unit,
	       (unsigned long long)w->start, (unsigned long long)w->cutoff,
	       (unsigned long long)w->observed_cutoff, (unsigned long long)w->end,
	       (unsigned long long)w->bytes[0], (unsigned long long)(w->bytes[0] + w->bytes[1]),
	       (unsigned long long)w->bytes[0], (unsigned long long)w->bytes[1],
	       (unsigned long long)w->objects[0], (unsigned long long)w->objects[1],
	       (unsigned long long)measured_ns, (unsigned long long)(w->end > w->cutoff ? w->end - w->cutoff : 0), eof,
	       (unsigned long long)(eof ? stream : 0), (unsigned long long)unread,
	       (unsigned long long)w->enable_write, (unsigned long long)w->enable_ack,
	       (unsigned long long)w->disable_write, (unsigned long long)w->disable_ack);
}
#endif
