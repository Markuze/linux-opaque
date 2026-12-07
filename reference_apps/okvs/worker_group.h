/* SPDX-License-Identifier: MIT */
#ifndef OKVS_WORKER_GROUP_H
#define OKVS_WORKER_GROUP_H

#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdlib.h>
#include <time.h>

/* The same supervisor is used by the server and the injected lifecycle test.
 * attach/prepare/run/close execute on the worker; attach and close are
 * serialized. prepare must leave close able to unwind a partial failure. */
struct mc_wg_ops {
	int (*create)(pthread_t *, void *(*)(void *), void *);
	int (*attach)(void *, unsigned, void **);
	int (*prepare)(void *, unsigned, void *);
	int (*run)(void *, unsigned, void *);
	void (*close)(void *, unsigned, void *);
	bool (*stopping)(void *);
	void (*stop)(void *);
	void (*interrupt)(void *, pthread_t);
	bool (*notify)(void *);
};

struct mc_wg {
	pthread_mutex_t state, lifecycle;
	pthread_cond_t changed;
	const struct mc_wg_ops *ops;
	void *ctx;
	unsigned ready, done;
	bool go;
	int error;
};

struct mc_wg_arg { struct mc_wg *wg; unsigned id; };

static void *mc_wg_worker(void *p)
{
	struct mc_wg_arg *a = p;
	struct mc_wg *w = a->wg;
	void *member = NULL;
	int rc;
	bool run;

	pthread_mutex_lock(&w->lifecycle);
	rc = w->ops->attach(w->ctx, a->id, &member);
	pthread_mutex_unlock(&w->lifecycle);
	if (!rc)
		rc = w->ops->prepare(w->ctx, a->id, member);
	pthread_mutex_lock(&w->state);
	if (rc && !w->error)
		w->error = rc;
	w->ready++;
	pthread_cond_broadcast(&w->changed);
	while (!w->go)
		pthread_cond_wait(&w->changed, &w->state);
	run = !w->error && !rc && !w->ops->stopping(w->ctx);
	pthread_mutex_unlock(&w->state);
	if (run)
		rc = w->ops->run(w->ctx, a->id, member);
	if (rc && run)
		w->ops->stop(w->ctx);
	if (member) {
		pthread_mutex_lock(&w->lifecycle);
		w->ops->close(w->ctx, a->id, member);
		pthread_mutex_unlock(&w->lifecycle);
	}
	pthread_mutex_lock(&w->state);
	if (rc && !w->error)
		w->error = rc;
	w->done++;
	pthread_cond_broadcast(&w->changed);
	pthread_mutex_unlock(&w->state);
	return NULL;
}

/* Wait for every successfully created thread to report setup, then release
 * all or none. Partial thread creation follows the same unwind path. */
static int mc_wg_run(unsigned n, const struct mc_wg_ops *ops, void *ctx)
{
	struct mc_wg w = { .state = PTHREAD_MUTEX_INITIALIZER,
		.lifecycle = PTHREAD_MUTEX_INITIALIZER, .changed = PTHREAD_COND_INITIALIZER,
		.ops = ops, .ctx = ctx };
	pthread_t *threads = calloc(n, sizeof(*threads));
	struct mc_wg_arg *args = calloc(n, sizeof(*args));
	unsigned started = 0, i;
	bool interrupted = false;
	int rc = 0;

	if (!n || !threads || !args) { rc = -ENOMEM; goto out; }
	for (i = 0; i < n; i++) {
		args[i] = (struct mc_wg_arg){ .wg = &w, .id = i };
		rc = ops->create(&threads[i], mc_wg_worker, &args[i]);
		if (rc) { rc = rc > 0 ? -rc : rc; break; }
		started++;
	}
	pthread_mutex_lock(&w.state);
	if (rc && !w.error)
		w.error = rc;
	while (w.ready != started)
		pthread_cond_wait(&w.changed, &w.state);
	w.go = true;
	pthread_cond_broadcast(&w.changed);
	while (w.done != started) {
		struct timespec deadline;

		if (!interrupted && ops->notify && ops->notify(ctx))
			for (i = 0; i < started; i++)
				ops->interrupt(ctx, threads[i]);
		if (!interrupted && (w.error || ops->stopping(ctx))) {
			ops->stop(ctx);
			for (i = 0; i < started; i++)
				ops->interrupt(ctx, threads[i]);
			interrupted = true;
		}
		clock_gettime(CLOCK_REALTIME, &deadline);
		deadline.tv_nsec += 10000000;
		if (deadline.tv_nsec >= 1000000000) { deadline.tv_sec++; deadline.tv_nsec -= 1000000000; }
		pthread_cond_timedwait(&w.changed, &w.state, &deadline);
	}
	rc = w.error;
	pthread_mutex_unlock(&w.state);
	for (i = 0; i < started; i++)
		pthread_join(threads[i], NULL);
out:
	free(args);
	free(threads);
	pthread_cond_destroy(&w.changed);
	pthread_mutex_destroy(&w.lifecycle);
	pthread_mutex_destroy(&w.state);
	return rc;
}
#endif
