/* SPDX-License-Identifier: MIT */
#ifndef FB_DISCARD_H
#define FB_DISCARD_H
enum { RX_STREAM_TAG = 0x524453 };
struct fb_discard {
	struct dp_conn *conn;
	struct fb_rx_window *window;
	uint64_t off, cqes, arms;
	uint32_t cap;
	int error;
	bool ready, live, eof, closing, terminal, cancel_sent;
};
static void rd_event(struct fb_discard *s, const struct dp_event *e)
{
	if (e->tag == 1) {
		if (!(e->flags & DP_EV_MORE)) {
			s->terminal = true;
			if (!s->closing || e->res) s->error = e->res ? e->res : -EPROTO;
		} else if (e->flags & DP_EV_PRESSURE) {
			if (e->res != -ENOBUFS) s->error = -EPROTO;
		} else if (e->res < 0) s->error = e->res;
		else if (!(e->flags & DP_EV_EOF)) s->ready = true;
		return;
	}
	if (e->tag != RX_STREAM_TAG || !s->live) { s->error = -EPROTO; return; }
	bool more = e->flags & DP_EV_MORE;
	if (!more) s->live = false;
	if (e->res > 0) {
		if ((uint32_t)e->res > s->cap || s->off > UINT64_MAX - (uint32_t)e->res) {
			s->error = -EOVERFLOW; return;
		}
		s->off += (uint32_t)e->res; s->cqes++;
		if (s->window) fb_rx_count(s->window, (uint32_t)e->res, 1);
	} else if (more) s->error = -EPROTO;
	else if (!e->res) s->eof = true;
	else if (e->res != -ENOBUFS && !(s->cancel_sent && e->res == -ECANCELED)) s->error = e->res;
}
static int rd_pump(struct fb_discard *s)
{
	if (!s->ready || s->live || s->closing || s->eof || s->error) return 0;
	if (s->off > UINT64_MAX - s->cap) return s->error = -EOVERFLOW;
	int rc = dp_recv_stream(s->conn, s->off, s->cap, RX_STREAM_TAG);
	if (!rc) { s->live = true; s->arms++; }
	else if (rc != -EBUSY) s->error = rc;
	return rc;
}
#endif
