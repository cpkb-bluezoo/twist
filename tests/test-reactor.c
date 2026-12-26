/* Copyright (C) 2026 Chris Burdess <dog@gnu.org>

   This file is part of twist.

   twist is free software: you can redistribute it and/or modify it
   under the terms of the GNU General Public License as published
   by the Free Software Foundation, either version 3 of the License, or
   (at your option) any later version.

   twist is distributed in the hope that it will be useful, but
   WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
   General Public License for more details.

   You should have received a copy of the GNU General Public
   License along with this program.  If not, see
   <https://www.gnu.org/licenses/>.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include "check.h"
#include "twist-int.h"
#include "reactor/atomic.h"
#include "reactor/cmdq.h"
#include <pthread.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#ifdef __GLIBC__
# include <malloc.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t clock_ms;

static uint64_t
fake_now (void *user)
{
  (void) user;
  return clock_ms;
}

static int timer_hits;

static void
timer_cb (void *user)
{
  int *flag = user;
  (*flag)++;
  timer_hits++;
}

static uint64_t
aux_deadline (void *user, uint64_t now_ns)
{
  (void) user;
  (void) now_ns;
  return twist_clock_ns_of_ms (2500);
}

static int aux_fired;

static void
aux_fire (void *user, uint64_t now_ns)
{
  (void) user;
  (void) now_ns;
  aux_fired++;
}

/* More than one connection wants the loop's time (an HTTP/3 connection to a
   proxy and the one through it, two to different origins): each is asked for
   its deadline and each is fired, and one that is taken away is not asked
   again.  There was one place for them, the last to ask had it, and a
   connection that was freed was still the one asked.  */
struct aux_conn
{
  uint64_t due_ms;
  int fired;
  struct twist_loop *loop;
  struct aux_conn *remove_on_fire;
};

static uint64_t
many_deadline (void *user, uint64_t now_ns)
{
  struct aux_conn *c = user;

  (void) now_ns;
  return c->due_ms == 0 ? 0 : twist_clock_ns_of_ms (c->due_ms);
}

static void
many_fire (void *user, uint64_t now_ns)
{
  struct aux_conn *c = user;

  (void) now_ns;
  c->fired++;
  c->due_ms = 0;
  if (c->remove_on_fire != NULL)
    {
      twist_loop_aux_remove (c->loop, c->remove_on_fire);
      c->remove_on_fire->fired = -100;
    }
}

static void
test_aux_many (void)
{
  struct twist_loop *loop = twist_loop_new (1);
  struct aux_conn a = { 3000, 0, loop, NULL };
  struct aux_conn b = { 2000, 0, loop, NULL };
  struct aux_conn c = { 2000, 0, loop, NULL };

  check (loop != NULL, "loop");
  twist_loop_set_now (loop, fake_now, NULL);
  clock_ms = 1000;
  check (twist_loop_aux_add (loop, many_deadline, many_fire, &a) == TWIST_OK
         && twist_loop_aux_add (loop, many_deadline, many_fire, &b) == TWIST_OK
         && twist_loop_aux_add (loop, many_deadline, many_fire, &c) == TWIST_OK,
         "three added");
  check (twist_loop_next_timeout (loop, clock_ms) == 1000,
         "the earliest of them");
  clock_ms = 2000;
  twist_loop_on_timer (loop, clock_ms);
  check (a.fired == 0 && b.fired == 1 && c.fired == 1,
         "every one that is due is fired, and no other");
  twist_loop_on_timer (loop, clock_ms);
  check (b.fired == 1 && c.fired == 1, "and not again");
  check (twist_loop_next_timeout (loop, clock_ms) == 1000, "the next");
  /* One that is taken away is not asked for its deadline, which would be
     reading what is freed.  */
  twist_loop_aux_remove (loop, &a);
  a.due_ms = 1;
  check (twist_loop_next_timeout (loop, clock_ms) == -1, "a removed one");
  twist_loop_aux_remove (loop, &a);
  /* One that takes another away while it fires: that one is not fired.  */
  b.due_ms = 2500;
  c.due_ms = 2500;
  b.remove_on_fire = &c;
  clock_ms = 2500;
  twist_loop_on_timer (loop, clock_ms);
  check (b.fired == 2 && c.fired == -100, "one removed in a fire is not fired");
  twist_loop_free (loop);
}

static void
test_timer (void)
{
  struct twist_loop *loop = twist_loop_new (1);
  struct twist_timer *timer = NULL;
  int hits = 0;

  check (loop != NULL, "loop");
  twist_loop_set_now (loop, fake_now, NULL);
  clock_ms = 1000;
  check (twist_loop_schedule (loop, 5000, timer_cb, &hits, &timer) == TWIST_OK,
         "schedule");
  check (twist_loop_next_timeout (loop, clock_ms) == 4000, "heap timeout");
  check (twist_loop_aux_add (loop, aux_deadline, aux_fire, NULL) == TWIST_OK,
         "aux added");
  check (twist_loop_next_timeout (loop, clock_ms) == 1500, "aux earlier");
  clock_ms = 2500;
  twist_loop_on_timer (loop, clock_ms);
  check (aux_fired == 1, "aux fire");
  check (hits == 0, "timer not yet");
  clock_ms = 5000;
  twist_loop_on_timer (loop, clock_ms);
  check (hits == 1, "timer fired");
  hits = 0;
  check (twist_loop_schedule (loop, 9000, timer_cb, &hits, &timer) == TWIST_OK,
         "schedule 2");
  twist_timer_cancel (timer);
  clock_ms = 9000;
  twist_loop_on_timer (loop, clock_ms);
  check (hits == 0, "cancelled");
  clock_ms = 1000;
  twist_loop_aux_remove (loop, NULL);
  check (twist_loop_schedule (loop, 4000, timer_cb, &hits, &timer) == TWIST_OK,
         "schedule early");
  check (twist_loop_schedule (loop, 7000, timer_cb, &hits, NULL) == TWIST_OK,
         "schedule late");
  twist_timer_cancel (timer);
  check (twist_loop_next_timeout (loop, clock_ms) == 6000, "skip cancelled");
  twist_loop_free (loop);
}

static int cmd_order[4];
static int cmd_n;

static void
cmd_a (void *user)
{
  (void) user;
  cmd_order[cmd_n++] = 1;
}

static void
cmd_b (void *user)
{
  (void) user;
  cmd_order[cmd_n++] = 2;
}

/* The queue has several producers: the workers of the storage pool, the
   resolver and the loops post to the loop that consumes.  Each message is
   a token; it must run once, and the messages of one producer in the order
   they were posted.  A queue that recycles its nodes unsafely loses
   messages, runs some twice and mixes up the order, so this is run enough
   times to catch it nearly every time.  */
struct cq_run;

struct cq_token
{
  struct cq_run *run;
  unsigned producer;
  unsigned seq;			/* From 1.  */
};

struct cq_run
{
  struct twist_cmdq *q;
  unsigned nprod, per;
  struct cq_token *tokens;
  unsigned char *ran;
  unsigned *last;
  unsigned long done, twice, disordered;
  twist_atomic_int go;
  twist_atomic_int finished;
};

static void
cq_run_token (void *user)
{
  struct cq_token *t = user;
  struct cq_run *r = t->run;
  size_t idx = (size_t) t->producer * r->per + (t->seq - 1);

  if (r->ran[idx]++ != 0)
    r->twice++;
  if (t->seq != r->last[t->producer] + 1)
    r->disordered++;
  r->last[t->producer] = t->seq;
  r->done++;
}

static void *
cq_producer (void *arg)
{
  struct cq_token *first = arg;
  struct cq_run *r = first->run;
  unsigned i;

  while (!twist_atomic_load (&r->go))
    ;
  for (i = 0; i < r->per; i++)
    twist_cmdq_push (r->q, cq_run_token, &first[i]);
  __atomic_add_fetch (&r->finished, 1, __ATOMIC_RELEASE);
  return NULL;
}

/* One round: NPROD producers post PER messages each while this thread
   drains.  Returns 1 if every message ran exactly once and in order.  */
static int
cq_round (unsigned nprod, unsigned per)
{
  struct cq_run r;
  pthread_t th[8];
  unsigned i, j;
  unsigned long total = (unsigned long) nprod * per, lost = 0, k, before;
  int ok;

  memset (&r, 0, sizeof r);
  r.nprod = nprod;
  r.per = per;
  r.tokens = calloc (total, sizeof *r.tokens);
  r.ran = calloc (total, 1);
  r.last = calloc (nprod, sizeof *r.last);
  r.q = twist_cmdq_new ();
  if (r.tokens == NULL || r.ran == NULL || r.last == NULL || r.q == NULL)
    {
      check (0, "cmdq stress allocation");
      return 0;
    }
  for (i = 0; i < nprod; i++)
    for (j = 0; j < per; j++)
      {
        struct cq_token *t = &r.tokens[(size_t) i * per + j];

        t->run = &r;
        t->producer = i;
        t->seq = j + 1;
      }
  for (i = 0; i < nprod; i++)
    pthread_create (&th[i], NULL, cq_producer, &r.tokens[(size_t) i * per]);
  twist_atomic_store (&r.go, 1);
  /* Drain while they post.  */
  while (r.done < total && twist_atomic_load (&r.finished) < (int) nprod)
    twist_cmdq_drain (r.q);
  for (i = 0; i < nprod; i++)
    pthread_join (th[i], NULL);
  /* Everything posted is in the queue now: take what is left.  */
  do
    {
      before = r.done;
      twist_cmdq_drain (r.q);
    }
  while (r.done != before && r.done < total);
  for (k = 0; k < total; k++)
    if (!r.ran[k])
      lost++;
  ok = lost == 0 && r.twice == 0 && r.disordered == 0 && r.done == total;
  twist_cmdq_free (r.q);
  free (r.tokens);
  free (r.ran);
  free (r.last);
  return ok;
}

static void
test_cmdq_producers (void)
{
  int bad = 0, i;

  /* A hang is a failure too, not a stuck test run.  */
  alarm (120);
  for (i = 0; i < 6; i++)
    if (!cq_round (2, 100000))
      bad++;
  for (i = 0; i < 2; i++)
    if (!cq_round (4, 50000))
      bad++;
  alarm (0);
  check (bad == 0, "the command queue loses, repeats or reorders nothing");
}

static void
test_cmdq (void)
{
  struct twist_cmdq *q = twist_cmdq_new ();

  cmd_n = 0;
  check (q != NULL, "cmdq");
  check (twist_cmdq_push (q, cmd_a, NULL) == TWIST_OK, "push a");
  check (twist_cmdq_push (q, cmd_b, NULL) == TWIST_OK, "push b");
  twist_cmdq_drain (q);
  check (cmd_n == 2 && cmd_order[0] == 1 && cmd_order[1] == 2, "order");
  twist_cmdq_free (q);
}

static int echo_n;
static char echo[32];
static char written[32];
static size_t written_len;
static int watched;

static size_t
echo_receive (struct twist_endpoint *ep, const uint8_t *data, size_t len)
{
  size_t n = len > 0 ? 1 : 0;

  if (n == 0)
    return 0;
  if (echo_n + 1 < (int) sizeof echo)
    echo[echo_n++] = (char) data[0];
  twist_endpoint_send (ep, data, n);
  if (echo_n >= 2)
    return n;
  return n;
}

static ssize_t
capture_write (void *user, const uint8_t *buf, size_t len)
{
  (void) user;
  if (written_len + len < sizeof written)
    {
      memcpy (written + written_len, buf, len);
      written_len += len;
    }
  return (ssize_t) len;
}

static ssize_t
capture_read (void *user, uint8_t *buf, size_t len)
{
  (void) user;
  (void) buf;
  (void) len;
  return 0;
}

static void
on_watch (void *user, int fd, int interest)
{
  (void) user;
  (void) fd;
  watched = interest;
}

static const struct twist_protocol_handler echo_handler = {
  NULL,
  echo_receive,
  NULL,
  NULL,
  NULL,
  NULL,
  NULL
};

static void
test_connection (void)
{
  struct twist_loop *loop = twist_loop_new (1);
  struct twist_connection *c;
  struct twist_endpoint *ep;
  int fds[2];

  echo_n = 0;
  written_len = 0;
  watched = -1;
  check (pipe (fds) == 0, "pipe");
  c = twist_connection_new (loop);
  check (c != NULL, "conn");
  twist_loop_set_watch (loop, on_watch, NULL);
  twist_connection_set_fd (c, fds[0]);
  check ((watched & TWIST_INTEREST_READ) != 0, "read interest");
  twist_connection_set_io (c, capture_read, capture_write, NULL);
  twist_connection_set_handler (c, &echo_handler);
  ep = twist_connection_endpoint (c);
  ep->user_data = NULL;
  twist_connection_ingest (c, (const uint8_t *) "hi", 2);
  twist_connection_on_writable (c);
  check (echo_n == 2 && echo[0] == 'h' && echo[1] == 'i', "echo");
  check (written_len == 2 && written[0] == 'h' && written[1] == 'i', "wrote");
  twist_endpoint_pause_read (ep);
  check ((watched & TWIST_INTEREST_READ) == 0, "paused");
  twist_endpoint_resume_read (ep);
  check ((watched & TWIST_INTEREST_READ) != 0, "resumed");
  twist_connection_free (c);
  close (fds[1]);
  twist_loop_free (loop);
}

static int sec_calls;
static size_t sec_len;

static void
sec_established (struct twist_endpoint *ep, const char *alpn, size_t len)
{
  (void) ep;
  (void) alpn;
  sec_calls++;
  sec_len = len;
}

static const struct twist_protocol_handler sec_handler = {
  NULL,
  NULL,
  NULL,
  sec_established,
  NULL,
  NULL,
  NULL
};

/* A server that does not negotiate a protocol (python's, or any that has no
   ALPN configured) still finishes the handshake, and the protocol must be told
   that it can speak: HTTP sends its request then, so one that is not told
   waits for ever.  */
static void
test_security_without_alpn (void)
{
  struct twist_loop *loop = twist_loop_new (1);
  struct twist_connection *c = twist_connection_new (loop);

  check (c != NULL, "connection");
  twist_connection_set_handler (c, &sec_handler);
  sec_calls = 0;
  twist_connection_set_alpn (c, NULL, 0);
  check (sec_calls == 1 && sec_len == 0, "told of TLS with no protocol");
  twist_connection_set_alpn (c, "h2", 2);
  check (sec_calls == 2 && sec_len == 2, "and with one");
  twist_connection_free (c);
  twist_loop_free (loop);
}

static int owner_freed;
static int owner_resumed;

static void
owner_free (void *p)
{
  (void) p;
  owner_freed++;
}

static void
owner_resume (void *p)
{
  (void) p;
  owner_resumed++;
}

/* A connection that is carried by another (a tunnel) has an owner that is told
   when the application is ready for more, and when the connection is let go.  */
static void
test_connection_owner (void)
{
  struct twist_loop *loop = twist_loop_new (1);
  struct twist_connection *c = twist_connection_new (loop);
  int token;

  twist_connection_set_owner (c, &token, owner_free, owner_resume);
  check (!twist_connection_paused (c), "not paused");
  twist_endpoint_pause_read (twist_connection_endpoint (c));
  check (twist_connection_paused (c), "paused");
  owner_resumed = 0;
  twist_endpoint_resume_read (twist_connection_endpoint (c));
  check (owner_resumed == 1 && !twist_connection_paused (c),
         "the owner is told of the resume");
  owner_freed = 0;
  twist_connection_free (c);
  check (owner_freed == 1, "and of the end");
  twist_loop_free (loop);
}

static int cap_err;
static size_t cap_got;

static size_t
cap_hold (struct twist_endpoint *ep, const uint8_t *data, size_t len)
{
  (void) ep;
  (void) data;
  (void) len;
  return 0;
}

static void
cap_error (struct twist_endpoint *ep, int err)
{
  (void) ep;
  cap_err = err;
}

static size_t
cap_take (struct twist_endpoint *ep, const uint8_t *data, size_t len)
{
  (void) ep;
  (void) data;
  cap_got += len;
  return len;
}

static const struct twist_protocol_handler cap_hold_handler = {
  NULL,
  cap_hold,
  NULL,
  NULL,
  cap_error,
  NULL,
  NULL
};

static const struct twist_protocol_handler cap_take_handler = {
  NULL,
  cap_take,
  NULL,
  NULL,
  cap_error,
  NULL,
  NULL
};

static void
test_inbound_ceiling (void)
{
  struct twist_loop *loop = twist_loop_new (1);
  struct twist_connection *c;
  uint8_t *blob;
  size_t i;

  blob = calloc (1, TWIST_IN_CEILING);
  check (blob != NULL && loop != NULL, "ceiling buf");
  c = twist_connection_new (loop);
  cap_err = 0;
  twist_connection_set_handler (c, &cap_hold_handler);
  twist_connection_ingest (c, blob, TWIST_IN_CEILING);
  check (cap_err == TWIST_ERR_PROTOCOL, "ceiling fails");
  twist_connection_free (c);

  c = twist_connection_new (loop);
  cap_err = 0;
  cap_got = 0;
  twist_connection_set_handler (c, &cap_take_handler);
  for (i = 0; i < 4; i++)
    twist_connection_ingest (c, blob, TWIST_IN_CEILING / 2);
  check (cap_err == 0, "stream no error");
  check (cap_got == TWIST_IN_CEILING * 2, "stream consumed");
  twist_connection_free (c);
  free (blob);
  twist_loop_free (loop);
}

/* A connection freed by a posted command must not be dispatched afterwards
   in the same batch of poll events.  The loop used to run the command queue
   when it met the waker's event and went on to the next event, which could
   belong to the connection just freed.  Freed memory is poisoned (glibc) so
   that a read of it is not a read of intact data, and the handler records
   anything it is told once the free has run.  */
static struct twist_loop *stale_loop;
static struct twist_connection *stale_conn;
static int stale_fds[2];
static int stale_variant;
static int stale_freed;
static int stale_after_free;

static size_t
stale_receive (struct twist_endpoint *ep, const uint8_t *data, size_t len)
{
  (void) ep;
  (void) data;
  if (stale_freed)
    stale_after_free++;
  return len;
}

static void
stale_error (struct twist_endpoint *ep, int err)
{
  (void) ep;
  (void) err;
  if (stale_freed)
    stale_after_free++;
}

static void
stale_disconnected (struct twist_endpoint *ep, int err)
{
  (void) ep;
  (void) err;
  if (stale_freed)
    stale_after_free++;
}

static const struct twist_protocol_handler stale_handler = {
  NULL, stale_receive, stale_disconnected, NULL, stale_error, NULL, NULL
};

static void
stale_free (void *user)
{
  twist_connection_free (user);
  stale_freed = 1;
}

static void
stale_noop (void *user)
{
  (void) user;
}

static void
stale_timer (void *user)
{
  (void) user;
  twist_loop_post (stale_loop, stale_free, stale_conn);
  if (stale_variant == 1 && write (stale_fds[1], "x", 1) != 1)
    abort ();
}

static void
stale_run (int variant)
{
  stale_variant = variant;
  stale_freed = 0;
  stale_after_free = 0;
  stale_loop = twist_loop_new (0);
  stale_conn = twist_connection_new (stale_loop);
  if (stale_loop == NULL || stale_conn == NULL
      || socketpair (AF_UNIX, SOCK_STREAM, 0, stale_fds) != 0)
    abort ();
  fcntl (stale_fds[0], F_SETFL, O_NONBLOCK);
  twist_connection_set_handler (stale_conn, &stale_handler);
  twist_connection_set_fd (stale_conn, stale_fds[0]);
  twist_connection_connected (stale_conn);
  if (variant == 2)
    {
      /* The waker is already readable from an earlier post, and the
         connection becomes readable afterwards.  */
      twist_loop_post (stale_loop, stale_noop, NULL);
      if (write (stale_fds[1], "x", 1) != 1)
        abort ();
    }
  twist_loop_schedule (stale_loop, twist_loop_now (stale_loop), stale_timer,
                       NULL, NULL);
  twist_loop_run_once_ms (stale_loop, 10);
  twist_loop_free (stale_loop);
  close (stale_fds[1]);
}

static void
test_stale_event (void)
{
#ifdef M_PERTURB
  mallopt (M_PERTURB, 0xa5);
#endif
  stale_run (1);
  check (stale_freed && stale_after_free == 0,
         "a connection freed by a command is not dispatched in the batch");
  stale_run (2);
  check (stale_freed && stale_after_free == 0,
         "the same when the waker was already readable");
}

/* The ceiling on a plain socket, which is read by another path than the one
   the test above feeds.  A handler that will not take what it has been
   given, and does not pause, cannot make progress once its buffer is full:
   the connection has to fail, as the other path does, and not sit holding
   the buffer until some timeout.  */
static void
test_inbound_ceiling_socket (void)
{
  struct twist_loop *loop = twist_loop_new (0);
  struct twist_connection *c = twist_connection_new (loop);
  uint8_t *blob = calloc (1, 1 << 20);
  int sv[2];
  int i;

  if (loop == NULL || c == NULL || blob == NULL
      || socketpair (AF_UNIX, SOCK_STREAM, 0, sv) != 0)
    abort ();
  fcntl (sv[0], F_SETFL, O_NONBLOCK);
  fcntl (sv[1], F_SETFL, O_NONBLOCK);
  cap_err = 0;
  twist_connection_set_handler (c, &cap_hold_handler);
  twist_connection_set_fd (c, sv[0]);
  twist_connection_connected (c);
  for (i = 0; i < 50 && cap_err == 0; i++)
    {
      if (write (sv[1], blob, 1 << 20) < 0)
        {
          /* A full socket is fine.  */
        }
      twist_loop_run_once_ms (loop, 10);
    }
  check (cap_err == TWIST_ERR_PROTOCOL,
         "a full buffer on a socket that is not paused fails");
  twist_connection_free (c);
  twist_loop_free (loop);
  close (sv[1]);
  free (blob);
}

/* ---- what handlers may do that the reactor had not allowed for ---- */

/* A handler that calls resume_read from inside receive.  The resume delivered
   the same unconsumed bytes again from inside the call that was still
   handling them, so they were handled twice, and the count of what was
   consumed was then the outer call's, of bytes the inner one had taken.  */
static size_t reenter_accepted;
static int reenter_calls;

static size_t
reenter_receive (struct twist_endpoint *ep, const uint8_t *data, size_t len)
{
  (void) data;
  reenter_calls++;
  if (reenter_calls == 1)
    {
      twist_endpoint_pause_read (ep);
      twist_endpoint_resume_read (ep);
      reenter_accepted += 2;
      return 2;
    }
  reenter_accepted += len;
  return len;
}

static const struct twist_protocol_handler reenter_handler = {
  NULL, reenter_receive, NULL, NULL, NULL, NULL, NULL
};

/* One that closes the connection from inside receive, and returns having
   used some of what it was given: the rest is not for it.  */
static int closer_calls;

static size_t
closer_receive (struct twist_endpoint *ep, const uint8_t *data, size_t len)
{
  (void) data;
  (void) len;
  closer_calls++;
  twist_endpoint_close (ep);
  return 1;
}

static const struct twist_protocol_handler closer_handler = {
  NULL, closer_receive, NULL, NULL, NULL, NULL, NULL
};

static void
test_receive_reentrancy (void)
{
  struct twist_loop *loop = twist_loop_new (1);
  struct twist_connection *c = twist_connection_new (loop);
  static const uint8_t data[4] = { 'a', 'b', 'c', 'd' };

  reenter_accepted = 0;
  reenter_calls = 0;
  twist_connection_set_handler (c, &reenter_handler);
  twist_connection_ingest (c, data, sizeof data);
  check (reenter_accepted == 4 && reenter_calls == 2,
         "resume_read from receive does not give the bytes twice");
  twist_connection_free (c);

  c = twist_connection_new (loop);
  closer_calls = 0;
  twist_connection_set_handler (c, &closer_handler);
  twist_connection_ingest (c, data, sizeof data);
  check (closer_calls == 1,
         "a handler that has closed is not given the rest of what came");
  twist_connection_free (c);
  twist_loop_free (loop);
}

/* Decrypted data that comes while the connection is paused.  The TLS layer
   decrypts a read of several records in one call, and hands the plaintext on a
   record at a time; if the handler's first record pauses the connection, the
   later records are still to come and were dropped, so a body written to a
   file was short.  They are kept, and given on resume.  */
static uint8_t paused_seen[64];
static size_t paused_n;
static int paused_calls;

static size_t
paused_receive (struct twist_endpoint *ep, const uint8_t *data, size_t len)
{
  memcpy (paused_seen + paused_n, data, len);
  paused_n += len;
  paused_calls++;
  if (paused_calls == 1)
    twist_endpoint_pause_read (ep);
  return len;
}

static const struct twist_protocol_handler paused_handler = {
  NULL, paused_receive, NULL, NULL, NULL, NULL, NULL
};

static void
test_deliver_while_paused (void)
{
  struct twist_loop *loop = twist_loop_new (1);
  struct twist_connection *c = twist_connection_new (loop);

  paused_n = 0;
  paused_calls = 0;
  twist_connection_set_handler (c, &paused_handler);
  twist_connection_deliver_app (c, (const uint8_t *) "one,", 4);
  check (paused_n == 4 && paused_calls == 1, "the first is given, and pauses");
  twist_connection_deliver_app (c, (const uint8_t *) "two,", 4);
  twist_connection_deliver_app (c, (const uint8_t *) "three", 5);
  check (paused_n == 4, "what comes while it is paused is not given yet");
  twist_endpoint_resume_read (twist_connection_endpoint (c));
  check (paused_n == 13 && memcmp (paused_seen, "one,two,three", 13) == 0,
         "and is given, in order, once it is resumed");
  twist_connection_free (c);
  twist_loop_free (loop);
}

/* A command that drains the queue itself.  The inner drain freed the node the
   outer one held and ran what was behind it inside the first command; the
   outer then read the freed node.  What is queued runs in order, one at a
   time, with the nested call a no-op.  */
static struct twist_cmdq *nest_q;
static int nest_order[4];
static int nest_n;
static int nest_inside;
static int nest_overlap;

static void
nest_second (void *user)
{
  (void) user;
  if (nest_inside)
    nest_overlap = 1;
  nest_order[nest_n++] = 2;
}

static void
nest_first (void *user)
{
  (void) user;
  nest_inside = 1;
  nest_order[nest_n++] = 1;
  twist_cmdq_push (nest_q, nest_second, NULL);
  twist_cmdq_drain (nest_q);
  nest_inside = 0;
}

static void
test_cmdq_nested_drain (void)
{
  nest_q = twist_cmdq_new ();
  nest_n = 0;
  nest_inside = 0;
  nest_overlap = 0;
  check (nest_q != NULL, "cmdq");
  twist_cmdq_push (nest_q, nest_first, NULL);
  twist_cmdq_drain (nest_q);
  /* A drain runs what was queued when it began; what a command queues runs at
     the next, and not inside the command.  */
  check (nest_n == 1 && nest_order[0] == 1 && !nest_overlap,
         "a command that drains does not run what it queued inside itself");
  twist_cmdq_drain (nest_q);
  check (nest_n == 2 && nest_order[1] == 2 && !nest_overlap,
         "it runs at the next drain, after");
  twist_cmdq_free (nest_q);
}

/* A timer that was given the owner's pointer to it clears that pointer when
   it fires, before the callback: the handle is spent then, and a pointer to
   it kept is one that cancels whichever timer takes its place.  */
static struct twist_timer *slot_timer;
static int slot_cleared;

static void
slot_cb (void *user)
{
  (void) user;
  slot_cleared = slot_timer == NULL;
}

static void
test_timer_slot (void)
{
  struct twist_loop *loop = twist_loop_new (1);
  struct twist_timer *other = NULL;
  int hits = 0;

  twist_loop_set_now (loop, fake_now, NULL);
  clock_ms = 100;
  slot_cleared = -1;
  check (twist_loop_schedule (loop, 200, slot_cb, NULL, &slot_timer)
         == TWIST_OK && slot_timer != NULL, "scheduled");
  twist_loop_schedule (loop, 300, timer_cb, &hits, &other);
  clock_ms = 200;
  twist_loop_on_timer (loop, clock_ms);
  check (slot_cleared == 1 && slot_timer == NULL,
         "the owner's pointer is clear when the timer fires");
  /* Cancelling what is now nothing does nothing, and the other timer is
     not touched.  */
  twist_timer_cancel (slot_timer);
  clock_ms = 300;
  twist_loop_on_timer (loop, clock_ms);
  check (hits == 1, "and cancels no other timer");
  twist_loop_free (loop);
}

/* A close with output that the peer will not read waited for ever.  It has
   an end now: the connection is let go when nothing has been written for
   30 seconds, and a peer that reads, however slowly, is waited for.  */
static int linger_disconnected;

static void
linger_cb (struct twist_endpoint *ep, int err)
{
  (void) ep;
  (void) err;
  linger_disconnected++;
}

static const struct twist_protocol_handler linger_handler = {
  NULL, NULL, linger_cb, NULL, NULL, NULL, NULL
};

static void
test_close_deadline (void)
{
  struct twist_loop *loop = twist_loop_new (0);
  struct twist_connection *c = twist_connection_new (loop);
  int sv[2];
  int small = 4096;
  size_t n = 1 << 20;
  uint8_t *blob = calloc (1, n);
  uint8_t sink[65536];

  if (loop == NULL || c == NULL || blob == NULL
      || socketpair (AF_UNIX, SOCK_STREAM, 0, sv) != 0)
    abort ();
  setsockopt (sv[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
  fcntl (sv[0], F_SETFL, O_NONBLOCK);
  fcntl (sv[1], F_SETFL, O_NONBLOCK);
  twist_loop_set_now (loop, fake_now, NULL);
  clock_ms = 1000;
  linger_disconnected = 0;
  twist_connection_set_handler (c, &linger_handler);
  twist_connection_set_fd (c, sv[0]);
  twist_connection_connected (c);
  twist_connection_queue_out (c, blob, n);
  twist_loop_run_once_ms (loop, 0);
  twist_endpoint_close (twist_connection_endpoint (c));
  check (linger_disconnected == 0, "closing with output pending waits");
  clock_ms = 1000 + 29000;
  twist_loop_run_once_ms (loop, 0);
  check (linger_disconnected == 0, "for a while");
  /* The peer reads some: that is progress, and the wait begins again.  */
  clock_ms = 1000 + 29500;
  if (read (sv[1], sink, sizeof sink) < 0)
    abort ();
  twist_loop_run_once_ms (loop, 0);
  clock_ms = 1000 + 29500 + 29000;
  twist_loop_run_once_ms (loop, 0);
  check (linger_disconnected == 0, "and longer when the peer reads");
  clock_ms = 1000 + 29500 + 31000;
  twist_loop_run_once_ms (loop, 0);
  check (linger_disconnected == 1,
         "but not for ever when it does not: 30 seconds with no progress");
  twist_connection_free (c);
  twist_loop_free (loop);
  close (sv[1]);
  free (blob);
}

/* A connection whose descriptor cannot be watched (no room in the poll set,
   or not a descriptor at all) was never given any event, and sat until its
   timeout.  It fails at once.  */
static int watch_err;

static void
watch_error_cb (struct twist_endpoint *ep, int err)
{
  (void) ep;
  watch_err = err;
}

static const struct twist_protocol_handler watch_handler = {
  NULL, NULL, NULL, NULL, watch_error_cb, NULL, NULL
};

static void
test_watch_failure (void)
{
  struct twist_loop *loop = twist_loop_new (0);
  struct twist_connection *c = twist_connection_new (loop);
  int fd = open ("/dev/null", O_RDONLY);

  if (fd < 0)
    abort ();
  close (fd);
  watch_err = 0;
  twist_connection_set_handler (c, &watch_handler);
  twist_connection_set_fd (c, fd);
  check (watch_err != 0, "a descriptor that cannot be watched fails the connection");
  twist_connection_free (c);
  twist_loop_free (loop);
}

/* A server that closes while twist is still sending must not kill twist.  A
   write to a stream socket whose peer has gone raises SIGPIPE, whose default
   is to end the process with no message and no exit status of its own
   (141), with the partial output left behind.  The write has to fail with
   EPIPE instead, and the transfer with an error.  */
static volatile sig_atomic_t sigpipes;

static void
count_sigpipe (int sig)
{
  (void) sig;
  sigpipes++;
}

static void
test_write_to_gone_peer (void)
{
  struct sigaction sa;
  struct sigaction old;
  struct twist_loop *loop = twist_loop_new (0);
  struct twist_connection *c = twist_connection_new (loop);
  int sv[2];
  int i;

  if (loop == NULL || c == NULL
      || socketpair (AF_UNIX, SOCK_STREAM, 0, sv) != 0)
    abort ();
  memset (&sa, 0, sizeof sa);
  sa.sa_handler = count_sigpipe;
  sigemptyset (&sa.sa_mask);
  sigaction (SIGPIPE, &sa, &old);
  sigpipes = 0;
  fcntl (sv[0], F_SETFL, O_NONBLOCK);
  twist_connection_set_handler (c, &stale_handler);
  twist_connection_set_fd (c, sv[0]);
  twist_connection_connected (c);
  close (sv[1]);
  for (i = 0; i < 3; i++)
    {
      twist_connection_queue_out (c, (const uint8_t *) "data", 4);
      twist_loop_run_once_ms (loop, 10);
    }
  sigaction (SIGPIPE, &old, NULL);
  check (sigpipes == 0, "a write to a peer that has gone raises no SIGPIPE");
  twist_connection_free (c);
  twist_loop_free (loop);
  close (sv[0]);
}

int
main (void)
{
  test_timer ();
  test_aux_many ();
  test_cmdq ();
  test_cmdq_producers ();
  test_connection ();
  test_security_without_alpn ();
  test_connection_owner ();
  test_inbound_ceiling ();
  test_stale_event ();
  test_write_to_gone_peer ();
  test_inbound_ceiling_socket ();
  test_receive_reentrancy ();
  test_deliver_while_paused ();
  test_cmdq_nested_drain ();
  test_timer_slot ();
  test_close_deadline ();
  test_watch_failure ();
  return tests_finish ();
}
