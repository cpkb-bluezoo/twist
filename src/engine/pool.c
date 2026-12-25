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

#include "twist-int.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TWIST_POOL_PER_KEY 8u
#define TWIST_POOL_TOTAL 32u
#define TWIST_POOL_AGE_MS 118000u

struct twist_pool_slot
{
  char *key;
  struct twist_connection *conn;
  struct twist_loop *loop;
  struct twist_timer *timer;
  /* What the connection belongs to, when it is more than a connection: an
     SSH session.  The slot owns it until it is taken.  */
  void *payload;
  void (*payload_free) (void *payload);
  /* Called when the slot is discarded, before the connection is closed, so
     that the payload can say goodbye on it.  */
  void (*farewell) (void *payload, struct twist_connection *conn);
  uint64_t idle_at;
  int queued;
  int discarded;
  int held;			/* It holds a place under a limit; see below.  */
  struct twist_pool *pool;
  struct twist_pool_slot *next;
};

struct twist_pool
{
  struct twist_pool_slot *head;
  size_t n;
  /* Told of a connection that held a place under the limit on connections
     and is discarded, once it is closed; not of one that is taken.  */
  void (*discard_cb) (void *user, const char *key);
  void *discard_user;
};

static void slot_discard (struct twist_pool *pool, struct twist_pool_slot *s);
static int pool_take (struct twist_pool *pool, const char *key,
                      struct twist_connection **out, void **payload, int *held);
static int pool_put (struct twist_pool *pool, const char *key,
                     struct twist_connection *conn, uint64_t now_ms,
                     void *payload, void (*payload_free) (void *), int held);

/* The terms a kept connection was made under, for its key: strings are added
   one after another, each with its length and whether it is there, so that
   fields cannot run together and an empty string is not an absent one.
   *LEN is (size_t) -1 after a failure.  twist_terms_digest turns what was
   added into the hex of its SHA-256, wipes it and frees it.  */
void
twist_terms_add (uint8_t **buf, size_t *len, size_t *cap, const char *s)
{
  size_t n = s != NULL ? strlen (s) + 1 : 0;

  if (*len + n + 8 > *cap)
    {
      size_t want = (*cap + n + 8) * 2;
      uint8_t *grown = realloc (*buf, want);

      if (grown == NULL)
        {
          *len = (size_t) -1;
          return;
        }
      *buf = grown;
      *cap = want;
    }
  /* A length and a byte for presence, so that fields cannot run together and
     an empty string is not an absent one.  */
  (*buf)[(*len)++] = s != NULL;
  (*buf)[(*len)++] = (uint8_t) (n >> 24);
  (*buf)[(*len)++] = (uint8_t) (n >> 16);
  (*buf)[(*len)++] = (uint8_t) (n >> 8);
  (*buf)[(*len)++] = (uint8_t) n;
  if (n > 0)
    memcpy (*buf + *len, s, n);
  *len += n;
}

int
twist_terms_digest (uint8_t *buf, size_t len, char hex[65])
{
  uint8_t d[32];
  size_t i;

  if (len == (size_t) -1 || twist_sha256 (buf != NULL ? buf : d, len, d)
      != TWIST_OK)
    {
      free (buf);
      return TWIST_ERR_NOMEM;
    }
  if (buf != NULL)
    memset (buf, 0, len);
  free (buf);
  for (i = 0; i < 32; i++)
    snprintf (hex + 2 * i, 3, "%02x", d[i]);
  return TWIST_OK;
}

static void
unlink_slot (struct twist_pool *pool, struct twist_pool_slot *s)
{
  struct twist_pool_slot **pp;

  for (pp = &pool->head; *pp != NULL; pp = &(*pp)->next)
    if (*pp == s)
      {
        *pp = s->next;
        if (pool->n > 0)
          pool->n--;
        s->next = NULL;
        return;
      }
}

static void
discard_posted (void *user)
{
  struct twist_pool_slot *s = user;

  if (s == NULL)
    return;
  /* The pool may have been freed, and the slot discarded with it, while this
     waited: the slot was kept for this to free.  */
  if (s->discarded)
    {
      free (s);
      return;
    }
  s->queued = 0;
  slot_discard (s->pool, s);
}

static size_t
idle_receive (struct twist_endpoint *ep, const uint8_t *data, size_t len)
{
  struct twist_pool_slot *s = ep->user_data;

  (void) data;
  if (s != NULL && !s->queued && !s->discarded)
    {
      s->queued = 1;
      if (s->timer != NULL)
        {
          twist_timer_cancel (s->timer);
          s->timer = NULL;
        }
      twist_loop_post (s->loop, discard_posted, s);
    }
  return len;
}

static void
idle_closed (struct twist_endpoint *ep, int error)
{
  (void) error;
  idle_receive (ep, NULL, 0);
}

static const struct twist_protocol_handler idle_handler = {
  NULL,
  idle_receive,
  idle_closed,
  NULL,
  idle_closed,
  NULL,
  NULL
};

static void
slot_discard (struct twist_pool *pool, struct twist_pool_slot *s)
{
  struct twist_connection *conn;

  if (s == NULL || s->discarded)
    return;
  s->discarded = 1;
  if (pool != NULL)
    {
      unlink_slot (pool, s);
    }
  if (s->timer != NULL)
    {
      twist_timer_cancel (s->timer);
      s->timer = NULL;
    }
  conn = s->conn;
  s->conn = NULL;
  if (conn != NULL && s->farewell != NULL && s->payload != NULL)
    s->farewell (s->payload, conn);
  if (conn != NULL)
    {
      struct twist_endpoint *ep = twist_connection_endpoint (conn);

      if (ep != NULL)
        ep->user_data = NULL;
      twist_connection_set_handler (conn, NULL);
      twist_connection_free (conn);
    }
  if (s->payload_free != NULL)
    s->payload_free (s->payload);
  if (s->held && s->pool != NULL && s->pool->discard_cb != NULL)
    s->pool->discard_cb (s->pool->discard_user, s->key);
  free (s->key);
  s->key = NULL;
  /* A discard that is posted still has the slot; it frees it.  */
  if (s->queued)
    return;
  free (s);
}

static void
idle_timeout (void *user)
{
  struct twist_pool_slot *s = user;

  s->timer = NULL;
  if (!s->queued)
    slot_discard (s->pool, s);
}

static size_t
count_key (struct twist_pool *pool, const char *key)
{
  struct twist_pool_slot *s;
  size_t n = 0;

  for (s = pool->head; s != NULL; s = s->next)
    if (!s->discarded && s->key != NULL && strcmp (s->key, key) == 0)
      n++;
  return n;
}

/* The idle slot of LOOP that has waited longest, for KEY if given.  Only a
   loop's own slots: its connections, timers and poller belong to the thread
   that runs it, and a pool shared by several loops is touched by all of
   them.  */
static struct twist_pool_slot *
oldest (struct twist_pool *pool, const char *key, struct twist_loop *loop)
{
  struct twist_pool_slot *s;
  struct twist_pool_slot *best = NULL;

  for (s = pool->head; s != NULL; s = s->next)
    {
      if (s->discarded || s->queued || s->loop != loop)
        continue;
      if (key != NULL && (s->key == NULL || strcmp (s->key, key) != 0))
        continue;
      if (best == NULL || s->idle_at <= best->idle_at)
        best = s;
    }
  return best;
}

struct twist_pool *
twist_pool_new (void)
{
  struct twist_pool *pool = calloc (1, sizeof *pool);

  if (pool == NULL)
    return NULL;
  return pool;
}

void
twist_pool_free (struct twist_pool *pool)
{
  if (pool == NULL)
    return;
  while (pool->head != NULL)
    slot_discard (pool, pool->head);
  free (pool);
}

/* How many connections are parked.  */
size_t
twist_pool_count (struct twist_pool *pool)
{
  size_t n;

  if (pool == NULL)
    return 0;
  n = pool->n;
  return n;
}

int
twist_pool_take (struct twist_pool *pool, const char *key,
                 struct twist_connection **out)
{
  return twist_pool_take_payload (pool, key, out, NULL);
}

/* As twist_pool_take; what the connection was parked with comes back in
   *PAYLOAD, and is the caller's.  */
int
twist_pool_take_payload (struct twist_pool *pool, const char *key,
                         struct twist_connection **out, void **payload)
{
  return pool_take (pool, key, out, payload, NULL);
}

/* As twist_pool_take; *HELD says whether the connection held a place under the
   limit on connections, which is now the taker's.  */
int
twist_pool_take_held (struct twist_pool *pool, const char *key,
                      struct twist_connection **out, int *held)
{
  return pool_take (pool, key, out, NULL, held);
}

static int
pool_take (struct twist_pool *pool, const char *key,
           struct twist_connection **out, void **payload, int *held)
{
  struct twist_pool_slot **pp;

  if (out != NULL)
    *out = NULL;
  if (payload != NULL)
    *payload = NULL;
  if (held != NULL)
    *held = 0;
  if (pool == NULL || key == NULL)
    return TWIST_ERR_INVAL;
  for (pp = &pool->head; *pp != NULL; pp = &(*pp)->next)
    if (!(*pp)->queued && !(*pp)->discarded && strcmp ((*pp)->key, key) == 0)
      {
        struct twist_pool_slot *s = *pp;

        *pp = s->next;
        if (pool->n > 0)
          pool->n--;
        if (s->timer != NULL)
          {
            twist_timer_cancel (s->timer);
            s->timer = NULL;
          }
        if (out != NULL)
          *out = s->conn;
        if (payload != NULL)
          *payload = s->payload;
        if (held != NULL)
          *held = s->held;
        s->conn = NULL;
        s->payload_free = NULL;
        s->discarded = 1;
        free (s->key);
        free (s);
        return TWIST_OK;
      }
  return TWIST_ERR_AGAIN;
}

int
twist_pool_put_idle (struct twist_pool *pool, const char *key,
                     struct twist_connection *conn, uint64_t now_ms)
{
  return twist_pool_put_idle_payload (pool, key, conn, now_ms, NULL, NULL);
}

int
twist_pool_put_idle_payload (struct twist_pool *pool, const char *key,
                             struct twist_connection *conn, uint64_t now_ms,
                             void *payload, void (*payload_free) (void *))
{
  return pool_put (pool, key, conn, now_ms, payload, payload_free, 0);
}

static int
pool_put (struct twist_pool *pool, const char *key,
          struct twist_connection *conn, uint64_t now_ms,
          void *payload, void (*payload_free) (void *), int held)
{
  struct twist_pool_slot *s;
  struct twist_endpoint *ep;
  struct twist_pool_slot *drop;
  struct twist_loop *loop;

  if (pool == NULL || key == NULL || conn == NULL)
    return TWIST_ERR_INVAL;
  ep = twist_connection_endpoint (conn);
  loop = twist_endpoint_loop (ep);
  s = calloc (1, sizeof *s);
  if (s == NULL)
    return TWIST_ERR_NOMEM;
  s->key = twist_strdup (key);
  if (s->key == NULL)
    {
      free (s);
      return TWIST_ERR_NOMEM;
    }
  s->conn = conn;
  s->payload = payload;
  s->payload_free = payload_free;
  s->loop = loop;
  s->idle_at = now_ms;
  s->held = held;
  s->pool = pool;
  while (count_key (pool, key) >= TWIST_POOL_PER_KEY
         || pool->n >= TWIST_POOL_TOTAL)
    {
      drop = oldest (pool, count_key (pool, key) >= TWIST_POOL_PER_KEY
                     ? key : NULL, loop);
      if (drop == NULL)
        break;
      slot_discard (pool, drop);
    }
  if (count_key (pool, key) >= TWIST_POOL_PER_KEY
      || pool->n >= TWIST_POOL_TOTAL)
    {
      /* Full of other loops' connections, which are not ours to free.  The
         connection stays with the caller.  */
      free (s->key);
      free (s);
      return TWIST_ERR_AGAIN;
    }
  /* There is room: the pool takes the connection.  */
  ep->user_data = s;
  twist_connection_set_handler (conn, &idle_handler);
  if (loop != NULL)
    twist_loop_schedule (loop, now_ms + TWIST_POOL_AGE_MS, idle_timeout, s,
                         &s->timer);
  s->next = pool->head;
  pool->head = s;
  pool->n++;
  return TWIST_OK;
}

/* As twist_pool_put, for a connection that holds a place under the limit on
   connections for as long as it is kept.  */
int
twist_pool_put_held (struct twist_pool *pool, const char *key,
                     struct twist_connection *conn)
{
  struct twist_loop *loop = NULL;
  uint64_t now = 0;

  if (conn != NULL)
    loop = twist_endpoint_loop (twist_connection_endpoint (conn));
  if (loop != NULL)
    now = twist_loop_now (loop);
  return pool_put (pool, key, conn, now, NULL, NULL, 1);
}

void
twist_pool_set_discard (struct twist_pool *pool,
                        void (*cb) (void *user, const char *key), void *user)
{
  pool->discard_cb = cb;
  pool->discard_user = user;
}

/* Close one idle connection kept for KEY.  1 if there was one.  */
int
twist_pool_evict_one (struct twist_pool *pool, const char *key)
{
  struct twist_pool_slot *s;

  for (s = pool->head; s != NULL; s = s->next)
    if (!s->queued && !s->discarded && strcmp (s->key, key) == 0)
      {
        slot_discard (pool, s);
        return 1;
      }
  return 0;
}

int
twist_pool_put (struct twist_pool *pool, const char *key,
                struct twist_connection *conn)
{
  struct twist_loop *loop = NULL;
  uint64_t now = 0;

  if (conn != NULL)
    loop = twist_endpoint_loop (twist_connection_endpoint (conn));
  if (loop != NULL)
    now = twist_loop_now (loop);
  return twist_pool_put_idle (pool, key, conn, now);
}

void
twist_pool_set_farewell (struct twist_pool *pool, struct twist_connection *conn,
                         void (*farewell) (void *payload,
                                           struct twist_connection *conn))
{
  struct twist_pool_slot *s;

  if (pool == NULL || conn == NULL)
    return;
  for (s = pool->head; s != NULL; s = s->next)
    if (s->conn == conn)
      {
        s->farewell = farewell;
        return;
      }
}

/* Park CONN with PAYLOAD, which PAYLOAD_FREE frees if the connection is
   discarded.  The pool owns both on success; on failure the caller keeps
   both.  */
int
twist_pool_put_payload (struct twist_pool *pool, const char *key,
                        struct twist_connection *conn, void *payload,
                        void (*payload_free) (void *))
{
  struct twist_loop *loop = NULL;
  uint64_t now = 0;

  if (conn != NULL)
    loop = twist_endpoint_loop (twist_connection_endpoint (conn));
  if (loop != NULL)
    now = twist_loop_now (loop);
  return twist_pool_put_idle_payload (pool, key, conn, now, payload,
                                      payload_free);
}
