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

#include <quickstep/crypto.h>
#include <quickstep/endpoint.h>
#include <quickstep/status.h>
#include <quickstep/trust.h>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* The datagrams are sent and read in batches of QUIC_BATCH, each in a buffer of
   QUIC_DG bytes.  */
#define QUIC_DG 2048
#define QUIC_BATCH 16

struct twist_quic
{
  /* The limit for the handshake, until it is done.  */
  struct twist_timer *connect_timer;
  /* A second name the certificate must be valid for, or NULL.  */
  char *also_name;
  struct twist_connection *twist;
  struct twist_loop *loop;
  /* The time quic_read took when it began, for what its datagrams make
     happen (an acknowledgement frees a stream to write, and the write sends):
     the clock was read for each one, and a call costs more than that in a
     virtual machine.  */
  int reading;
  uint64_t read_now;
  /* Datagrams sent, and the sends that were several of them cut up by the
     kernel; GSO_OFF once it has refused, or is not wanted.  */
  size_t n_sent;
  size_t n_gso;
  int gso_off;
  int gso_checked;
  gq_endpoint *ep;
  gq_conn *conn;
  gq_trust *trust;
  struct twist_client_auth *auth;
  gq_tls_config tls;
  int verify;
  int datagrams;		/* HTTP Datagrams (RFC 9297).  */
  int (*carrier) (void *, const uint8_t *, size_t);
  void *carrier_user;
  void (*on_datagram) (void *, const uint8_t *, size_t);
  void *on_datagram_user;
  FILE *qlog;
  int qlog_tried;
  gq_slice alpn;
  uint8_t alpn_mem[16];
  char *server_name;
  int fd;
  int hold_stream;
  /* Called when the current stream has written what was queued on it, for a
     producer that stopped at twist_quic_stream_full.  */
  void (*drained) (void *);
  void *drained_user;
  gq_path path;
  uint8_t *dg;
  /* Where datagrams are read into.  Not dg: what is sent is written there, and
     a send that a callback makes while a datagram is being read would write
     over it.  */
  uint8_t *rx;
  size_t dg_len[QUIC_BATCH];
  int dg_n;
  int dg_i;
  struct quic_stream
  {
    uint64_t id;
    int live;
    size_t (*on_data) (void *, const uint8_t *, size_t, int);
    void *on_user;
    uint8_t *pend;
    size_t pend_len;
    size_t pend_off;
    int pend_finish;
  } *st;
  int nst;			/* Slots in use, live or free to reuse.  */
  int nlive;			/* Streams not yet closed.  */
  int cap;
  int cur;
};

/* Streams a connection has open at once, at most; the peer's limit is the one
   that mostly applies.  */
#define QUIC_STREAMS 1024

static int quic_flush (struct twist_quic *q, uint64_t now_ns);
static int ensure_dg (struct twist_quic *q);

static struct quic_stream *
qs_cur (struct twist_quic *q)
{
  if (q == NULL || q->nst <= 0 || q->cur < 0 || q->cur >= q->nst)
    return NULL;
  return &q->st[q->cur];
}

static struct quic_stream *
qs_find (struct twist_quic *q, uint64_t id)
{
  int i;

  for (i = 0; i < q->nst; i++)
    if (q->st[i].live && q->st[i].id == id)
      return &q->st[i];
  return NULL;
}

static int
qs_add (struct twist_quic *q, uint64_t id)
{
  int i;

  if (q->nlive >= QUIC_STREAMS)
    return -1;
  /* A stream that has closed gives its place to the next.  */
  for (i = 0; i < q->nst; i++)
    if (!q->st[i].live)
      break;
  if (i == q->nst)
    {
      if (q->nst == q->cap)
        {
          int cap = q->cap ? q->cap * 2 : 16;
          struct quic_stream *grown = realloc (q->st, (size_t) cap * sizeof *grown);

          if (grown == NULL)
            return -1;
          q->st = grown;
          q->cap = cap;
        }
      q->nst++;
    }
  memset (&q->st[i], 0, sizeof q->st[i]);
  q->st[i].id = id;
  q->st[i].live = 1;
  q->cur = i;
  q->nlive++;
  return 0;
}

static int
ep_accept (void *user, const gq_path *from, gq_conn_events *events)
{
  (void) user;
  (void) from;
  (void) events;
  return -1;
}

static void
ep_connection (void *user, gq_conn *conn)
{
  (void) user;
  (void) conn;
}

/* HTTP/3 (RFC 9114, 6.2) wants each side to open a control stream and send
   its SETTINGS on it, and QPACK (RFC 9204, 4.2) an encoder and a decoder
   stream.  We use no dynamic table and take no blocked streams, which the
   SETTINGS say; the other two streams stay empty.  With datagrams the
   setting H3_DATAGRAM (RFC 9297) says so too.  */
static void
h3_open_streams (struct twist_quic *q)
{
  /* Stream type 0, then a SETTINGS frame (type 4) whose length is that of
     the settings after it.  */
#define H3_SETTINGS_BASE \
    0x01, 0x00,			/* QPACK_MAX_TABLE_CAPACITY 0 */ \
    0x07, 0x00			/* QPACK_BLOCKED_STREAMS 0 */
  static const uint8_t control[] = {
    0x00, 0x04, 4,
    H3_SETTINGS_BASE
  };
  static const uint8_t control_dg[] = {
    0x00, 0x04, 6,
    H3_SETTINGS_BASE,
    0x33, 0x01			/* H3_DATAGRAM 1 (RFC 9297) */
  };
#undef H3_SETTINGS_BASE
  /* C99 has no static assertion: a length that is wrong divides by zero.  */
  enum
  {
    control_length_ok = 1 / (sizeof control == 3 + 4),
    control_dg_length_ok = 1 / (sizeof control_dg == 3 + 6)
  };
  static const uint8_t encoder[] = { 0x02 };
  static const uint8_t decoder[] = { 0x03 };
  uint64_t id = 0;

  if (gq_conn_stream_open (q->conn, 0, &id) == GQ_OK)
    {
      if (q->datagrams)
        gq_conn_stream_write (q->conn, id, control_dg, sizeof control_dg);
      else
        gq_conn_stream_write (q->conn, id, control, sizeof control);
    }
  if (gq_conn_stream_open (q->conn, 0, &id) == GQ_OK)
    gq_conn_stream_write (q->conn, id, encoder, sizeof encoder);
  if (gq_conn_stream_open (q->conn, 0, &id) == GQ_OK)
    gq_conn_stream_write (q->conn, id, decoder, sizeof decoder);
}

static void
ev_connected (void *user, const gq_tls_info *info)
{
  struct twist_quic *q = user;
  uint64_t id = 0;

  if (q->connect_timer != NULL)
    {
      twist_timer_cancel (q->connect_timer);
      q->connect_timer = NULL;
    }
  if (twist_client_auth_missing (info))
    {
      gq_conn_close (q->conn, twist_loop_now_ns (q->loop), 1, 1, NULL);
      twist_connection_fail (q->twist, TWIST_ERR_TLS);
      return;
    }
  if (info != NULL && info->alpn_len == 2 && memcmp (info->alpn, "h3", 2) == 0)
    h3_open_streams (q);
  if (gq_conn_stream_open (q->conn, 1, &id) == GQ_OK)
    qs_add (q, id);
  if (info != NULL)
    twist_connection_set_alpn (q->twist, (const char *) info->alpn,
                               info->alpn_len);
}

static void
ev_stream_opened (void *user, uint64_t id)
{
  (void) user;
  (void) id;
}

/* The two low bits of a stream id say who opened it and which way it goes:
   0 a client bidirectional, 1 a server bidirectional, 2 a client
   unidirectional, 3 a server unidirectional.  */
int
twist_quic_stream_action (uint64_t id, int known)
{
  if (known)
    return 0;
  /* A unidirectional stream the server opened (its HTTP/3 control stream, and
     QPACK's) is not the response; nothing here uses them.  */
  if ((id & 3) == 3)
    return 1;
  /* A bidirectional one it opened is not allowed at all, and was taken for
     part of the response: its data and its end went into it.  */
  if ((id & 3) == 1)
    return 2;
  return 0;
}

/* RFC 9114, section 8.1.  */
#define H3_STREAM_CREATION_ERROR 0x103

static int
ev_stream_data (void *user, uint64_t id, const uint8_t *data, size_t len,
                int fin)
{
  struct twist_quic *q = user;
  struct quic_stream *s = qs_find (q, id);
  int action;

  if (s != NULL && s->on_data != NULL)
    {
      s->on_data (s->on_user, data, len, fin);
      return 0;
    }
  action = twist_quic_stream_action (id, s != NULL);
  if (action == 1)
    return 0;
  if (action == 2)
    {
      gq_conn_close (q->conn, twist_loop_now_ns (q->loop), 1,
                     H3_STREAM_CREATION_ERROR, NULL);
      twist_connection_fail (q->twist, TWIST_ERR_PROTOCOL);
      return 0;
    }
  if (len > 0)
    twist_connection_deliver_app (q->twist, data, len);
  if (fin)
    twist_connection_read_finished (q->twist);
  return 0;
}

static void
ev_stream_reset (void *user, uint64_t id, uint64_t error)
{
  (void) id;
  (void) error;
  twist_connection_fail (((struct twist_quic *) user)->twist, TWIST_ERR_PROTOCOL);
}

static void
ev_stream_stopped (void *user, uint64_t id, uint64_t error)
{
  (void) user;
  (void) id;
  (void) error;
}

static int pump_stream (struct twist_quic *q, struct quic_stream *s);
static int quic_flush (struct twist_quic *q, uint64_t now_ns);

static void
ev_stream_writable (void *user, uint64_t id)
{
  struct twist_quic *q = user;
  uint64_t now;

  if (pump_stream (q, qs_find (q, id)) != TWIST_OK)
    {
      twist_connection_fail (q->twist, TWIST_ERR_TLS);
      return;
    }
  now = q->reading ? q->read_now : twist_loop_now_ns (q->loop);
  quic_flush (q, now);
  if (q->drained != NULL)
    {
      struct quic_stream *s = qs_find (q, id);

      if (s != NULL && s->pend_len - s->pend_off < TWIST_OUT_HIGH)
        q->drained (q->drained_user);
    }
}

static void
ev_stream_closed (void *user, uint64_t id)
{
  struct twist_quic *q = user;
  struct quic_stream *s = qs_find (q, id);

  if (s == NULL)
    return;
  free (s->pend);
  s->pend = NULL;
  s->pend_len = s->pend_off = 0;
  s->on_data = NULL;
  s->on_user = NULL;
  s->live = 0;
  q->nlive--;
}

static void
ev_closed (void *user, const gq_conn_close_info *info)
{
  struct twist_quic *q = user;
  int err = TWIST_OK;

  if (info != NULL && info->error != 0)
    err = TWIST_ERR_TLS;
  twist_connection_fail (q->twist, err);
}

static void
ev_cid_issued (void *user, const uint8_t *cid, size_t len,
               const uint8_t token[16])
{
  (void) user;
  (void) cid;
  (void) len;
  (void) token;
}

static void
ev_cid_retired (void *user, const uint8_t *cid, size_t len)
{
  (void) user;
  (void) cid;
  (void) len;
}

static void
ev_datagram (void *user, const uint8_t *data, size_t len)
{
  struct twist_quic *q = user;

  /* Datagrams are given to whoever asked for them.  */
  if (q->on_datagram != NULL)
    q->on_datagram (q->on_datagram_user, data, len);
}

/* The stream the next request goes on (RFC 9298 names the datagrams of a
   request by it).  UINT64_MAX if there is none.  */
uint64_t
twist_quic_stream_id (struct twist_connection *conn)
{
  struct twist_quic *q = conn != NULL ? twist_connection_tls (conn) : NULL;
  struct quic_stream *s = q != NULL ? qs_cur (q) : NULL;

  return s != NULL ? s->id : UINT64_MAX;
}

/* Withhold (or give back) the receive credit of the stream ID, so that the peer
   stops sending on it when it has used what it was granted, and the other
   streams are not affected.  TWIST_ERR_INVAL if CONN is not a QUIC connection or
   the stream cannot be held.  */
int
twist_quic_hold_recv (struct twist_connection *conn, uint64_t id, int hold)
{
  struct twist_quic *q = conn != NULL ? twist_connection_tls (conn) : NULL;

  if (q == NULL || q->conn == NULL)
    return TWIST_ERR_INVAL;
  if (gq_conn_stream_hold (q->conn, id, hold) != GQ_OK)
    return TWIST_ERR_INVAL;
  /* Giving the credit back queues the frame that says so: send it now, not
     when something else next sends.  */
  if (!hold)
    quic_flush (q, twist_loop_now_ns (q->loop));
  return TWIST_OK;
}

/* The name the certificate of the server is checked against and that is sent
   as the server name: the host of the URL, never the address that was dialled.
   NULL if CONN is not a QUIC connection.  */
const char *
twist_quic_server_name (struct twist_connection *conn)
{
  struct twist_quic *q = conn != NULL ? twist_connection_tls (conn) : NULL;

  return q != NULL ? q->server_name : NULL;
}

int
twist_quic_datagram_send (struct twist_connection *conn, const uint8_t *data,
                          size_t len)
{
  struct twist_quic *q = conn != NULL ? twist_connection_tls (conn) : NULL;
  int rc;

  if (q == NULL || q->conn == NULL)
    return TWIST_ERR_INVAL;
  rc = gq_conn_datagram_send (q->conn, data, len, NULL);
  if (rc == GQ_ERR_RANGE || rc == GQ_ERR_BUFSIZE || rc == GQ_ERR_UNAVAILABLE)
    return TWIST_ERR_AGAIN;
  if (rc != GQ_OK)
    return TWIST_ERR_TLS;
  return quic_flush (q, twist_loop_now_ns (q->loop));
}

size_t
twist_quic_datagram_max (struct twist_connection *conn)
{
  struct twist_quic *q = conn != NULL ? twist_connection_tls (conn) : NULL;

  return q != NULL && q->conn != NULL ? gq_conn_datagram_max (q->conn) : 0;
}

void
twist_quic_on_datagram (struct twist_connection *conn,
                        void (*cb) (void *, const uint8_t *, size_t),
                        void *user)
{
  struct twist_quic *q = conn != NULL ? twist_connection_tls (conn) : NULL;

  if (q != NULL)
    {
      q->on_datagram = cb;
      q->on_datagram_user = user;
    }
}

void
twist_quic_feed (struct twist_connection *conn, const uint8_t *data, size_t len)
{
  struct twist_quic *q = conn != NULL ? twist_connection_tls (conn) : NULL;
  uint64_t now;

  if (q == NULL || q->ep == NULL || len == 0 || len > QUIC_DG)
    return;
  if (ensure_dg (q) != TWIST_OK)
    return;
  now = twist_loop_now_ns (q->loop);
  /* The datagram is decrypted where it lies, so it lies in our own.  The
     batch the sender fills is another part of the same buffer; this is the
     last slot, which no one fills before it is flushed.  */
  memcpy (q->dg + (size_t) (QUIC_BATCH - 1) * QUIC_DG, data, len);
  gq_endpoint_recv (q->ep, now, &q->path,
                    q->dg + (size_t) (QUIC_BATCH - 1) * QUIC_DG, len);
  quic_flush (q, now);
}

static void
ev_datagram_id (void *user, uint64_t id)
{
  (void) user;
  (void) id;
}

static void
ev_path (void *user, const gq_path *path)
{
  (void) user;
  (void) path;
}

static void
ev_preferred (void *user, const gq_preferred_address *pa)
{
  (void) user;
  (void) pa;
}

static void
ev_early (void *user, int accepted)
{
  (void) user;
  (void) accepted;
}

static void
ev_token (void *user, const uint8_t *token, size_t len, uint32_t version)
{
  (void) user;
  (void) token;
  (void) len;
  (void) version;
}

static void
ev_ticket (void *user, const gq_tls_ticket *ticket, uint32_t version)
{
  (void) user;
  (void) ticket;
  (void) version;
}

static int
ensure_dg (struct twist_quic *q)
{
  if (q->dg != NULL)
    return TWIST_OK;
  q->dg = malloc (QUIC_BATCH * QUIC_DG);
  q->rx = malloc (QUIC_BATCH * QUIC_DG);
  if (q->dg == NULL || q->rx == NULL)
    {
      free (q->dg);
      free (q->rx);
      q->dg = q->rx = NULL;
      return TWIST_ERR_NOMEM;
    }
  return TWIST_OK;
}

/* The datagrams are the carrier's to take: it is not a socket that can be
   full, and what it cannot take is a datagram lost, which QUIC is made for.  */
static int
carrier_queued (struct twist_quic *q)
{
  while (q->dg_i < q->dg_n)
    {
      q->carrier (q->carrier_user, q->dg + (size_t) q->dg_i * QUIC_DG,
                  q->dg_len[q->dg_i]);
      q->dg_i++;
    }
  q->dg_n = 0;
  q->dg_i = 0;
  return TWIST_OK;
}

#if defined __linux__
# ifndef SOL_UDP
#  define SOL_UDP 17
# endif
# ifndef UDP_SEGMENT
#  define UDP_SEGMENT 103
# endif
/* The kernel takes at most this many segments in one send, and this many bytes
   in all.  */
# define GSO_SEGMENTS 64
# define GSO_BYTES 65000

/* How many of the datagrams waiting go in one send cut up by the kernel: they
   must all be of the size of the first, but the last, which may be less.  1
   if they cannot.  */
static int
gso_group (const struct twist_quic *q, size_t *size)
{
  size_t first = q->dg_len[q->dg_i];
  size_t total = first;
  int k = 1;

  *size = first;
  while (q->dg_i + k < q->dg_n && k < GSO_SEGMENTS)
    {
      size_t len = q->dg_len[q->dg_i + k];

      if (len > first || total + len > GSO_BYTES)
        break;
      total += len;
      k++;
      if (len < first)
        break;
    }
  return k;
}

/* Send K datagrams of SIZE as one, for the kernel to cut up: -1 and errno
   as send's.  */
static int
gso_send (struct twist_quic *q, int k, size_t size)
{
  struct iovec iov[GSO_SEGMENTS];
  union
  {
    char buf[CMSG_SPACE (sizeof (uint16_t))];
    struct cmsghdr align;
  } ctl;
  struct msghdr mh;
  struct cmsghdr *cm;
  uint16_t seg = (uint16_t) size;
  int i;

  for (i = 0; i < k; i++)
    {
      iov[i].iov_base = q->dg + (size_t) (q->dg_i + i) * QUIC_DG;
      iov[i].iov_len = q->dg_len[q->dg_i + i];
    }
  memset (&mh, 0, sizeof mh);
  memset (&ctl, 0, sizeof ctl);
  mh.msg_iov = iov;
  mh.msg_iovlen = (size_t) k;
  mh.msg_control = ctl.buf;
  mh.msg_controllen = sizeof ctl.buf;
  cm = CMSG_FIRSTHDR (&mh);
  cm->cmsg_level = SOL_UDP;
  cm->cmsg_type = UDP_SEGMENT;
  cm->cmsg_len = CMSG_LEN (sizeof seg);
  memcpy (CMSG_DATA (cm), &seg, sizeof seg);
  return sendmsg (q->fd, &mh, 0) < 0 ? -1 : 0;
}
#endif

static int
send_queued (struct twist_quic *q)
{
  int left = q->dg_n - q->dg_i;

  if (q->carrier != NULL)
    return carrier_queued (q);
  if (left <= 0)
    {
      q->dg_n = 0;
      q->dg_i = 0;
      twist_connection_force_write (q->twist, 0);
      twist_connection_hold_read (q->twist, 0);
      return TWIST_OK;
    }
#if defined __linux__
  if (!q->gso_checked)
    {
      q->gso_checked = 1;
      q->gso_off = twist_getenv_secure ("TWIST_NO_GSO") != NULL;
    }
  while (!q->gso_off && q->dg_n - q->dg_i >= 2)
    {
      size_t size;
      int k = gso_group (q, &size);

      if (k < 2)
        break;
      if (gso_send (q, k, size) < 0)
        {
          if (errno == EAGAIN || errno == EWOULDBLOCK)
            {
              twist_connection_force_write (q->twist, 1);
              return TWIST_OK;
            }
          /* A kernel or a device that will not do it: the datagrams go as
             they did.  */
          q->gso_off = 1;
          break;
        }
      q->dg_i += k;
      q->n_sent += (size_t) k;
      q->n_gso++;
    }
  left = q->dg_n - q->dg_i;
  if (left > 0)
  {
    struct mmsghdr msg[QUIC_BATCH];
    struct iovec iov[QUIC_BATCH];
    int i;
    int sent;

    memset (msg, 0, sizeof msg);
    for (i = 0; i < left; i++)
      {
        iov[i].iov_base = q->dg + (size_t) (q->dg_i + i) * QUIC_DG;
        iov[i].iov_len = q->dg_len[q->dg_i + i];
        msg[i].msg_hdr.msg_iov = &iov[i];
        msg[i].msg_hdr.msg_iovlen = 1;
      }
    sent = sendmmsg (q->fd, msg, (unsigned int) left, 0);
    if (sent < 0)
      {
        if (errno == EAGAIN || errno == EWOULDBLOCK)
          {
            twist_connection_force_write (q->twist, 1);
            return TWIST_OK;
          }
        return TWIST_ERR_CONNECT;
      }
    q->dg_i += sent;
    q->n_sent += (size_t) sent;
  }
#else
  while (q->dg_i < q->dg_n)
    {
      ssize_t n = send (q->fd, q->dg + (size_t) q->dg_i * QUIC_DG,
                        q->dg_len[q->dg_i], 0);

      if (n < 0)
        {
          if (errno == EAGAIN || errno == EWOULDBLOCK)
            {
              twist_connection_force_write (q->twist, 1);
              return TWIST_OK;
            }
          return TWIST_ERR_CONNECT;
        }
      q->dg_i++;
      q->n_sent++;
    }
#endif
  if (q->dg_i >= q->dg_n)
    {
      q->dg_n = 0;
      q->dg_i = 0;
      twist_connection_force_write (q->twist, 0);
      twist_connection_hold_read (q->twist, 0);
    }
  else
    twist_connection_force_write (q->twist, 1);
  return TWIST_OK;
}

static int
quic_flush (struct twist_quic *q, uint64_t now_ns)
{
  int rc;

  if (q->ep == NULL || (q->fd < 0 && q->carrier == NULL))
    return TWIST_OK;
  rc = ensure_dg (q);
  if (rc != TWIST_OK)
    return rc;
  rc = send_queued (q);
  if (rc != TWIST_OK)
    return rc;
  if (q->dg_i > 0 && q->dg_i < q->dg_n)
    {
      memmove (q->dg, q->dg + (size_t) q->dg_i * QUIC_DG,
               (size_t) (q->dg_n - q->dg_i) * QUIC_DG);
      memmove (q->dg_len, q->dg_len + q->dg_i,
               (size_t) (q->dg_n - q->dg_i) * sizeof q->dg_len[0]);
      q->dg_n -= q->dg_i;
      q->dg_i = 0;
    }
  /* With a carrier the last slot is where a datagram that is fed in is
     decrypted.  */
  while (q->dg_n < (q->carrier != NULL ? QUIC_BATCH - 1 : QUIC_BATCH))
    {
      size_t len = 0;
      gq_path to;

      if (gq_endpoint_send (q->ep, now_ns, q->dg + (size_t) q->dg_n * QUIC_DG,
                            QUIC_DG, &len, &to) != GQ_OK)
        return TWIST_ERR_TLS;
      if (len == 0)
        break;
      q->dg_len[q->dg_n++] = len;
    }
  return send_queued (q);
}

static void
quic_socket_ready (struct twist_endpoint *ep)
{
  struct twist_quic *q = twist_connection_tls (ep->conn);
  uint64_t now;

  if (q == NULL)
    return;
  now = twist_loop_now_ns (q->loop);
  quic_flush (q, now);
}

static uint64_t
quic_deadline (void *user, uint64_t now_ns)
{
  struct twist_quic *q = user;

  (void) now_ns;
  if (q->ep == NULL)
    return 0;
  return gq_endpoint_timeout (q->ep);
}

static void
quic_fire (void *user, uint64_t now_ns)
{
  struct twist_quic *q = user;

  if (q->ep == NULL)
    return;
  gq_endpoint_on_timeout (q->ep, now_ns);
  quic_flush (q, now_ns);
}

static ssize_t quic_read_batch (struct twist_quic *q, uint64_t now);

static ssize_t
quic_read (void *user, uint8_t *buf, size_t len)
{
  struct twist_quic *q = user;
  uint64_t now = twist_loop_now_ns (q->loop);
  ssize_t rc;

  (void) buf;
  (void) len;
  q->read_now = now;
  q->reading = 1;
  rc = quic_read_batch (q, now);
  q->reading = 0;
  return rc;
}

static ssize_t
quic_read_batch (struct twist_quic *q, uint64_t now)
{
  if (ensure_dg (q) != TWIST_OK)
    {
      errno = ENOMEM;
      return -1;
    }
  for (;;)
    {
      /* Reading goes on only while what is to be sent can be: if the socket
         will not take it, wait.  */
      if (q->dg_n >= QUIC_BATCH)
        {
          quic_flush (q, now);
          if (q->dg_n >= QUIC_BATCH)
            {
              twist_connection_hold_read (q->twist, 1);
              break;
            }
        }
#if defined __linux__
      {
        struct mmsghdr msg[QUIC_BATCH];
        struct iovec iov[QUIC_BATCH];
        int got;
        int i;

        memset (msg, 0, sizeof msg);
        for (i = 0; i < QUIC_BATCH; i++)
          {
            iov[i].iov_base = q->rx + (size_t) i * QUIC_DG;
            iov[i].iov_len = QUIC_DG;
            msg[i].msg_hdr.msg_iov = &iov[i];
            msg[i].msg_hdr.msg_iovlen = 1;
          }
        got = recvmmsg (q->fd, msg, QUIC_BATCH, 0, NULL);
        if (got < 0)
          {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
              break;
            return -1;
          }
        for (i = 0; i < got; i++)
          gq_endpoint_recv (q->ep, now, &q->path,
                            q->rx + (size_t) i * QUIC_DG, msg[i].msg_len);
        if (got == 0)
          break;
      }
#else
      {
        ssize_t n = recv (q->fd, q->rx, QUIC_DG, 0);

        if (n < 0)
          {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
              break;
            return -1;
          }
        if (n == 0)
          break;
        gq_endpoint_recv (q->ep, now, &q->path, q->rx, (size_t) n);
      }
#endif
    }
  quic_flush (q, now);
  errno = EAGAIN;
  return -1;
}

static ssize_t
quic_write (void *user, const uint8_t *buf, size_t len)
{
  (void) user;
  (void) buf;
  (void) len;
  errno = EAGAIN;
  return -1;
}

static int
pend_append (struct quic_stream *s, const uint8_t *data, size_t len)
{
  size_t have = s->pend_len - s->pend_off;
  uint8_t *p;

  if (len == 0)
    return TWIST_OK;
  if (s->pend_off > 0)
    {
      memmove (s->pend, s->pend + s->pend_off, have);
      s->pend_len = have;
      s->pend_off = 0;
    }
  p = realloc (s->pend, s->pend_len + len);
  if (p == NULL)
    return TWIST_ERR_NOMEM;
  memcpy (p + s->pend_len, data, len);
  s->pend = p;
  s->pend_len += len;
  return TWIST_OK;
}

static int
pump_stream (struct twist_quic *q, struct quic_stream *s)
{
  if (q == NULL || s == NULL || !s->live || q->conn == NULL)
    return TWIST_ERR_AGAIN;
  while (s->pend_off < s->pend_len)
    {
      long n = gq_conn_stream_write (q->conn, s->id, s->pend + s->pend_off,
                                     s->pend_len - s->pend_off);

      if (n < 0)
        return TWIST_ERR_TLS;
      if (n == 0)
        return TWIST_OK;
      s->pend_off += (size_t) n;
    }
  if (s->pend_finish)
    {
      if (gq_conn_stream_finish (q->conn, s->id) != GQ_OK)
        return TWIST_ERR_TLS;
      s->pend_finish = 0;
    }
  return TWIST_OK;
}

static int
quic_app_send (struct twist_endpoint *ep, const uint8_t *data, size_t len)
{
  struct twist_quic *q = twist_connection_tls (ep->conn);
  struct quic_stream *s;
  uint64_t now;
  int rc;

  s = q != NULL ? qs_cur (q) : NULL;
  if (s == NULL)
    return TWIST_ERR_AGAIN;
  /* Extended CONNECT keeps the stream open for later WebSocket
     frames.  A normal request finishes once every byte is accepted.  */
  if (s->pend_off < s->pend_len)
    {
      rc = pend_append (s, data, len);
      if (rc != TWIST_OK)
        return rc;
      if (!q->hold_stream)
        s->pend_finish = 1;
    }
  else if (len > 0)
    {
      long n = gq_conn_stream_write (q->conn, s->id, data, len);

      if (n < 0)
        return TWIST_ERR_TLS;
      if ((size_t) n < len)
        {
          rc = pend_append (s, data + n, len - (size_t) n);
          if (rc != TWIST_OK)
            return rc;
          if (!q->hold_stream)
            s->pend_finish = 1;
        }
      else if (!q->hold_stream
               && gq_conn_stream_finish (q->conn, s->id) != GQ_OK)
        return TWIST_ERR_TLS;
    }
  else if (!q->hold_stream
           && gq_conn_stream_finish (q->conn, s->id) != GQ_OK)
    return TWIST_ERR_TLS;
  rc = pump_stream (q, s);
  if (rc != TWIST_OK)
    return rc;
  now = twist_loop_now_ns (q->loop);
  return quic_flush (q, now);
}

void
twist_quic_send_stats (struct twist_connection *conn, size_t *datagrams,
                       size_t *gso_sends)
{
  struct twist_quic *q = twist_connection_tls (conn);

  *datagrams = q != NULL ? q->n_sent : 0;
  *gso_sends = q != NULL ? q->n_gso : 0;
}

void
twist_quic_hold_stream (struct twist_connection *conn)
{
  struct twist_quic *q = twist_connection_tls (conn);

  if (q != NULL)
    q->hold_stream = 1;
}

int
twist_quic_finish_stream (struct twist_connection *conn)
{
  struct twist_quic *q = twist_connection_tls (conn);
  struct quic_stream *s;
  uint64_t now;

  if (q == NULL || !q->hold_stream)
    return TWIST_OK;
  q->hold_stream = 0;
  s = qs_cur (q);
  if (s == NULL || q->conn == NULL)
    return TWIST_OK;
  if (s->pend_off < s->pend_len)
    {
      s->pend_finish = 1;
      return TWIST_OK;
    }
  if (gq_conn_stream_finish (q->conn, s->id) != GQ_OK)
    return TWIST_ERR_TLS;
  now = twist_loop_now_ns (q->loop);
  return quic_flush (q, now);
}

static void
quic_free (void *p)
{
  struct twist_quic *q = p;

  if (q == NULL)
    return;
  if (q->connect_timer != NULL)
    twist_timer_cancel (q->connect_timer);
  twist_loop_aux_remove (q->loop, q);
  gq_endpoint_free (q->ep);
  if (q->qlog != NULL)
    fclose (q->qlog);
  gq_trust_free (q->trust);
  twist_client_auth_free (q->auth);
  free (q->also_name);
  free (q->server_name);
  free (q->dg);
  free (q->rx);
  {
    int i;

    for (i = 0; i < q->nst; i++)
      free (q->st[i].pend);
    free (q->st);
  }
  free (q);
}

/* QLOGDIR: a file for the connection in that directory, named after the
   connection ID the client chose, with a line for each event: the time in
   microseconds, the name of the event and its fields, as quickstep writes
   them (qlog.h).  A directory that is not there, or cannot be written to, is
   no log; the transfer does not mind.  */
static void
quic_qlog (void *user, const struct gq_conn *conn, uint64_t time_us,
           const char *name, const char *fields, size_t len)
{
  struct twist_quic *q = user;

  (void) len;
  if (q->qlog == NULL && !q->qlog_tried && conn != NULL)
    {
      const char *dir = twist_getenv_secure ("QLOGDIR");
      size_t n = 0;
      const uint8_t *id = gq_conn_original_dcid (conn, &n);

      q->qlog_tried = 1;
      if (dir != NULL && dir[0] != 0 && id != NULL && n > 0 && n <= 20)
        {
          char path[1024];
          size_t i;
          int off = snprintf (path, sizeof path, "%s/", dir);
          int fd;

          for (i = 0; i < n && off > 0 && (size_t) off + 3 < sizeof path; i++)
            off += snprintf (path + off, sizeof path - (size_t) off, "%02x",
                             id[i]);
          if (off > 0 && (size_t) off + sizeof ".qlog" < sizeof path)
            {
              memcpy (path + off, ".qlog", sizeof ".qlog");
              fd = open (path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
              if (fd >= 0)
                {
                  q->qlog = fdopen (fd, "w");
                  if (q->qlog == NULL)
                    close (fd);
                }
            }
        }
    }
  if (q->qlog != NULL)
    fprintf (q->qlog, "%llu %s %s\n", (unsigned long long) time_us, name,
             fields);
}

/* Both names against the same authorities: verify_peer when a second name
   is required, since the built-in check covers one.  */
static int
quic_verify_names (void *user, const gq_slice *chain, size_t n,
                   const char *server_name)
{
  struct twist_quic *q = user;

  (void) server_name;
  return twist_verify_chain_names (q->trust, chain, n, q->server_name,
                                   q->also_name,
                                   twist_loop_now_ns (q->loop) / 1000000000u);
}

static void
fill_events (gq_conn_events *ev, struct twist_quic *q)
{
  memset (ev, 0, sizeof *ev);
  ev->user = q;
  ev->connected = ev_connected;
  ev->stream_opened = ev_stream_opened;
  ev->stream_data = ev_stream_data;
  ev->stream_reset = ev_stream_reset;
  ev->stream_stopped = ev_stream_stopped;
  ev->stream_writable = ev_stream_writable;
  ev->stream_closed = ev_stream_closed;
  ev->closed = ev_closed;
  ev->cid_issued = ev_cid_issued;
  ev->cid_retired = ev_cid_retired;
  ev->datagram = ev_datagram;
  ev->datagram_acked = ev_datagram_id;
  ev->datagram_lost = ev_datagram_id;
  ev->path_validated = ev_path;
  ev->path_failed = ev_path;
  ev->migrated = ev_path;
  ev->preferred_address = ev_preferred;
  ev->early_data_result = ev_early;
  ev->new_token = ev_token;
  /* -k: the chain is not looked at.  */
  if (!q->verify)
    ev->verify_peer = twist_verify_accept;
  else if (q->also_name != NULL)
    ev->verify_peer = quic_verify_names;
  ev->ticket = ev_ticket;
}

int
twist_quic_open_stream (struct twist_connection *conn)
{
  struct twist_quic *q;
  uint64_t id = 0;

  if (conn == NULL)
    return TWIST_ERR_INVAL;
  q = twist_connection_tls (conn);
  if (q == NULL || q->conn == NULL)
    return TWIST_ERR_TLS;
  if (q->nlive >= QUIC_STREAMS)
    return TWIST_ERR_AGAIN;
  if (q->conn != NULL && q->nst > 0
      && gq_conn_streams_available (q->conn, 1) == 0)
    return TWIST_ERR_AGAIN;
  if (gq_conn_stream_open (q->conn, 1, &id) != GQ_OK)
    return TWIST_ERR_TLS;
  if (qs_add (q, id) != 0)
    return TWIST_ERR_AGAIN;
  return TWIST_OK;
}

void
twist_quic_bind (struct twist_connection *conn,
                 size_t (*on_data) (void *, const uint8_t *, size_t, int),
                 void *user)
{
  struct twist_quic *q;
  struct quic_stream *s;

  if (conn == NULL)
    return;
  q = twist_connection_tls (conn);
  s = q != NULL ? qs_cur (q) : NULL;
  if (s == NULL)
    return;
  s->on_data = on_data;
  s->on_user = user;
}

int
twist_quic_stream_full (struct twist_connection *conn)
{
  struct twist_quic *q = conn != NULL ? twist_connection_tls (conn) : NULL;
  struct quic_stream *s = q != NULL ? qs_cur (q) : NULL;

  return s != NULL && s->pend_len - s->pend_off >= TWIST_OUT_HIGH;
}

void
twist_quic_on_drained (struct twist_connection *conn, void (*cb) (void *),
                       void *user)
{
  struct twist_quic *q = conn != NULL ? twist_connection_tls (conn) : NULL;

  if (q == NULL)
    return;
  q->drained = cb;
  q->drained_user = user;
}

int
twist_quic_can_open (struct twist_connection *conn)
{
  struct twist_quic *q;

  if (conn == NULL)
    return 0;
  q = twist_connection_tls (conn);
  if (q == NULL || q->nlive >= QUIC_STREAMS)
    return 0;
  /* A stream that is held (a WebSocket, a body being sent) is the one that
     sends are for until it is let go.  */
  if (q->hold_stream)
    return 0;
  if (q->conn != NULL && q->nst > 0
      && gq_conn_streams_available (q->conn, 1) == 0)
    return 0;
  return 1;
}

/* The handshake was not done in time: the connection has failed as one that
   could not be made does.  There is no one to tell, the peer has not answered
   (and if it has, the handshake is done, and this is cancelled).  */
static void
quic_connect_timeout (void *user)
{
  struct twist_quic *q = user;

  q->connect_timer = NULL;
  twist_connection_fail (q->twist, TWIST_ERR_TIMEOUT);
}

int
twist_quic_dial (struct twist_loop *loop, const char *server_name,
                 const char *alpn, const struct twist_dns_addr *addr,
                 int port, const char *cafile, const char *capath,
                 const char *certfile, const char *keyfile, int verify,
                 const struct twist_quic_opts *opts,
                 struct twist_connection **out)
{
  struct twist_quic *q;
  gq_endpoint_config ecfg;
  gq_endpoint_events eev;
  gq_conn_events cev;
  struct sockaddr_storage ss;
  socklen_t slen = sizeof ss;
  size_t alpn_len;
  int family;
  int fd = -1;
  int rc;
  uint64_t now;

  if (loop == NULL || server_name == NULL || server_name[0] == 0
      || alpn == NULL || addr == NULL       || out == NULL || port < 0 || port > 65535)
    return TWIST_ERR_INVAL;
  alpn_len = strlen (alpn);
  if (alpn_len == 0 || alpn_len > 16)
    return TWIST_ERR_INVAL;
  *out = NULL;
  q = calloc (1, sizeof *q);
  if (q == NULL)
    return TWIST_ERR_NOMEM;
  q->loop = loop;
  q->verify = verify;
  q->fd = -1;
  if (opts != NULL)
    {
      q->datagrams = opts->datagrams;
      q->carrier = opts->send;
      q->carrier_user = opts->send_user;
      if (opts->also_name != NULL)
        {
          q->also_name = twist_strdup (opts->also_name);
          if (q->also_name == NULL)
            {
              quic_free (q);
              return TWIST_ERR_NOMEM;
            }
        }
    }
  q->server_name = twist_strdup (server_name);
  memcpy (q->alpn_mem, alpn, alpn_len);
  q->alpn.data = q->alpn_mem;
  q->alpn.len = alpn_len;
  if (gq_trust_new (&q->trust) != GQ_OK)
    {
      quic_free (q);
      return TWIST_ERR_TLS;
    }
  rc = twist_trust_load (q->trust, cafile, capath, 1);
  if (rc != TWIST_OK)
    {
      quic_free (q);
      return rc;
    }
  memset (&q->tls, 0, sizeof q->tls);
  q->tls.server_name = q->server_name;
  q->tls.alpn = &q->alpn;
  q->tls.n_alpn = 1;
  q->tls.trust = q->trust;
  if (twist_keylog_wanted ())
    q->tls.keylog = twist_keylog_write;
  q->tls.quic = 1;
  rc = twist_client_auth_load (&q->auth, certfile, keyfile);
  if (rc != TWIST_OK)
    {
      quic_free (q);
      return rc;
    }
  twist_client_auth_apply (q->auth, &q->tls);
  memset (&ss, 0, sizeof ss);
  if (q->carrier != NULL)
    {
      /* No socket: a path of no meaning, the same for every datagram.  */
      struct sockaddr_in *sin = (struct sockaddr_in *) &ss;

      sin->sin_family = AF_INET;
      sin->sin_addr.s_addr = htonl (INADDR_LOOPBACK);
      sin->sin_port = htons ((uint16_t) (port > 0 ? port : 443));
      slen = sizeof *sin;
      family = AF_INET;
    }
  else if (addr->family == 4)
    family = AF_INET;
  else if (addr->family == 6)
    family = AF_INET6;
  else
    {
      quic_free (q);
      return TWIST_ERR_RESOLVE;
    }
  if (q->carrier != NULL)
    ;
  else if (family == AF_INET)
    {
      struct sockaddr_in *sin = (struct sockaddr_in *) &ss;
      sin->sin_family = AF_INET;
      memcpy (&sin->sin_addr, addr->addr, 4);
      sin->sin_port = htons ((uint16_t) port);
      slen = sizeof *sin;
    }
  else
    {
      struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *) &ss;
      sin6->sin6_family = AF_INET6;
      memcpy (&sin6->sin6_addr, addr->addr, 16);
      sin6->sin6_scope_id = addr->scope_id;
      sin6->sin6_port = htons ((uint16_t) port);
      slen = sizeof *sin6;
    }
  if (q->carrier == NULL)
    {
      fd = socket (family, SOCK_DGRAM, 0);
      if (fd < 0 || fcntl (fd, F_SETFL, O_NONBLOCK) < 0
          || fcntl (fd, F_SETFD, FD_CLOEXEC) < 0
          || connect (fd, (struct sockaddr *) &ss, slen) < 0)
        {
          if (fd >= 0)
            close (fd);
          quic_free (q);
          return TWIST_ERR_CONNECT;
        }
    }
  q->fd = fd;
  q->path.remote.len = slen > 31 ? 31 : (uint8_t) slen;
  memcpy (q->path.remote.data, &ss, q->path.remote.len);
  q->twist = twist_connection_new (loop);
  if (q->twist == NULL)
    {
      if (fd >= 0)
        close (fd);
      quic_free (q);
      return TWIST_ERR_NOMEM;
    }
  twist_connection_set_tls (q->twist, q, quic_free);
  if (q->carrier == NULL)
    {
      twist_connection_set_io (q->twist, quic_read, quic_write, q);
      twist_connection_set_fd (q->twist, fd);
    }
  twist_connection_endpoint (q->twist)->send = quic_app_send;
  twist_connection_endpoint (q->twist)->on_write_ready = quic_socket_ready;
  memset (&ecfg, 0, sizeof ecfg);
  memset (&eev, 0, sizeof eev);
  /* DATAGRAM frames of up to 64 KiB are taken, if they are wanted.  */
  if (q->datagrams)
    ecfg.conn.max_datagram_frame_size = 65535;
  /* Through a tunnel the packets cannot be larger than what the tunnel's own
     datagrams hold, which a proxy's path may not yet allow to be more than
     1200 bytes: ask for no more.  */
  if (q->carrier != NULL)
    ecfg.conn.max_udp_payload = 1200;
  {
    const char *qdir = twist_getenv_secure ("QLOGDIR");

    if (qdir != NULL && qdir[0] != 0)
      {
        ecfg.conn.qlog = quic_qlog;
        ecfg.conn.qlog_user = q;
      }
  }
  eev.user = q;
  eev.accept = ep_accept;
  eev.connection = ep_connection;
  eev.done = ep_connection;
  if (gq_endpoint_new (&q->ep, &ecfg, &eev) != GQ_OK)
    {
      twist_connection_free (q->twist);
      return TWIST_ERR_TLS;
    }
  fill_events (&cev, q);
  now = twist_loop_now_ns (q->loop);
  rc = gq_endpoint_connect (q->ep, now, &q->tls, NULL, &q->path, &cev, &q->conn);
  if (rc != GQ_OK)
    {
      twist_connection_free (q->twist);
      return TWIST_ERR_TLS;
    }
  quic_flush (q, now);
  /* The loop wakes this connection for its timers (the loss and idle ones,
     and the path MTU probe), as it does every other connection of the loop:
     the one that was dialled last had them all to itself, and the one that
     was freed was still asked.  */
  if (twist_loop_aux_add (q->loop, quic_deadline, quic_fire, q) != TWIST_OK)
    {
      twist_connection_free (q->twist);
      return TWIST_ERR_NOMEM;
    }
  if (opts != NULL && opts->connect_timeout_ms > 0)
    twist_loop_schedule (loop, twist_loop_now (loop) + opts->connect_timeout_ms,
                         quic_connect_timeout, q, &q->connect_timer);
  *out = q->twist;
  return TWIST_OK;
}

/* The address is what a lookup gave, which an attacker who can answer the
   lookup chooses.  What the server must prove is the name the user asked for,
   so that, and not the address, is the name the certificate is checked
   against.  */
static int
quic_connect (struct twist_transfer *transfer,
              const struct twist_dns_addr *addr,
              int port, struct twist_connection **out)
{
  struct twist_quic_opts opts;

  if (transfer == NULL || transfer->url == NULL || transfer->url->host == NULL
      || addr == NULL)
    return TWIST_ERR_INVAL;
  if (!twist_transfer_quic_ok (transfer))
    return TWIST_ERR_UNSUPPORTED;
  memset (&opts, 0, sizeof opts);
  opts.connect_timeout_ms = (uint64_t) transfer->connect_timeout_ms;
  return twist_quic_dial (transfer->loop, transfer->url->host, "h3", addr,
                          port,
                          transfer->cainfo, transfer->capath,
                          transfer->sslcert,
                          transfer->sslkey, transfer->verifypeer, &opts, out);
}

int
twist_quic_register (void)
{
  twist_quic_connect_fn = quic_connect;
  return TWIST_OK;
}
