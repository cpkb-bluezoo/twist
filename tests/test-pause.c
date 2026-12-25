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

/* A write callback that is full (TWIST_WRITEFUNC_PAUSE) stops the peer, for
   every protocol that takes its body from a connection of its own.  Each has a
   peer here, on the loopback, that sends more than a transfer will hold; the
   callback pauses at the first piece and stays paused for a while, and the
   transfer must still be going, holding little, and end with all of the body
   once it is resumed.  HTTP/2 is in test-origin and sftp in test-ssh.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include "check.h"
#include "twist-int.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

/* Twice what a transfer will hold for a callback that is full.  */
#define BODY (8u * 1024u * 1024u)
/* What may be held while the peer is stopped: what was on its way to the
   handler when the callback said it was full.  */
#define HELD_OK (1u << 20)
#define PAUSED_MS 1000

struct peer
{
  int fd;			/* Listening, or the datagram socket.  */
  int port;
  void (*serve) (struct peer *p, int c);
  pthread_t thread;
};

/* ---- the peers ---- */

static void
put (int c, const void *data, size_t len)
{
  const char *p = data;

  while (len > 0)
    {
      ssize_t n = send (c, p, len, 0);

      if (n <= 0)
        return;
      p += n;
      len -= (size_t) n;
    }
}

static void
say (int c, const char *text)
{
  put (c, text, strlen (text));
}

/* One line from the client, without its end.  0 when there is none.  */
static int
line (int c, char *buf, size_t cap)
{
  size_t n = 0;
  char ch;

  while (recv (c, &ch, 1, 0) == 1)
    {
      if (ch == '\n')
        {
          if (n > 0 && buf[n - 1] == '\r')
            n--;
          buf[n] = 0;
          return 1;
        }
      if (n + 1 < cap)
        buf[n++] = ch;
    }
  return 0;
}

/* LEN bytes in lines of 64, none of which begins with a dot.  */
static void
body (int c, size_t len)
{
  static char block[16 * 1024];
  size_t i;

  for (i = 0; i < sizeof block; i += 64)
    {
      memset (block + i, 'a' + (int) (i / 64 % 26), 62);
      block[i + 62] = '\r';
      block[i + 63] = '\n';
    }
  while (len > 0)
    {
      size_t n = len < sizeof block ? len : sizeof block;

      put (c, block, n);
      len -= n;
    }
}

static void
serve_gopher (struct peer *p, int c)
{
  char in[512];

  (void) p;
  if (line (c, in, sizeof in))
    body (c, BODY);
}

/* HTTP with a coded body: a few bytes that are far more than a transfer will
   hold once they are decoded, so that what is held is not what the peer sent
   but what the decoder makes of it.  The callback that is full has to stop the
   decoding, and not take the rest into memory.  */
static const uint8_t *coded;
static size_t coded_n;
static const char *coded_name;
/* 64 MiB of zeros in 51 bytes.  */
static const uint8_t br_zeros[] = {
  0xcf, 0xff, 0xff, 0x7f, 0x00, 0x24, 0x00, 0xe2, 0xb1, 0x40, 0x72, 0xef, 0xff,
  0xf9, 0xff, 0xff, 0x0f, 0x80, 0x04, 0x40, 0x1c, 0x16, 0x80, 0xee, 0xfd, 0x3f,
  0xff, 0xff, 0xff, 0x01, 0x90, 0x00, 0x88, 0xc3, 0x02, 0xd0, 0xbd, 0xff, 0xcf,
  0xff, 0xff, 0x7f, 0x00, 0x12, 0x00, 0x71, 0x58, 0x00, 0xba, 0xf7, 0xff
};

static void
serve_coded (struct peer *p, int c)
{
  char in[1024];
  char head[200];

  (void) p;
  while (line (c, in, sizeof in) && in[0] != 0)
    ;
  snprintf (head, sizeof head, "HTTP/1.1 200 OK\r\nContent-Encoding: %s\r\n"
            "Content-Length: %zu\r\nConnection: close\r\n\r\n", coded_name,
            coded_n);
  say (c, head);
  put (c, coded, coded_n);
}

static void
serve_dict (struct peer *p, int c)
{
  char in[512];

  (void) p;
  say (c, "220 peer\r\n");
  while (line (c, in, sizeof in) && strcmp (in, "QUIT") != 0)
    ;
  say (c, "250 ok\r\n150 1 definitions retrieved\r\n");
  body (c, BODY);
  say (c, ".\r\n250 ok\r\n221 bye\r\n");
}

static void
serve_imap (struct peer *p, int c)
{
  char in[512];
  char tag[16];
  char out[128];

  (void) p;
  say (c, "* OK ready\r\n");
  while (line (c, in, sizeof in))
    {
      if (sscanf (in, "%15s", tag) != 1)
        break;
      if (strstr (in, " CAPABILITY") != NULL)
        say (c, "* CAPABILITY IMAP4rev1\r\n");
      else if (strstr (in, " SELECT ") != NULL)
        say (c, "* 1 EXISTS\r\n");
      else if (strstr (in, " FETCH ") != NULL)
        {
          snprintf (out, sizeof out, "* 1 FETCH (UID 1 BODY[] {%u}\r\n",
                    (unsigned) BODY);
          say (c, out);
          body (c, BODY);
          say (c, ")\r\n");
        }
      snprintf (out, sizeof out, "%s OK done\r\n", tag);
      say (c, out);
      if (strstr (in, " LOGOUT") != NULL)
        break;
    }
}

static void
serve_pop3 (struct peer *p, int c)
{
  char in[512];

  (void) p;
  say (c, "+OK peer\r\n");
  while (line (c, in, sizeof in))
    {
      if (strcmp (in, "CAPA") == 0)
        say (c, "+OK\r\nUSER\r\n.\r\n");
      else if (strncmp (in, "RETR", 4) == 0)
        {
          say (c, "+OK\r\n");
          body (c, BODY);
          say (c, ".\r\n");
        }
      else
        say (c, "+OK\r\n");
      if (strcmp (in, "QUIT") == 0)
        break;
    }
}

/* A BER header of tag T and a length of two octets.  */
static size_t
ber (unsigned char *out, int t, size_t len)
{
  out[0] = (unsigned char) t;
  out[1] = 0x82;
  out[2] = (unsigned char) (len >> 8);
  out[3] = (unsigned char) len;
  return 4;
}

static void
serve_ldap (struct peer *p, int c)
{
  static const unsigned char bound[] = {
    0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00,
    0x04, 0x00
  };
  static const unsigned char done[] = {
    0x30, 0x0c, 0x02, 0x01, 0x02, 0x65, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00,
    0x04, 0x00
  };
  enum { VAL = 4000 };
  unsigned char entry[VAL + 64];
  unsigned char in[512];
  size_t value = 4 + VAL;
  size_t set = 4 + value;
  size_t attr = 4 + 4 + set;	/* The type "cn" and the set.  */
  size_t attrs = 4 + attr;
  size_t op = 6 + attrs;	/* The name "dc=x" and the attributes.  */
  size_t n = 0;
  unsigned i;

  (void) p;
  n += ber (entry + n, 0x30, 3 + 4 + op);
  memcpy (entry + n, "\x02\x01\x02", 3);
  n += 3;
  n += ber (entry + n, 0x64, op);
  memcpy (entry + n, "\x04\x04" "dc=x", 6);
  n += 6;
  n += ber (entry + n, 0x30, attr);
  n += ber (entry + n, 0x30, 4 + set);
  memcpy (entry + n, "\x04\x02" "cn", 4);
  n += 4;
  n += ber (entry + n, 0x31, value);
  n += ber (entry + n, 0x04, VAL);
  memset (entry + n, 'v', VAL);
  n += VAL;
  if (recv (c, in, sizeof in, 0) <= 0)
    return;
  put (c, bound, sizeof bound);
  if (recv (c, in, sizeof in, 0) <= 0)
    return;
  for (i = 0; i < BODY / VAL; i++)
    put (c, entry, n);
  put (c, done, sizeof done);
  (void) recv (c, in, sizeof in, 0);
}

static void
serve_mqtt (struct peer *p, int c)
{
  static const unsigned char connack[] = { 0x20, 0x02, 0x00, 0x00 };
  static const unsigned char suback[] = { 0x90, 0x03, 0x00, 0x01, 0x00 };
  static const unsigned char bye[] = { 0xe0, 0x00 };
  /* A PUBLISH to "t": its remaining length is the topic's three octets and
     BODY, in four octets of a variable length.  */
  unsigned char publish[8];
  unsigned char in[512];
  size_t rest = 3 + (size_t) BODY;
  size_t n = 0;

  (void) p;
  publish[n++] = 0x30;
  do
    {
      publish[n] = (unsigned char) (rest & 0x7f);
      rest >>= 7;
      if (rest > 0)
        publish[n] |= 0x80;
      n++;
    }
  while (rest > 0);
  publish[n++] = 0;
  publish[n++] = 1;
  publish[n++] = 't';
  if (recv (c, in, sizeof in, 0) <= 0)
    return;
  put (c, connack, sizeof connack);
  if (recv (c, in, sizeof in, 0) <= 0)
    return;
  put (c, suback, sizeof suback);
  put (c, publish, n);
  body (c, BODY);
  put (c, bye, sizeof bye);
  (void) recv (c, in, sizeof in, 0);
}

static void
serve_rtsp (struct peer *p, int c)
{
  char in[512];
  char out[128];

  (void) p;
  while (line (c, in, sizeof in) && in[0] != 0)
    ;
  snprintf (out, sizeof out,
            "RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: %u\r\n\r\n",
            (unsigned) BODY);
  say (c, out);
  body (c, BODY);
}

static void
serve_telnet (struct peer *p, int c)
{
  (void) p;
  body (c, BODY);
}

static void *
tcp_peer (void *arg)
{
  struct peer *p = arg;
  int c = accept (p->fd, NULL, NULL);

  if (c >= 0)
    {
      char sink[512];
      struct timeval tv = { 20, 0 };

      setsockopt (c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
      setsockopt (c, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
      p->serve (p, c);
      /* The end of what is sent, and what is left to read, so that the close
         does not reset the connection.  */
      shutdown (c, SHUT_WR);
      while (recv (c, sink, sizeof sink, 0) > 0)
        ;
      close (c);
    }
  return NULL;
}

/* A TFTP server of one read: blocks of 512, each sent again until it is
   acknowledged, and given up after half a minute of silence.  */
static void *
tftp_peer (void *arg)
{
  struct peer *p = arg;
  struct sockaddr_in from;
  socklen_t from_len = sizeof from;
  unsigned char in[600];
  unsigned char out[516];
  size_t sent = 0;
  unsigned block = 1;
  struct timeval tv = { 20, 0 };

  setsockopt (p->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  if (recvfrom (p->fd, in, sizeof in, 0, (struct sockaddr *) &from,
                &from_len) < 4)
    return NULL;
  tv.tv_sec = 0;
  tv.tv_usec = 100000;
  setsockopt (p->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  for (;;)
    {
      size_t n = BODY - sent < 512 ? BODY - sent : 512;
      int tries;

      out[0] = 0;
      out[1] = 3;
      out[2] = (unsigned char) (block >> 8);
      out[3] = (unsigned char) block;
      memset (out + 4, 'a' + (int) (block % 26), n);
      for (tries = 0; tries < 300; tries++)
        {
          ssize_t got;

          sendto (p->fd, out, n + 4, 0, (struct sockaddr *) &from, from_len);
          got = recv (p->fd, in, sizeof in, 0);
          while (got >= 4 && in[1] == 4
                 && (unsigned) (in[2] << 8 | in[3]) != block)
            got = recv (p->fd, in, sizeof in, 0);
          if (got >= 4 && in[1] == 4)
            break;
          if (got >= 4 && in[1] == 5)
            return NULL;
        }
      if (tries == 300)
        return NULL;
      sent += n;
      block++;
      if (n < 512)
        return NULL;
    }
}

static int
peer_start (struct peer *p, void (*serve) (struct peer *, int), int udp)
{
  struct sockaddr_in a;
  socklen_t len = sizeof a;

  memset (p, 0, sizeof *p);
  p->serve = serve;
  p->fd = socket (AF_INET, udp ? SOCK_DGRAM : SOCK_STREAM, 0);
  if (p->fd < 0)
    return -1;
  memset (&a, 0, sizeof a);
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl (INADDR_LOOPBACK);
  if (bind (p->fd, (struct sockaddr *) &a, sizeof a) != 0
      || (!udp && listen (p->fd, 1) != 0)
      || getsockname (p->fd, (struct sockaddr *) &a, &len) != 0
      || pthread_create (&p->thread, NULL, udp ? tftp_peer : tcp_peer, p) != 0)
    {
      close (p->fd);
      return -1;
    }
  p->port = ntohs (a.sin_port);
  return 0;
}

static void
peer_stop (struct peer *p)
{
  pthread_join (p->thread, NULL);
  close (p->fd);
}

/* ---- the transfer ---- */

struct taker
{
  size_t got;
  int pause;			/* Pause at the first piece.  */
  int paused;
};

static size_t
take (char *ptr, size_t size, size_t nmemb, void *user)
{
  struct taker *t = user;

  (void) ptr;
  if (t->pause && !t->paused)
    {
      t->paused = 1;
      return TWIST_WRITEFUNC_PAUSE;
    }
  t->got += size * nmemb;
  return size * nmemb;
}

/* One download from a peer of its own, over the scheme NAME: BEFORE is the
   user of the URL, AFTER its path.  Returns the bytes the callback took.  With
   PAUSE the callback is full at the first piece, and is resumed after a
   while.  */
static size_t
download (const char *name, const char *before, const char *after,
          void (*serve) (struct peer *, int), int pause)
{
  struct peer p;
  struct taker t;
  struct check_job job;
  twist_runtime *runtime;
  twist_transfer *transfer;
  char url[256];
  char what[128];
  size_t held = 0;

  memset (&t, 0, sizeof t);
  t.pause = pause;
  memset (&job, 0, sizeof job);
  if (peer_start (&p, serve, serve == NULL) != 0)
    {
      check (0, "a peer");
      return 0;
    }
  snprintf (url, sizeof url, "%s://%s127.0.0.1:%d%s", name, before, p.port,
            after);
  runtime = twist_runtime_new ();
  transfer = twist_transfer_new ();
  twist_transfer_setopt (transfer, TWISTOPT_URL, url);
  twist_transfer_setopt (transfer, TWISTOPT_WRITEFUNCTION, take);
  twist_transfer_setopt (transfer, TWISTOPT_WRITEDATA, &t);
  twist_transfer_setopt (transfer, TWISTOPT_TIMEOUT_MS, 60000L);
  if (coded != NULL)
    twist_transfer_setopt (transfer, TWISTOPT_ACCEPT_ENCODING, "");
  check (twist_runtime_start (runtime, transfer, check_job_done, &job)
         == TWIST_OK, name);
  if (pause)
    {
      uint64_t start = 0;
      struct timeval tv;
      int k;

      for (k = 0; k < 2000 && !t.paused && !job.done; k++)
        twist_runtime_run_once (runtime, 10);
      gettimeofday (&tv, NULL);
      start = (uint64_t) tv.tv_sec * 1000u + (uint64_t) tv.tv_usec / 1000u;
      for (;;)
        {
          uint64_t now;

          twist_runtime_run_once (runtime, 10);
          if (!job.done && transfer->held_len > held)
            held = transfer->held_len;
          gettimeofday (&tv, NULL);
          now = (uint64_t) tv.tv_sec * 1000u + (uint64_t) tv.tv_usec / 1000u;
          if (job.done || now - start >= PAUSED_MS)
            break;
        }
      snprintf (what, sizeof what, "%s: it paused and is still going", name);
      check (t.paused && !job.done, what);
      snprintf (what, sizeof what, "%s: the peer is stopped (%lu held)", name,
                (unsigned long) held);
      check (held <= HELD_OK, what);
      if (!job.done)
        twist_transfer_resume (transfer);
    }
  check_pump (runtime, &job, 30000);
  snprintf (what, sizeof what, "%s%s: it ends well (%d)", name,
            pause ? ", resumed" : "", job.done ? job.result : -1);
  check (job.done && job.result == TWIST_OK, what);
  twist_transfer_free (transfer);
  twist_runtime_free (runtime);
  peer_stop (&p);
  return t.got;
}

static void
test_protocol (const char *name, const char *before, const char *after,
               void (*serve) (struct peer *, int))
{
  size_t whole = download (name, before, after, serve, 0);
  size_t resumed = download (name, before, after, serve, 1);
  char what[128];

  snprintf (what, sizeof what, "%s: the body is more than can be held", name);
  check (whole >= BODY - 8192, what);
  snprintf (what, sizeof what, "%s: all of it comes (%lu of %lu)", name,
            (unsigned long) resumed, (unsigned long) whole);
  check (resumed == whole, what);
}

int
main (void)
{
  REQUIRE_LOOPBACK ();
  signal (SIGPIPE, SIG_IGN);
  if (twist_global_init () != TWIST_OK)
    return 1;
  test_protocol ("gopher", "", "/9/file", serve_gopher);
  test_protocol ("dict", "", "/d:word", serve_dict);
  test_protocol ("imap", "u:p@", "/INBOX;UID=1", serve_imap);
  test_protocol ("pop3", "u:p@", "/1", serve_pop3);
  test_protocol ("ldap", "", "/dc=x?cn?sub", serve_ldap);
  test_protocol ("mqtt", "", "/t", serve_mqtt);
  test_protocol ("rtsp", "", "/media", serve_rtsp);
  test_protocol ("telnet", "", "", serve_telnet);
  /* No server function: a datagram peer.  */
  test_protocol ("tftp", "", "/file", NULL);
  {
    /* 64 MiB of zeros, gzipped (about 64 KB) and as br (51 bytes).  */
    size_t raw = 64u * 1024u * 1024u;
    uint8_t *zeros = calloc (1, raw);
    uint8_t *gz = NULL;
    size_t gz_n = 0;

    if (zeros != NULL
        && twist_coding_encode ("gzip", zeros, raw, &gz, &gz_n) == TWIST_OK)
      {
        coded = gz;
        coded_n = gz_n;
        coded_name = "gzip";
        test_protocol ("http", "", "/gz", serve_coded);
      }
    else
      check (0, "gzip of 64 MiB of zeros");
    if (twist_coding_known ("br"))
      {
        coded = br_zeros;
        coded_n = sizeof br_zeros;
        coded_name = "br";
        test_protocol ("http", "", "/br", serve_coded);
      }
    coded = NULL;
    free (gz);
    free (zeros);
  }
  twist_global_cleanup ();
  return tests_finish ();
}
