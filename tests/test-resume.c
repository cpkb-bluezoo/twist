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

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

/* Continuing a download over HTTP (TWISTOPT_RESUME_FROM): the request asks for
   the rest of the file with a Range, and the answer is judged as the curl
   tool judges it.  A 206 that starts where it was asked is the rest.  A 200,
   or a 206 that starts elsewhere or says nothing of where, is a server that
   does not do ranges: status 19, nothing delivered.  A 416 is a file that
   there is nothing more of, and ends well, even with FAILONERROR.  The server
   is a thread on the loopback that says what it saw.  */

#define SIZE 1000
#define AT 300

static uint8_t data[SIZE];

struct srv
{
  int listen_fd;
  int port;
  volatile int stop;
  pthread_t thread;
  char log[2048];		/* One line a request: "PATH Range=VALUE".  */
};

static void
put_all (int fd, const char *p, size_t n)
{
  while (n > 0)
    {
      ssize_t w = send (fd, p, n, MSG_NOSIGNAL);

      if (w <= 0)
        return;
      p += w;
      n -= (size_t) w;
    }
}

/* One response: STATUS, any extra header lines (each ending in CRLF), and N
   bytes of BODY, which HEAD does not get.  */
static void
reply (int fd, int status, const char *extra, const uint8_t *body, size_t n,
       int head)
{
  char h[512];
  int hn = snprintf (h, sizeof h, "HTTP/1.1 %d X\r\n%sContent-Length: %zu\r\n"
                     "Connection: close\r\n\r\n", status, extra, n);

  put_all (fd, h, (size_t) hn);
  if (!head)
    put_all (fd, (const char *) body, n);
}

static void
serve_one (struct srv *s, int fd)
{
  char req[4096];
  size_t n = 0;
  char path[64] = "";
  char range[64] = "";
  char *p, *line, *eol;
  long long a = -1, b = -1;
  char extra[128];
  int head;

  while (n < sizeof req - 1)
    {
      ssize_t r = recv (fd, req + n, sizeof req - 1 - n, 0);

      if (r <= 0)
        return;
      n += (size_t) r;
      req[n] = 0;
      if (strstr (req, "\r\n\r\n") != NULL)
        break;
    }
  head = strncmp (req, "HEAD ", 5) == 0;
  p = strchr (req, ' ');
  if (p != NULL)
    sscanf (p + 1, "%63s", path);
  for (line = strstr (req, "\r\n"); line != NULL; line = eol)
    {
      line += 2;
      eol = strstr (line, "\r\n");
      if (eol == NULL || eol == line)
        break;
      if (strncasecmp (line, "Range:", 6) == 0)
        {
          snprintf (range, sizeof range, "%.*s", (int) (eol - line - 7),
                    line + 7);
          break;
        }
    }
  snprintf (s->log + strlen (s->log), sizeof s->log - strlen (s->log),
            "%s Range=%s\n", path, range[0] != 0 ? range : "none");
  if (strcmp (path, "/redir") == 0)
    {
      reply (fd, 302, "Location: /ok\r\n", NULL, 0, 0);
      return;
    }
  if (strcmp (path, "/missing") == 0)
    {
      reply (fd, 404, "", (const uint8_t *) "gone", 4, head);
      return;
    }
  if (strcmp (path, "/empty200") == 0)
    {
      reply (fd, 200, "", NULL, 0, head);
      return;
    }
  if (sscanf (range, "bytes=%lld-%lld", &a, &b) < 1 || a < 0
      || strcmp (path, "/ignore") == 0)
    {
      reply (fd, 200, "", data, SIZE, head);
      return;
    }
  if (b < 0 || b >= SIZE)
    b = SIZE - 1;
  if (a >= SIZE || strncmp (path, "/416", 4) == 0)
    {
      snprintf (extra, sizeof extra, "Content-Range: bytes */%d\r\n", SIZE);
      if (strcmp (path, "/416nocr") == 0)
        extra[0] = 0;
      if (strcmp (path, "/416body") == 0)
        reply (fd, 416, extra, (const uint8_t *) "nope", 4, head);
      else
        reply (fd, 416, extra, NULL, 0, head);
      return;
    }
  if (strcmp (path, "/norange206") == 0)
    {
      reply (fd, 206, "", data + a, (size_t) (b - a + 1), head);
      return;
    }
  if (strcmp (path, "/bad") == 0)
    a++;
  snprintf (extra, sizeof extra, "Content-Range: bytes %lld-%lld/%d\r\n", a, b,
            SIZE);
  reply (fd, 206, extra, data + a, (size_t) (b - a + 1), head);
}

static void *
srv_main (void *arg)
{
  struct srv *s = arg;

  while (!s->stop)
    {
      struct pollfd pf;
      int fd;

      pf.fd = s->listen_fd;
      pf.events = POLLIN;
      if (poll (&pf, 1, 20) <= 0)
        continue;
      fd = accept (s->listen_fd, NULL, NULL);
      if (fd < 0)
        continue;
      serve_one (s, fd);
      close (fd);
    }
  return NULL;
}

static int
srv_start (struct srv *s)
{
  struct sockaddr_in a;
  socklen_t len = sizeof a;

  memset (s, 0, sizeof *s);
  s->listen_fd = socket (AF_INET, SOCK_STREAM, 0);
  memset (&a, 0, sizeof a);
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl (INADDR_LOOPBACK);
  if (s->listen_fd < 0
      || bind (s->listen_fd, (struct sockaddr *) &a, sizeof a) != 0
      || listen (s->listen_fd, 8) != 0
      || getsockname (s->listen_fd, (struct sockaddr *) &a, &len) != 0)
    return -1;
  s->port = ntohs (a.sin_port);
  return pthread_create (&s->thread, NULL, srv_main, s) == 0 ? 0 : -1;
}

static void
srv_stop (struct srv *s)
{
  s->stop = 1;
  pthread_join (s->thread, NULL);
  close (s->listen_fd);
}

struct got
{
  uint8_t buf[2 * SIZE];
  size_t n;
};

static size_t
sink (char *ptr, size_t size, size_t nmemb, void *user)
{
  struct got *g = user;
  size_t n = size * nmemb;

  if (g->n + n <= sizeof g->buf)
    memcpy (g->buf + g->n, ptr, n);
  g->n += n;
  return n;
}

/* What a transfer did: its result, what it delivered, and what the server
   saw of it.  */
struct run
{
  int result;
  struct got got;
  char log[2048];
};

struct opts
{
  long long resume;
  const char *range;		/* -r, too.  */
  int fail;			/* FAILONERROR.  */
  int follow;
  int nobody;
};

static void
run (const char *path, struct opts o, struct run *r)
{
  struct srv s;
  struct twist_transfer *t = twist_transfer_new ();
  char url[96];

  memset (r, 0, sizeof *r);
  r->result = -1;
  if (srv_start (&s) != 0 || t == NULL)
    {
      check (0, "server");
      return;
    }
  snprintf (url, sizeof url, "http://127.0.0.1:%d%s", s.port, path);
  twist_transfer_setopt (t, TWISTOPT_URL, url);
  twist_transfer_setopt (t, TWISTOPT_WRITEFUNCTION, sink);
  twist_transfer_setopt (t, TWISTOPT_WRITEDATA, &r->got);
  if (o.resume != 0)
    twist_transfer_setopt (t, TWISTOPT_RESUME_FROM, o.resume);
  if (o.range != NULL)
    twist_transfer_setopt (t, TWISTOPT_RANGE, o.range);
  if (o.fail)
    twist_transfer_setopt (t, TWISTOPT_FAILONERROR, 1L);
  if (o.follow)
    twist_transfer_setopt (t, TWISTOPT_FOLLOWLOCATION, 1L);
  if (o.nobody)
    twist_transfer_setopt (t, TWISTOPT_NOBODY, 1L);
  r->result = check_perform (t);
  twist_transfer_free (t);
  srv_stop (&s);
  snprintf (r->log, sizeof r->log, "%s", s.log);
}

static int
tail_is (const struct run *r)
{
  return r->got.n == SIZE - AT && memcmp (r->got.buf, data + AT, SIZE - AT) == 0;
}

static void
test_resumed (void)
{
  struct run r;
  struct opts o = { AT, NULL, 0, 0, 0 };

  run ("/ok", o, &r);
  check (r.result == TWIST_OK, "a 206 that starts where it was asked is a success");
  check (tail_is (&r), "and the rest of the file is what is delivered");
  check (strcmp (r.log, "/ok Range=bytes=300-\n") == 0,
         "the request asked for the rest with a Range");
}

static void
test_not_ranges (void)
{
  struct run r;
  struct opts o = { AT, NULL, 0, 0, 0 };

  run ("/ignore", o, &r);
  check (r.result == TWIST_ERR_RANGE, "a 200 to a Range is status 19");
  check (r.got.n == 0, "and the whole file is not delivered as the rest");
  run ("/bad", o, &r);
  check (r.result == TWIST_ERR_RANGE, "a 206 that starts elsewhere is status 19");
  check (r.got.n == 0, "and none of it is delivered");
  run ("/norange206", o, &r);
  check (r.result == TWIST_ERR_RANGE,
         "a 206 that does not say where it starts is status 19");
  check (r.got.n == 0, "and none of it is delivered");
  run ("/empty200", o, &r);
  check (r.result == TWIST_ERR_RANGE, "a 200 with no body is status 19 as well");
}

static void
test_nothing_more (void)
{
  struct run r;
  struct opts o = { SIZE, NULL, 0, 0, 0 };
  struct opts f = { SIZE, NULL, 1, 0, 0 };

  run ("/416", o, &r);
  check (r.result == TWIST_OK, "a 416 is a file with nothing more to get");
  check (r.got.n == 0, "and delivers nothing");
  run ("/416", f, &r);
  check (r.result == TWIST_OK, "even with FAILONERROR");
  run ("/416body", f, &r);
  check (r.result == TWIST_OK && r.got.n == 0,
         "and a body that it has is not delivered");
  run ("/416nocr", o, &r);
  check (r.result == TWIST_OK && r.got.n == 0,
         "whether or not it says how long the file is");
  o.resume = 2 * SIZE;
  run ("/ok", o, &r);
  check (r.result == TWIST_OK && r.got.n == 0,
         "an offset beyond the end is the same");
}

static void
test_asked_for (void)
{
  struct run r;
  struct opts o = { 0, NULL, 0, 0, 0 };

  run ("/ok", o, &r);
  check (r.result == TWIST_OK && r.got.n == SIZE, "no resume: the whole file");
  check (strcmp (r.log, "/ok Range=none\n") == 0, "and no Range is sent");
  o.resume = AT;
  o.range = "0-9";
  run ("/ok", o, &r);
  check (r.result == TWIST_OK && tail_is (&r),
         "a resume and a range: the resume is what is done");
  check (strcmp (r.log, "/ok Range=bytes=300-\n") == 0,
         "and it is the Range that is sent");
  o.range = NULL;
  o.nobody = 1;
  run ("/ok", o, &r);
  check (r.result == TWIST_OK && strcmp (r.log, "/ok Range=none\n") == 0,
         "a HEAD resumes nothing");
}

static void
test_other_answers (void)
{
  struct run r;
  struct opts o = { AT, NULL, 0, 1, 0 };

  run ("/redir", o, &r);
  check (r.result == TWIST_OK && tail_is (&r),
         "a redirect: the file is the rest");
  check (strcmp (r.log, "/redir Range=bytes=300-\n/ok Range=bytes=300-\n") == 0,
         "and the Range is asked of each place");
  o.follow = 0;
  o.fail = 1;
  run ("/missing", o, &r);
  check (r.result == TWIST_ERR_HTTP,
         "an error status is what it is, with FAILONERROR");
  o.fail = 0;
  run ("/missing", o, &r);
  check (r.result == TWIST_OK, "and without it, as for a download");
}

int
main (void)
{
  size_t i;

  REQUIRE_LOOPBACK ();
  for (i = 0; i < SIZE; i++)
    data[i] = (uint8_t) ((i * 7 + 3) % 251);
  test_resumed ();
  test_not_ranges ();
  test_nothing_more ();
  test_asked_for ();
  test_other_answers ();
  return tests_finish ();
}
