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
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* The progress meter and the callback, on a clock the test sets.  The
   expected lines are those of curl 8.5 for the same numbers: the layout was
   compared with its output for a slow download of 80000 bytes.  */

static uint64_t clock_ms;

static uint64_t
fake_now (void *user)
{
  (void) user;
  return clock_ms;
}

struct rig
{
  struct twist_loop *loop;
  struct twist_transfer *transfer;
  FILE *out;
  char *buf;
  size_t len;
};

static int
rig_open (struct rig *r, long noprogress)
{
  memset (r, 0, sizeof *r);
  r->loop = twist_loop_new (1);
  r->transfer = twist_transfer_new ();
  if (r->loop == NULL || r->transfer == NULL)
    return -1;
  twist_loop_set_now (r->loop, fake_now, NULL);
  r->transfer->loop = r->loop;
  r->out = open_memstream (&r->buf, &r->len);
  if (r->out == NULL)
    return -1;
  twist_transfer_setopt (r->transfer, TWISTOPT_STDERR, r->out);
  twist_transfer_setopt (r->transfer, TWISTOPT_NOPROGRESS, noprogress);
  return 0;
}

/* What has been written so far.  */
static const char *
rig_text (struct rig *r)
{
  fflush (r->out);
  return r->buf != NULL ? r->buf : "";
}

static void
rig_close (struct rig *r)
{
  twist_progress_release (r->transfer);
  r->transfer->loop = NULL;
  twist_transfer_free (r->transfer);
  fclose (r->out);
  free (r->buf);
  twist_loop_free (r->loop);
}

static void
test_max5 (void)
{
  char b[16];

  check (strcmp (twist_progress_max5 (0, b), "    0") == 0, "zero");
  check (strcmp (twist_progress_max5 (99999, b), "99999") == 0, "5 digits");
  check (strcmp (twist_progress_max5 (100000, b), "  97k") == 0, "100000");
  check (strcmp (twist_progress_max5 (300000, b), " 292k") == 0,
         "300000 is 292k");
  check (strcmp (twist_progress_max5 (10239999, b), "9999k") == 0, "9999k");
  check (strcmp (twist_progress_max5 (10240000, b), " 9.7M") == 0, "9.7M");
  /* The tenths can come to 10, and the buffer cuts the text to five
     columns.  */
  check (strcmp (twist_progress_max5 (104857599, b), "99.10") == 0,
         "the cut tenth");
  check (strcmp (twist_progress_max5 (104857600, b), " 100M") == 0, "100M");
  check (strcmp (twist_progress_max5 (10485759999LL, b), "9999M") == 0,
         "9999M");
  check (strcmp (twist_progress_max5 (10485760000LL, b), " 9.7G") == 0,
         "9.7G");
  check (strcmp (twist_progress_max5 (107374182400LL, b), " 100G") == 0,
         "100G");
  check (strcmp (twist_progress_max5 (10737418240000LL, b), "   9T") == 0,
         "9T");
  check (strcmp (twist_progress_max5 (10995116277760000LL, b), "   9P") == 0,
         "9P");
  check (strcmp (twist_progress_max5 (9223372036854775807LL, b), "8191P") == 0,
         "the most");
}

static void
test_time2str (void)
{
  char b[16];

  check (strcmp (twist_progress_time2str (0, b), "--:--:--") == 0, "none");
  check (strcmp (twist_progress_time2str (-5, b), "--:--:--") == 0, "less");
  check (strcmp (twist_progress_time2str (1, b), " 0:00:01") == 0, "a second");
  check (strcmp (twist_progress_time2str (3661, b), " 1:01:01") == 0,
         "an hour and more");
  check (strcmp (twist_progress_time2str (359999, b), "99:59:59") == 0,
         "99 hours");
  check (strcmp (twist_progress_time2str (360000, b), "  4d 04h") == 0,
         "days");
  check (strcmp (twist_progress_time2str (86400LL * 999 + 3600, b),
                 "999d 01h") == 0, "999 days");
  check (strcmp (twist_progress_time2str (86400LL * 1000, b), "   1000d") == 0,
         "more days");
}

/* A download of 80000 bytes at 40000 a second.  */
static void
test_download (void)
{
  struct rig r;
  const char *head =
    "  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n"
    "                                 Dload  Upload   Total   Spent    Left  Speed\n";
  char want[1024];

  check (rig_open (&r, 0) == 0, "rig");
  clock_ms = 10500;
  twist_progress_begin (r.transfer);
  /* Begin draws the heading and a line of zeros at once.  */
  snprintf (want, sizeof want,
            "%s\r  0     0    0     0    0     0      0      0 "
            "--:--:-- --:--:-- --:--:--     0", head);
  check (strcmp (rig_text (&r), want) == 0, "the first line");

  twist_progress_dl_size (r.transfer, 80000);
  clock_ms = 10900;
  twist_progress_downloaded (r.transfer, 20000);
  check (strcmp (rig_text (&r), want) == 0,
         "nothing more within the same second");

  clock_ms = 11401;
  twist_progress_downloaded (r.transfer, 20000);
  /* 40000 bytes in 901 ms is 44395 a second, 80000 in all will take 1 s.  */
  strcat (want, "\r 50 80000   50 40000    0     0  44395      0  "
                "0:00:01 --:--:--  0:00:01 44395");
  check (strcmp (rig_text (&r), want) == 0, "half way");

  clock_ms = 12500;
  twist_progress_downloaded (r.transfer, 40000);
  strcat (want, "\r100 80000  100 80000    0     0  40000      0  "
                "0:00:02  0:00:02 --:--:-- 40000");
  check (strcmp (rig_text (&r), want) == 0, "done");

  /* The end forces a line and closes it, even in the same second.  */
  twist_progress_end (r.transfer, TWIST_OK);
  strcat (want, "\r100 80000  100 80000    0     0  40000      0  "
                "0:00:02  0:00:02 --:--:-- 40000\n");
  check (strcmp (rig_text (&r), want) == 0, "the last line and the newline");
  rig_close (&r);
}

/* A download of a size that is not known: the total is what has come.  */
static void
test_unknown_size (void)
{
  struct rig r;

  check (rig_open (&r, 0) == 0, "rig");
  clock_ms = 20000;
  twist_progress_begin (r.transfer);
  clock_ms = 21000;
  twist_progress_downloaded (r.transfer, 60000);
  check (strstr (rig_text (&r),
                 "\r100 60000    0 60000    0     0  60000      0 "
                 "--:--:--  0:00:01 --:--:-- 60000") != NULL,
         "100% of what there is, none of what is expected");
  rig_close (&r);
}

static void
test_upload (void)
{
  struct rig r;

  check (rig_open (&r, 0) == 0, "rig");
  clock_ms = 30000;
  twist_progress_begin (r.transfer);
  twist_progress_ul_size (r.transfer, 1000);
  clock_ms = 31000;
  twist_progress_uploaded (r.transfer, 500);
  /* 500 of 1000 up and nothing down: half of the whole, and the upload's
     percentage in the third column.  */
  check (strstr (rig_text (&r),
                 "\r 50  1000    0     0   50   500      0    500  "
                 "0:00:02  0:00:01  0:00:01   500") != NULL,
         "half way up");
  rig_close (&r);
}

/* An upload on a connection whose peer reads slowly: the meter shows the body
   bytes the socket has accepted, not those queued behind it, and the peer has
   all of them (and the meter shows all of them) only after the rest has been
   written.  A transfer that ends with body bytes still unwritten does not
   report them as sent.  */
static void
drain_ms (struct twist_loop *loop, int fd, size_t limit, size_t *seen,
          double ms)
{
  struct timespec t0, t1;

  clock_gettime (CLOCK_MONOTONIC, &t0);
  do
    {
      /* All that is there, up to the limit, so that the time is for the
         connection to write and not for this to read.  */
      while (*seen < limit)
        {
          uint8_t in[65536];
          size_t room = limit - *seen;
          ssize_t n = read (fd, in, room < sizeof in ? room : sizeof in);

          if (n <= 0)
            break;
          *seen += (size_t) n;
        }
      twist_loop_run_once_ms (loop, 1);
      clock_gettime (CLOCK_MONOTONIC, &t1);
    }
  while ((t1.tv_sec - t0.tv_sec) * 1000.0
         + (t1.tv_nsec - t0.tv_nsec) / 1e6 < ms);
}

struct up_end
{
  int ends;
  int err;
};

static void
up_ended (void *user, int err)
{
  struct up_end *e = user;

  e->ends++;
  e->err = err;
}

static const struct twist_relay_ops up_plain = { NULL, NULL, up_ended };

static void
test_upload_follows_socket (void)
{
  enum { TOTAL = 8 * 1024 * 1024 };
  int sv[2];
  struct twist_loop *loop = twist_loop_new (0);
  struct twist_transfer *transfer = twist_transfer_new ();
  struct twist_connection *c;
  struct twist_upmeter meter;
  struct twist_upload *up;
  struct up_end e = { 0, 0 };
  uint8_t *body = calloc (1, TOTAL);
  size_t seen = 0;
  long long before;

  if (loop == NULL || transfer == NULL || body == NULL
      || socketpair (AF_UNIX, SOCK_STREAM, 0, sv) != 0)
    return;
  fcntl (sv[0], F_SETFL, O_NONBLOCK);
  fcntl (sv[1], F_SETFL, O_NONBLOCK);
  transfer->loop = loop;
  c = twist_connection_new (loop);
  twist_connection_set_fd (c, sv[0]);
  up = twist_upload_from_memory (body, TOTAL);
  twist_upmeter_start (&meter, transfer, c);
  twist_relay_start (c, NULL, up, 1, 16384, &up_plain, &e, &meter);

  /* The peer reads nothing: the socket takes what it will and the rest is
     queued.  The meter shows what was taken, which is less than all.  */
  drain_ms (loop, sv[1], 0, &seen, 100);
  twist_upmeter_sync (&meter);
  before = transfer->progress.uploaded;
  check (before > 0 && before < TOTAL / 2,
         "a body the socket has not taken is not shown as sent");
  /* The peer reads half: what it has read was accepted, so the meter shows
     at least that, and the rest is still on its way.  */
  drain_ms (loop, sv[1], TOTAL / 2, &seen, 300);
  twist_upmeter_sync (&meter);
  check (seen == TOTAL / 2, "the peer has read half");
  check (transfer->progress.uploaded >= (long long) seen
         && transfer->progress.uploaded < TOTAL,
         "half read: the meter is at least half, and short of all");
  check (e.ends <= 1, "and the end is called at most once");
  /* The rest.  */
  drain_ms (loop, sv[1], TOTAL, &seen, 1500);
  twist_upmeter_sync (&meter);
  check (seen == TOTAL && transfer->progress.uploaded == TOTAL
         && e.ends == 1 && e.err == TWIST_OK,
         "all read: the meter shows all of it, only then");
  twist_connection_free (c);

  /* A connection that is lost with body unwritten: only what was written is
     shown.  */
  transfer->progress.uploaded = 0;
  c = twist_connection_new (loop);
  close (sv[1]);
  if (socketpair (AF_UNIX, SOCK_STREAM, 0, sv) == 0)
    {
      fcntl (sv[0], F_SETFL, O_NONBLOCK);
      fcntl (sv[1], F_SETFL, O_NONBLOCK);
      twist_connection_set_fd (c, sv[0]);
      up = twist_upload_from_memory (body, TOTAL);
      e.ends = 0;
      seen = 0;
      twist_upmeter_start (&meter, transfer, c);
      twist_relay_start (c, NULL, up, 1, 16384, &up_plain, &e, &meter);
      drain_ms (loop, sv[1], 0, &seen, 50);
      twist_connection_free (c);	/* The transfer ends with it queued.  */
      twist_upmeter_sync (&meter);
      check (e.ends == 1 && e.err != TWIST_OK && transfer->progress.uploaded
             < TOTAL / 2,
             "a transfer that ends with body unwritten does not report it");
      close (sv[1]);
    }
  twist_transfer_free (transfer);
  twist_loop_free (loop);
  free (body);
}

/* The percentages are of whole numbers: a size above 10000 is
   divided by 100 first.  The two ways come to different numbers for 100 bytes
   of 10001.  */
static void
test_percent (void)
{
  struct rig r;

  check (rig_open (&r, 0) == 0, "rig");
  clock_ms = 160000;
  twist_progress_begin (r.transfer);
  twist_progress_dl_size (r.transfer, 10001);
  clock_ms = 161000;
  twist_progress_downloaded (r.transfer, 100);
  check (strstr (rig_text (&r), "\r  1 10001    1   100    0     0 ") != NULL,
         "1% of 10001");
  rig_close (&r);
  check (rig_open (&r, 0) == 0, "rig");
  clock_ms = 165000;
  twist_progress_begin (r.transfer);
  twist_progress_ul_size (r.transfer, 10001);
  clock_ms = 166000;
  twist_progress_uploaded (r.transfer, 100);
  check (strstr (rig_text (&r), "\r  1 10001    0     0    1   100 ") != NULL,
         "the same for an upload");
  rig_close (&r);
}

/* A server says how long its body is, and may say anything up to the
   largest number.  Added to the size of an upload that is known, that
   overflowed, and the meter drew a negative total (and in a build that traps
   on overflow, stopped the transfer).  The total is the largest number, and
   no figure is negative.  */
static void
test_huge_sizes (void)
{
  struct rig r;
  const char *text;

  check (rig_open (&r, 0) == 0, "rig");
  clock_ms = 400000;
  twist_progress_begin (r.transfer);
  twist_progress_ul_size (r.transfer, 1000);
  twist_progress_dl_size (r.transfer, 9223372036854775807LL);
  clock_ms = 401000;
  twist_progress_downloaded (r.transfer, 500);
  twist_progress_uploaded (r.transfer, 100);
  text = rig_text (&r);
  check (strstr (text, "\r") != NULL, "a line was drawn");
  {
    const char *c;
    int negative = 0;

    /* "--:--:--" is how an unknown time is shown; a dash before a digit is
       a negative figure.  */
    for (c = text; *c != 0; c++)
      if (*c == '-' && c[1] >= '0' && c[1] <= '9')
        negative = 1;
    check (!negative, "no figure of it is negative");
  }
  rig_close (&r);
}

/* The speed over the last five seconds is that of the entry five seconds
   back once there are that many.  */
static void
test_current_speed (void)
{
  struct rig r;
  static const long long added[] = { 0, 100, 100, 100, 100, 100, 1000, 1000 };
  size_t i;

  check (rig_open (&r, 0) == 0, "rig");
  clock_ms = 170000;
  twist_progress_begin (r.transfer);
  for (i = 1; i < sizeof added / sizeof added[0]; i++)
    {
      clock_ms = 170000 + 1000 * i;
      twist_progress_downloaded (r.transfer, (size_t) added[i]);
    }
  /* 2500 bytes in 7 seconds on average; from the second second to the
     seventh, 2300 in 5.  */
  check (strstr (rig_text (&r),
                 "\r100  2500    0  2500    0     0    357      0 "
                 "--:--:--  0:00:07 --:--:--   460") != NULL,
         "the last five seconds");
  rig_close (&r);
}

static void
test_first_line_speed (void)
{
  struct rig r;

  /* The first line to be drawn has no second before it to measure: the
     average is the speed.  A file draws nothing when it begins.  */
  check (rig_open (&r, 0) == 0, "rig");
  twist_url_parse_int ("file:///x", &r.transfer->url);
  clock_ms = 180000;
  twist_progress_begin (r.transfer);
  clock_ms = 181000;
  /* Known already, so that the first thing drawn has the count.  */
  r.transfer->progress.size_dl = 10000;
  r.transfer->progress.dl_known = 1;
  twist_progress_downloaded (r.transfer, 5000);
  check (strstr (rig_text (&r),
                 "\r 50 10000   50  5000    0     0   5000      0  "
                 "0:00:02  0:00:01  0:00:01  5000") != NULL,
         "the average is the current speed at first");
  rig_close (&r);
}

static void
test_hidden (void)
{
  struct rig r;

  /* The default: nothing is drawn, whatever happens.  */
  check (rig_open (&r, 1) == 0, "rig");
  clock_ms = 40000;
  twist_progress_begin (r.transfer);
  twist_progress_dl_size (r.transfer, 10);
  clock_ms = 41000;
  twist_progress_downloaded (r.transfer, 10);
  twist_progress_end (r.transfer, TWIST_OK);
  check (strcmp (rig_text (&r), "") == 0, "no meter with NOPROGRESS");
  rig_close (&r);
}

static int calls;
static long long last_dltotal, last_dlnow, last_ultotal, last_ulnow;
static int answer;

static int
state (void *user, long long dltotal, long long dlnow, long long ultotal,
       long long ulnow)
{
  (void) user;
  calls++;
  last_dltotal = dltotal;
  last_dlnow = dlnow;
  last_ultotal = ultotal;
  last_ulnow = ulnow;
  return answer;
}

static void
test_callback (void)
{
  struct rig r;

  /* Called each time, even within the second; zero leaves the drawing to it.
     */
  check (rig_open (&r, 0) == 0, "rig");
  twist_transfer_setopt (r.transfer, TWISTOPT_XFERINFOFUNCTION, state);
  twist_transfer_setopt (r.transfer, TWISTOPT_XFERINFODATA, NULL);
  answer = 0;
  calls = 0;
  clock_ms = 50000;
  twist_progress_begin (r.transfer);
  check (calls == 1, "called at the start");
  twist_progress_dl_size (r.transfer, 100);
  twist_progress_downloaded (r.transfer, 40);
  twist_progress_ul_size (r.transfer, 7);
  twist_progress_uploaded (r.transfer, 3);
  check (calls == 5, "called for each thing");
  check (last_dltotal == 100 && last_dlnow == 40 && last_ultotal == 7
         && last_ulnow == 3, "with the totals and the counts");
  twist_progress_end (r.transfer, TWIST_OK);
  check (strcmp (rig_text (&r), "") == 0,
         "nothing drawn, and no newline, when the callback answers 0");
  rig_close (&r);

  /* TWIST_PROGRESSFUNC_CONTINUE: the callback and the meter.  */
  check (rig_open (&r, 0) == 0, "rig");
  twist_transfer_setopt (r.transfer, TWISTOPT_XFERINFOFUNCTION, state);
  answer = TWIST_PROGRESSFUNC_CONTINUE;
  clock_ms = 60000;
  twist_progress_begin (r.transfer);
  check (strstr (rig_text (&r), "% Total") != NULL
         && strstr (rig_text (&r), "\r  0     0") != NULL,
         "the meter as well");
  twist_progress_end (r.transfer, TWIST_OK);
  rig_close (&r);

  /* Unknown sizes are 0 to the callback, not -1.  */
  check (rig_open (&r, 0) == 0, "rig");
  twist_transfer_setopt (r.transfer, TWISTOPT_XFERINFOFUNCTION, state);
  answer = 0;
  clock_ms = 70000;
  twist_progress_begin (r.transfer);
  twist_progress_downloaded (r.transfer, 5);
  check (last_dltotal == 0 && last_dlnow == 5, "unknown is 0");
  rig_close (&r);

  /* Anything else stops the transfer.  */
  check (rig_open (&r, 0) == 0, "rig");
  twist_transfer_setopt (r.transfer, TWISTOPT_XFERINFOFUNCTION, state);
  answer = 1;
  clock_ms = 80000;
  r.transfer->done = 0;
  twist_progress_begin (r.transfer);
  check (r.transfer->done && r.transfer->result == TWIST_ERR_ABORTED,
         "a non-zero answer ends the transfer as aborted");
  rig_close (&r);

  /* With the meter hidden the callback is not called either.  */
  check (rig_open (&r, 1) == 0, "rig");
  twist_transfer_setopt (r.transfer, TWISTOPT_XFERINFOFUNCTION, state);
  answer = 0;
  calls = 0;
  clock_ms = 90000;
  twist_progress_begin (r.transfer);
  twist_progress_downloaded (r.transfer, 5);
  check (calls == 0, "NOPROGRESS silences the callback too");
  rig_close (&r);
}

static void
test_hop (void)
{
  struct rig r;

  /* A redirect finishes the line and starts the counters again, without a
     second heading.  */
  check (rig_open (&r, 0) == 0, "rig");
  clock_ms = 100000;
  twist_progress_begin (r.transfer);
  twist_progress_dl_size (r.transfer, 10);
  clock_ms = 100200;
  twist_progress_hop (r.transfer);
  {
    const char *t = rig_text (&r);
    size_t lines = 0;

    for (; *t != 0; t++)
      lines += *t == '\n';
    /* The two lines of the heading and the end of the first response's.  */
    check (lines == 3 && t[-1] == '\n', "the first response's line is closed");
  }
  twist_progress_downloaded (r.transfer, 4);
  twist_progress_end (r.transfer, TWIST_OK);
  {
    const char *t = rig_text (&r);
    const char *h = strstr (t, "% Total");

    check (h != NULL && strstr (h + 1, "% Total") == NULL, "one heading");
    check (strstr (t, "\r100     4    0     4") != NULL,
           "the sizes and counts are those of the second response");
  }
  rig_close (&r);
}

static void
test_resume_line (void)
{
  struct rig r;

  check (rig_open (&r, 0) == 0, "rig");
  r.transfer->resume_from = 1234;
  clock_ms = 110000;
  twist_progress_begin (r.transfer);
  check (strncmp (rig_text (&r), "** Resuming transfer from byte position "
                  "1234\n  % Total", 54) == 0,
         "the resume line comes before the heading");
  rig_close (&r);
}

static void
test_file_failure (void)
{
  struct rig r;

  /* A file that cannot be opened has drawn nothing, and shows nothing.  */
  check (rig_open (&r, 0) == 0, "rig");
  twist_url_parse_int ("file:///nonexistent", &r.transfer->url);
  clock_ms = 120000;
  twist_progress_begin (r.transfer);
  twist_progress_end (r.transfer, TWIST_ERR_FILE);
  check (strcmp (rig_text (&r), "") == 0, "nothing for a file that is not there");
  rig_close (&r);
}

static void
test_tick (void)
{
  struct rig r;
  size_t before;

  /* A transfer that is waiting is still drawn once a second: the timer.  */
  check (rig_open (&r, 0) == 0, "rig");
  clock_ms = 130000;
  twist_progress_begin (r.transfer);
  before = strlen (rig_text (&r));
  clock_ms = 130999;
  twist_loop_on_timer (r.loop, clock_ms);
  check (strlen (rig_text (&r)) == before, "not before the second is up");
  clock_ms = 131000;
  twist_loop_on_timer (r.loop, clock_ms);
  check (strlen (rig_text (&r)) > before, "a line after a second");
  before = strlen (rig_text (&r));
  clock_ms = 132000;
  twist_loop_on_timer (r.loop, clock_ms);
  check (strlen (rig_text (&r)) > before, "and another");
  twist_progress_end (r.transfer, TWIST_OK);
  before = strlen (rig_text (&r));
  clock_ms = 140000;
  twist_loop_on_timer (r.loop, clock_ms);
  check (strlen (rig_text (&r)) == before, "the timer stops with the transfer");
  rig_close (&r);

  /* Anything that happens puts the timer off by a second: a transfer whose data comes more often than that is drawn
     when the data comes, and by nothing else.  */
  check (rig_open (&r, 0) == 0, "rig");
  clock_ms = 150000;
  twist_progress_begin (r.transfer);
  clock_ms = 150500;
  twist_progress_downloaded (r.transfer, 1);
  before = strlen (rig_text (&r));
  clock_ms = 151000;
  twist_loop_on_timer (r.loop, clock_ms);
  check (strlen (rig_text (&r)) == before, "no tick a second after the start");
  clock_ms = 151499;
  twist_loop_on_timer (r.loop, clock_ms);
  check (strlen (rig_text (&r)) == before, "nor before a second after the data");
  clock_ms = 151500;
  twist_loop_on_timer (r.loop, clock_ms);
  check (strlen (rig_text (&r)) > before, "but a second after it");
  rig_close (&r);
}

/* A POST whose body is in memory, over HTTP/1: the body is sent as the socket
   takes it, so the meter shows what was taken, and not the whole body the
   moment it is handed over.  A real runtime, and a server that is a socket
   this test holds: it reads nothing at first, then all of it.  */
static void
test_post_follows_socket (void)
{
  enum { TOTAL = 32 * 1024 * 1024 };
  static const char reply[] = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
  struct sockaddr_in sin;
  socklen_t len = sizeof sin;
  int lfd = socket (AF_INET, SOCK_STREAM, 0), fd = -1, one = 1, i, rcv = 4096;
  struct twist_runtime *runtime = twist_runtime_new ();
  struct twist_transfer *transfer = twist_transfer_new ();
  struct check_job job = { 0, TWIST_ERR_CONNECT, 0 };
  char *body = malloc (TOTAL + 1), url[100], buf[65536];
  size_t got = 0, idle_rounds = 0;
  long long stalled = -1, mid = -1;

  if (lfd < 0 || runtime == NULL || transfer == NULL || body == NULL)
    return;
  memset (body, 'p', TOTAL);
  body[TOTAL] = 0;
  setsockopt (lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  /* A small receive window, so the kernel holds little for a reader that is
     not there.  */
  setsockopt (lfd, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof rcv);
  memset (&sin, 0, sizeof sin);
  sin.sin_family = AF_INET;
  sin.sin_addr.s_addr = htonl (INADDR_LOOPBACK);
  if (bind (lfd, (struct sockaddr *) &sin, sizeof sin) != 0
      || listen (lfd, 4) != 0
      || getsockname (lfd, (struct sockaddr *) &sin, &len) != 0)
    return;
  fcntl (lfd, F_SETFL, O_NONBLOCK);
  snprintf (url, sizeof url, "http://127.0.0.1:%d/up", ntohs (sin.sin_port));
  twist_transfer_setopt (transfer, TWISTOPT_URL, url);
  twist_transfer_setopt (transfer, TWISTOPT_POSTFIELDS, body);
  twist_transfer_setopt (transfer, TWISTOPT_POSTFIELDSIZE, (long) TOTAL);
  check (twist_runtime_start (runtime, transfer, check_job_done, &job)
         == TWIST_OK, "the POST starts");

  /* The server accepts and reads nothing.  */
  for (i = 0; i < 40; i++)
    {
      twist_runtime_run_once (runtime, 10);
      if (fd < 0)
        {
          fd = accept (lfd, NULL, NULL);
          if (fd >= 0)
            fcntl (fd, F_SETFL, O_NONBLOCK);
        }
    }
  stalled = transfer->progress.uploaded;
  check (fd >= 0 && !job.done, "the server has the connection and no answer");
  check (stalled > 0 && stalled < TOTAL / 2,
         "a body the socket has not taken is not shown as sent");

  /* It reads about half: what it read was taken, so the meter is at least
     that, and short of all.  */
  while (fd >= 0 && got < TOTAL / 2)
    {
      ssize_t n = read (fd, buf, sizeof buf);

      if (n > 0)
        got += (size_t) n;
      twist_runtime_run_once (runtime, n > 0 ? 0 : 5);
    }
  twist_runtime_run_once (runtime, 20);
  mid = transfer->progress.uploaded;
  check (mid >= (long long) got - 65536 && mid < TOTAL,
         "half read: the meter follows the socket and is short of all");

  /* The rest, and the answer once it has all come.  */
  while (fd >= 0 && !job.done && idle_rounds < 400)
    {
      ssize_t n = read (fd, buf, sizeof buf);

      if (n > 0)
        {
          got += (size_t) n;
          idle_rounds = 0;
        }
      else
        idle_rounds++;
      if (got >= (size_t) TOTAL && idle_rounds == 20)
        (void) !write (fd, reply, sizeof reply - 1);
      twist_runtime_run_once (runtime, n > 0 ? 0 : 5);
    }
  check (job.done && job.result == TWIST_OK, "the POST ends well");
  check (transfer->progress.uploaded == TOTAL,
         "and the meter shows all of it, only then");
  if (fd >= 0)
    close (fd);
  close (lfd);
  twist_transfer_free (transfer);
  twist_runtime_free (runtime);
  free (body);
}

int
main (void)
{
  test_max5 ();
  test_time2str ();
  test_download ();
  test_unknown_size ();
  test_upload ();
  test_upload_follows_socket ();
  LOOPBACK (test_post_follows_socket ());
  test_percent ();
  test_huge_sizes ();
  test_current_speed ();
  test_first_line_speed ();
  test_hidden ();
  test_callback ();
  test_hop ();
  test_resume_line ();
  test_file_failure ();
  test_tick ();
  return tests_finish ();
}
