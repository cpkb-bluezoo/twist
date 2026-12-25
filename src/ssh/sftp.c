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

#include "gettext.h"
#include "ssh/ssh-int.h"

#include <foxtrot/chan.h>
#include <foxtrot/sftp.h>
#include <foxtrot/status.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* One file over SFTP, down or up.  scp:// is this too.

   The session is logged in.  Open a session channel, ask for the "sftp"
   subsystem, bind an SFTP client to the channel, and then:

   Download.  Open the file and read it until the end.  Reads are
   pipelined: up to SFTP_WINDOW are outstanding, each for a chunk of the
   file, and the answers are written out in order of offset however they
   arrive.  A server may answer a read with less than was asked; the rest is
   asked for again at once.  End of file is a status, and counts only when
   every byte before it has been written.  A download may start part way (a
   resume, or the start of a range) and may stop part way (the end of a
   range); the size of the file is asked for only when that is needed to
   check a resume or to find the start of a range counted from the end.

   Upload.  Open the file for writing and send the data in chunks, up to
   SFTP_WINDOW outstanding, then close it.  A resume skips the data that is
   already there, on both sides: the first bytes of the source are not sent
   and the writes go on at that offset of the file, which is not truncated.
   The offset is given, or found by asking the server how big the file is.

   List.  A URL for a directory (it ends in a slash) over sftp:// opens the
   directory and reads it a batch of entries at a time until the end.  Each
   entry is written as a line: the server's long form of it, or just the
   name.  What a server sends is not trusted with the application's output:
   a newline in a name would make a line that is not an entry, and control
   characters can do what they like to a terminal.  So control characters,
   and the UTF-8 form of the C1 ones, are replaced with ?.  scp:// does not
   list; it names one file.  */

#define SFTP_CHUNK 32768u
#define SFTP_WINDOW 16u
/* The most reads in hand at once, those asked and those answered but not yet
   written (they are written in order).  A server answers with less than was
   asked and the rest is asked for, which is a slot more each time; with no
   limit one that holds back one answer and gives every other a byte makes
   them without end.  Each chunk in flight needs at most SFTP_CHUNK divided by
   the size of an answer of them, and the answers of a sane server are not
   under 256 bytes, so this is room for any server that answers in order, and
   no more than some tens of kilobytes for one that does not.  */
#define SFTP_SLOT_MAX (SFTP_WINDOW * (SFTP_CHUNK / 256u))

/* Tags of requests that are not reads.  A read's tag is its slot.  A write's
   is TAG_WRITE plus its length.  A transfer is a download or an upload, never
   both, so these cannot be confused with slots.  */
#define TAG_OPEN ((void *) 1)
#define TAG_CLOSE ((void *) 2)
#define TAG_STAT ((void *) 3)
#define TAG_FSTAT ((void *) 4)
#define TAG_READDIR ((void *) 5)
#define TAG_QUOTE ((void *) 6)
#define TAG_PROBE ((void *) 7)
#define TAG_MKDIR ((void *) 8)
#define TAG_WRITE 16u


struct slot
{
  struct slot *next;
  uint64_t offset;
  uint32_t want;		/* What the request asks for.  */
  uint32_t got;			/* What came.  */
  uint8_t *data;
  int sent;			/* The request has gone out.  */
  int answered;
  int eof;			/* The answer was end of file.  */
};

struct twist_sftp_xfer
{
  struct twist_ssh *ssh;
  gf_sftp_client *client;
  uint32_t chan;
  int have_chan;
  char *path;
  uint8_t handle[GF_SFTP_MAX_HANDLE];
  size_t hlen;
  int have_handle;
  int put;
  int closing;
  int list;			/* A directory listing.  */
  int list_only;		/* Names only.  */

  /* Download.  */
  struct slot *slots;
  unsigned used;		/* Slots not yet written out.  */
  uint64_t start;		/* The first byte wanted.  */
  uint64_t next_req;		/* The next new chunk starts here.  */
  uint64_t next_out;		/* The next byte to write.  */
  int has_end;
  uint64_t end;			/* One past the last byte wanted.  */
  int suffix;			/* A range counted from the end of the file.  */
  uint64_t suffix_len;
  int ranged;			/* A range was asked for.  */
  int check_resume;		/* The file must be as long as START.  */
  int eof;			/* Everything wanted is written.  */

  /* Upload.  */
  uint64_t put_off;		/* Where the next write goes in the file.  */
  uint64_t skip;		/* Bytes of the source not to send.  */
  int resume;			/* Continue a file; do not truncate it.  */
  int auto_resume;		/* Ask the server how much there is.  */
  size_t src_pos;		/* Into postfields.  */
  int src_eof;
  uint8_t chunk[SFTP_CHUNK];	/* Read from the source, not yet sent.  */
  size_t chunk_len;
  /* The source, when it is the transfer's push source: a chunk is pushed while
     the pump asks for one (IN_FILL), or when the producer has it, and the
     source is paused while one is held.  */
  struct twist_upload *up;
  int in_fill;
  int up_failed;
  unsigned outstanding;		/* Writes not yet answered.  */

  /* The next READDIR is waiting for the application to take more.  */
  int list_wait;

  /* Requests the client took and the server has not answered.  */
  unsigned inflight;
  int pumping;			/* pump_writes is under way.  */

  /* The rate limit, if there is one: the pacer, how much to ask for or send
     at a time, and the timer that wakes the pump when the next chunk is
     due.  */
  struct twist_rate rate;
  size_t chunk_max;
  struct twist_timer *pace_timer;
  void (*pace_pump) (struct twist_sftp_xfer *g);

  /* Quote commands: the next to run, whether the list is the one for after
     the transfer, and the one under way with the step it is at (a command
     that changes part of the attributes reads them first).  */
  const struct twist_slist *qnext;
  int qpost;
  struct twist_quote q;
  int q_step;
  /* Making the directories of an upload: where in the path the next one
     ends, and whether that has been done.  */
  size_t mk_pos;
  int dirs_tried;
};

static void fail (struct twist_sftp_xfer *g, int err, const char *detail);

/* A request the client accepted will be answered once.  foxtrot does not say
   how many are out, and a session can be kept only when none is.  */
static int
sent (struct twist_sftp_xfer *g, int rc)
{
  if (rc == GF_OK)
    g->inflight++;
  return rc;
}

void
twist_sftp_free (struct twist_sftp_xfer *g)
{
  if (g == NULL)
    return;
  if (g->up != NULL)
    twist_upload_detach (g->up);
  while (g->slots != NULL)
    {
      struct slot *n = g->slots->next;

      free (g->slots->data);
      free (g->slots);
      g->slots = n;
    }
  if (g->pace_timer != NULL)
    twist_timer_cancel (g->pace_timer);
  free (g->path);
  twist_quote_clear (&g->q);
  free (g);
}

/* The transfer is over and the channel is not: forget the transfer and keep
   the SFTP client, so that the next URL on this session starts at the
   request for the file.  */
void
twist_sftp_recycle (struct twist_sftp_xfer *g)
{
  struct twist_ssh *ssh = g->ssh;
  gf_sftp_client *client = g->client;
  uint32_t chan = g->chan;
  int have_chan = g->have_chan;

  if (g->up != NULL)
    twist_upload_detach (g->up);
  while (g->slots != NULL)
    {
      struct slot *n = g->slots->next;

      free (g->slots->data);
      free (g->slots);
      g->slots = n;
    }
  if (g->pace_timer != NULL)
    twist_timer_cancel (g->pace_timer);
  free (g->path);
  twist_quote_clear (&g->q);
  memset (g, 0, sizeof *g);
  g->ssh = ssh;
  g->client = client;
  g->chan = chan;
  g->have_chan = have_chan;
}

/* Nothing of a transfer is in the channel: every request was answered, none
   is waiting to be sent, and the client is ready for the next.  Only then can
   the session be kept.  */
int
twist_sftp_idle (const struct twist_sftp_xfer *g)
{
  return g != NULL && g->client != NULL && g->have_chan
         && gf_sftp_client_is_ready (g->client)
         && g->inflight == 0 && gf_sftp_client_pending (g->client) == 0;
}

/* ---- the path ---- */

static int
hexval (int c)
{
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}

/* The path the URL names, as SFTP wants it.  "/~/x" is x, relative to
   where the server puts the user; any other path is absolute.  Fails for
   what is not one file: a directory, or for scp a wildcard (which the
   shell of an scp server would expand and SFTP does not).  */
static int
file_path (struct twist_ssh *s, int put, char **out, int *dir)
{
  struct twist_transfer *e = s->transfer;
  const char *raw = e->url->path != NULL && e->url->path[0] != 0
                    ? e->url->path : "/";
  size_t n = strlen (raw), i, o = 0;
  char *p = malloc (n + 1);
  const char *use;

  if (p == NULL)
    return TWIST_ERR_NOMEM;
  for (i = 0; i < n; i++)
    {
      if (raw[i] == '%' && i + 2 < n && hexval (raw[i + 1]) >= 0
          && hexval (raw[i + 2]) >= 0)
        {
          int c = hexval (raw[i + 1]) * 16 + hexval (raw[i + 2]);

          if (c == 0)
            {
              free (p);
              twist_ssh_detail (s, _("a NUL in the path"));
              return TWIST_ERR_URL;
            }
          p[o++] = (char) c;
          i += 2;
        }
      else
        p[o++] = raw[i];
    }
  p[o] = 0;
  if (strncmp (p, "/~/", 3) == 0)
    use = p + 3;
  else if (strcmp (p, "/~") == 0)
    use = ".";
  else
    use = p;
  *dir = 0;
  if (use[0] == 0 || use[strlen (use) - 1] == '/')
    {
      char listed[4096];
      size_t len = strlen (use);

      if (put)
        {
          free (p);
          twist_ssh_detail (s, _("the path names a directory; give the "
                                 "name of the file to upload to"));
          return TWIST_ERR_URL;
        }
      if (e->url->scheme != NULL && strcmp (e->url->scheme, "scp") == 0)
        {
          char msg[4200];

          snprintf (msg, sizeof msg, _("%s: not a regular file; scp:// names "
                                       "one file, use sftp:// to list a "
                                       "directory"), p);
          e->proto_status = 78;
          free (p);
          twist_ssh_detail (s, msg);
          return TWIST_ERR_FILE;
        }
      /* A directory: without its trailing slashes, which servers differ
         about.  Nothing left means the root, or the home directory if the
         URL said ~.  */
      if (len >= sizeof listed)
        {
          free (p);
          return TWIST_ERR_URL;
        }
      memcpy (listed, use, len + 1);
      while (len > 1 && listed[len - 1] == '/')
        listed[--len] = 0;
      if (listed[0] == 0)
        strcpy (listed, ".");
      *dir = 1;
      *out = twist_strdup (listed);
      free (p);
      return *out != NULL ? TWIST_OK : TWIST_ERR_NOMEM;
    }
  if (e->url->scheme != NULL && strcmp (e->url->scheme, "scp") == 0
      && strpbrk (use, "*?[") != NULL)
    {
      free (p);
      twist_ssh_detail (s, _("scp:// names one file; wildcards are not "
                             "expanded"));
      return TWIST_ERR_URL;
    }
  *out = twist_strdup (use);
  free (p);
  return *out != NULL ? TWIST_OK : TWIST_ERR_NOMEM;
}

/* ---- what is asked for ---- */

/* A number made of digits only, in *V; the end of it in *END.  */
static int
digits (const char *s, uint64_t *v, const char **end)
{
  char *e;
  unsigned long long x;

  if (*s < '0' || *s > '9')
    return -1;
  errno = 0;
  x = strtoull (s, &e, 10);
  if (errno != 0)
    return -1;
  *v = x;
  *end = e;
  return 0;
}

/* "FIRST-LAST", "FIRST-" or "-COUNT" (the last COUNT bytes).  */
static int
parse_range (struct twist_sftp_xfer *g, const char *r)
{
  uint64_t a, b;
  const char *p;

  if (r[0] == '-')
    {
      if (digits (r + 1, &a, &p) != 0 || *p != 0 || a == 0)
        return -1;
      g->suffix = 1;
      g->suffix_len = a;
      return 0;
    }
  if (digits (r, &a, &p) != 0 || *p != '-')
    return -1;
  g->start = a;
  if (p[1] == 0)
    return 0;
  if (digits (p + 1, &b, &p) != 0 || *p != 0 || b < a || b == UINT64_MAX)
    return -1;
  g->has_end = 1;
  g->end = b + 1;
  return 0;
}

/* The size of the data to upload, from postfields.  */
static size_t
source_size (const struct twist_transfer *e)
{
  if (e->postfieldsize_set && e->postfieldsize >= 0)
    return (size_t) e->postfieldsize;
  return strlen (e->postfields);
}

/* Work out from the transfer what this transfer is.  */
static int
plan (struct twist_sftp_xfer *g)
{
  struct twist_transfer *e = g->ssh->transfer;
  long long resume = e->resume_from;

  if (e->nobody && g->put && !g->list)
    {
      twist_ssh_detail (g->ssh, _("-I does not apply to an upload"));
      return TWIST_ERR_INVAL;
    }
  if (g->list)
    {
      if (e->range != NULL || resume != 0)
        {
          twist_ssh_detail (g->ssh, _("a range or a resume does not apply to "
                                      "a directory listing"));
          return TWIST_ERR_INVAL;
        }
      g->list_only = e->dirlistonly;
      return TWIST_OK;
    }
  if (g->put)
    {
      if (e->range != NULL)
        {
          twist_ssh_detail (g->ssh, _("a range does not apply to an upload"));
          return TWIST_ERR_INVAL;
        }
      if (resume < -1)
        return TWIST_ERR_INVAL;
      if (resume == -1)
        {
          g->auto_resume = 1;
          g->resume = 1;
        }
      else if (resume > 0)
        {
          g->skip = (uint64_t) resume;
          g->put_off = g->skip;
          g->resume = 1;
        }
      return TWIST_OK;
    }
  if (resume < 0)
    {
      twist_ssh_detail (g->ssh, _("a download cannot find its own offset; "
                                  "give one"));
      return TWIST_ERR_INVAL;
    }
  if (resume > 0 && e->range != NULL)
    {
      twist_ssh_detail (g->ssh, _("a resume and a range cannot be used "
                                  "together"));
      return TWIST_ERR_INVAL;
    }
  if (resume > 0)
    {
      g->start = (uint64_t) resume;
      g->check_resume = 1;
    }
  else if (e->range != NULL)
    {
      if (parse_range (g, e->range) != 0)
        {
          twist_ssh_detail (g->ssh, _("the range is not FIRST-LAST, FIRST- "
                                      "or -COUNT"));
          return TWIST_ERR_RANGE;
        }
      g->ranged = 1;
    }
  g->next_req = g->next_out = g->start;
  return TWIST_OK;
}

/* ---- ending ---- */

static void
fail (struct twist_sftp_xfer *g, int err, const char *detail)
{
  if (detail != NULL)
    twist_ssh_detail (g->ssh, detail);
  twist_ssh_finish (g->ssh, err);
}

/* An SFTP status that is not what was wanted.  Missing and forbidden files
   carry their own exit statuses, and so does an upload that
   fails for any other reason.  */
/* What a server wrote, as text to show: no more than CAP - 1 bytes, with the
   control characters, and the C1 ones in UTF-8, made "?".  It is the server's,
   and it is shown on a terminal and written to the output of -w: an escape
   sequence in it could set the title or move the cursor, and a line break
   could forge a line.  The listing and the keyboard-interactive prompt take
   the same care.  */
static void
clean_text (char *out, size_t cap, const uint8_t *data, size_t len)
{
  uint8_t tmp[256];
  size_t n = data != NULL ? len : 0;

  if (n > sizeof tmp)
    n = sizeof tmp;
  if (n > cap - 1)
    n = cap - 1;
  n = twist_ssh_sanitize (tmp, data, n);
  if (n > cap - 1)
    n = cap - 1;
  memcpy (out, tmp, n);
  out[n] = 0;
}

static void
fail_status (struct twist_sftp_xfer *g, const gf_sftp_response *r)
{
  char said[160];
  char msg[512];
  const char *what;
  int status = g->put ? 25 : 79;

  switch (r->status)
    {
    case GF_FX_NO_SUCH_FILE:
      what = g->list ? _("no such directory") : _("no such file");
      if (!g->put)
        status = 78;
      break;
    case GF_FX_PERMISSION_DENIED:
      what = _("permission denied");
      status = 9;
      break;
    default:
      what = _("the server could not do it");
      break;
    }
  clean_text (said, sizeof said, r->message.data, r->message.len);
  snprintf (msg, sizeof msg, "%s: %s%s%s%s", g->path, what,
            said[0] != 0 ? " (" : "", said, said[0] != 0 ? ")" : "");
  g->ssh->transfer->proto_status = status;
  /* A status to the open, or to a request made before it, leaves the channel
     as it was: no handle is held on the server and nothing is outstanding.  */
  if (!g->have_handle && g->inflight == 0)
    g->ssh->keep = 1;
  fail (g, TWIST_ERR_FILE, msg);
}

static void
close_file (struct twist_sftp_xfer *g)
{
  if (g->closing)
    return;
  g->closing = 1;
  if (sent (g, gf_sftp_client_close (g->client, g->handle, g->hlen, TAG_CLOSE, NULL))
      != GF_OK)
    fail (g, TWIST_ERR_PROTOCOL, _("the SFTP close failed"));
}

/* ---- reading ---- */

static struct slot *
add_slot (struct twist_sftp_xfer *g, uint64_t offset, uint32_t want)
{
  struct slot *sl = calloc (1, sizeof *sl);

  if (sl == NULL)
    return NULL;
  sl->offset = offset;
  sl->want = want;
  sl->next = g->slots;
  g->slots = sl;
  g->used++;
  return sl;
}

static void
drop_slot (struct twist_sftp_xfer *g, struct slot *sl)
{
  struct slot **pp;

  for (pp = &g->slots; *pp != NULL; pp = &(*pp)->next)
    if (*pp == sl)
      {
        *pp = sl->next;
        break;
      }
  free (sl->data);
  free (sl);
  g->used--;
}

/* ---- keeping to a rate ---- */

static void
pace_fire (void *user)
{
  struct twist_sftp_xfer *g = user;

  g->pace_timer = NULL;
  /* From the loop, not from inside the session: what the pump asks of the
     session is done when it is back.  */
  twist_ssh_enter (g->ssh);
  g->pace_pump (g);
  twist_ssh_leave (g->ssh);
}

/* 1 if the next chunk must wait, and PUMP will be called when it is due.
   Without a loop, as when driven in-process, there is nothing to wake it,
   so nothing waits.  */
static int
pace (struct twist_sftp_xfer *g, void (*pump) (struct twist_sftp_xfer *))
{
  struct twist_transfer *e = g->ssh->transfer;
  uint64_t now, wait;

  if (g->rate.limit == 0 || e->loop == NULL)
    return 0;
  if (g->pace_timer != NULL)
    return 1;
  now = twist_loop_now (e->loop);
  wait = twist_rate_wait (&g->rate, now, g->chunk_max);
  if (wait == 0)
    return 0;
  /* An hour at most; the pump asks again when it wakes.  */
  if (wait > 3600000)
    wait = 3600000;
  g->pace_pump = pump;
  twist_loop_schedule (e->loop, now + wait, pace_fire, g, &g->pace_timer);
  return 1;
}

/* Send what is waiting to go, then new chunks while there is room.  Nothing
   is asked for while the application cannot take more: that is what stops the
   server, and what is held is what was already asked for.  */
static void
pump_reads (struct twist_sftp_xfer *g)
{
  struct slot *sl;
  int rc;

  if (!g->have_handle || g->eof || g->closing || twist_ssh_done (g->ssh)
      || g->ssh->transfer->sink_paused)
    return;
  for (sl = g->slots; sl != NULL; sl = sl->next)
    {
      if (sl->sent)
        continue;
      rc = sent (g, gf_sftp_client_read (g->client, g->handle, g->hlen, sl->offset,
                                sl->want, sl, NULL));
      if (rc == GF_ERR_AGAIN)
        return;
      if (rc != GF_OK)
        {
          fail (g, TWIST_ERR_PROTOCOL, _("the SFTP request failed"));
          return;
        }
      sl->sent = 1;
    }
  while (g->used < SFTP_WINDOW)
    {
      uint32_t want = (uint32_t) g->chunk_max;

      if (g->has_end)
        {
          if (g->next_req >= g->end)
            break;
          if (g->end - g->next_req < want)
            want = (uint32_t) (g->end - g->next_req);
        }
      if (pace (g, pump_reads))
        return;
      sl = add_slot (g, g->next_req, want);
      if (sl == NULL)
        {
          fail (g, TWIST_ERR_NOMEM, NULL);
          return;
        }
      rc = sent (g, gf_sftp_client_read (g->client, g->handle, g->hlen, sl->offset,
                                sl->want, sl, NULL));
      if (rc == GF_ERR_AGAIN)
        {
          drop_slot (g, sl);
          /* With nothing outstanding no answer is coming to try again.  */
          if (g->used == 0)
            fail (g, TWIST_ERR_PROTOCOL, _("the SFTP request was refused"));
          return;
        }
      if (rc != GF_OK)
        {
          fail (g, TWIST_ERR_PROTOCOL, _("the SFTP request failed"));
          return;
        }
      sl->sent = 1;
      g->next_req += want;
      twist_rate_note (&g->rate, want);
    }
}

static struct slot *
slot_at (struct twist_sftp_xfer *g, uint64_t offset)
{
  struct slot *sl;

  for (sl = g->slots; sl != NULL; sl = sl->next)
    if (sl->answered && sl->offset == offset)
      return sl;
  return NULL;
}

/* Write out what is next in order, as far as it has arrived.  Returns 0
   if the transfer ended.  */
static int
deliver (struct twist_sftp_xfer *g)
{
  struct twist_transfer *e = g->ssh->transfer;
  struct slot *sl;

  while (!g->eof && (sl = slot_at (g, g->next_out)) != NULL)
    {
      if (sl->eof)
        {
          /* The file ends before the first byte wanted: a range the file
             cannot give.  */
          if (g->ranged && g->next_out == g->start && g->start > 0)
            {
              fail (g, TWIST_ERR_RANGE,
                    _("the range starts beyond the end of the file"));
              return 0;
            }
          g->eof = 1;
          drop_slot (g, sl);
          break;
        }
      if (e->write_cb != NULL)
        {
          size_t put = twist_deliver (e, sl->data, sl->got);

          if (put < sl->got)
            {
              fail (g, TWIST_ERR_ABORTED, NULL);
              return 0;
            }
        }
      twist_transfer_downloaded (e, sl->got);
      g->next_out += sl->got;
      drop_slot (g, sl);
      if (g->has_end && g->next_out >= g->end)
        g->eof = 1;
    }
  if (g->eof)
    close_file (g);
  return !twist_ssh_done (g->ssh);
}

/* A read was answered.  */
static void
read_response (struct twist_sftp_xfer *g, struct slot *sl,
               const gf_sftp_response *r)
{
  if (g->closing)
    {
      /* The file is done; this answer is not wanted.  */
      drop_slot (g, sl);
      return;
    }
  sl->answered = 1;
  if (r->type == GF_FXP_DATA)
    {
      if (r->data.len == 0 || r->data.len > sl->want)
        {
          fail (g, TWIST_ERR_PROTOCOL,
                _("the server sent a read answer of the wrong size"));
          return;
        }
      sl->data = malloc (r->data.len);
      if (sl->data == NULL)
        {
          fail (g, TWIST_ERR_NOMEM, NULL);
          return;
        }
      memcpy (sl->data, r->data.data, r->data.len);
      sl->got = (uint32_t) r->data.len;
      if (sl->got < sl->want)
        {
          /* Less than asked: ask again for the rest, from where this stops.  */
          struct slot *rest;

          if (g->used >= SFTP_SLOT_MAX)
            {
              fail (g, TWIST_ERR_PROTOCOL,
                    _("the server answers reads in pieces too small"));
              return;
            }
          rest = add_slot (g, sl->offset + sl->got, sl->want - sl->got);

          if (rest == NULL)
            {
              fail (g, TWIST_ERR_NOMEM, NULL);
              return;
            }
          sl->want = sl->got;
        }
    }
  else if (r->type == GF_FXP_STATUS && r->status == GF_FX_EOF)
    sl->eof = 1;
  else if (r->type == GF_FXP_STATUS)
    {
      fail_status (g, r);
      return;
    }
  else
    {
      fail (g, TWIST_ERR_PROTOCOL, _("an unexpected SFTP answer to a read"));
      return;
    }
  if (deliver (g))
    pump_reads (g);
}

/* The size of the file is in: settle where a download starts and ends, and
   begin.  */
static void
got_size (struct twist_sftp_xfer *g, const gf_sftp_response *r)
{
  int have = r->type == GF_FXP_ATTRS && (r->attrs.flags & GF_FILEXFER_ATTR_SIZE);
  uint64_t size = have ? r->attrs.size : 0;

  if (r->type == GF_FXP_STATUS)
    {
      /* Asked only for the progress: the transfer goes on without a size.  */
      if (!g->check_resume && !g->suffix)
        {
          pump_reads (g);
          return;
        }
      fail_status (g, r);
      return;
    }
  if (g->suffix)
    {
      if (!have)
        {
          fail (g, TWIST_ERR_RANGE,
                _("the server does not say how big the file is, so the end "
                  "of it cannot be found"));
          return;
        }
      g->start = size > g->suffix_len ? size - g->suffix_len : 0;
      g->has_end = 1;
      g->end = size;
      g->next_req = g->next_out = g->start;
    }
  else if (g->check_resume && have)
    {
      if (size < g->start)
        {
          fail (g, TWIST_ERR_RESUME,
                _("the remote file is shorter than the offset to resume at"));
          return;
        }
      if (size == g->start)
        {
          /* Nothing is left.  */
          g->eof = 1;
          deliver (g);
          return;
        }
    }
  if (have)
    {
      uint64_t last = g->has_end && g->end < size ? g->end : size;

      twist_progress_dl_size (g->ssh->transfer,
                              last > g->start ? (long long) (last - g->start)
                              : 0);
    }
  if (g->has_end && g->start >= g->end)
    {
      g->eof = 1;
      deliver (g);
      return;
    }
  pump_reads (g);
}

/* ---- writing ---- */

/* Fill the chunk from the source if it is empty.  1 if there is a chunk to
   send, 0 at the end of the data, -1 if the source failed.  */
static int
fill_chunk (struct twist_sftp_xfer *g)
{
  struct twist_transfer *e = g->ssh->transfer;
  size_t n;

  if (g->chunk_len > 0)
    return 1;
  if (g->src_eof)
    return 0;
  if (e->postfields != NULL)
    {
      size_t total = source_size (e);

      if (g->src_pos >= total)
        {
          g->src_eof = 1;
          return 0;
        }
      n = total - g->src_pos;
      if (n > g->chunk_max)
        n = g->chunk_max;
      memcpy (g->chunk, e->postfields + g->src_pos, n);
      g->src_pos += n;
      g->chunk_len = n;
      return 1;
    }
  g->ssh->body_read = 1;
  if (g->up_failed)
    return -1;
  if (g->up == NULL)
    return -1;
  g->in_fill = 1;
  twist_upload_resume (g->up);
  g->in_fill = 0;
  if (g->chunk_len > 0)
    return 1;
  if (g->up_failed)
    return -1;
  if (g->src_eof)
    return 0;
  return 2;			/* Not yet; the producer will push it.  */
}

static void pump_writes (struct twist_sftp_xfer *g);

/* A chunk of the source, pushed.  */
static int
up_chunk (void *user, const uint8_t *data, size_t len)
{
  struct twist_sftp_xfer *g = user;

  if (g->chunk_len != 0 || len > g->chunk_max)
    return TWIST_ERR_ABORTED;
  memcpy (g->chunk, data, len);
  g->chunk_len = len;
  twist_upload_pause (g->up);
  if (!g->in_fill)
    {
      twist_ssh_enter (g->ssh);
      pump_writes (g);
      twist_ssh_leave (g->ssh);
    }
  return TWIST_OK;
}

static void
up_end (void *user, int err)
{
  struct twist_sftp_xfer *g = user;

  if (err == TWIST_OK)
    g->src_eof = 1;
  else
    g->up_failed = 1;
  if (!g->in_fill)
    {
      twist_ssh_enter (g->ssh);
      pump_writes (g);
      twist_ssh_leave (g->ssh);
    }
}

static const struct twist_upload_consumer up_ops = { up_chunk, up_end };

/* Throw away the first SKIP bytes of the source: they are on the server.  */
static int
discard_source (struct twist_sftp_xfer *g)
{
  struct twist_transfer *e = g->ssh->transfer;
  uint64_t left = g->skip;

  if (left == 0)
    return 0;
  if (e->postfields != NULL)
    {
      if (left > source_size (e))
        return -1;
      g->src_pos = (size_t) left;
      return 0;
    }
  g->ssh->body_read = 1;
  return twist_upload_skip (g->up, (long long) left) == TWIST_OK ? 0 : -1;
}

static void pump_writes_run (struct twist_sftp_xfer *g);

/* A write can leave the connection with nothing queued, and so call
   twist_sftp_drained from inside itself: the pump that is writing goes on.  */
static void
pump_writes (struct twist_sftp_xfer *g)
{
  if (g->pumping)
    return;
  g->pumping = 1;
  pump_writes_run (g);
  g->pumping = 0;
}

static void
pump_writes_run (struct twist_sftp_xfer *g)
{
  int have;

  if (!g->have_handle || g->closing || twist_ssh_done (g->ssh))
    return;
  while (g->outstanding < SFTP_WINDOW)
    {
      int rc;

      /* The connection has not written what it has: no more is made until it
         has (twist_sftp_drained says when).  */
      if (g->ssh->ep != NULL && twist_endpoint_full (g->ssh->ep))
        return;
      /* Before the source is read: reading may wait, and a chunk that is
         not due is not wanted yet.  */
      if (g->chunk_len == 0 && !g->src_eof && pace (g, pump_writes))
        return;
      have = fill_chunk (g);
      if (have < 0)
        {
          fail (g, TWIST_ERR_ABORTED, NULL);
          return;
        }
      if (have == 2)
        return;			/* The producer's chunk calls the pump again.  */
      if (have == 0)
        break;
      rc = sent (g, gf_sftp_client_write (g->client, g->handle, g->hlen, g->put_off,
                                 g->chunk, g->chunk_len,
                                 (void *) (uintptr_t) (TAG_WRITE
                                                       + g->chunk_len), NULL));
      if (rc == GF_ERR_AGAIN)
        {
          /* The chunk is kept for the next try.  With nothing outstanding
             no answer is coming to try again.  */
          if (g->outstanding == 0)
            fail (g, TWIST_ERR_PROTOCOL, _("the SFTP request was refused"));
          return;
        }
      if (rc != GF_OK)
        {
          fail (g, TWIST_ERR_PROTOCOL, _("the SFTP request failed"));
          return;
        }
      g->put_off += g->chunk_len;
      twist_rate_note (&g->rate, g->chunk_len);
      g->chunk_len = 0;
      g->outstanding++;
    }
  if (g->src_eof && g->chunk_len == 0 && g->outstanding == 0)
    close_file (g);
}

/* The connection has written all that was queued on it.  */
void
twist_sftp_drained (struct twist_sftp_xfer *g)
{
  if (g == NULL || !g->put || !g->have_handle || g->closing
      || twist_ssh_done (g->ssh))
    return;
  twist_ssh_enter (g->ssh);
  pump_writes (g);
  twist_ssh_leave (g->ssh);
}

/* The file is open for writing.  */
static void
begin_writes (struct twist_sftp_xfer *g)
{
  long long total = twist_transfer_upload_size (g->ssh->transfer);

  if (total >= 0)
    twist_progress_ul_size (g->ssh->transfer,
                            total > (long long) g->skip
                            ? total - (long long) g->skip : 0);
  if (g->ssh->transfer->postfields == NULL)
    {
      g->up = twist_transfer_upload (g->ssh->transfer);
      if (g->up == NULL
          || twist_upload_attach (g->up, &up_ops, g, g->chunk_max) != TWIST_OK)
        {
          fail (g, TWIST_ERR_NOMEM, NULL);
          return;
        }
    }
  if (discard_source (g) != 0)
    {
      fail (g, TWIST_ERR_RESUME,
            _("the data to upload is shorter than the offset to resume at"));
      return;
    }
  pump_writes (g);
}

static void
write_response (struct twist_sftp_xfer *g, const gf_sftp_response *r)
{
  if (r->type != GF_FXP_STATUS)
    {
      fail (g, TWIST_ERR_PROTOCOL, _("an unexpected SFTP answer to a write"));
      return;
    }
  if (r->status != GF_FX_OK)
    {
      fail_status (g, r);
      return;
    }
  if (g->outstanding > 0)
    g->outstanding--;
  /* An upload counts as sent when the server has it.  */
  twist_progress_uploaded (g->ssh->transfer, (size_t) ((uintptr_t) r->tag - TAG_WRITE));
  pump_writes (g);
}


/* ---- listing ---- */

static void
ask_more_names (struct twist_sftp_xfer *g)
{
  if (sent (g, gf_sftp_client_readdir (g->client, g->handle, g->hlen, TAG_READDIR, NULL))
      != GF_OK)
    fail (g, TWIST_ERR_PROTOCOL, _("the SFTP request failed"));
}

/* One entry, as a line.  Returns 0 if the application refused it.  */
static int
write_entry (struct twist_sftp_xfer *g, const gf_sftp_name *name)
{
  struct twist_transfer *e = g->ssh->transfer;
  gf_slice text = name->filename;
  uint8_t *line;
  size_t n;

  if (!g->list_only && name->longname.len > 0)
    text = name->longname;
  line = malloc (text.len + 1);
  if (line == NULL)
    {
      fail (g, TWIST_ERR_NOMEM, NULL);
      return 0;
    }
  n = twist_ssh_sanitize (line, text.data, text.len);
  line[n++] = '\n';
  if (e->write_cb != NULL
      && twist_deliver (e, line, n) < n)
    {
      free (line);
      fail (g, TWIST_ERR_ABORTED, NULL);
      return 0;
    }
  twist_transfer_downloaded (e, n);
  free (line);
  return 1;
}

/* The answer to a READDIR: some entries, or the end.  */
static void
list_response (struct twist_sftp_xfer *g, const gf_sftp_response *r)
{
  gf_sftp_response names = *r;
  gf_sftp_name name;
  uint32_t seen = 0;

  if (r->type == GF_FXP_STATUS && r->status == GF_FX_EOF)
    {
      close_file (g);
      return;
    }
  if (r->type == GF_FXP_STATUS)
    {
      fail_status (g, r);
      return;
    }
  if (r->type != GF_FXP_NAME)
    {
      fail (g, TWIST_ERR_PROTOCOL, _("an unexpected SFTP answer to a read of "
                                     "a directory"));
      return;
    }
  while (gf_sftp_response_next_name (&names, &name))
    {
      seen++;
      if (!write_entry (g, &name))
        return;
    }
  if (seen == 0)
    {
      /* An answer with nothing in it is not progress: take it as the end.  */
      close_file (g);
      return;
    }
  if (g->ssh->transfer->sink_paused)
    {
      g->list_wait = 1;
      return;
    }
  ask_more_names (g);
}

void
twist_sftp_wanted (struct twist_sftp_xfer *g)
{
  if (g->list_wait)
    {
      g->list_wait = 0;
      if (!g->closing && !twist_ssh_done (g->ssh))
        ask_more_names (g);
    }
  else if (!g->list && !g->put)
    pump_reads (g);
}

/* ---- the file ---- */

static void
open_file (struct twist_sftp_xfer *g)
{
  gf_sftp_attrs attrs;
  uint32_t flags = GF_FXF_READ;

  if (g->list)
    {
      if (sent (g, gf_sftp_client_opendir (g->client, g->path, TAG_OPEN, NULL)) != GF_OK)
        fail (g, TWIST_ERR_PROTOCOL, _("the SFTP open failed"));
      return;
    }
  memset (&attrs, 0, sizeof attrs);
  if (g->put)
    {
      flags = GF_FXF_WRITE | GF_FXF_CREAT;
      if (!g->resume)
        flags |= GF_FXF_TRUNC;
      attrs.flags = GF_FILEXFER_ATTR_PERMISSIONS;
      attrs.permissions = g->ssh->transfer->new_file_perms;
    }
  if (sent (g, gf_sftp_client_open (g->client, g->path, flags, &attrs, TAG_OPEN, NULL))
      != GF_OK)
    fail (g, TWIST_ERR_PROTOCOL, _("the SFTP open failed"));
}

/* An upload that continues a file needs to know how big the file is.  */
static void
size_of_remote (struct twist_sftp_xfer *g)
{
  if (sent (g, gf_sftp_client_stat (g->client, g->path, TAG_STAT, NULL)) != GF_OK)
    fail (g, TWIST_ERR_PROTOCOL, _("the SFTP request failed"));
}

/* The answer to the size of the file an upload continues.  */
static void
remote_size (struct twist_sftp_xfer *g, const gf_sftp_response *r)
{
  uint64_t size = 0;

  if (r->type == GF_FXP_ATTRS)
    {
      if (!(r->attrs.flags & GF_FILEXFER_ATTR_SIZE))
        {
          fail (g, TWIST_ERR_RESUME,
                _("the server does not say how big the remote file is"));
          return;
        }
      size = r->attrs.size;
    }
  else if (r->type == GF_FXP_STATUS && r->status == GF_FX_NO_SUCH_FILE)
    {
      if (!g->auto_resume)
        {
          fail (g, TWIST_ERR_RESUME,
                _("the remote file to resume does not exist"));
          return;
        }
    }
  else if (r->type == GF_FXP_STATUS)
    {
      fail_status (g, r);
      return;
    }
  if (g->auto_resume)
    g->skip = g->put_off = size;
  else if (size < g->skip)
    {
      fail (g, TWIST_ERR_RESUME,
            _("the remote file is shorter than the offset to resume at"));
      return;
    }
  open_file (g);
}

/* ---- the end of a transfer, and what comes before and after ---- */

static void start_transfer (struct twist_sftp_xfer *g);
static void quote_start (struct twist_sftp_xfer *g, int post);

/* The file is closed.  The commands for after come next, and then the
   transfer is over.  */
static void
transfer_done (struct twist_sftp_xfer *g)
{
  if (!g->qpost && g->ssh->transfer->postquote != NULL)
    quote_start (g, 1);
  else
    twist_ssh_finish (g->ssh, TWIST_OK);
}

/* ---- making the directories of an upload ---- */

/* The directories above the file, one at a time from the top, then the open
   again.  Each is made with the mode of new directories; a failure is not looked at, since a
   directory that is there already is refused as well, and the open says
   whether it all worked.  */
static void
make_next_dir (struct twist_sftp_xfer *g)
{
  const char *p = g->path;
  gf_sftp_attrs attrs;
  char *dir;
  const char *slash;

  for (;;)
    {
      slash = strchr (p + g->mk_pos, '/');
      if (slash == NULL)
        {
          open_file (g);
          return;
        }
      g->mk_pos = (size_t) (slash - p) + 1;
      /* A leading slash, or two in a row, name nothing to make.  */
      if (slash != p && slash[-1] != '/')
        break;
    }
  dir = malloc ((size_t) (slash - p) + 1);
  if (dir == NULL)
    {
      fail (g, TWIST_ERR_NOMEM, NULL);
      return;
    }
  memcpy (dir, p, (size_t) (slash - p));
  dir[slash - p] = 0;
  memset (&attrs, 0, sizeof attrs);
  attrs.flags = GF_FILEXFER_ATTR_PERMISSIONS;
  attrs.permissions = g->ssh->transfer->new_dir_perms;
  if (sent (g, gf_sftp_client_mkdir (g->client, dir, &attrs, TAG_MKDIR, NULL))
      != GF_OK)
    fail (g, TWIST_ERR_PROTOCOL, _("the SFTP request failed"));
  free (dir);
}

/* ---- quote commands ---- */

static void quote_next (struct twist_sftp_xfer *g);

static void
quote_fail (struct twist_sftp_xfer *g, const char *msg)
{
  g->ssh->transfer->proto_status = 21;
  fail (g, TWIST_ERR_QUOTE, msg);
}

/* The name a command has in a message: ln is symlink to the server.  */
static const char *
quote_name (enum twist_quote_cmd cmd)
{
  switch (cmd)
    {
    case TWIST_Q_MKDIR:
      return "mkdir";
    case TWIST_Q_PWD:
      return "pwd";
    case TWIST_Q_RENAME:
      return "rename";
    case TWIST_Q_RM:
      return "rm";
    case TWIST_Q_RMDIR:
      return "rmdir";
    case TWIST_Q_SYMLINK:
      return "symlink";
    case TWIST_Q_CHMOD:
      return "chmod";
    case TWIST_Q_CHOWN:
      return "chown";
    case TWIST_Q_CHGRP:
      return "chgrp";
    case TWIST_Q_ATIME:
      return "atime";
    case TWIST_Q_STATVFS:
      return "statvfs";
    default:
      return "mtime";
    }
}

/* Send the request a command is, or the first of two.  */
static int
quote_issue (struct twist_sftp_xfer *g)
{
  struct twist_quote *q = &g->q;
  gf_sftp_attrs attrs;
  gf_sftp_client *c = g->client;
  int rc;

  memset (&attrs, 0, sizeof attrs);
  switch (q->cmd)
    {
    case TWIST_Q_MKDIR:
      attrs.flags = GF_FILEXFER_ATTR_PERMISSIONS;
      attrs.permissions = g->ssh->transfer->new_dir_perms;
      rc = gf_sftp_client_mkdir (c, q->a, &attrs, TAG_QUOTE, NULL);
      break;
    case TWIST_Q_RM:
      rc = gf_sftp_client_remove (c, q->a, TAG_QUOTE, NULL);
      break;
    case TWIST_Q_RMDIR:
      rc = gf_sftp_client_rmdir (c, q->a, TAG_QUOTE, NULL);
      break;
    case TWIST_Q_RENAME:
      rc = gf_sftp_client_rename (c, q->a, q->b, TAG_QUOTE, NULL);
      break;
    case TWIST_Q_SYMLINK:
      /* ln SOURCE TARGET: TARGET is the link, and SOURCE what it points to.  */
      rc = gf_sftp_client_symlink (c, q->b, q->a, TAG_QUOTE, NULL);
      break;
    case TWIST_Q_PWD:
      rc = gf_sftp_client_realpath (c, ".", TAG_QUOTE, NULL);
      break;
    case TWIST_Q_CHMOD:
      attrs.flags = GF_FILEXFER_ATTR_PERMISSIONS;
      attrs.permissions = q->num;
      rc = gf_sftp_client_setstat (c, q->a, &attrs, TAG_QUOTE, NULL);
      break;
    case TWIST_Q_STATVFS:
      rc = gf_sftp_client_statvfs (c, q->a, TAG_QUOTE, NULL);
      if (rc == GF_ERR_UNSUPPORTED)
        {
          /* An extension of OpenSSH's: not every server has it.  */
          if (q->ignore)
            quote_next (g);
          else
            quote_fail (g, _("statvfs command failed: the server does not "
                             "have the statvfs extension"));
          return GF_OK;
        }
      break;
    default:
      /* The owner and the group go together on the wire, and so do the two
         times.  Ask what the file has, so as to change one and keep the
         other.  */
      rc = gf_sftp_client_stat (c, q->a, TAG_QUOTE, NULL);
      break;
    }
  return sent (g, rc);
}

/* What the server's answer was, in words.  */
static void
quote_status_failure (struct twist_sftp_xfer *g, const gf_sftp_response *r)
{
  char said[160];
  char msg[512];
  const char *what;
  const char *cmd = quote_name (g->q.cmd);

  switch (r->status)
    {
    case GF_FX_NO_SUCH_FILE:
      what = _("no such file");
      break;
    case GF_FX_PERMISSION_DENIED:
      what = _("permission denied");
      break;
    default:
      what = _("the server could not do it");
      break;
    }
  clean_text (said, sizeof said, r->message.data, r->message.len);
  snprintf (msg, sizeof msg, _("%s command failed: %s%s%s%s"), cmd, what,
            said[0] != 0 ? " (" : "", said, said[0] != 0 ? ")" : "");
  quote_fail (g, msg);
}

/* The stat that came first has answered: set what the command sets.  */
static void
quote_set (struct twist_sftp_xfer *g, const gf_sftp_response *r)
{
  struct twist_quote *q = &g->q;
  gf_sftp_attrs attrs;
  int owner = q->cmd == TWIST_Q_CHOWN || q->cmd == TWIST_Q_CHGRP;
  uint32_t need = owner ? GF_FILEXFER_ATTR_UIDGID : GF_FILEXFER_ATTR_ACMODTIME;

  if (!(r->attrs.flags & need))
    {
      quote_fail (g, owner ? _("the server does not say who owns the file")
                  : _("the server does not say the times of the file"));
      return;
    }
  memset (&attrs, 0, sizeof attrs);
  attrs.flags = need;
  attrs.uid = r->attrs.uid;
  attrs.gid = r->attrs.gid;
  attrs.atime = r->attrs.atime;
  attrs.mtime = r->attrs.mtime;
  if (q->cmd == TWIST_Q_CHOWN)
    attrs.uid = q->num;
  else if (q->cmd == TWIST_Q_CHGRP)
    attrs.gid = q->num;
  else if (q->cmd == TWIST_Q_ATIME)
    attrs.atime = (uint32_t) q->when;
  else
    attrs.mtime = (uint32_t) q->when;
  g->q_step = 1;
  if (sent (g, gf_sftp_client_setstat (g->client, q->a, &attrs, TAG_QUOTE,
                                       NULL)) != GF_OK)
    fail (g, TWIST_ERR_PROTOCOL, _("the SFTP request failed"));
}

/* pwd: the server's current directory, said as an FTP server says it, to the
   header callback.  The server's text is not trusted with the application's
   output.  */
static void
quote_pwd (struct twist_sftp_xfer *g, const gf_sftp_response *r)
{
  struct twist_transfer *e = g->ssh->transfer;
  gf_sftp_response copy = *r;
  gf_sftp_name name;

  if (e->header_cb == NULL)
    return;
  if (r->type == GF_FXP_NAME && gf_sftp_response_next_name (&copy, &name)
      && name.filename.len < 4096)
    {
      uint8_t clean[4096];
      size_t n = twist_ssh_sanitize (clean, name.filename.data,
                                     name.filename.len);
      char *line = malloc (n + 64);

      if (line == NULL)
        return;
      n = (size_t) snprintf (line, n + 64, "257 \"%.*s\" is current directory.\n",
                             (int) n, (const char *) clean);
      e->header_cb (line, 1, n, e->header_data);
      free (line);
    }
}

/* statvfs: what the server says of the file system, a line for each number,
   in the names of statvfs (3), to the header callback.  Numbers only, so the
   server's text is not in it.  */
static void
quote_statvfs (struct twist_sftp_xfer *g, const gf_sftp_response *r)
{
  struct twist_transfer *e = g->ssh->transfer;
  gf_sftp_statvfs sv;
  char line[64];
  size_t i;
  const struct
  {
    const char *name;
    const uint64_t *value;
  } fields[] = {
    { "f_bsize", &sv.bsize }, { "f_frsize", &sv.frsize },
    { "f_blocks", &sv.blocks }, { "f_bfree", &sv.bfree },
    { "f_bavail", &sv.bavail }, { "f_files", &sv.files },
    { "f_ffree", &sv.ffree }, { "f_favail", &sv.favail },
    { "f_fsid", &sv.fsid }, { "f_flag", &sv.flag },
    { "f_namemax", &sv.namemax }
  };

  if (e->header_cb == NULL || !gf_sftp_response_statvfs (r, &sv))
    return;
  for (i = 0; i < sizeof fields / sizeof fields[0]; i++)
    {
      int n = snprintf (line, sizeof line, "%s: %llu\n", fields[i].name,
                        (unsigned long long) *fields[i].value);

      e->header_cb (line, 1, (size_t) n, e->header_data);
    }
}

static void
quote_response (struct twist_sftp_xfer *g, const gf_sftp_response *r)
{
  int ok;

  if (g->q.cmd == TWIST_Q_PWD)
    ok = r->type == GF_FXP_NAME;
  else if (g->q.cmd == TWIST_Q_STATVFS)
    ok = r->type == GF_FXP_EXTENDED_REPLY;
  else if (g->q_step == 0 && (g->q.cmd == TWIST_Q_CHOWN
                              || g->q.cmd == TWIST_Q_CHGRP
                              || g->q.cmd == TWIST_Q_ATIME
                              || g->q.cmd == TWIST_Q_MTIME))
    ok = r->type == GF_FXP_ATTRS;
  else
    ok = r->type == GF_FXP_STATUS && r->status == GF_FX_OK;
  if (!ok)
    {
      if (!g->q.ignore)
        {
          if (r->type == GF_FXP_STATUS)
            quote_status_failure (g, r);
          else
            quote_fail (g, _("an unexpected SFTP answer"));
          return;
        }
      quote_next (g);
      return;
    }
  if (g->q.cmd == TWIST_Q_PWD)
    quote_pwd (g, r);
  else if (g->q.cmd == TWIST_Q_STATVFS)
    quote_statvfs (g, r);
  else if (g->q_step == 0 && (g->q.cmd == TWIST_Q_CHOWN
                              || g->q.cmd == TWIST_Q_CHGRP
                              || g->q.cmd == TWIST_Q_ATIME
                              || g->q.cmd == TWIST_Q_MTIME))
    {
      quote_set (g, r);
      return;
    }
  quote_next (g);
}

/* All the commands of one list have run.  */
static void
quote_end (struct twist_sftp_xfer *g)
{
  if (g->qpost)
    twist_ssh_finish (g->ssh, TWIST_OK);
  else
    start_transfer (g);
}

static void
quote_next (struct twist_sftp_xfer *g)
{
  char err[200];

  if (twist_ssh_done (g->ssh))
    return;
  if (g->qnext == NULL)
    {
      quote_end (g);
      return;
    }
  twist_quote_clear (&g->q);
  if (twist_quote_parse (g->qnext->data, &g->q, err, sizeof err) != TWIST_OK)
    {
      quote_fail (g, err);
      return;
    }
  g->qnext = g->qnext->next;
  g->q_step = 0;
  if (quote_issue (g) != GF_OK)
    fail (g, TWIST_ERR_PROTOCOL, _("the SFTP request failed"));
}

static void
quote_start (struct twist_sftp_xfer *g, int post)
{
  struct twist_transfer *e = g->ssh->transfer;

  g->qpost = post;
  g->qnext = post ? e->postquote : e->quote;
  quote_next (g);
}

static int
sftp_response (void *user, const gf_sftp_response *r)
{
  struct twist_sftp_xfer *g = user;

  if (g->inflight > 0)
    g->inflight--;
  if (twist_ssh_done (g->ssh))
    return 0;
  if (r->tag == TAG_OPEN)
    {
      if (r->type != GF_FXP_HANDLE)
        {
          if (r->type == GF_FXP_STATUS && r->status == GF_FX_NO_SUCH_FILE
              && g->put && !g->dirs_tried
              && g->ssh->transfer->create_missing_dirs)
            {
              g->dirs_tried = 1;
              make_next_dir (g);
            }
          else if (r->type == GF_FXP_STATUS)
            fail_status (g, r);
          else
            fail (g, TWIST_ERR_PROTOCOL, _("an unexpected SFTP answer"));
          return 0;
        }
      if (r->handle.len == 0 || r->handle.len > sizeof g->handle)
        {
          fail (g, TWIST_ERR_PROTOCOL, _("the server sent a bad file handle"));
          return 0;
        }
      memcpy (g->handle, r->handle.data, r->handle.len);
      g->hlen = r->handle.len;
      g->have_handle = 1;
      if (g->list)
        ask_more_names (g);
      else if (g->put)
        begin_writes (g);
      else if (g->check_resume || g->suffix
               || !g->ssh->transfer->progress.hide)
        {
          if (sent (g, gf_sftp_client_fstat (g->client, g->handle, g->hlen, TAG_FSTAT,
                                    NULL)) != GF_OK)
            fail (g, TWIST_ERR_PROTOCOL, _("the SFTP request failed"));
        }
      else
        pump_reads (g);
      return 0;
    }
  if (r->tag == TAG_STAT)
    {
      remote_size (g, r);
      return 0;
    }
  if (r->tag == TAG_FSTAT)
    {
      got_size (g, r);
      return 0;
    }
  if (r->tag == TAG_CLOSE)
    {
      transfer_done (g);
      return 0;
    }
  if (r->tag == TAG_QUOTE)
    {
      quote_response (g, r);
      return 0;
    }
  if (r->tag == TAG_PROBE)
    {
      if (r->type == GF_FXP_ATTRS)
        transfer_done (g);
      else if (r->type == GF_FXP_STATUS)
        fail_status (g, r);
      else
        fail (g, TWIST_ERR_PROTOCOL, _("an unexpected SFTP answer"));
      return 0;
    }
  if (r->tag == TAG_MKDIR)
    {
      /* Whether it was made does not matter: a directory that is there
         already is refused too.  The open says if it worked.  */
      make_next_dir (g);
      return 0;
    }
  if (r->tag == TAG_READDIR)
    {
      list_response (g, r);
      return 0;
    }
  if (g->put)
    write_response (g, r);
  else
    read_response (g, r->tag, r);
  return 0;
}

/* The commands for before are done, or there were none.  */
static void
start_transfer (struct twist_sftp_xfer *g)
{
  struct twist_transfer *e = g->ssh->transfer;

  if (e->nobody)
    {
      /* No body: the commands, and a look at the file.  */
      if (g->list)
        transfer_done (g);
      else if (sent (g, gf_sftp_client_stat (g->client, g->path, TAG_PROBE,
                                             NULL)) != GF_OK)
        fail (g, TWIST_ERR_PROTOCOL, _("the SFTP request failed"));
    }
  else if (g->put && (g->auto_resume || g->skip > 0))
    size_of_remote (g);
  else
    open_file (g);
}

static int
sftp_ready (void *user)
{
  struct twist_sftp_xfer *g = user;

  quote_start (g, 0);
  return 0;
}

static void
sftp_disconnect (void *user, int status)
{
  struct twist_sftp_xfer *g = user;
  char msg[128];

  if (twist_ssh_done (g->ssh))
    return;
  snprintf (msg, sizeof msg, _("the SFTP session failed (%d)"), status);
  fail (g, TWIST_ERR_PROTOCOL, msg);
}

/* ---- the channel ---- */

/* What the URL and the options ask for, as a plan for G.  */
static int
begin (struct twist_sftp_xfer *g)
{
  struct twist_ssh *s = g->ssh;
  int rc;

  g->put = s->transfer->postfields != NULL
           || twist_transfer_has_source (s->transfer);
  twist_rate_init (&g->rate, g->put ? s->transfer->max_send_speed
                                    : s->transfer->max_recv_speed);
  g->chunk_max = twist_rate_chunk (&g->rate, SFTP_CHUNK);
  rc = file_path (s, g->put, &g->path, &g->list);
  if (rc == TWIST_OK)
    rc = plan (g);
  return rc;
}

/* The session is kept and has a new transfer: the channel and the client are
   there, so go straight to the file.  */
int
twist_sftp_next (struct twist_ssh *s)
{
  struct twist_sftp_xfer *g = s->sftp;
  int rc;

  if (!twist_sftp_idle (g))
    return TWIST_ERR_PROTOCOL;
  rc = begin (g);
  if (rc != TWIST_OK)
    return rc;
  sftp_ready (g);
  return TWIST_OK;
}

int
twist_sftp_authenticated (void *user, gf_slice username)
{
  struct twist_ssh *s = user;
  struct twist_sftp_xfer *g;
  int rc;

  (void) username;
  twist_mail_link_phase_end (&s->link);
  g = calloc (1, sizeof *g);
  if (g == NULL)
    {
      twist_ssh_finish (s, TWIST_ERR_NOMEM);
      return 0;
    }
  g->ssh = s;
  s->sftp = g;
  rc = begin (g);
  if (rc != TWIST_OK)
    {
      twist_ssh_finish (s, rc);
      return 0;
    }
  if (gf_chans_open_session (gf_session_channels (s->session), &g->chan, 0, 0)
      != GF_OK)
    {
      fail (g, TWIST_ERR_PROTOCOL, _("cannot open a channel"));
      return 0;
    }
  g->have_chan = 1;
  return 0;
}

int
twist_sftp_confirmed (void *user, uint32_t id)
{
  struct twist_ssh *s = user;

  if (s->sftp == NULL || id != s->sftp->chan)
    return 0;
  if (gf_chans_request_subsystem (gf_session_channels (s->session), id, "sftp",
                                  1) != GF_OK)
    fail (s->sftp, TWIST_ERR_PROTOCOL,
          _("cannot ask for the sftp subsystem"));
  return 0;
}

int
twist_sftp_channel_failed (void *user, uint32_t id, uint32_t reason,
                           gf_slice text)
{
  struct twist_ssh *s = user;
  char msg[256];

  (void) reason;
  if (s->sftp == NULL || id != s->sftp->chan)
    return 0;
  char said[160];

  clean_text (said, sizeof said, text.data, text.len);
  snprintf (msg, sizeof msg, _("the server would not open a channel: %s"),
            said);
  fail (s->sftp, TWIST_ERR_PROTOCOL, msg);
  return 0;
}

int
twist_sftp_request_reply (void *user, uint32_t id, int success)
{
  struct twist_ssh *s = user;
  struct twist_sftp_xfer *g = s->sftp;
  gf_sftp_client_config cfg;
  gf_sftp_client_events ev;

  if (g == NULL || id != g->chan)
    return 0;
  if (!success)
    {
      fail (g, TWIST_ERR_UNSUPPORTED,
            _("the server has no SFTP subsystem; twist does not implement "
              "the old SCP protocol"));
      return 0;
    }
  memset (&cfg, 0, sizeof cfg);
  memset (&ev, 0, sizeof ev);
  ev.user = g;
  ev.ready = sftp_ready;
  ev.response = sftp_response;
  ev.disconnect = sftp_disconnect;
  if (gf_session_sftp_client (s->session, id, &cfg, &ev, &g->client) != GF_OK)
    fail (g, TWIST_ERR_PROTOCOL, _("cannot start the SFTP client"));
  return 0;
}

int
twist_sftp_channel_closed (void *user, uint32_t id)
{
  struct twist_ssh *s = user;

  if (s->sftp == NULL || id != s->sftp->chan)
    return 0;
  /* The session frees the client with the channel.  */
  s->sftp->client = NULL;
  if (!twist_ssh_done (s) && !s->ending)
    fail (s->sftp, TWIST_ERR_CLOSED, _("the server closed the channel"));
  return 0;
}
