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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int ftp_seen_n;
static int ftp_seen_code[8];
static int ftp_seen_final[8];
static char ftp_seen_text[8][32];
static char ftp_body[16];
static size_t ftp_body_len;

static void
ftp_on_line (void *user, int code, int final, const char *text, size_t len)
{
  (void) user;
  if (ftp_seen_n >= 8)
    return;
  ftp_seen_code[ftp_seen_n] = code;
  ftp_seen_final[ftp_seen_n] = final;
  if (len >= sizeof ftp_seen_text[0])
    len = sizeof ftp_seen_text[0] - 1;
  memcpy (ftp_seen_text[ftp_seen_n], text, len);
  ftp_seen_text[ftp_seen_n][len] = 0;
  ftp_seen_n++;
}

static void
feed_parser (struct twist_ftp_parser *p, const char *s, size_t split)
{
  const uint8_t *data = (const uint8_t *) s;
  size_t n = strlen (s);
  uint8_t window[8192];
  size_t held = 0;
  size_t off = 0;

  while (off < n)
    {
      size_t take = split;
      size_t got;
      size_t used;

      if (take > n - off)
        take = n - off;
      check (held + take <= sizeof window, "ftp window");
      memcpy (window + held, data + off, take);
      off += take;
      got = held + take;
      used = twist_ftp_parser_receive (p, window, got);
      if (used > got)
        used = got;
      held = got - used;
      if (held > 0)
        memmove (window, window + used, held);
    }
}

static void
test_ftp_parser (void)
{
  static const char banner[] = "220-hello\r\nwelcome\r\n220 ready\r\n";
  struct twist_ftp_events ev;
  size_t n = sizeof banner - 1;
  size_t split;
  uint8_t partial[16];
  size_t used;

  memset (&ev, 0, sizeof ev);
  ev.reply = ftp_on_line;
  for (split = 1; split <= n; split++)
    {
      struct twist_ftp_parser *p = twist_ftp_parser_new (&ev);

      ftp_seen_n = 0;
      feed_parser (p, banner, split);
      check (ftp_seen_n == 3, "ftp lines");
      check (ftp_seen_code[0] == 220 && ftp_seen_final[0] == 0, "ftp cont");
      check (strcmp (ftp_seen_text[0], "hello") == 0, "ftp hello");
      check (ftp_seen_final[1] == 0 && strcmp (ftp_seen_text[1], "welcome") == 0,
             "ftp mid");
      check (ftp_seen_code[2] == 220 && ftp_seen_final[2] == 1, "ftp final");
      check (strcmp (ftp_seen_text[2], "ready") == 0, "ftp ready");
      twist_ftp_parser_free (p);
    }
  {
    struct twist_ftp_parser *p = twist_ftp_parser_new (&ev);

    ftp_seen_n = 0;
    memcpy (partial, "220 hel", 7);
    used = twist_ftp_parser_receive (p, partial, 7);
    check (used == 0 && ftp_seen_n == 0, "ftp underflow");
    memcpy (partial + 7, "lo\r\n", 4);
    used = twist_ftp_parser_receive (p, partial, 11);
    check (used == 11 && ftp_seen_n == 1 && ftp_seen_final[0] == 1, "ftp resume");
    check (strcmp (ftp_seen_text[0], "hello") == 0, "ftp resumed text");
    twist_ftp_parser_free (p);
  }
  {
    char host[32];
    int port = 0;

    check (twist_ftp_pasv ("227 Entering Passive Mode (192,0,2,10,7,138).",
                           48, host, sizeof host, &port) == TWIST_OK, "pasv");
    check (strcmp (host, "192.0.2.10") == 0 && port == 1930, "pasv addr");
    check (twist_ftp_epsv ("229 Entering Extended Passive Mode (|||40000|)",
                           46, &port) == TWIST_OK && port == 40000, "epsv");
    {
      struct twist_dns_addr peer;
      struct twist_dns_addr out;

      memset (&peer, 0, sizeof peer);
      peer.family = 4;
      peer.addr[0] = 192;
      peer.addr[1] = 0;
      peer.addr[2] = 2;
      peer.addr[3] = 1;
      snprintf (peer.text, sizeof peer.text, "192.0.2.1");
      check (twist_ftp_data_addr (&peer, port, &out) == TWIST_OK, "data addr");
      check (memcmp (out.addr, peer.addr, 4) == 0
             && strcmp (out.text, "192.0.2.1") == 0, "data peer");
      check (twist_ftp_data_addr (&peer, 0, &out) == TWIST_ERR_INVAL,
             "data port");
    }
  }
}

static size_t
ftp_write (char *ptr, size_t size, size_t nmemb, void *user)
{
  size_t n = size * nmemb;

  (void) user;
  if (ftp_body_len + n < sizeof ftp_body)
    {
      memcpy (ftp_body + ftp_body_len, ptr, n);
      ftp_body_len += n;
    }
  return n;
}

static void
feed_session (struct twist_ftp *f, const char *s, size_t split)
{
  const uint8_t *data = (const uint8_t *) s;
  size_t n = strlen (s);
  uint8_t window[8192];
  size_t held = 0;
  size_t off = 0;

  while (off < n)
    {
      size_t take = split;
      size_t got;
      size_t used;

      if (take > n - off)
        take = n - off;
      check (held + take <= sizeof window, "session window");
      memcpy (window + held, data + off, take);
      off += take;
      got = held + take;
      used = twist_ftp_receive (f, window, got);
      if (used > got)
        used = got;
      held = got - used;
      if (held > 0)
        memmove (window, window + used, held);
    }
}

static char hello_body[] = "hello";

/* An upload is STOR, or APPE if it adds to the file or goes on at a byte of it
   (and with -1 the size is asked of the server first); a download that goes
   on at a byte says REST before RETR.  A server that says no to an upload is
   status 25.  The session is run up to the data connection.  */
static struct twist_ftp *
upload_session (twist_transfer *transfer, const char *url, const char *tail)
{
  static const char talk[] =
    "220 ready\r\n"
    "331 Password required.\r\n"
    "230 Logged in.\r\n"
    "200 Type set.\r\n"
    "229 Entering Extended Passive Mode (|||40000|)\r\n";
  struct twist_ftp *f;

  check (twist_url_parse_int (url, &transfer->url) == TWIST_OK, "upload url");
  f = twist_ftp_new (transfer, 0);
  feed_session (f, talk, 7);
  if (tail != NULL)
    feed_session (f, tail, 5);
  return f;
}

static void
test_ftp_upload (void)
{
  twist_transfer *t;
  struct twist_ftp *f;

  t = twist_transfer_new ();
  t->postfields = hello_body;
  f = upload_session (t, "ftp://127.0.0.1/pub/up.txt", NULL);
  check (strcmp (twist_ftp_command (f), "STOR pub/up.txt\r\n") == 0, "STOR");
  twist_transfer_free (t);

  t = twist_transfer_new ();
  t->postfields = hello_body;
  t->append = 1;
  f = upload_session (t, "ftp://127.0.0.1/up.txt", NULL);
  check (strcmp (twist_ftp_command (f), "APPE up.txt\r\n") == 0,
         "APPE for --append");
  twist_transfer_free (t);

  t = twist_transfer_new ();
  t->postfields = hello_body;
  t->resume_from = 3;
  f = upload_session (t, "ftp://127.0.0.1/up.txt", NULL);
  check (strcmp (twist_ftp_command (f), "APPE up.txt\r\n") == 0,
         "APPE for an upload that goes on");
  twist_transfer_free (t);

  t = twist_transfer_new ();
  t->postfields = hello_body;
  t->resume_from = -1;
  f = upload_session (t, "ftp://127.0.0.1/up.txt", NULL);
  check (strcmp (twist_ftp_command (f), "SIZE up.txt\r\n") == 0,
         "the size is asked of the server");
  feed_session (f, "213 100\r\n", 5);
  check (strcmp (twist_ftp_command (f), "APPE up.txt\r\n") == 0,
         "and the upload goes on from it");
  twist_transfer_free (t);

  t = twist_transfer_new ();
  t->postfields = hello_body;
  t->resume_from = -1;
  f = upload_session (t, "ftp://127.0.0.1/up.txt", "550 no such file\r\n");
  check (strcmp (twist_ftp_command (f), "STOR up.txt\r\n") == 0,
         "a file that is not there is STORed");
  twist_transfer_free (t);

  t = twist_transfer_new ();
  t->postfields = hello_body;
  f = upload_session (t, "ftp://127.0.0.1/up.txt", "553 Not allowed.\r\n");
  check (t->done && t->result == TWIST_ERR_FILE && t->proto_status == 25,
         "a server that says no: status 25");
  twist_transfer_free (t);

  t = twist_transfer_new ();
  t->resume_from = 400;
  f = upload_session (t, "ftp://127.0.0.1/file.bin", NULL);
  check (strcmp (twist_ftp_command (f), "REST 400\r\n") == 0,
         "a download goes on with REST");
  feed_session (f, "350 Restarting at 400.\r\n", 5);
  check (strcmp (twist_ftp_command (f), "RETR file.bin\r\n") == 0,
         "and then RETR");
  twist_transfer_free (t);

  t = twist_transfer_new ();
  t->resume_from = 400;
  f = upload_session (t, "ftp://127.0.0.1/file.bin", "502 No REST.\r\n");
  check (t->done && t->result == TWIST_ERR_RESUME,
         "a server that cannot go on is a failed resume");
  twist_transfer_free (t);
}

static void
test_ftp_session (void)
{
  static const char talk[] =
    "220-vsFTPd\r\n220 ready\r\n"
    "331 Password required.\r\n"
    "230 Logged in.\r\n"
    "200 Type set.\r\n"
    "229 Entering Extended Passive Mode (|||40000|)\r\n"
    "150 Opening BINARY mode data connection for file.txt (5 bytes).\r\n";
  size_t n = sizeof talk - 1;
  size_t split;

  for (split = 1; split <= n; split++)
    {
      twist_transfer *transfer = twist_transfer_new ();
      struct twist_ftp *f;
      size_t i;

      ftp_body_len = 0;
      check (transfer != NULL, "transfer");
      check (twist_url_parse_int ("ftp://127.0.0.1/pub/file.txt",
                                  &transfer->url)
             == TWIST_OK, "ftp url");
      transfer->write_cb = ftp_write;
      f = twist_ftp_new (transfer, 0);
      check (f != NULL, "ftp");
      feed_session (f, talk, split);
      check (strcmp (twist_ftp_command (f), "RETR pub/file.txt\r\n") == 0,
             "retr");
      check (twist_ftp_data_port (f) == 40000, "data port");
      for (i = 0; i < 5; i++)
        twist_ftp_data (f, (const uint8_t *) "hello" + i, 1);
      check (!transfer->done, "waiting for 226");
      feed_session (f, "226 Transfer complete.\r\n", split > 24 ? 24 : split);
      check (!transfer->done, "waiting for data eof");
      twist_ftp_data_eof (f);
      check (transfer->done && transfer->result == TWIST_OK, "ftp done");
      check (transfer->http_code == 226, "ftp code");
      check (transfer->size_download == 5 && ftp_body_len == 5, "ftp body");
      /* The progress: the size from the reply, and the bytes.  */
      check (transfer->progress.dl_known && transfer->progress.size_dl == 5
             && transfer->progress.downloaded == 5, "ftp progress");
      check (memcmp (ftp_body, "hello", 5) == 0, "ftp bytes");
      twist_transfer_free (transfer);
    }
  {
    twist_transfer *transfer = twist_transfer_new ();
    struct twist_ftp *f;

    check (twist_url_parse_int ("ftp://alice:secret@127.0.0.1/pub/", &transfer->url)
           == TWIST_OK, "auth url");
    f = twist_ftp_new (transfer, 0);
    {
      struct twist_dns_addr peer;

      memset (&peer, 0, sizeof peer);
      peer.family = 4;
      peer.addr[0] = 127;
      peer.addr[3] = 1;
      snprintf (peer.text, sizeof peer.text, "127.0.0.1");
      twist_ftp_set_peer (f, &peer);
    }
    feed_session (f, "220 ready\r\n", 1);
    check (strcmp (twist_ftp_command (f), "USER alice\r\n") == 0, "user");
    feed_session (f, "331 need pass\r\n", 1);
    check (strcmp (twist_ftp_command (f), "PASS secret\r\n") == 0, "pass");
    feed_session (f, "230 ok\r\n200 Type set.\r\n500 no epsv\r\n", 1);
    check (strcmp (twist_ftp_command (f), "PASV\r\n") == 0, "pasv fallback");
    feed_session (f, "227 Entering Passive Mode (192,0,2,10,7,138).\r\n", 1);
    check (strcmp (twist_ftp_command (f), "LIST pub\r\n") == 0, "list");
    check (strcmp (twist_ftp_data_host (f), "127.0.0.1") == 0, "pasv host");
    check (twist_ftp_data_port (f) == 1930, "pasv port");
    /* A listing has no size, even when the server puts a number in its text.  */
    feed_session (f, "150 Here comes the directory listing (99 bytes).\r\n", 1);
    check (!transfer->progress.dl_known, "a listing has no size");
    twist_transfer_free (transfer);
  }
}

/* A feed of replies, ending at the first command the client then sends.  */
static struct twist_ftp *
ftps_start (const char *url, twist_transfer **transfer_out)
{
  twist_transfer *transfer = twist_transfer_new ();
  struct twist_ftp *f;

  check (transfer != NULL, "ftps transfer");
  check (twist_url_parse_int (url, &transfer->url) == TWIST_OK, "ftps url");
  f = twist_ftp_new (transfer, 0);
  check (f != NULL, "ftps handle");
  *transfer_out = transfer;
  return f;
}

/* ftps runs TLS on the control connection from the start, and the data
   connection has to be protected as well (RFC 4217): PBSZ 0 and then PROT P,
   after login and before anything is transferred.  Without them the
   password is encrypted and the file is not.  A server that will not protect
   the data connection ends the transfer, and no transfer command is sent: the
   file is not fetched in the clear instead.  ftp is as it was.  */
static void
test_ftps_session (void)
{
  size_t split;

  for (split = 1; split <= 40; split += 39)
    {
      twist_transfer *transfer;
      struct twist_ftp *f = ftps_start ("ftps://alice:secret@127.0.0.1/f.txt",
                                        &transfer);

      feed_session (f, "220 ready\r\n", split);
      check (strcmp (twist_ftp_command (f), "USER alice\r\n") == 0, "ftps user");
      feed_session (f, "331 need pass\r\n", split);
      check (strcmp (twist_ftp_command (f), "PASS secret\r\n") == 0, "ftps pass");
      feed_session (f, "230 ok\r\n", split);
      check (strcmp (twist_ftp_command (f), "PBSZ 0\r\n") == 0,
             "PBSZ 0 follows the login");
      check (!twist_ftp_data_protected (f), "not protected before PROT P");
      feed_session (f, "200 PBSZ=0\r\n", split);
      check (strcmp (twist_ftp_command (f), "PROT P\r\n") == 0,
             "PROT P follows PBSZ");
      check (!twist_ftp_data_protected (f), "not protected until it is agreed");
      feed_session (f, "200 PROT now Private\r\n", split);
      check (twist_ftp_data_protected (f), "protected once agreed");
      check (strcmp (twist_ftp_command (f), "TYPE I\r\n") == 0,
             "the transfer goes on after PROT P");
      feed_session (f, "200 Type set.\r\n", split);
      check (strcmp (twist_ftp_command (f), "EPSV\r\n") == 0, "ftps epsv");
      check (!transfer->done, "ftps still going");
      twist_transfer_free (transfer);
    }

  /* No password asked for: still protected before anything else.  */
  {
    twist_transfer *transfer;
    struct twist_ftp *f = ftps_start ("ftps://127.0.0.1/f.txt", &transfer);

    feed_session (f, "220 ready\r\n230 in\r\n", 1);
    check (strcmp (twist_ftp_command (f), "PBSZ 0\r\n") == 0,
           "PBSZ 0 after a login with no password");
    twist_transfer_free (transfer);
  }

  /* The server will not set the buffer size, or will not protect the data.  */
  {
    twist_transfer *transfer;
    struct twist_ftp *f = ftps_start ("ftps://127.0.0.1/f.txt", &transfer);

    feed_session (f, "220 ready\r\n230 in\r\n", 1);
    feed_session (f, "534 no\r\n", 1);
    check (transfer->done && transfer->result == TWIST_ERR_TLS,
           "PBSZ refused fails");
    check (strcmp (twist_ftp_command (f), "PBSZ 0\r\n") == 0,
           "and nothing more is sent");
    check (!twist_ftp_data_protected (f), "and nothing is protected");
    twist_transfer_free (transfer);
  }
  {
    twist_transfer *transfer;
    struct twist_ftp *f = ftps_start ("ftps://127.0.0.1/f.txt", &transfer);

    feed_session (f, "220 ready\r\n230 in\r\n200 ok\r\n", 1);
    check (strcmp (twist_ftp_command (f), "PROT P\r\n") == 0, "PROT P sent");
    feed_session (f, "534 Request denied for policy reasons.\r\n", 1);
    check (transfer->done && transfer->result == TWIST_ERR_TLS,
           "PROT P refused fails the transfer");
    check (strcmp (twist_ftp_command (f), "PROT P\r\n") == 0,
           "no TYPE, EPSV or RETR follows");
    check (!twist_ftp_data_protected (f), "the data is not left unprotected");
    twist_transfer_free (transfer);
  }
  /* Only a 2xx agrees.  */
  {
    twist_transfer *transfer;
    struct twist_ftp *f = ftps_start ("ftps://127.0.0.1/f.txt", &transfer);

    feed_session (f, "220 ready\r\n230 in\r\n200 ok\r\n", 1);
    feed_session (f, "336 more\r\n", 1);
    check (transfer->done && transfer->result == TWIST_ERR_TLS,
           "a reply that is not 2xx to PROT P fails");
    twist_transfer_free (transfer);
  }

  /* Plain ftp sends neither.  */
  {
    twist_transfer *transfer = twist_transfer_new ();
    struct twist_ftp *f;

    check (twist_url_parse_int ("ftp://127.0.0.1/f.txt", &transfer->url)
           == TWIST_OK, "ftp url");
    f = twist_ftp_new (transfer, 0);
    feed_session (f, "220 ready\r\n230 in\r\n", 1);
    check (strcmp (twist_ftp_command (f), "TYPE I\r\n") == 0,
           "ftp goes straight to TYPE after login");
    check (!twist_ftp_data_protected (f), "ftp does not protect the data");
    twist_transfer_free (transfer);
  }
}

/* The server says how many bytes it will send, in the 150 reply, "(5
   bytes)".  A transfer that ends with fewer is not the file: a data
   connection that is closed early, with a 226 after it, was reported as a
   success and left a truncated file with a good exit status.  curl's status
   for it is 18.  A listing has no size, and a file that comes whole is as it
   was.  */
static void
test_ftp_partial (void)
{
  static const char talk[] =
    "220 ready\r\n230 in\r\n200 type\r\n"
    "229 Entering Extended Passive Mode (|||40000|)\r\n"
    "150 Opening BINARY mode data connection for f (5 bytes).\r\n";
  size_t i;

  for (i = 0; i < 4; i++)
    {
      twist_transfer *transfer = twist_transfer_new ();
      struct twist_ftp *f;

      ftp_body_len = 0;
      check (twist_url_parse_int ("ftp://127.0.0.1/f",
                                  &transfer->url) == TWIST_OK,
             "url");
      transfer->write_cb = ftp_write;
      f = twist_ftp_new (transfer, 0);
      feed_session (f, talk, 1);
      /* i bytes of 5 come, and then the end, and 226.  */
      if (i > 0)
        twist_ftp_data (f, (const uint8_t *) "hello", i);
      feed_session (f, "226 done\r\n", 1);
      twist_ftp_data_eof (f);
      check (transfer->done && transfer->result == TWIST_ERR_PARTIAL,
             "fewer bytes than announced is a partial file");
      twist_transfer_free (transfer);
    }
  {
    twist_transfer *transfer = twist_transfer_new ();
    struct twist_ftp *f;

    ftp_body_len = 0;
    check (twist_url_parse_int ("ftp://127.0.0.1/f",
                                &transfer->url) == TWIST_OK,
           "url");
    transfer->write_cb = ftp_write;
    f = twist_ftp_new (transfer, 0);
    feed_session (f, talk, 1);
    twist_ftp_data (f, (const uint8_t *) "hello", 5);
    feed_session (f, "226 done\r\n", 1);
    twist_ftp_data_eof (f);
    check (transfer->done && transfer->result == TWIST_OK,
           "all of it is a success");
    twist_transfer_free (transfer);
  }
  /* No size given, nothing to hold it to.  */
  {
    twist_transfer *transfer = twist_transfer_new ();
    struct twist_ftp *f;

    check (twist_url_parse_int ("ftp://127.0.0.1/f",
                                &transfer->url) == TWIST_OK,
           "url");
    transfer->write_cb = ftp_write;
    f = twist_ftp_new (transfer, 0);
    feed_session (f, "220 ready\r\n230 in\r\n200 type\r\n"
                     "229 Entering Extended Passive Mode (|||40000|)\r\n"
                     "150 Opening data connection.\r\n", 1);
    twist_ftp_data (f, (const uint8_t *) "hi", 2);
    feed_session (f, "226 done\r\n", 1);
    twist_ftp_data_eof (f);
    check (transfer->done && transfer->result == TWIST_OK,
           "no size, no complaint");
    twist_transfer_free (transfer);
  }
}

/* Explicit TLS for ftp (--ssl, --ssl-reqd): AUTH TLS (RFC 4217) before the
   user name and the password, which are sent only once the control connection
   is encrypted.  After it the data connection is protected too, as on ftps.
   A server that will not, or cannot, is an error when TLS is required and is
   gone on without when it was only wanted.  Bytes in the clear behind the 234
   reply are not part of the encrypted session, and end the transfer.  */
static twist_transfer *
auth_tls_transfer (int use_ssl, struct twist_ftp **f)
{
  twist_transfer *transfer = twist_transfer_new ();

  check (twist_url_parse_int ("ftp://alice:secret@127.0.0.1/f.txt",
                              &transfer->url)
         == TWIST_OK, "auth tls url");
  /* Before the handler is made: it takes the option when it starts.  */
  check (twist_transfer_setopt (transfer, TWISTOPT_USE_SSL, (long) use_ssl) == TWIST_OK,
         "use ssl");
  *f = twist_ftp_new (transfer, 0);
  check (*f != NULL, "auth tls handle");
  return transfer;
}

static void
test_ftp_auth_tls (void)
{
  size_t splits[2] = { 1, 200 };
  size_t k;

  for (k = 0; k < 2; k++)
    {
      size_t split = splits[k];
      struct twist_ftp *f;
      twist_transfer *transfer = auth_tls_transfer (TWIST_USE_SSL_ALL, &f);

      feed_session (f, "220 ready\r\n", split);
      check (strcmp (twist_ftp_command (f), "AUTH TLS\r\n") == 0,
             "AUTH TLS before USER");
      feed_session (f, "234 Proceed with negotiation.\r\n", split);
      check (strcmp (twist_ftp_command (f), "AUTH TLS\r\n") == 0 && !transfer->done,
             "nothing is sent until the handshake is done");
      twist_ftp_tls_done (f);
      check (strcmp (twist_ftp_command (f), "USER alice\r\n") == 0,
             "the user name goes encrypted");
      feed_session (f, "331 need pass\r\n", split);
      check (strcmp (twist_ftp_command (f), "PASS secret\r\n") == 0, "pass");
      feed_session (f, "230 ok\r\n", split);
      check (strcmp (twist_ftp_command (f), "PBSZ 0\r\n") == 0,
             "the data connection is protected, as on ftps");
      feed_session (f, "200 PBSZ=0\r\n", split);
      check (strcmp (twist_ftp_command (f), "PROT P\r\n") == 0, "PROT P");
      feed_session (f, "200 PROT now Private\r\n", split);
      check (twist_ftp_data_protected (f), "protected once agreed");
      twist_transfer_free (transfer);

      transfer = auth_tls_transfer (TWIST_USE_SSL_ALL, &f);
      feed_session (f, "220 ready\r\n", split);
      feed_session (f, "534 Unavailable\r\n", split);
      check (transfer->done && transfer->result == TWIST_ERR_USE_SSL
             && strcmp (twist_ftp_command (f), "AUTH TLS\r\n") == 0,
             "required and refused is an error, and no USER is sent");
      twist_transfer_free (transfer);

      transfer = auth_tls_transfer (TWIST_USE_SSL_TRY, &f);
      feed_session (f, "220 ready\r\n", split);
      feed_session (f, "534 Unavailable\r\n", split);
      check (strcmp (twist_ftp_command (f), "USER alice\r\n") == 0 && !transfer->done,
             "wanted and refused goes on in the clear");
      feed_session (f, "331 need pass\r\n", split);
      feed_session (f, "230 ok\r\n", split);
      check (strcmp (twist_ftp_command (f), "TYPE I\r\n") == 0,
             "and the data is not protected there");
      twist_transfer_free (transfer);

      transfer = auth_tls_transfer (TWIST_USE_SSL_NONE, &f);
      feed_session (f, "220 ready\r\n", split);
      check (strcmp (twist_ftp_command (f), "USER alice\r\n") == 0,
             "AUTH TLS is not sent unless it is asked for");
      twist_transfer_free (transfer);
    }
  {
    struct twist_ftp *f;
    twist_transfer *transfer = auth_tls_transfer (TWIST_USE_SSL_ALL, &f);

    feed_session (f, "220 ready\r\n", 200);
    feed_session (f, "234 go\r\n331 need pass\r\n", 200);
    check (transfer->done && transfer->result == TWIST_ERR_PROTOCOL
           && strcmp (twist_ftp_command (f), "AUTH TLS\r\n") == 0,
           "bytes in the clear behind the reply to AUTH TLS end the transfer");
    twist_transfer_free (transfer);
  }
}

/* --ftp-ssl-control: the control connection is encrypted (required, as with
   --ssl-reqd) and the data connection is not: PBSZ 0 and PROT C are sent, and
   the transfer goes on with nothing protected.  Asked for with --ssl or
   --ssl-reqd as well, the data connection is protected as well: the stronger
   wins.  A server that will not say yes to PBSZ or PROT C is gone on with,
   since the clear data connection is what was asked for.  */
static twist_transfer *
control_transfer (const char *url, long use_ssl, long control, struct twist_ftp **f)
{
  twist_transfer *transfer = twist_transfer_new ();

  check (twist_url_parse_int (url, &transfer->url) == TWIST_OK, "control url");
  check (twist_transfer_setopt (transfer, TWISTOPT_USE_SSL, use_ssl) == TWIST_OK,
         "control: use ssl");
  check (twist_transfer_setopt (transfer, TWISTOPT_FTP_SSL_CONTROL, control)
         == TWIST_OK, "control: the option");
  *f = twist_ftp_new (transfer, 0);
  check (*f != NULL, "control handle");
  return transfer;
}

static void
test_ftp_ssl_control (void)
{
  size_t splits[2] = { 1, 200 };
  size_t k;

  for (k = 0; k < 2; k++)
    {
      size_t split = splits[k];
      struct twist_ftp *f;
      twist_transfer *transfer;

      /* ftp: AUTH TLS is required, the login is encrypted, the data is clear.  */
      transfer = control_transfer ("ftp://alice:secret@127.0.0.1/f.txt",
                                   TWIST_USE_SSL_NONE, 1, &f);
      feed_session (f, "220 ready\r\n", split);
      check (strcmp (twist_ftp_command (f), "AUTH TLS\r\n") == 0,
             "control: AUTH TLS is asked for");
      feed_session (f, "234 go\r\n", split);
      twist_ftp_tls_done (f);
      check (strcmp (twist_ftp_command (f), "USER alice\r\n") == 0,
             "control: the login comes after the handshake");
      feed_session (f, "331 need pass\r\n230 ok\r\n", split);
      check (strcmp (twist_ftp_command (f), "PBSZ 0\r\n") == 0,
             "control: PBSZ 0 follows the login");
      feed_session (f, "200 PBSZ=0\r\n", split);
      check (strcmp (twist_ftp_command (f), "PROT C\r\n") == 0,
             "control: and PROT C, not PROT P");
      feed_session (f, "200 PROT now Clear\r\n", split);
      check (!twist_ftp_data_protected (f), "control: the data is not protected");
      check (strcmp (twist_ftp_command (f), "TYPE I\r\n") == 0 && !transfer->done,
             "control: and the transfer goes on");
      twist_transfer_free (transfer);

      /* AUTH TLS refused: required, so it is the end.  */
      transfer = control_transfer ("ftp://alice:secret@127.0.0.1/f.txt",
                                   TWIST_USE_SSL_NONE, 1, &f);
      feed_session (f, "220 ready\r\n534 no\r\n", split);
      check (transfer->done && transfer->result == TWIST_ERR_USE_SSL
             && strcmp (twist_ftp_command (f), "AUTH TLS\r\n") == 0,
             "control: a server without TLS ends the transfer, no USER sent");
      twist_transfer_free (transfer);

      /* ftps: the control connection is encrypted already.  */
      transfer = control_transfer ("ftps://127.0.0.1/f.txt", TWIST_USE_SSL_NONE, 1, &f);
      feed_session (f, "220 ready\r\n230 in\r\n200 ok\r\n", split);
      check (strcmp (twist_ftp_command (f), "PROT C\r\n") == 0,
             "control: ftps sends PROT C too");
      feed_session (f, "200 ok\r\n", split);
      check (!twist_ftp_data_protected (f)
             && strcmp (twist_ftp_command (f), "TYPE I\r\n") == 0,
             "control: ftps has a clear data connection");
      twist_transfer_free (transfer);

      /* A server that will not take PBSZ or PROT C: it is what was wanted.  */
      transfer = control_transfer ("ftps://127.0.0.1/f.txt", TWIST_USE_SSL_NONE, 1, &f);
      feed_session (f, "220 ready\r\n230 in\r\n", split);
      feed_session (f, "500 what\r\n", split);
      check (!transfer->done && !twist_ftp_data_protected (f)
             && strcmp (twist_ftp_command (f), "TYPE I\r\n") == 0,
             "control: PBSZ refused is gone on without");
      twist_transfer_free (transfer);
      transfer = control_transfer ("ftps://127.0.0.1/f.txt", TWIST_USE_SSL_NONE, 1, &f);
      feed_session (f, "220 ready\r\n230 in\r\n200 ok\r\n", split);
      feed_session (f, "534 no\r\n", split);
      check (!transfer->done && !twist_ftp_data_protected (f)
             && strcmp (twist_ftp_command (f), "TYPE I\r\n") == 0,
             "control: PROT C refused is gone on without");
      twist_transfer_free (transfer);

      /* --ssl or --ssl-reqd as well: the data connection is protected.  */
      transfer = control_transfer ("ftps://127.0.0.1/f.txt", TWIST_USE_SSL_TRY, 1, &f);
      feed_session (f, "220 ready\r\n230 in\r\n200 ok\r\n", split);
      check (strcmp (twist_ftp_command (f), "PROT P\r\n") == 0,
             "control: with --ssl, PROT P");
      twist_transfer_free (transfer);
      transfer = control_transfer ("ftps://127.0.0.1/f.txt", TWIST_USE_SSL_ALL, 1, &f);
      feed_session (f, "220 ready\r\n230 in\r\n200 ok\r\n", split);
      check (strcmp (twist_ftp_command (f), "PROT P\r\n") == 0,
             "control: with --ssl-reqd, PROT P");
      twist_transfer_free (transfer);

      /* Off: ftp is as it was.  */
      transfer = control_transfer ("ftp://alice:secret@127.0.0.1/f.txt",
                                   TWIST_USE_SSL_NONE, 0, &f);
      feed_session (f, "220 ready\r\n", split);
      check (strcmp (twist_ftp_command (f), "USER alice\r\n") == 0,
             "control: off, AUTH TLS is not sent");
      twist_transfer_free (transfer);
    }
  {
    twist_transfer *transfer = twist_transfer_new ();

    check (twist_transfer_setopt (transfer, TWISTOPT_FTP_SSL_CONTROL, 2L)
           == TWIST_ERR_INVAL, "control: 2 is not a value");
    check (twist_transfer_setopt (transfer, TWISTOPT_FTP_SSL_CONTROL, -1L)
           == TWIST_ERR_INVAL, "control: nor is -1");
    twist_transfer_free (transfer);
  }
}

int
main (void)
{
  test_ftp_ssl_control ();
  test_ftp_parser ();
  test_ftp_session ();
  test_ftp_upload ();
  test_ftps_session ();
  test_ftp_auth_tls ();
  test_ftp_partial ();
  return tests_finish ();
}
