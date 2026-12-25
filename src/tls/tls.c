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
#include <quickstep/status.h>
#include <quickstep/tlsauto.h>
#include <quickstep/trust.h>

#include <stdlib.h>
#include <string.h>

struct twist_tls
{
  gq_tlsauto *tls;
  gq_trust *trust;
  struct twist_client_auth *auth;
  gq_slice alpn[2];
  uint8_t alpn_mem[2][16];
  size_t n_alpn;
  char *server_name;
  /* The last session ticket the server gave, for a connection that resumes
     it, and a copy of the one this connection offered (the handshake is given
     a pointer to it, so it must outlive the handshake and not change under
     it).  Both are secrets.  */
  gq_tls_session session;
  int have_session;
  int session_tls12;		/* The session is of a TLS 1.2 connection.  */
  gq_tls_session offered;
  /* A second name the certificate must be valid for, or NULL.  */
  char *also_name;
};

/* Both names, against the same authorities: what verify_peer is when a
   second name is required (the built-in check covers one).  */
static int
tls_verify_names (void *user, const gq_slice *chain, size_t n,
                  const char *server_name)
{
  struct twist_tls *t = twist_connection_tls (user);

  (void) server_name;
  if (t == NULL)
    return -1;
  return twist_verify_chain_names (t->trust, chain, n, t->server_name,
                                   t->also_name,
                                   twist_loop_now_ns (twist_connection_loop (user))
                                   / 1000000000u);
}

static int
tls_write (void *user, const uint8_t *data, size_t len)
{
  struct twist_connection *c = user;

  return twist_connection_queue_out (c, data, len) == TWIST_OK ? 0 : -1;
}

static int
tls_data (void *user, const uint8_t *data, size_t len)
{
  twist_connection_deliver_app (user, data, len);
  return 0;
}

static int
tls_connected (void *user, const gq_tls_info *info)
{
  const char *alpn = "";
  size_t n = 0;

  if (twist_client_auth_missing (info))
    return -1;
  if (info != NULL && info->alpn_len > 0)
    {
      alpn = (const char *) info->alpn;
      n = info->alpn_len;
    }
  twist_connection_set_alpn (user, alpn, n);
  return 0;
}

static int
tls_ticket (void *user, const gq_tls_ticket *ticket)
{
  struct twist_tls *t = twist_connection_tls (user);

  /* Kept for a connection that resumes this one's session.  A ticket too
     large to keep is not an error: that connection does a full handshake.  */
  if (t != NULL && ticket != NULL)
    {
      gq_tls_session_wipe (&t->session);
      t->have_session = gq_tls_session_store (&t->session, ticket) == GQ_OK;
      /* TLS 1.3 names its suites 0x13xx.  A session of any other is of TLS
         1.2, which only the TLS 1.2 engine can resume.  */
      t->session_tls12 = (ticket->cipher_suite & 0xff00) != 0x1300;
      /* quickstep offers a session only to the name it was verified for, and
         a session with none is never offered.  */
      if (t->have_session && t->server_name != NULL
          && gq_tls_session_bind_server_name (&t->session, t->server_name)
             != GQ_OK)
        t->have_session = 0;
    }
  return 0;
}

static int
tls_early (void *user, const uint8_t *data, size_t len)
{
  (void) user;
  (void) data;
  (void) len;
  return 0;
}

static void
tls_early_result (void *user, int accepted)
{
  (void) user;
  (void) accepted;
}

static void
tls_closed (void *user, int error, int alert)
{
  (void) alert;
  twist_connection_fail (user, error == 0 ? TWIST_OK : TWIST_ERR_TLS);
}

static void
tls_free (void *p)
{
  struct twist_tls *t = p;

  if (t == NULL)
    return;
  gq_tlsauto_free (t->tls);
  gq_tls_session_wipe (&t->session);
  gq_tls_session_wipe (&t->offered);
  gq_trust_free (t->trust);
  twist_client_auth_free (t->auth);
  free (t->server_name);
  free (t->also_name);
  free (t);
}

static int
tls_start (struct twist_connection *conn, const struct twist_tls_want *want)
{
  struct twist_tls *t;
  gq_tls_config cfg;
  gq_tlsconn_events ev;
  size_t i;
  unsigned versions = 0;	/* Both, unless a session says otherwise.  */
  int rc;

  if (conn == NULL || want == NULL)
    return TWIST_ERR_INVAL;
  t = calloc (1, sizeof *t);
  if (t == NULL)
    return TWIST_ERR_NOMEM;
  if (gq_trust_new (&t->trust) != GQ_OK)
    {
      free (t);
      return TWIST_ERR_TLS;
    }
  rc = twist_trust_load (t->trust, want->cafile, want->capath, want->verify);
  if (rc != TWIST_OK)
    {
      tls_free (t);
      return rc;
    }
  t->server_name = twist_strdup (want->server_name);
  if (want->also_name != NULL)
    {
      t->also_name = twist_strdup (want->also_name);
      if (t->also_name == NULL)
        {
          tls_free (t);
          return TWIST_ERR_NOMEM;
        }
    }
  for (i = 0; i < want->n_alpn && i < 2; i++)
    {
      size_t n = strlen (want->alpn[i]);
      if (n > sizeof t->alpn_mem[i])
        n = sizeof t->alpn_mem[i];
      memcpy (t->alpn_mem[i], want->alpn[i], n);
      t->alpn[i].data = t->alpn_mem[i];
      t->alpn[i].len = n;
      t->n_alpn++;
    }
  rc = twist_client_auth_load (&t->auth, want->certfile, want->keyfile);
  if (rc != TWIST_OK)
    {
      tls_free (t);
      return rc;
    }
  memset (&cfg, 0, sizeof cfg);
  cfg.server_name = t->server_name;
  cfg.alpn = t->n_alpn > 0 ? t->alpn : NULL;
  cfg.n_alpn = t->n_alpn;
  cfg.trust = t->trust;
  if (twist_keylog_wanted ())
    cfg.keylog = twist_keylog_write;
  twist_client_auth_apply (t->auth, &cfg);
  if (want->resume_from != NULL)
    {
      struct twist_tls *from = twist_connection_tls (want->resume_from);

      if (from != NULL && from->have_session)
        {
          t->offered = from->session;
          cfg.resume = &t->offered;
          /* The client that offers both versions in one hello can offer a
             TLS 1.3 ticket in it, and no TLS 1.2 one: the engine it hands over
             to starts again with none.  So a connection that resumes a TLS 1.2
             session speaks TLS 1.2 from its first byte, which is the version
             the server chose for the connection the session came from.  */
          if (from->session_tls12)
            versions = GQ_TLSAUTO_TLS12;
        }
    }
  /* What the user allows: a session of a version that is not allowed does not
     come to this, as it was made under the same limit.  */
  if (want->versions == TWIST_TLS_V12)
    versions = GQ_TLSAUTO_TLS12;
  else if (want->versions == TWIST_TLS_V13)
    versions = GQ_TLSAUTO_TLS13;
  memset (&ev, 0, sizeof ev);
  ev.user = conn;
  ev.write = tls_write;
  ev.data = tls_data;
  ev.connected = tls_connected;
  ev.ticket = tls_ticket;
  ev.early_data = tls_early;
  ev.early_data_result = tls_early_result;
  ev.closed = tls_closed;
  /* -k: the chain is not looked at.  */
  if (!want->verify)
    ev.verify_peer = twist_verify_accept;
  else if (t->also_name != NULL)
    ev.verify_peer = tls_verify_names;
  rc = gq_tlsauto_client_new (&t->tls, &cfg, &ev, versions);
  if (rc != GQ_OK)
    {
      tls_free (t);
      return TWIST_ERR_TLS;
    }
  twist_connection_set_tls (conn, t, tls_free);
  if (gq_tlsauto_start (t->tls, twist_loop_now_ns (twist_connection_loop (conn)))
      != GQ_OK)
    return TWIST_ERR_TLS;
  return TWIST_OK;
}

static int
tls_receive (struct twist_connection *conn, const uint8_t *data, size_t len)
{
  struct twist_tls *t = twist_connection_tls (conn);

  if (t == NULL || t->tls == NULL)
    return TWIST_ERR_TLS;
  if (len == 0)
    return TWIST_OK;
  if (gq_tlsauto_receive (t->tls, data, len,
                          twist_loop_now_ns (twist_connection_loop (conn)))
      != GQ_OK)
    return TWIST_ERR_TLS;
  return TWIST_OK;
}

static int
tls_send_plain (struct twist_connection *conn, const uint8_t *data, size_t len)
{
  struct twist_tls *t = twist_connection_tls (conn);

  if (t == NULL || t->tls == NULL)
    return TWIST_ERR_TLS;
  if (gq_tlsauto_send (t->tls, data, len) != GQ_OK)
    return TWIST_ERR_TLS;
  return TWIST_OK;
}

static int
tls_eof (struct twist_connection *conn)
{
  struct twist_tls *t = twist_connection_tls (conn);

  if (t == NULL || t->tls == NULL)
    return TWIST_OK;
  return gq_tlsauto_eof (t->tls) == GQ_OK ? TWIST_OK : TWIST_ERR_TLS;
}

int
twist_tls_register (void)
{
  twist_tls_eof_fn = tls_eof;
  twist_tls_start_fn = tls_start;
  twist_tls_receive_fn = tls_receive;
  twist_tls_send_plain_fn = tls_send_plain;
  return TWIST_OK;
}
