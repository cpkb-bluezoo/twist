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

#include <foxtrot/crypto.h>
#include <quickstep/crypto.h>

static int inited;

int
twist_global_init (void)
{
  int rc;

  if (inited)
    return TWIST_OK;
  twist_i18n_init ();
  /* The cryptography is started here, once, before the storage pool starts
     threads: quickstep and foxtrot start nothing themselves, and until one
     of them is started everything that needs a cipher or a hash returns
     NOT_STARTED.  They share libgcrypt (or AWS-LC), so the second finds it
     started.  A failure is not fatal, as plain HTTP needs neither, and foxtrot
     refuses a libgcrypt that is too old: the schemes that need them report it
     when used.  */
  (void) gq_crypto_start (GQ_CRYPTO_DEFAULT);
  (void) gf_crypto_start (GF_CRYPTO_DEFAULT);
  rc = twist_tls_register ();
  if (rc != TWIST_OK)
    return rc;
  rc = twist_quic_register ();
  if (rc != TWIST_OK)
    return rc;
  inited = 1;
  return TWIST_OK;
}

void
twist_global_cleanup (void)
{
  inited = 0;
}
