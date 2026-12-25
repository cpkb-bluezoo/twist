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
#include <foxtrot/status.h>
#include <quickstep/crypto.h>
#include <quickstep/status.h>

static int inited;

/* Set by a test to make twist behave as it does in FIPS mode, which the
   machine the tests run on may not be able to be in.  */
static int fips_forced;

int
twist_fips_active (void)
{
  return __atomic_load_n (&fips_forced, __ATOMIC_RELAXED)
         || gq_crypto_active_profile () == GQ_CRYPTO_FIPS;
}

void
twist_fips_force (int on)
{
  __atomic_store_n (&fips_forced, on, __ATOMIC_RELAXED);
}

/* Start the cryptography under the profile asked for, then the rest.  */
static int
global_init (int fips)
{
  int rc;

  if (inited)
    {
      /* The profile cannot be changed once the cryptography is running, but a
         library that is in FIPS mode already (the system is) has no more to
         be asked.  */
      return fips && !twist_fips_active () ? TWIST_ERR_UNSUPPORTED : TWIST_OK;
    }
  twist_i18n_init ();
  /* The cryptography is started here, once, before the storage pool starts
     threads: quickstep and foxtrot start nothing themselves, and until one
     of them is started everything that needs a cipher or a hash returns
     NOT_STARTED.  They share libgcrypt (or AWS-LC), so the second finds it
     started.  In the default profile a failure is not fatal, as plain HTTP
     needs neither, and foxtrot refuses a libgcrypt that is too old: the
     schemes that need them report it when used.  A FIPS profile that cannot be
     had is another matter: whoever asked for it must not go on without.  A
     library that is in FIPS mode by itself runs the profile whichever is
     asked for.  */
  if (fips)
    {
      if (gq_crypto_start (GQ_CRYPTO_FIPS) != GQ_OK
          || gf_crypto_start (GF_CRYPTO_FIPS) != GF_OK)
        return TWIST_ERR_UNSUPPORTED;
    }
  else
    {
      (void) gq_crypto_start (GQ_CRYPTO_DEFAULT);
      (void) gf_crypto_start (GF_CRYPTO_DEFAULT);
    }
  rc = twist_tls_register ();
  if (rc != TWIST_OK)
    return rc;
  rc = twist_quic_register ();
  if (rc != TWIST_OK)
    return rc;
  inited = 1;
  return TWIST_OK;
}

int
twist_global_init (void)
{
  return global_init (0);
}

int
twist_global_init_fips (void)
{
  return global_init (1);
}

void
twist_global_cleanup (void)
{
  inited = 0;
}
