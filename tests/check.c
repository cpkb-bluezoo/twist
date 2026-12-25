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

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

int failed;

/* ---- no sockets in the unit tests ---- */

static int loopback_skipped;

int
check_loopback (void)
{
  if (getenv ("TWIST_TEST_LOOPBACK") != NULL)
    return 1;
  loopback_skipped++;
  return 0;
}

int
check_loopback_program (void)
{
  if (getenv ("TWIST_TEST_LOOPBACK") != NULL)
    return 1;
  fputs ("skipped: it needs the loopback (make check-loopback)\n", stderr);
  return 0;
}

/* This is the socket that every call from the test and from libtwist finds
   first.  Where the loopback is not allowed a socket of the network, or a
   unix one, is refused and said so; the real call is made as the system call,
   so that nothing else has to be found.  */
int
socket (int domain, int type, int protocol)
{
  if ((domain == AF_INET || domain == AF_INET6 || domain == AF_UNIX)
      && getenv ("TWIST_TEST_LOOPBACK") == NULL)
    {
      fputs ("FAIL a unit test opened a socket: it needs LOOPBACK () "
             "(tests/check.h)\n", stderr);
      failed = 1;
      errno = EACCES;
      return -1;
    }
  return (int) syscall (SYS_socket, domain, type, protocol);
}

/* quickstep and foxtrot start no cryptography of their own, and fail with
   NOT_STARTED until it is, so a program does that once, before it has a thread
   (twist_global_init).  A test is one: do it here, ahead of main, for every
   test that is linked with this file.  */
static void check_start (void) __attribute__ ((constructor));

static void
check_start (void)
{
  twist_global_init ();
}

void
check (int cond, const char *what)
{
  if (!cond)
    {
      fprintf (stderr, "FAIL %s\n", what);
      failed = 1;
    }
}

void
check_job_done (struct twist_transfer *transfer, int result, void *user)
{
  struct check_job *job = user;

  (void) transfer;
  job->result = result;
  job->done = 1;
  job->calls++;
}

int
check_pump (struct twist_runtime *runtime, struct check_job *job, int ms)
{
  struct timespec t0, t1;

  clock_gettime (CLOCK_MONOTONIC, &t0);
  while (!job->done)
    {
      twist_runtime_run_once (runtime, 5);
      clock_gettime (CLOCK_MONOTONIC, &t1);
      if ((t1.tv_sec - t0.tv_sec) * 1000
          + (t1.tv_nsec - t0.tv_nsec) / 1000000 >= ms)
        break;
    }
  return job->done;
}

int
check_perform_in (struct twist_runtime *runtime,
                  struct twist_transfer *transfer)
{
  struct check_job job = { 0, TWIST_ERR_CONNECT, 0 };
  int rc;

  /* Let the loop see what happened to the connections kept since the last
     transfer, so that one the server has closed is not taken.  */
  twist_runtime_run_once (runtime, 0);
  rc = twist_runtime_start (runtime, transfer, check_job_done, &job);
  if (rc != TWIST_OK)
    return rc;
  while (!job.done)
    {
      rc = twist_runtime_run_once (runtime, -1);
      if (rc != TWIST_OK)
        {
          twist_runtime_cancel (runtime, transfer);
          twist_runtime_run_once (runtime, 0);
          if (!job.done)
            return rc;
        }
    }
  return job.result;
}

int
check_perform (struct twist_transfer *transfer)
{
  struct twist_runtime *runtime = twist_runtime_new ();
  int rc;

  if (runtime == NULL)
    return TWIST_ERR_NOMEM;
  rc = check_perform_in (runtime, transfer);
  twist_runtime_free (runtime);
  return rc;
}

int
tests_finish (void)
{
  if (loopback_skipped > 0)
    fprintf (stderr, "%d tests skipped: they need the loopback "
             "(make check-loopback)\n", loopback_skipped);
  if (failed)
    {
      fprintf (stderr, "unit tests failed\n");
      return 1;
    }
  return 0;
}
