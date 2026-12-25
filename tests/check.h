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

#ifndef TWIST_TEST_CHECK_H
#define TWIST_TEST_CHECK_H

struct twist_transfer;
struct twist_runtime;

extern int failed;

void check (int cond, const char *what);
int tests_finish (void);

/* The unit tests do no I/O of their own, not even on the loopback: they feed
   a handler bytes and read what it sends.  A test that has to have a socket
   (a server on a thread, a datagram endpoint, a unix socket) runs only under
   'make check-loopback', which sets TWIST_TEST_LOOPBACK; in 'make check' it is
   skipped, and said to be.  A socket opened without it is refused (check.c
   defines socket), so a test that forgets fails and does not slip in.
   socketpair and pipes are not sockets of the network and are not refused.  */
int check_loopback (void);
/* Run CALL, a test that needs a socket, if this run allows one.  */
#define LOOPBACK(call) \
  do { if (check_loopback ()) call; } while (0)
/* A program that is nothing but such tests: from the start of main.  */
#define REQUIRE_LOOPBACK() \
  do { if (!check_loopback_program ()) return 77; } while (0)
int check_loopback_program (void);

/* The end of a transfer that was started with check_job_done as its callback:
   whether it has ended, how, and how many times the callback was called.  */
struct check_job
{
  int done;
  int result;
  int calls;
};

void check_job_done (struct twist_transfer *transfer, int result, void *user);

/* Run the loop, a little at a time, until JOB is done or MS milliseconds have
   passed.  Returns whether it is.  */
int check_pump (struct twist_runtime *runtime, struct check_job *job, int ms);

/* Run one transfer to its end and return its result.  The first makes a
   runtime of its own and frees it; the second runs on one that is given and
   leaves it, with its kept connections and names, for the next.  A test that
   needs to see the transfer while it runs drives the runtime itself.  */
int check_perform (struct twist_transfer *transfer);
int check_perform_in (struct twist_runtime *runtime,
                      struct twist_transfer *transfer);

#endif
