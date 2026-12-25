## Process this file with automake to produce Makefile.in
##
## Copyright (C) 2026 Chris Burdess <dog@gnu.org>
##
## This file is part of twist.
##
## twist is free software: you can redistribute it and/or modify it
## under the terms of the GNU General Public License as published
## by the Free Software Foundation, either version 3 of the License, or
## (at your option) any later version.
##
## twist is distributed in the hope that it will be useful, but
## WITHOUT ANY WARRANTY; without even the implied warranty of
## MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
## General Public License for more details.
##
## You should have received a copy of the GNU General Public
## License along with this program.  If not, see
## <https://www.gnu.org/licenses/>.

ACLOCAL_AMFLAGS = -I m4
SUBDIRS = po src doc tests
DIST_SUBDIRS = $(SUBDIRS) integration fuzz

include_HEADERS = include/twist.h

pkgconfigdir = $(libdir)/pkgconfig
pkgconfig_DATA = twist.pc

EXTRA_DIST = HACKING ARCHITECTURE.md TODO build-aux/config.rpath \
  bench/README bench/bench.py bench/nginx.conf.in bench/rusage.c bench/run.sh

## integration/ is distributed but not built by 'make check'.
.PHONY: check-integration check-loopback check-lab check-fuzz
check-integration:
	cd integration && $(MAKE) $(AM_MAKEFLAGS) check

## The unit tests that need a socket on the loopback; 'make check' skips them.
check-loopback:
	cd tests && $(MAKE) $(AM_MAKEFLAGS) check-loopback

## The same tests in a podman container with every peer installed and no
## network; a skip is a failure there.  See HACKING.
check-lab:
	$(top_srcdir)/integration/lab.sh

## fuzz/ is distributed too; this runs the inputs that once found a bug.
check-fuzz:
	cd fuzz && $(MAKE) $(AM_MAKEFLAGS) check-fuzz
