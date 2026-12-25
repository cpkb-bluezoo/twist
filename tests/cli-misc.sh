#!/bin/sh
# Copyright (C) 2026 Chris Burdess <dog@gnu.org>
#
#    This file is part of twist.
#
#    twist is free software: you can redistribute it and/or modify it
#    under the terms of the GNU General Public License as published
#    by the Free Software Foundation, either version 3 of the License, or
#    (at your option) any later version.
#
#    twist is distributed in the hope that it will be useful, but
#    WITHOUT ANY WARRANTY; without even the implied warranty of
#    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
#    General Public License for more details.
#
#    You should have received a copy of the GNU General Public
#    License along with this program.  If not, see
#
# Small things about the tool and the file scheme that are not about any one
# other part, on file:// URLs so that no network is needed: what --help says
# about -k, the mode of directories --create-dirs makes, -O with a name of "-",
# a range and percent-encoding on a file URL, and a file that is not a file.
# The telnet options are checked here too: a bad one ends the transfer before
# it connects, so nothing needs to be listening.

TWIST=${TWIST:-../src/twist}
[ -x "$TWIST" ] || { echo "cli-misc: twist is not built ($TWIST); skipping" >&2; exit 77; }
TWIST=$(cd "$(dirname "$TWIST")" && pwd)/$(basename "$TWIST")

work=$(mktemp -d "${TMPDIR:-/tmp}/twist-misc.XXXXXX") || exit 77
trap 'rm -rf "$work"' EXIT INT TERM
src="$work/src"
mkdir -p "$src" "$work/out"
printf '0123456789' > "$src/digits"
printf 'spaced' > "$src/sp ace.txt"
printf 'dash' > "$src/-"
printf 'a' > "$src/a.txt"

fail=0
check ()
{
  if [ "$1" = ok ]; then
    :
  else
    echo "FAIL $2" >&2
    fail=1
  fi
}
is () { [ "$1" = "$2" ] && echo ok; }
t () { "$TWIST" -s -S "$@" 2>/dev/null; }

# --help tells the truth about -k: it turns the check off.  It said that
# certificates were still checked.
line=$("$TWIST" --help | grep -A2 -e '--insecure')
case $line in
  *"still checked"*) check bad "--help says certificates are still checked with -k" ;;
esac
check "$(printf %s "$line" | grep -qi 'do not check\|not verif' && echo ok)" \
  "--help says -k turns the check off"

# Directories made for -o are 0750 as curl's are, and not 0777 less the mask:
# the tree of a download is not for everyone.
(umask 000; "$TWIST" -s --create-dirs -o "$work/d1/d2/out.txt" "file://$src/a.txt")
mode=$(stat -c %a "$work/d1" 2>/dev/null || stat -f %Lp "$work/d1" 2>/dev/null)
check "$(is "$mode" 750)" "--create-dirs makes directories 0750 (got $mode)"
mode=$(stat -c %a "$work/d1/d2" 2>/dev/null || stat -f %Lp "$work/d1/d2" 2>/dev/null)
check "$(is "$mode" 750)" "all of them (got $mode)"

# -O names the file for the last part of the URL, and for a part that is "-"
# that is a file called "-", not standard output.  -o - is standard output.
cd "$work/out" || exit 77
out=$("$TWIST" -s -O "file://$src/-" 2>/dev/null)
check "$(is "$out" "")" "-O with a name of - writes nothing to standard output"
check "$([ -f ./- ] && [ "$(cat ./-)" = dash ] && echo ok)" \
  "and makes a file called -"
rm -f ./-
check "$(is "$("$TWIST" -s -o - "file://$src/a.txt" 2>/dev/null)" a)" \
  "-o - is standard output"

# A range of a file, as for any other scheme.  It was ignored, and the whole
# file came.
check "$(is "$(t -r 2-5 "file://$src/digits")" 2345)" "-r 2-5"
check "$(is "$(t -r 7- "file://$src/digits")" 789)" "-r 7-"
check "$(is "$(t -r -3 "file://$src/digits")" 789)" "-r -3, the last three"
check "$(is "$(t -r 0-0 "file://$src/digits")" 0)" "-r 0-0, one byte"
check "$(is "$(t -r 8-99 "file://$src/digits")" 89)" "a range past the end stops at it"
t -r 20-30 "file://$src/digits" >/dev/null; st=$?
check "$(is "$st" 33)" "a range that starts past the end is status 33 ($st)"
t -r abc "file://$src/digits" >/dev/null; st=$?
check "$(is "$st" 33)" "a range that is not one is status 33 ($st)"

# A path is percent-decoded, as curl's is, and a NUL is no part of a name.
check "$(is "$(t "file://$src/sp%20ace.txt")" spaced)" "%20 in a file URL"
t "file://$src/a.txt%00.png" >/dev/null; st=$?
check "$(is "$st" 3)" "%00 in a file URL is a malformed URL ($st)"

# A file that is not a regular file is refused, and not waited on.  A FIFO
# with nobody writing blocked the open, for ever, and --max-time did not end
# it.
mkfifo "$work/fifo" 2>/dev/null && {
  timeout 10 "$TWIST" -s --max-time 2 "file://$work/fifo" >/dev/null 2>&1
  st=$?
  check "$([ "$st" != 124 ] && [ "$st" != 0 ] && echo ok)" \
    "a FIFO is refused, not waited on (status $st)"
}

# A telnet option that is not written as it must be is status 49, and one that
# is not an option is 48, both before there is a connection (nothing listens
# on port 1).  Which one is said, and a value that is not ASCII is skipped.
telnet_status ()
{
  "$TWIST" -s -S "$@" telnet://127.0.0.1:1/ </dev/null 2>"$work/err"
  st=$?
}
telnet_status -t foo
check "$(is "$st" 49)" "-t foo is status 49 ($st)"
check "$(grep -q 'foo' "$work/err" && echo ok)" "-t foo says which option"
telnet_status -t WS=bad
check "$(is "$st" 49)" "-t WS=bad is status 49 ($st)"
telnet_status -t WS=0x5
check "$(is "$st" 49)" "-t WS=0x5 is status 49 ($st)"
telnet_status -t FOO=bar
check "$(is "$st" 48)" "-t FOO=bar is status 48 ($st)"
check "$(grep -q 'FOO=bar' "$work/err" && echo ok)" "-t FOO=bar says which option"
telnet_status -t TTYPE=vt100 -t WS=80x24 -t NEW_ENV=A,B -t XDISPLOC=h:0 -t BINARY=0
check "$(is "$st" 7)" "good options go on to connect, and fail there ($st)"
telnet_status --telnet-option ws=80X24
check "$(is "$st" 7)" "--telnet-option, in either case ($st)"
telnet_status -t "TTYPE=caf$(printf '\303\251')"
check "$(is "$st" 7)" "a value with a byte above 127 is skipped ($st)"

# -d is not sent to a telnet server, and does not turn it into anything else.
telnet_status -d hello
check "$(is "$st" 7)" "-d with a telnet URL ($st)"

# Several URLs on one command line, each with its own -o: every one is
# fetched into its own file, in order.  The status is that of the last
# transfer, so a failure between two good ones does not show in it, and a
# failure at the end does.  With --fail-early the first failure ends the run,
# also across --next, and its status is the one reported.
printf 'bee' > "$src/b.txt"
printf 'sea' > "$src/c.txt"
mkdir "$work/multi"
(cd "$work/multi" && t "file://$src/a.txt" -o o1 "file://$src/b.txt" -o o2 \
   "file://$src/c.txt" -o o3; echo $? > st)
check "$(is "$(cat "$work/multi/st")" 0)" "three URLs with -o each: status 0"
check "$(is "$(cat "$work/multi/o1" "$work/multi/o2" "$work/multi/o3" 2>&1)" abeesea)" \
  "three URLs with -o each: three files"
rm -rf "$work/multi"; mkdir "$work/multi"
(cd "$work/multi" && t "file://$src/a.txt" -o o1 "file://$src/none" -o o2 \
   "file://$src/c.txt" -o o3; echo $? > st)
check "$(is "$(cat "$work/multi/st")" 0)" \
  "a failure between two good URLs: the status is the last transfer's"
check "$(is "$(cat "$work/multi/o1" "$work/multi/o3" 2>&1)" asea)" \
  "a failure between two good URLs: both good ones arrive"
rm -rf "$work/multi"; mkdir "$work/multi"
(cd "$work/multi" && t "file://$src/a.txt" -o o1 "file://$src/none" -o o2; echo $? > st)
check "$(is "$(cat "$work/multi/st")" 37)" "a failure last is the status"
rm -rf "$work/multi"; mkdir "$work/multi"
(cd "$work/multi" && t --fail-early "file://$src/a.txt" -o o1 \
   "file://$src/none" -o o2 "file://$src/c.txt" -o o3; echo $? > st)
check "$(is "$(cat "$work/multi/st")" 37)" "--fail-early: the first failure is the status"
check "$([ -f "$work/multi/o1" ] && [ ! -e "$work/multi/o3" ] && echo ok)" \
  "--fail-early: nothing after the failure is fetched"
rm -rf "$work/multi"; mkdir "$work/multi"
(cd "$work/multi" && t --fail-early "file://$src/none" -o o1 --next \
   "file://$src/c.txt" -o o3; echo $? > st)
check "$(is "$(cat "$work/multi/st")" 37)" "--fail-early across --next: the status"
check "$([ ! -e "$work/multi/o3" ] && echo ok)" "--fail-early across --next: stops"
rm -rf "$work/multi"; mkdir "$work/multi"
(cd "$work/multi" && t "file://$src/none" -o o1 --next \
   "file://$src/c.txt" -o o3; echo $? > st)
check "$(is "$(cat "$work/multi/st")" 0)" "without it the next group runs, and its status is the last"
check "$(is "$(cat "$work/multi/o3" 2>&1)" sea)" "and its file arrives"

# -T to a URL that names a directory takes the name of the file, for smb too.
# A complete smb URL with no user is status 67 before any connection is made
# (nothing is listening on port 1 and nothing is tried); one that is not a
# file is a malformed URL, status 3.  So 67 says the name was added, and 3 that
# it was not.  A share is not a directory: with no slash after it, or no share
# at all, there is nothing to add the name to.
smb_up ()
{
  "$TWIST" -s -S -T "$1" "$2" </dev/null >/dev/null 2>&1
  echo $?
}
check "$(is "$(smb_up "$src/a.txt" smb://127.0.0.1:1/share/dir/)" 67)" \
  "-T to an smb directory takes the file's name"
check "$(is "$(smb_up "$src/a.txt" smb://127.0.0.1:1/share/)" 67)" \
  "-T to the top of an smb share takes it too"
check "$(is "$(smb_up "$src/a.txt" smb://127.0.0.1:1/share)" 3)" \
  "a share with no slash is not a directory (3)"
check "$(is "$(smb_up "$src/a.txt" smb://127.0.0.1:1)" 3)" \
  "no share is not a directory (3), and the file is not made the share"
check "$(is "$(smb_up "$src/a.txt" smb://127.0.0.1:1/)" 3)" \
  "an empty share is malformed (3)"
check "$(is "$(smb_up - smb://127.0.0.1:1/share/dir/)" 3)" \
  "-T - has no name to add (3)"
check "$(is "$(smb_up "$src/a.txt" smb://127.0.0.1:1/share/dir/x.txt)" 67)" \
  "a URL that names the file is as it was"

[ $fail = 0 ]
