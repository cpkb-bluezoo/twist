#!/bin/sh
# Copyright (C) 2026 Chris Burdess <dog@gnu.org>
#
# This file is part of twist.
#
# twist is free software: you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published
# by the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# twist is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# General Public License for more details.
#
# You should have received a copy of the GNU General Public
# License along with this program.  If not, see
# <https://www.gnu.org/licenses/>.

# Who looks up the name of the target when a proxy is used.  A proxy that is
# told the name (CONNECT, SOCKS5 with the name left to the proxy, socks5h)
# looks it up, and it may be a name that only the proxy knows: the client does
# not ask for it, and the transfer is made.  A SOCKS5 proxy that is given an
# address (socks5) has had the name looked up by the client, which cannot, and
# the transfer fails.  The proxy is proxy-peer.py in its "any"
# mode, which opens a tunnel to an origin of python's on the loopback for any
# name it is asked for.  Run with TWIST=curl, the same results are the oracle.
# Skips, with status 77, without python3 or twist.

TWIST=${TWIST:-../src/twist}
here=$(cd "$(dirname "$0")" && pwd)
skip ()
{
  echo "proxy-resolve: $1; skipping" >&2
  exit 77
}
command -v python3 >/dev/null 2>&1 || skip "no python3"
command -v "$TWIST" >/dev/null 2>&1 || [ -x "$TWIST" ] || skip "twist is not built ($TWIST)"

work=$(mktemp -d "${TMPDIR:-/tmp}/twist-proxy-resolve.XXXXXX") || skip "no temp dir"
pids=
cleanup ()
{
  for p in $pids; do kill "$p" 2>/dev/null; done
  rm -rf "$work"
}
trap cleanup EXIT INT TERM

fail=0
check ()
{
  if [ "$1" = ok ]; then :; else echo "FAIL $2" >&2; fail=1; fi
}
is () { [ "$1" = "$2" ] && echo ok; }

for v in http_proxy HTTP_PROXY https_proxy HTTPS_PROXY all_proxy ALL_PROXY \
         no_proxy NO_PROXY; do
  unset $v
done

cat > "$work/origin.py" <<'PY'
import http.server, sys

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def do_GET(self):
        body = b'origin'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass

s = http.server.HTTPServer(('127.0.0.1', 0), H)
print(s.server_address[1], flush=True)
s.serve_forever()
PY

# start NAME KIND: a server, its port in $work/NAME.port.
start ()
{
  case $2 in
    origin) python3 -I "$work/origin.py" > "$work/$1.port" 2>/dev/null & ;;
    *) python3 -I "$here/proxy-peer.py" "$2" any "$work/$1.port" "$work/$1.log" \
         2>/dev/null & ;;
  esac
  pids="$pids $!"
  i=0
  while [ ! -s "$work/$1.port" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
  [ -s "$work/$1.port" ] || skip "$1 did not start"
}
start origin origin
start connect http
start socks socks
o=$(cat "$work/origin.port")
c=$(cat "$work/connect.port")
k=$(cat "$work/socks.port")
name=only-the-proxy-knows.invalid

get () { timeout 20 "$TWIST" -s -S "$@" 2>/dev/null; }
status () { timeout 20 "$TWIST" -s -S -o /dev/null "$@" 2>/dev/null; echo $?; }

# CONNECT: the name goes to the proxy, which makes the connection.
: > "$work/connect.log"
check "$(is "$(get -p -x "http://127.0.0.1:$c" "http://$name:$o/")" origin)" \
  "a name that only the proxy knows is reached through CONNECT"
check "$(is "$(cat "$work/connect.log")" "CONNECT $name:$o")" \
  "and the proxy was asked for that name"

# SOCKS5, the name left to the proxy.
: > "$work/socks.log"
check "$(is "$(get -x "socks5h://127.0.0.1:$k" "http://$name:$o/")" origin)" \
  "and through socks5h"
check "$(is "$(cat "$work/socks.log")" "CONNECT atyp3 $name:$o")" \
  "which was given the name"

# SOCKS5 with the client's lookup: the name cannot be had, so the transfer
# fails and the proxy is not asked.  (twist says 6, the curl tool 97.)
: > "$work/socks.log"
rc=$(status -x "socks5://127.0.0.1:$k" "http://$name:$o/")
check "$([ "$rc" != 0 ] && echo ok)" \
  "socks5 looks the name up here, and a name that cannot be is a failure ($rc)"
check "$([ ! -s "$work/socks.log" ] && echo ok)" "and the proxy is not asked"

# A proxy with the name of the target is reached all the same.
check "$(is "$(get -p -x "http://localhost:$c" "http://localhost:$o/")" origin)" \
  "a proxy with the name of the target is reached"

exit $fail
