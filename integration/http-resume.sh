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

# -C over http: a download goes on at the end of the file that it is written
# to, and asks for the rest with a Range.  What each answer comes to is what
# the curl tool (8.5.0) does against the same server: the rest of the file
# from a 206 that starts at the offset; status 33 and nothing written for a
# 200, or a 206 that starts elsewhere or does not say where; and status 0 and
# nothing written for a 416, with -f too.  -C replaces -r.  The meter says
# where it resumes and counts only what is sent.  An upload is refused, and so
# is -C - with no file to look at; curl goes on with both, and these two checks
# are where twist keeps to less (everything above them is the same for curl:
# TWIST=$(command -v curl) runs them).
# Skips, with status 77, without python3 or twist.

TWIST=${TWIST:-../src/twist}
skip ()
{
  echo "http-resume: $1; skipping" >&2
  exit 77
}
command -v python3 >/dev/null 2>&1 || skip "no python3"
[ -x "$TWIST" ] || skip "twist is not built ($TWIST)"
TWIST=$(cd "$(dirname "$TWIST")" && pwd)/$(basename "$TWIST")

work=$(mktemp -d "${TMPDIR:-/tmp}/twist-http-resume.XXXXXX") || skip "no temp dir"
server_pid=
cleanup ()
{
  [ -n "$server_pid" ] && kill "$server_pid" 2>/dev/null
  rm -rf "$work"
}
trap cleanup EXIT INT TERM

fail=0
check ()
{
  if [ "$1" = ok ]; then :; else echo "FAIL $2" >&2; fail=1; fi
}
is ()
{
  [ "$1" = "$2" ] && echo ok
}

cat > "$work/server.py" <<'PY'
import http.server, re, sys

DATA = bytes((i * 7 + 3) % 251 for i in range(1000))
LOG = sys.argv[1]

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a):
        pass
    def send(self, code, body, hdrs=()):
        self.send_response(code)
        for k, v in hdrs:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        rng = self.headers.get("Range")
        with open(LOG, "a") as f:
            f.write("%s Range=%s\n" % (self.path, rng))
        mode = self.path.lstrip("/")
        if mode == "redir":
            self.send(302, b"", [("Location", "/ok")])
            return
        m = re.match(r"bytes=(\d+)-(\d*)$", rng or "")
        if mode == "ignore" or not m:
            self.send(200, DATA)
            return
        a = int(m.group(1))
        b = int(m.group(2)) if m.group(2) else len(DATA) - 1
        b = min(b, len(DATA) - 1)
        if a >= len(DATA):
            self.send(416, b"", [("Content-Range", "bytes */%d" % len(DATA))])
        elif mode == "416body":
            self.send(416, b"nope", [("Content-Range", "bytes */%d" % len(DATA))])
        elif mode == "416nocr":
            self.send(416, b"", [])
        elif mode == "bad":
            self.send(206, DATA[a + 1:b + 1],
                      [("Content-Range", "bytes %d-%d/%d" % (a + 1, b, len(DATA)))])
        elif mode == "norange206":
            self.send(206, DATA[a:b + 1])
        else:
            self.send(206, DATA[a:b + 1],
                      [("Content-Range", "bytes %d-%d/%d" % (a, b, len(DATA)))])

class S(http.server.ThreadingHTTPServer):
    daemon_threads = True

s = S(("127.0.0.1", 0), H)
print(s.server_address[1], flush=True)
s.serve_forever()
PY
python3 -I -c "
import sys
sys.stdout.buffer.write(bytes((i * 7 + 3) % 251 for i in range(1000)))" > "$work/full"
: > "$work/log"
python3 -I "$work/server.py" "$work/log" > "$work/port" 2>/dev/null &
server_pid=$!
n=0
while [ ! -s "$work/port" ] && [ $n -lt 50 ]; do sleep 0.1; n=$((n + 1)); done
port=$(cat "$work/port")
[ -n "$port" ] || skip "no server"
u=http://127.0.0.1:$port
cd "$work" || skip "no work dir"

# have SIZE: out holds the first SIZE bytes of the file, or does not exist.
have ()
{
  rm -f out
  [ "$1" = none ] || head -c "$1" full > out
  : > log
}
# what NAME HAVE EXPECTED-STATUS EXPECTED-SIZE EXPECTED-LOG ARGS...
what ()
{
  name=$1; sz=$2; st_want=$3; size_want=$4; log_want=$5
  shift 5
  have "$sz"
  "$TWIST" -s -S -o out "$@" 2>/dev/null
  st=$?
  size=$(stat -c %s out 2>/dev/null || echo none)
  check "$(is "$st" "$st_want")" "$name: status $st_want ($st)"
  check "$(is "$size" "$size_want")" "$name: $size_want bytes ($size)"
  [ "$size" = none ] || check "$(head -c "$size" full | cmp -s - out && echo ok)" \
    "$name: it is the start of the file"
  check "$(is "$(tr '\n' ' ' < log)" "$log_want")" \
    "$name: asked [$(tr '\n' ' ' < log)]"
}

what "-C 300"                    300  0 1000 "/ok Range=bytes=300- "  -C 300 "$u/ok"
what "-C - with 300"             300  0 1000 "/ok Range=bytes=300- "  -C - "$u/ok"
what "-C - with a whole file"   1000  0 1000 "/ok Range=bytes=1000- " -C - "$u/ok"
what "-C - with no file"        none  0 1000 "/ok Range=None "        -C - "$u/ok"
what "-C 0"                     none  0 1000 "/ok Range=None "        -C 0 "$u/ok"
what "-C beyond the end"        1000  0 1000 "/ok Range=bytes=2000- " -C 2000 "$u/ok"
what "a server that ignores it"  300 33  300 "/ignore Range=bytes=300- " -C 300 "$u/ignore"
what "a 206 from another place"  300 33  300 "/bad Range=bytes=300- "   -C 300 "$u/bad"
what "a 206 that says no place"  300 33  300 "/norange206 Range=bytes=300- " -C 300 "$u/norange206"
what "a 416 with a body"        1000  0 1000 "/416body Range=bytes=1000- " -C 1000 "$u/416body"
what "a 416 with no range"      1000  0 1000 "/416nocr Range=bytes=1000- " -C 1000 "$u/416nocr"
what "a 416 with -f"            1000  0 1000 "/ok Range=bytes=1000- " -f -C - "$u/ok"
what "-C with -r"                300  0 1000 "/ok Range=bytes=300- "  -C 300 -r 0-9 "$u/ok"
what "-C through a redirect"     300  0 1000 \
  "/redir Range=bytes=300- /ok Range=bytes=300- " -L -C 300 "$u/redir"

# The meter says where it resumes, and counts what is sent, not the file.
have 300
"$TWIST" -C 300 -o out "$u/ok" 2> meter
check "$(grep -q '^\*\* Resuming transfer from byte position 300' meter && echo ok)" \
  "the meter says where it resumes"
check "$(tr '\r' '\n' < meter | tail -n 1 | grep -q '100   700  100   700' && echo ok)" \
  "and counts the 700 bytes that were sent"

# -C - has to have a file to look at; an upload is not continued over http.
"$TWIST" -s -C - "$u/ok" >/dev/null 2>&1; st=$?
check "$(is "$st" 2)" "-C - with no output file is status 2 ($st)"
printf 'abc' > up
"$TWIST" -s -C 1 -T up "$u/ok" >/dev/null 2>&1; st=$?
check "$(is "$st" 2)" "an upload with -C is status 2 ($st)"

[ $fail = 0 ]
