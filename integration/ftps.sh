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

# ftps:// against an FTPS server of python's (implicit TLS on the control
# connection): the data connection must be protected as well (RFC 4217,
# PBSZ 0 and PROT P), verified like the control connection, and a server that
# will not protect it ends the transfer, and one that requires the data
# connection to resume the control session is satisfied.  The server takes the data
# connection when it is asked for the file, answers 150, and only then
# starts TLS on it, as vsftpd does, and records what it saw in a log.
# Through an http:// proxy and a socks5:// one (proxy-peer.py), the control
# connection and the data connection are tunnels, and TLS runs on each.
# Skips, with status 77, without python3, openssl or twist.

TWIST=${TWIST:-../src/twist}
here=$(cd "$(dirname "$0")" && pwd)
skip ()
{
  echo "ftps: $1; skipping" >&2
  exit 77
}
command -v python3 >/dev/null 2>&1 || skip "no python3"
command -v openssl >/dev/null 2>&1 || skip "no openssl"
[ -x "$TWIST" ] || skip "twist is not built ($TWIST)"

work=$(mktemp -d "${TMPDIR:-/tmp}/twist-ftps.XXXXXX") || skip "no temp dir"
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
  if [ "$1" = ok ]; then
    :
  else
    echo "FAIL $2" >&2
    fail=1
  fi
}
is () { [ "$1" = "$2" ] && echo ok; }

mkcert ()
{
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/$1-key.pem" \
    -out "$work/$1-cert.pem" -days 2 -subj "/CN=127.0.0.1" \
    -addext "subjectAltName=IP:127.0.0.1" \
    -addext "basicConstraints=critical,CA:TRUE" >/dev/null 2>&1 \
    || skip "openssl cannot make a certificate"
}
mkcert good
mkcert other

cat > "$work/server.py" <<'PY'
import socket, ssl, sys, threading

cert, key, log, mode, data_cert, data_key = sys.argv[1:7]
HELLO = b"hello over ftps\n"
BIG = (b"0123456789abcdef" * 4096) * 5          # 327680 bytes

def note(text):
    with open(log, "a") as f:
        f.write(text + "\n")

# A mode with "12" in its name serves TLS 1.2 only, one with "noticket" issues
# no session ticket, and "reuse" ones refuse a data connection that did not
# resume the session of the control connection.
tls12 = "12" in mode
need_reuse = mode.startswith("reuse") or mode.endswith("-reuse")
shared = need_reuse or mode in ("tls12", "noticket12")

def context(c, k):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(c, k)
    if tls12:
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    if "noticket" in mode:
        ctx.options |= ssl.OP_NO_TICKET
    return ctx

ctl_ctx = context(cert, key)
# "reuse" is vsftpd's default: the data connection has to resume the session
# of the control connection, so both are served by one context (one set of
# ticket keys), and one that does not resume is refused.
data_ctx = ctl_ctx if shared else context(data_cert, data_key)

def readline(sock):
    buf = b""
    while not buf.endswith(b"\r\n"):
        c = sock.recv(1)
        if not c:
            return None
        buf += c
    return buf[:-2].decode("latin-1")

def session(raw):
    try:
        conn = ctl_ctx.wrap_socket(raw, server_side=True)
    except (ssl.SSLError, OSError):
        raw.close()
        return
    def say(s):
        conn.sendall(s.encode() + b"\r\n")
    say("220 ready")
    pbsz = prot = False
    lst = None
    while True:
        line = readline(conn)
        if line is None:
            break
        note("cmd " + line.split(" ")[0] + (" " + line.split(" ", 1)[1] if " " in line and not line.startswith("PASS") else ""))
        verb = line.split(" ")[0].upper()
        arg = line.split(" ", 1)[1] if " " in line else ""
        if verb == "USER":
            say("331 password")
        elif verb == "PASS":
            say("230 in")
        elif verb == "PBSZ":
            pbsz = True
            say("200 PBSZ=0")
        elif verb == "PROT":
            if mode == "refuse":
                say("534 Request denied for policy reasons.")
            elif not pbsz:
                say("503 PBSZ first")
            else:
                prot = arg == "P"
                say("200 PROT now " + ("Private" if prot else "Clear"))
        elif verb == "TYPE":
            say("200 type")
        elif verb == "PASV":
            say("500 no")
        elif verb == "EPSV":
            lst = socket.socket()
            lst.bind(("127.0.0.1", 0))
            lst.listen(1)
            say("229 Entering Extended Passive Mode (|||%d|)" % lst.getsockname()[1])
        elif verb in ("RETR", "LIST"):
            body = BIG if arg == "big" else HELLO
            if verb == "LIST":
                body = b"-rw-r--r-- 1 u g 16 Jan 1 00:00 hello\r\n"
            lst.settimeout(5)
            try:
                d, _ = lst.accept()
            except OSError:
                say("425 no data connection")
                continue
            # "nocn" and "clean" give no size, so that only how the data
            # connection ends can say whether the file is whole: "nocn" ends it
            # as an attacker on the path can, with a FIN and no close_notify,
            # and "clean" with one.  "short" names a size that it then does not
            # send, but ends cleanly.
            if arg in ("nocn", "clean"):
                say("150 Opening data connection.")
            elif arg == "short":
                say("150 Opening data connection (%d bytes)." % (len(body) + 100))
            else:
                say("150 Opening data connection (%d bytes)." % len(body))
            try:
                if prot:
                    d.settimeout(5)
                    d = data_ctx.wrap_socket(d, server_side=True)
                    note("data tls %s reused=%s" % (d.version(), d.session_reused))
                    if need_reuse and not d.session_reused:
                        d.close()
                        say("522 SSL connection failed; session reuse required")
                        continue
                else:
                    note("data plain")
                d.sendall(body)
                if prot and arg != "nocn":
                    d = d.unwrap()
                d.close()
                say("226 done")
            except (ssl.SSLError, OSError) as e:
                note("data failed")
                try: d.close()
                except OSError: pass
                say("425 data failed")
        elif verb == "QUIT":
            say("221 bye")
            break
        else:
            say("502 no")
    conn.close()

srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
srv.listen(5)
print(srv.getsockname()[1], flush=True)
while True:
    raw, _ = srv.accept()
    threading.Thread(target=session, args=(raw,), daemon=True).start()
PY

# start NAME MODE DATA-CERT-NAME: a server on a new port; its log is NAME.log.
port=
start ()
{
  : > "$work/$1.log"
  python3 -I "$work/server.py" "$work/good-cert.pem" "$work/good-key.pem" \
    "$work/$1.log" "$2" "$work/$3-cert.pem" "$work/$3-key.pem" \
    > "$work/$1.port" 2>/dev/null &
  pids="$pids $!"
  i=0
  while [ ! -s "$work/$1.port" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
  port=$(cat "$work/$1.port")
  [ -n "$port" ] || skip "the server did not start"
}

for v in ftp_proxy FTP_PROXY all_proxy ALL_PROXY no_proxy NO_PROXY \
         SSL_CERT_FILE SSL_CERT_DIR TWIST_CA_BUNDLE SSLKEYLOGFILE; do
  unset $v
done
ca="--cacert $work/good-cert.pem"
get () { timeout 20 "$TWIST" -s -S "$@" 2>/dev/null; }
status () { timeout 20 "$TWIST" -s -o /dev/null "$@" 2>/dev/null; echo $?; }
before () # NAME A B: the log has A before B
{
  a=$(grep -n "^$2\$" "$work/$1.log" | head -1 | cut -d: -f1)
  b=$(grep -n "^$3\$" "$work/$1.log" | head -1 | cut -d: -f1)
  [ -n "$a" ] && [ -n "$b" ] && [ "$a" -lt "$b" ] && echo ok
}
has () { grep -q "$2" "$work/$1.log" && echo ok; }

# A server that protects the data connection.
start good good good
check "$(is "$(get $ca "ftps://u:p@127.0.0.1:$port/hello")" "hello over ftps")" \
  "ftps fetches a file"
check "$(before good "cmd PBSZ 0" "cmd PROT P")" "PBSZ 0 before PROT P"
check "$(before good "cmd PROT P" "cmd RETR hello")" "PROT P before RETR"
check "$(has good "^data tls")" "the data connection ran TLS"
check "$(is "$(has good "^data plain")" "")" "and was never plain"
n=$(get $ca "ftps://u:p@127.0.0.1:$port/big" | wc -c)
check "$(is "$n" 327680)" "a file of several records, whole (got $n)"
check "$(is "$(get $ca "ftps://u:p@127.0.0.1:$port/" | head -c 10)" "-rw-r--r--")" \
  "a listing over a protected data connection"

# How the data connection ends is how the file ends.  A FIN with no
# close_notify is what anyone on the path can make, and is not the end of the
# data (RFC 8446, section 6.1); one with a close_notify is.  A size in the 150
# reply that the body falls short of is a partial file even then.
out=$(get $ca "ftps://u:p@127.0.0.1:$port/clean"; echo "status $?")
check "$(is "$out" "hello over ftps
status 0")" "a data connection with a close_notify is the end of the file ($out)"
check "$(is "$(status $ca "ftps://u:p@127.0.0.1:$port/nocn")" 35)" \
  "one without a close_notify is status 35"
check "$(is "$(status $ca "ftps://u:p@127.0.0.1:$port/short")" 18)" \
  "a short body is status 18 though it ended cleanly"
# The listing is a data connection too.
out=$(get $ca "ftps://u:p@127.0.0.1:$port/" | head -c 10)
check "$(is "$out" "-rw-r--r--")" "a listing still ends well"

# A server that insists the data connection resumes the control session, as
# vsftpd, ProFTPD and FileZilla Server do unless told not to.
start reuse reuse good
check "$(is "$(get $ca "ftps://u:p@127.0.0.1:$port/hello")" "hello over ftps")" \
  "a server that requires session reuse"
check "$(has reuse "^data tls TLSv1.3 reused=True")" "the data session was the control session"

# The same with TLS 1.2, where the session of the control connection is an
# RFC 5077 ticket.  A server that issued one and requires the data connection
# to resume it is satisfied; one that issued none cannot be (twist does not make
# up a session), so a full handshake is made where the server allows it and the
# transfer fails where it does not.
start reuse12 reuse12 good
check "$(is "$(get $ca "ftps://u:p@127.0.0.1:$port/hello")" "hello over ftps")" \
  "TLS 1.2: a server that requires session reuse"
check "$(has reuse12 "^data tls TLSv1.2 reused=True")" \
  "TLS 1.2: the data session was the control session"
start plain12 tls12 good
check "$(is "$(get $ca "ftps://u:p@127.0.0.1:$port/hello")" "hello over ftps")" \
  "TLS 1.2: the data connection is TLS 1.2 too"
check "$(has plain12 "^data tls TLSv1.2 reused=True")" \
  "TLS 1.2: and resumes the session without being required to"
start notick12 noticket12 good
check "$(is "$(get $ca "ftps://u:p@127.0.0.1:$port/hello")" "hello over ftps")" \
  "TLS 1.2, no ticket: a full handshake where the server allows it"
check "$(has notick12 "^data tls TLSv1.2 reused=False")" \
  "TLS 1.2, no ticket: and the data session is a new one"
start notick12r noticket12-reuse good
out=$(status $ca "ftps://u:p@127.0.0.1:$port/hello")
check "$([ "$out" != 0 ] && echo ok)" \
  "TLS 1.2, no ticket: a server that requires reuse refuses it ($out)"

# --ftp-ssl-control: the control connection is TLS already, and the data
# connection is left clear, with PROT C said; --ssl-reqd with it wins.  A
# server that will not say yes to PROT C is gone on with: clear is what was
# asked for.
start clear good good
check "$(is "$(get $ca --ftp-ssl-control "ftps://u:p@127.0.0.1:$port/hello")" \
  "hello over ftps")" "--ftp-ssl-control fetches a file"
check "$(before clear "cmd PBSZ 0" "cmd PROT C")" "PBSZ 0 before PROT C"
check "$(has clear "^data plain")" "the data connection is in the clear"
check "$(is "$(has clear "^cmd PROT P")" "")" "and PROT P is not said"
start clear2 good good
check "$(is "$(get $ca --ssl-reqd --ftp-ssl-control "ftps://u:p@127.0.0.1:$port/hello")" \
  "hello over ftps")" "--ssl-reqd with it fetches a file"
check "$(has clear2 "^cmd PROT P")" "and the data connection is protected"
start clearref refuse good
check "$(is "$(get $ca --ftp-ssl-control "ftps://u:p@127.0.0.1:$port/hello")" \
  "hello over ftps")" "a server that refuses PROT C is gone on with"

# A server that will not protect it: the file is not fetched in the clear.
start refuse refuse good
out=$(get $ca "ftps://u:p@127.0.0.1:$port/hello"; echo "status $?")
check "$(is "$out" "status 35")" "PROT P refused is status 35 ($out)"
check "$(is "$(has refuse "^cmd RETR")" "")" "and the file is not asked for"
check "$(is "$(has refuse "^data plain")" "")" "nor sent in the clear"

# The data connection is verified like the control one: a certificate that
# is not trusted, on the data connection only, is refused.
start other good other
out=$(get $ca "ftps://u:p@127.0.0.1:$port/hello"; echo "status $?")
check "$(is "$out" "status 35")" "an untrusted data certificate is status 35 ($out)"

# And -k turns that off, as it does for the control connection.
check "$(is "$(get -k "ftps://u:p@127.0.0.1:$port/hello")" "hello over ftps")" \
  "-k accepts it"

# Through a proxy: ftps is a tunnel to the control port and one to the data
# port, and the proxy sees neither's TLS.
for kind in http socks; do
  : > "$work/$kind.log"
  python3 -I "$here/proxy-peer.py" $kind ok "$work/$kind.port" "$work/$kind.log" \
    >/dev/null 2>&1 &
  pids="$pids $!"
  i=0
  while [ ! -s "$work/$kind.port" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
  [ -s "$work/$kind.port" ] || skip "the $kind proxy did not start"
  case $kind in
    http) px="http://127.0.0.1:$(cat "$work/$kind.port")" ;;
    socks) px="socks5h://127.0.0.1:$(cat "$work/$kind.port")" ;;
  esac
  start "via$kind" good good
  check "$(is "$(get $ca -x "$px" "ftps://u:p@127.0.0.1:$port/hello")" "hello over ftps")" \
    "ftps through a $kind proxy"
  check "$(has "via$kind" "^data tls")" "$kind: the data connection ran TLS"
  check "$(is "$(has "via$kind" "^data plain")" "")" "$kind: and was never plain"
  n=$(grep -c . "$work/$kind.log")
  check "$([ "$n" -ge 2 ] && grep -q ":$port\$" "$work/$kind.log" && echo ok)" \
    "the $kind proxy was asked for the control connection and the data one ($(tr '\n' ';' < "$work/$kind.log"))"
done

[ $fail = 0 ]
