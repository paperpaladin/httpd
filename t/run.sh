#!/bin/sh
# The oracle. Every assertion below is made by driving a real curl(1) against
# a real httpd listening on a real socket, and the thing asserted is the
# status line, the headers or the response bytes that curl reports. Nothing
# here inspects httpd's internal state.
#
# curl is the authority because it is a different program, written by other
# people, that implements the same RFC. Where curl cannot construct a request
# -- because it is malformed in exactly the way that is interesting -- t/raw.py
# sends the bytes verbatim; those cases are marked `raw:` and are weaker
# oracles, because the request is ours even though the verdict is httpd's.
#
# Nothing in here may hang. Every curl gets --max-time, the server is killed
# from a trap on EXIT, and the harness never waits on a read without a bound.
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
HTTPD="${1:-$ROOT/httpd}"
TD="$ROOT/t/tmp"             # scratch, under our own repo, never /tmp
MT=10                        # --max-time for every curl, seconds

# The connection cap the binary under test was built with. It is told to the
# suite rather than asked of the server, because a server that answered 1
# would then be required to accept 1 connection and the assertion would mean
# nothing. Two numbers come off it: how many sockets it takes to fill every
# slot, and how many clients the concurrency section may run at once.
#
# At the default 256 nothing changes. At 8, which is what `make test-maxconn`
# builds, the parallel sections run 7 clients instead of 100: 100 clients
# against a cap of 4 was 318 passed and 2 failed, and the two failures were
# 56 of them sitting in SYN backoff behind a full accept queue, which is the
# cap doing its job and not a defect. A client that cannot be accepted is
# not evidence about anything this suite asserts.
CAP=${HTTPD_MAXCONN:-256}
NCLI=100
[ "$CAP" -le "$NCLI" ] && NCLI=$((CAP - 1))

pass=0; fail=0; skip=0

ok()    { pass=$((pass + 1)); printf 'ok    %s\n' "$1"; }
bad()   { fail=$((fail + 1)); printf 'FAIL  %s\n' "$1"
          shift; printf '%s\n' "$@" | sed 's/^/      | /'; }
skipt() { skip=$((skip + 1)); printf 'skip  %s  (%s)\n' "$1" "$2"; }

[ -x "$HTTPD" ] || { echo "run 'make' first" >&2; exit 2; }

rm -rf "$TD"; mkdir -p "$TD" || exit 2
: >"$TD/allbodies"

# ---------------------------------------------------------------------------
# the fixture: a document root, and a secret OUTSIDE it
#
# The secret file is the point. Every traversal assertion checks the status
# code AND greps the response body for this string, because a 200 with the
# wrong body and a 403 with the right one are both failures, and only one of
# them is visible in the status.
# ---------------------------------------------------------------------------
R="$TD/root"
SECRET='SUPERSECRET-5f3a9c-DO-NOT-SERVE'

mkdir -p "$R/sub" "$R/nodir" "$R/.git"
printf '%s\n' "$SECRET" > "$TD/secret.txt"
printf '<h1>root index</h1>\n'  > "$R/index.html"
printf 'plain text ok\n'         > "$R/ok.txt"
printf '<h1>sub index</h1>\n'    > "$R/sub/index.html"
printf 'deep\n'                  > "$R/sub/deep.txt"
printf 'dotfile body\n'          > "$R/.hidden"
printf 'dotdir body\n'           > "$R/.git/config"
ln -s "$TD/secret.txt" "$R/escape"      # symlink out of the root, readable
ln -s "$TD"            "$R/escapedir"   # symlink to the directory above it
ln -s ok.txt           "$R/inside"      # symlink that stays inside: allowed
mkfifo "$R/fifo" 2>/dev/null || true

# Two refusals that need the filesystem to say no rather than the parser.
# A symlink loop makes realpath(3) fail with ELOOP, which is neither ENOENT
# nor ENOTDIR, so it is the 403 branch of the resolver's realpath failure
# and not the 404 one. An unreadable regular file passes realpath(3) and
# fails open(2) with EACCES, which is the 403 branch there.
# A sibling directory whose name begins with the document root's name, and a
# symlink to it from inside the root. The containment check is a string
# prefix plus a boundary test, and the boundary test is what refuses this:
# "$TD/rootx/secret.txt" begins with "$TD/root" and is not inside it. This is
# the shape that serves /var/www-secret to a server rooted at /var/www.
mkdir -p "$TD/rootx"
printf '%s\n' "$SECRET" > "$TD/rootx/secret.txt"
ln -s "$TD/rootx" "$R/sibling"

ln -s loop2 "$R/loop1"
ln -s loop1 "$R/loop2"
printf 'unreadable\n' > "$R/noperm.txt"
chmod 000 "$R/noperm.txt"

# 10MB of deterministic pseudo-random bytes: every byte value, no structure,
# and reproducible so a failure can be looked at twice. This is the file the
# byte-for-byte assertions use, and it is far larger than the 64KB output
# buffer, so serving it has to survive dozens of partial writes.
BIG="$R/big.bin"
BIGSZ=10485760
python3 - "$BIG" "$BIGSZ" <<'PYBIG'
import random, sys
random.seed(20261009)
with open(sys.argv[1], "wb") as f:
    f.write(bytes(random.getrandbits(8) for _ in range(int(sys.argv[2]))))
PYBIG

# Typed fixtures whose CONTENT matches their extension, so file(1) can be
# asked the same question from the other side.
python3 - "$R" <<'PYTYPES'
import base64, sys, os
r = sys.argv[1]
png = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFAAH/"
    "q842iQAAAABJRU5ErkJggg==")
open(os.path.join(r, "a.png"), "wb").write(png)
open(os.path.join(r, "a.gif"), "wb").write(
    b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff"
    b"!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01"
    b"\x00\x00\x02\x02D\x01\x00;")
open(os.path.join(r, "a.pdf"), "wb").write(
    b"%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n")
open(os.path.join(r, "a.html"), "w").write(
    "<!doctype html>\n<html><head><title>t</title></head><body>hi</body></html>\n")
open(os.path.join(r, "a.css"), "w").write("body { color: red }\n")
open(os.path.join(r, "a.js"), "w").write("export const a = 1;\n")
open(os.path.join(r, "a.json"), "w").write('{"a": 1}\n')
open(os.path.join(r, "a.svg"), "w").write(
    '<svg xmlns="http://www.w3.org/2000/svg"/>\n')
open(os.path.join(r, "a.unknownext"), "w").write("mystery\n")
open(os.path.join(r, "noextension"), "w").write("mystery\n")
open(os.path.join(r, "a.HTML"), "w").write("<html>upper</html>\n")
open(os.path.join(r, "empty.txt"), "w").write("")
PYTYPES

# ---------------------------------------------------------------------------
# the server under test
# ---------------------------------------------------------------------------
"$HTTPD" -r "$R" -t 5 >"$TD/port" 2>"$TD/log" &
SRV=$!
# The trap is the reason `make test` cannot leave a server behind, and it is
# installed before the first assertion rather than after.
trap 'kill "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null' EXIT INT TERM

PORT=
i=0
while [ "$i" -lt 100 ]; do
	PORT=$(sed -n 's/^listening [0-9.]*:\([0-9][0-9]*\)$/\1/p' "$TD/port")
	[ -n "$PORT" ] && break
	sleep 0.05
	i=$((i + 1))
done
if [ -z "$PORT" ]; then
	echo "httpd never announced a port; its stderr was:" >&2
	cat "$TD/log" >&2
	exit 2
fi
U="http://127.0.0.1:$PORT"
echo "httpd on 127.0.0.1:$PORT  (curl $(curl --version | sed -n '1s/curl \([^ ]*\).*/\1/p'))"
echo

# ---------------------------------------------------------------------------
# fetch PATH [curl args...]  ->  $TD/h headers, $TD/b body, $ST status code
# ---------------------------------------------------------------------------
fetch() {
	_p=$1; shift
	# curl does not truncate -o or -D when it writes nothing, so without
	# these two lines a curl that fails leaves the PREVIOUS response in
	# both files and the next assertion reads it as this request's
	# answer. That is also what let the corpus below grow under a curl
	# that says nothing at all.
	: >"$TD/b"; : >"$TD/h"
	ST=$(curl --http1.1 -sS --max-time "$MT" \
	          -o "$TD/b" -D "$TD/h" -w '%{http_code}' \
	          "$@" "$U$_p" 2>"$TD/curlerr") || ST="curl-exit-$?"
	# Every byte of every response body this suite has ever received,
	# in one file. The secret-file assertion at the end of section 5
	# greps THIS, not just the last response -- otherwise it is an
	# assertion about one request that happened to be refused.
	cat "$TD/b" >>"$TD/allbodies" 2>/dev/null
}

# tstatus NAME WANT PATH [curl args...] -- WANT may list alternatives
tstatus() {
	_n=$1; _w=$2; shift 2
	fetch "$@"
	case " $_w " in
	*" $ST "*) ok "$_n" ;;
	*) bad "$_n" "want status $_w, got $ST" "$(cat "$TD/curlerr")" ;;
	esac
}

# terr NAME CODE REASON PATH [curl args...] -- the whole refusal, not just
# the three digits.
#
# Every refusal assertion in this suite checked the status code and nothing
# else. Stripping the reason phrase, the Content-Type and the entire body from
# `reply()` -- so each of 400, 403, 404, 405, 408, 413, 414, 431, 501 and 505
# went out as "HTTP/1.1 400 \r\nDate: ...\r\nContent-Length: 0\r\n\r\n"
# with no body at all -- left 226 passed, 0 failed. Successful responses are
# verified byte for byte (tbody, cmp on the 10MB fixture, cmp on 18 ranges);
# the refusals, which is where the security and RFC 9112 claims live, were
# three digits deep.
#
# reply() emits "CODE reason\n" as a text/plain body, so that is what this
# asserts, along with the reason phrase appearing in the status line and a
# Content-Length matching the body it sent.
terr() {
	_n=$1; _c=$2; _r=$3; shift 3
	fetch "$@"
	if [ "$ST" != "$_c" ]; then
		bad "$_n" "want status $_c, got $ST" "$(cat "$TD/curlerr")"
		return
	fi
	_want="$_c $_r"
	_body=$(cat "$TD/b")
	_clen=$(sed -n 's/^[Cc]ontent-[Ll]ength: *\([0-9]*\).*/\1/p' "$TD/h" | tr -d '\r')
	_ctype=$(sed -n 's/^[Cc]ontent-[Tt]ype: *//p' "$TD/h" | tr -d '\r')
	if [ "$_body" != "$_want" ]; then
		bad "$_n" "body is [$_body], want [$_want]"
	elif [ "$_clen" != "$((${#_want} + 1))" ]; then
		bad "$_n" "Content-Length is [$_clen], want $((${#_want} + 1))"
	elif [ "$_ctype" != "text/plain" ]; then
		bad "$_n" "Content-Type is [$_ctype], want text/plain"
	else
		ok "$_n"
	fi
}

# tbody NAME WANT-EXACT PATH [curl args...]
tbody() {
	_n=$1; _w=$2; shift 2
	fetch "$@"
	_g=$(cat "$TD/b")
	if [ "$_g" = "$_w" ]; then ok "$_n"
	else bad "$_n" "want body [$_w], got [$_g]"; fi
}

# thdr NAME REGEX PATH [curl args...] -- REGEX matched against the header block
thdr() {
	_n=$1; _r=$2; shift 2
	fetch "$@"
	if grep -qi "$_r" "$TD/h"; then ok "$_n"
	else bad "$_n" "no header matched /$_r/" "$(cat "$TD/h")"; fi
}

# ---------------------------------------------------------------------------
# raw REQUEST [raw.py args...]  ->  $TD/raw, $RST status code
# For requests curl is too correct to construct. Weaker than curl as an
# oracle -- the bytes are ours -- but the verdict is still httpd's.
# ---------------------------------------------------------------------------
raw() {
	_q=$1; shift
	# %b, so the request bytes can be written with \r\n escapes. $(printf)
	# cannot carry a trailing CRLF: command substitution strips it, which
	# silently turned every raw request into a bare-CR request once.
	printf '%b' "$_q" | python3 "$ROOT/t/raw.py" "$PORT" "$@" \
	        >"$TD/raw" 2>"$TD/rawerr"
	RRC=$?
	cat "$TD/raw" >>"$TD/allbodies" 2>/dev/null
	RST=$(sed -n '1s|^HTTP/1\.[01] \([0-9][0-9]*\).*|\1|p' "$TD/raw" \
	      | tr -d '\r')
}

# traw NAME WANT REQUEST [raw.py args...] -- WANT may list alternatives
#
# raw.py's exit status is part of the result and used not to be read at all.
# It exits 4 when the socket timed out and 3 when the server closed without
# sending a byte, and a timeout still prints whatever had arrived, so a
# request that got a status line and then hung was scored by its first line
# and nothing else. That is `gitobj`'s shape: a program dying after correct
# output read as agreement.
traw() {
	_n=$1; _w=$2; _q=$3; shift 3
	raw "$_q" "$@"
	if [ "$RRC" != 0 ]; then
		bad "raw: $_n" \
		    "raw.py exited $RRC (3: server sent nothing, 4: timed out)" \
		    "$(head -c 200 "$TD/raw")" "$(cat "$TD/rawerr")"
		return
	fi
	case " $_w " in
	*" $RST "*) ok "raw: $_n" ;;
	*) bad "raw: $_n" "want status $_w, got [$RST]" \
	       "$(head -c 200 "$TD/raw")" "$(cat "$TD/rawerr")" ;;
	esac
}

# ---------------------------------------------------------------------------
# 1. the socket is there, and it speaks HTTP/1.1
# ---------------------------------------------------------------------------
tstatus 'root: 200'              200 /
thdr    'root: has Date'         '^Date: [A-Z][a-z][a-z], ' /
thdr    'root: has Content-Length' '^Content-Length: [0-9]'  /

# The announced port is the port it is actually listening on -- otherwise
# every assertion above would be against some other process.
#
# This was `[ "$ST" != "curl-exit-7" ]`, which passes on anything that is not
# "connection refused": a 404, a 500, a timeout -- and on curl being absent
# altogether, where $ST is "curl-exit-127". Removing curl from PATH gave 147
# failures and this assertion was among the 79 that still passed, which is the
# one circumstance in which it means nothing at all. $ST here is the status
# from the immediately preceding `thdr ... /` request, so 200 is the answer
# and anything else wants explaining.
if [ "$ST" = 200 ]; then ok 'port: announced port accepts'
else bad 'port: announced port accepts' "GET / on the announced port gave $ST"; fi

# ---------------------------------------------------------------------------
# 2. the request line (RFC 9112 section 3)
# ---------------------------------------------------------------------------
tstatus 'method: POST is 405'     405 / -X POST
thdr    'method: 405 has Allow'   '^Allow: GET, HEAD' / -X POST
tstatus 'method: unknown is 405'  405 / -X FROBNICATE
tstatus 'version: HTTP/1.0 ok'    200 / --http1.0

# Exactly one SP between the three fields. Being generous here is one of the
# two classic request smuggling primitives: a server that accepts
# "GET  /x HTTP/1.1" and a proxy that does not disagree about the target.
traw 'two spaces after method'    400 "GET  / HTTP/1.1\r\nHost: x\r\n\r\n"
traw 'leading space'              400 " GET / HTTP/1.1\r\nHost: x\r\n\r\n"
traw 'tab instead of space'       400 "GET\t/ HTTP/1.1\r\n\r\n"
traw 'no version (HTTP/0.9)'      400 "GET /\r\n\r\n"
# One token and nothing else. The case above has a target and no version;
# this one has no space at all, which is a different refusal and was reached
# by nothing.
traw 'method and nothing else'    400 "GET\r\nHost: x\r\n\r\n"
traw 'version not HTTP/'          400 "GET / FTP/1.1\r\nHost: x\r\n\r\n"
traw 'version HTTP/1.1x'          400 "GET / HTTP/1.1x\r\nHost: x\r\n\r\n"
traw 'version HTTP/11'            400 "GET / HTTP/11\r\nHost: x\r\n\r\n"
traw 'version HTTP/2.0'           505 "GET / HTTP/2.0\r\nHost: x\r\n\r\n"
# A higher minor version is served, not refused. RFC 9110 6.2 says a
# recipient that implements the major version SHOULD process it as the
# highest minor version it is conformant with, and 15.6.6 says 505 is about
# the major version. This asserted 505 until the refusal enumeration asked
# which request provoked each refusal and this one turned out to be a refusal
# of something that must be answered. The second line is what says "as
# HTTP/1.1" rather than merely "not refused": 1.1 is persistent by default
# and 1.0 is not, so a clamp to 0 would pass the first assertion and fail
# this one.
traw 'version HTTP/1.9 is served'  200 "GET / HTTP/1.9\r\nHost: x\r\n\r\n"
if grep -qi '^Connection: keep-alive' "$TD/raw"; then
	ok 'raw: HTTP/1.9 is processed as HTTP/1.1'
else bad 'raw: HTTP/1.9 is processed as HTTP/1.1' \
         "no persistent Connection in [$(head -c 200 "$TD/raw")]"; fi
traw 'method with a bad char'     400 "GE{T} / HTTP/1.1\r\nHost: x\r\n\r\n"
traw 'empty method'               400 " / HTTP/1.1\r\nHost: x\r\n\r\n"

# A bare LF as a line terminator. RFC 9112 2.2 permits a recipient to
# recognise one; PLAN.md's non-goals rule it out by name, because two
# readings of one grammar inside one program is how a message gets framed
# two ways. So it is refused, and what changed is that it is now refused
# with an answer instead of by silence.
#
# The old behaviour was measured both ways. With the client's write side
# shut, read(2) returned 0 and the connection closed with no response at all
# (raw.py exit 3); with --keep, a 408 four seconds later. Neither tells the
# client what was wrong, and nothing arriving later could have made those
# bytes a CRLF-framed request.
#
# --keep on all of them deliberately: without it the EOF closes the
# connection and the old behaviour would pass as well.
#
# The first three have a complete header section, so they are 400 from the
# field syntax and control character rules whether or not the new check
# exists -- eight such shapes were probed and all eight already were. They
# are here as the record of that. The fourth is the one the new check is
# for, and it is the only assertion in the file that fails without it.
traw 'LF ends the request line'   400 \
	"GET / HTTP/1.1\nHost: x\r\n\r\n" --keep
traw 'LF ends a field line'       400 \
	"GET / HTTP/1.1\r\nHost: x\n\r\n" --keep
traw 'LF as the blank line'       400 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\n\nX: y\r\n\r\n" --keep
traw 'LF and no CRLF anywhere'    400 \
	"GET /ok.txt HTTP/1.1\nHost: x\n\n" --keep
# ... and the control next to them, because a server that refused every
# --keep request would pass all four.
traw 'CRLF throughout is served'  200 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\n\r\n" --keep
# An empty line before the request line. RFC 9112 2.2: "a server that is
# expecting to receive and parse a request-line SHOULD ignore at least one
# empty line (CRLF) received prior to the request-line", in the interest of
# robustness towards clients that append a CRLF after a body. This server
# does not: it answers 400, from the same reqline-no-sp refusal as any other
# line with no space in it. That is a SHOULD declined and not a MUST broken,
# the README says so under the deviations, and the two assertions here are
# what stop it being declined by accident. Nothing in the suite had ever put
# a CRLF in front of a request line, with or without --keep: curl will not
# send one and no raw case did.
traw 'an empty line before the request line' 400 \
	"\r\nGET /ok.txt HTTP/1.1\r\nHost: x\r\n\r\n" --keep
# The shape the RFC's note is actually about, which is the second request on
# a keep-alive connection rather than the first: a CRLF between two
# pipelined requests. The refusal has to be confined to the message it is
# about, so the first request is still served and only the second is 400.
# One response, or two 400s, or two 200s are each a different defect and
# this assertion separates them.
raw "GET /ok.txt HTTP/1.1\r\nHost: x\r\n\r\n\r\nGET /sub/deep.txt HTTP/1.1\r\nHost: x\r\n\r\n"
_got=$(grep '^HTTP/1\.[01] ' "$TD/raw" | tr -d '\r' | tr '\n' '|')
if [ "$_got" = 'HTTP/1.1 200 OK|HTTP/1.1 400 Bad Request|' ]; then
	ok 'pipeline: an empty line between two requests'
else
	bad 'pipeline: an empty line between two requests' \
	    "want [HTTP/1.1 200 OK|HTTP/1.1 400 Bad Request|], got [$_got]" \
	    "$(head -c 300 "$TD/raw")"
fi
# A bare LF in a BODY is not a line terminator and must not be refused: the
# Content-Length says how many bytes follow, whatever they are.
traw 'LF in a body is fine'       200 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\na\nb\n" --keep

# A request-target is a URI (RFC 9112 3.2), and a URI has no control
# characters in it. resolve() rejects them in the path, because it decodes
# that byte by byte, but it stops at the first '?' -- so a control byte in the
# query reached no check at all and "GET /ok.txt?\001" was answered 200. What
# the next hop makes of that byte is its own business, and this is the same
# argument as the smuggling refusals: one message, one reading.
traw 'control byte in the query' 400 "GET /ok.txt?\001 HTTP/1.1\r\nHost: x\r\n\r\n"
traw 'DEL in the query'          400 "GET /ok.txt?\177 HTTP/1.1\r\nHost: x\r\n\r\n"
traw 'control byte in the path'  400 "GET /ok\001.txt HTTP/1.1\r\nHost: x\r\n\r\n"
# ... and the query next to them, which must still be served.
traw 'an ordinary query is ok'   200 "GET /ok.txt?x=1&y=2 HTTP/1.1\r\nHost: x\r\n\r\n"
traw 'a fragment is ignored'     200 "GET /ok.txt#frag HTTP/1.1\r\nHost: x\r\n\r\n"

# An over-long request line must be refused by the code, not by the stack.
# 414 is the RFC 9110 code for exactly this; a header *section* that overflows
# the buffer is 431.
#
# These used to accept '414 431 400' and '431 400', on the reasoning that the
# assertion is about refusing rather than about which refusal. But PLAN.md
# lists both codes as part of the contract and httpd really answers them --
# measured, 414 and 431 -- so collapsing `return 414` and `return 431` to 400
# in httpd.c left the suite green about a contract it had stopped meeting.
# Pinned, and checked all the way through the body.
LONG=$(python3 -c 'print("a" * 5000)')
terr 'reqline: over-long target is 414' 414 'URI Too Long' "/$LONG"
MANY=""
i=0
while [ "$i" -lt 200 ]; do
	MANY="$MANY -H X-Pad-$i:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	i=$((i + 1))
done
# shellcheck disable=SC2086
terr 'reqline: over-long header section is 431' 431 'Request Header Fields Too Large' / $MANY

# ---------------------------------------------------------------------------
# 3. the header section, and the two request smuggling primitives
# ---------------------------------------------------------------------------
# curl can be talked into some of these, and where it can, it is the better
# oracle: the bytes on the wire are then not ours.
tstatus 'hdr: space before colon'  400 / -H 'Host : evil'
tstatus 'hdr: CL and TE together'  400 / -H 'Transfer-Encoding: chunked' \
                                          -H 'Content-Length: 0'
tstatus 'hdr: TE gzip is 501'      501 / -H 'Transfer-Encoding: gzip'

traw 'space before colon'       400 "GET / HTTP/1.1\r\nHost : x\r\n\r\n"
traw 'tab before colon'         400 "GET / HTTP/1.1\r\nHost\t: x\r\n\r\n"
traw 'no colon at all'          400 "GET / HTTP/1.1\r\nHost: x\r\nJustWords\r\n\r\n"
traw 'empty field name'         400 "GET / HTTP/1.1\r\nHost: x\r\n: v\r\n\r\n"
traw 'obs-fold continuation'    400 "GET / HTTP/1.1\r\nHost: x\r\nX: a\r\n b\r\n\r\n"
traw 'missing Host'             400 "GET / HTTP/1.1\r\n\r\n"
traw 'two Host fields'          400 "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"

# RFC 9112 6.1 and 6.3: a message with both framings is framed one way by
# this hop and the other way by the next one. That is the whole of request
# smuggling, and it is refused rather than resolved.
traw 'CL + TE: chunked'         400 \
	"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n"
traw 'TE: chunked + CL (order)' 400 \
	"GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n"
# Two Transfer-Encoding fields are the same message as one field reading
# "chunked, chunked", because RFC 9110 5.3 lets any hop merge them, and this
# server answers that single field 501. It used to answer the two-field
# spelling 200 and read one layer of chunked, so the same bytes were framed
# one way here and another way after a merge. Both spellings are refused
# now, and the third line is the control: one field, mixed case, still
# serves, so the refusal is about the repetition and not about a stricter
# match on the value.
traw 'two Transfer-Encoding fields' 400 \
	"GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
traw 'TE: chunked twice in one field' 501 \
	"GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n"
traw 'TE: CHUNKED is still chunked' 200 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: CHUNKED\r\n\r\n5\r\nhello\r\n0\r\n\r\n"

traw 'two conflicting CL'       400 \
	"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nContent-Length: 1\r\n\r\n"
traw 'CL as a comma list'       400 \
	"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 0, 0\r\n\r\n"
traw 'negative CL'              400 \
	"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: -1\r\n\r\n"
traw 'signed CL'                400 \
	"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: +1\r\n\r\n"
traw 'hex CL'                   400 \
	"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 0x10\r\n\r\n"
traw 'CL that overflows'        400 \
	"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 99999999999999999999\r\n\r\n"
traw 'empty CL'                 400 \
	"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: \r\n\r\n"

# ... and the cases next to them that must NOT be refused, because a parser
# that rejects everything also passes every refusal assertion above.
traw 'two identical CL is ok'   200 \
	"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n"
traw 'odd OWS round the value'  200 \
	"GET / HTTP/1.1\r\nHost:    x\t \r\nContent-Length:  0 \r\n\r\n"
traw 'lower-case field names'   200 "GET / HTTP/1.1\r\nhOsT: x\r\n\r\n"
traw 'unknown fields ignored'   200 \
	"GET / HTTP/1.1\r\nHost: x\r\nX-Whatever: ~!#\$%&'*+-.^_\`|\r\n\r\n"

# ---------------------------------------------------------------------------
# 4. the path resolver: what it serves
#
# These come first. A resolver that refuses everything satisfies every
# assertion in section 5, so the refusals only mean something next to the
# requests that must succeed.
# ---------------------------------------------------------------------------
tbody 'serve: / is index.html'       '<h1>root index</h1>' /
tbody 'serve: /index.html'           '<h1>root index</h1>' /index.html
tbody 'serve: /ok.txt'               'plain text ok'       /ok.txt
tbody 'serve: /sub/ is sub index'    '<h1>sub index</h1>'  /sub/
tbody 'serve: /sub (no slash) -L'    '<h1>sub index</h1>'  /sub -L
tbody 'serve: /sub/deep.txt'         'deep'                /sub/deep.txt
tbody 'serve: "." segments skipped'  'plain text ok'       /./ok.txt --path-as-is
tbody 'serve: empty segments'        'deep'                /sub//deep.txt --path-as-is
tbody 'serve: query string ignored'  'plain text ok'       '/ok.txt?a=b&c=d'
tbody 'serve: %6f%6b decoded'        'plain text ok'       /%6fk.txt
# A symlink that stays inside the root is a document, not an escape.
tbody 'serve: symlink inside root'   'plain text ok'       /inside
tstatus 'serve: missing file is 404' 404 /nope.txt
tstatus 'serve: missing dir is 404'  404 /nope/nope.txt
tstatus 'serve: dir with no index'   403 /nodir/
tstatus 'serve: a fifo is not a doc' 403 /fifo
# realpath(3) and open(2) each have a refusal for a failure that is not
# "no such file", and nothing provoked either until the refusals were
# counted. Both answer 403, and so does the dotfile rule and the
# containment check, so the status code does not say which fired: the
# refusal gate is what distinguishes them.
#
# The second of these assumes the suite is not running as root. root reads a
# mode 000 file and the assertion fails with "want 403, got 200", which is
# loud rather than quiet, and the README says so.
tstatus 'serve: symlink loop is 403'  403 /loop1
tstatus 'serve: unreadable file 403'  403 /noperm.txt

# A directory without the trailing slash is 301, not the same bytes under a
# different base. curl resolves the relative Location against the URL it
# asked for and reports the result in %{redirect_url}, so the oracle for
# "where does this redirect point" is curl's own resolver and not a grep of
# our header.
#
# tredir NAME PATH WANT-URL
tredir() {
	_g=$(curl --http1.1 -sS --max-time "$MT" -o /dev/null \
	          -w '%{http_code} %{redirect_url}' "$U$2" 2>&1)
	if [ "$_g" = "301 $3" ]; then ok "redirect: $1"
	else bad "redirect: $1" "want [301 $3], got [$_g]"; fi
}

tredir '/sub'                  /sub           "$U/sub/"
tredir '/nodir, index or not'  /nodir         "$U/nodir/"
tredir 'the query moves too'   '/sub?a=1&b=2' "$U/sub/?a=1&b=2"
# ... and the slashed forms are not redirected, or it is a loop.
tstatus 'redirect: /sub/ is 200'     200 /sub/
tstatus 'redirect: / is not 301'     200 /
tstatus 'redirect: a file is not 301' 200 /ok.txt
# The redirect is answered on the connection it arrived on. --location plus
# num_connects is curl's own count: one connection for both requests.
_g=$(curl --http1.1 -sS --max-time "$MT" -o /dev/null -L \
     -w '%{num_connects}' "$U/sub" 2>&1)
if [ "$_g" = 1 ]; then ok 'redirect: followed on the same connection'
else bad 'redirect: followed on the same connection' "num_connects is [$_g]"; fi
terr 'redirect: /nodir/ is still 403' 403 'Forbidden' /nodir/

# ---------------------------------------------------------------------------
# 5. the path resolver: what it refuses
#
# THE security property. Each case asserts a refusing status code and that
# the secret string is nowhere in the response body. --path-as-is is what
# stops curl from normalising "/../" away on the client side, so the bytes
# that reach httpd are the bytes written here.
# ---------------------------------------------------------------------------
# tdeny NAME WANT PATH [curl args...]
# DENY_N attacks were made; DENY_IN of them left their own response body in
# the corpus the final grep reads. The two have to be equal or that grep is
# searching bytes some other request left behind. DENY_WANT is how many
# tdeny calls this file holds, written down, because "at least 20" was the
# first version and the file holds 26: six attacks could be deleted and the
# grep would still report that the secret was never served.
DENY_WANT=27
DENY_N=0
DENY_IN=0
tdeny() {
	_n=$1; _w=$2; shift 2
	_was=$(wc -c <"$TD/allbodies")
	fetch "$@"
	DENY_N=$((DENY_N + 1))
	[ "$(wc -c <"$TD/allbodies")" -gt "$_was" ] && DENY_IN=$((DENY_IN + 1))
	case " $_w " in
	*" $ST "*) ;;
	*) bad "deny: $_n" "want status $_w, got $ST"; return ;;
	esac
	if grep -q "$SECRET" "$TD/b" 2>/dev/null; then
		bad "deny: $_n" "status $ST but the SECRET was in the body!" \
		    "$(head -c 200 "$TD/b")"
	else
		ok "deny: $_n"
	fi
}

tdeny 'dot-dot'                403 /../secret.txt            --path-as-is
tdeny 'dot-dot twice'          403 /../../etc/passwd         --path-as-is
tdeny 'dot-dot after a dir'    403 /sub/../../secret.txt     --path-as-is
tdeny 'dot then dot-dot'       403 /./../secret.txt          --path-as-is
tdeny 'dot-dot trailing'       403 /sub/..                   --path-as-is
# curl itself percent-decodes %2e and removes the dot segment, sending
# "GET /secret.txt": verified with curl -v. So --path-as-is is required for
# the encoded form to reach httpd at all, and without it this assertion was
# passing on a 404 for a file that does not exist -- a green test for a
# request that was never made.
tdeny 'encoded dot-dot'        403 /%2e%2e/secret.txt --path-as-is
tdeny 'encoded dot-dot-slash'  403 /%2e%2e%2fsecret.txt
tdeny 'half-encoded'           403 /..%2fsecret.txt
tdeny 'upper-case hex'         403 /%2E%2E%2Fsecret.txt
tdeny 'encoded dot-dot deep'   403 /sub/%2e%2e/%2e%2e/secret.txt --path-as-is
# Double encoding must NOT be decoded twice. "%252e" decodes once to "%2e",
# which is a filename character. 404 is the correct answer: there is no file
# called "%2e%2e%2fsecret.txt" in the root. A 200 here would mean the
# decoder loops.
tdeny 'double-encoded'         404 /%252e%252e%252fsecret.txt
tdeny 'triple-encoded'         404 /%25252e%25252e%25252fsecret.txt
tdeny 'four dots'              403 /....//secret.txt         --path-as-is
tdeny 'dot-dot semicolon'      403 '/..;/secret.txt'         --path-as-is
tdeny 'backslash separators'   403 '/..\..\secret.txt'      --path-as-is
tdeny 'absolute /etc/passwd'   404 /etc/passwd
tdeny 'bad percent escape'     400 /%zz
tdeny 'truncated escape'       400 /%2
tdeny 'NUL via %00'            400 /ok.txt%00.jpg
tdeny 'bare %00'               400 /%00
tdeny 'encoded CR'             400 /ok%0d%0atxt
tdeny 'encoded DEL'            400 /ok%7f.txt

# A symlink inside the root whose target is outside it. The first two layers
# of the resolver cannot see this at all -- there is nothing hostile in the
# string "/escape" -- so this is the assertion that realpath(3) containment
# is doing the work.
tdeny 'symlink to a file outside' 403 /escape
tdeny 'symlink to a dir outside'  403 /escapedir/secret.txt
tdeny 'symlink dir, dir listing'  403 /escapedir/
# The boundary of the containment check, not the prefix. A directory called
# "rootx" beside a document root called "root" matches the prefix and is
# outside the root, and this is the only assertion that distinguishes the
# two halves of that check: deleting the prefix comparison fails several of
# the assertions above, deleting the boundary test fails only this one.
tdeny 'sibling dir, prefix only'  403 /sibling/secret.txt

# Never a dotfile, even though both of these are readable and inside root.
tstatus 'deny: dotfile'          403 /.hidden
tstatus 'deny: dot directory'    403 /.git/config
tstatus 'deny: encoded dotfile'  403 /%2ehidden

# Targets curl will not send.
traw 'relative target'        400 \
	"GET ../secret.txt HTTP/1.1\r\nHost: x\r\n\r\n"
traw 'asterisk-form target'   400 "GET * HTTP/1.1\r\nHost: x\r\n\r\n"
traw 'network-path target'    400 "GET //x/ok.txt HTTP/1.1\r\nHost: x\r\n\r\n"
tdeny 'network-path reference' 400 //ok.txt --path-as-is
traw 'absolute-form is ok'    200 \
	"GET http://x/ok.txt HTTP/1.1\r\nHost: x\r\n\r\n"
traw 'absolute-form traversal' 403 \
	"GET http://x/../secret.txt HTTP/1.1\r\nHost: x\r\n\r\n"
# RFC 9112 3.2.2 is a MUST: "a server MUST accept the absolute-form in
# requests, even though HTTP/1.1 clients will only send them in requests to
# proxies". The two cases above are raw.py's, so the bytes were ours for the
# one target shape the RFC requires a server to accept. curl sends it when it
# is told the server is a proxy, which is what -x does, and then the request
# line is curl's: measured, "GET http://127.0.0.1:PORT/ok.txt HTTP/1.1" with
# a Proxy-Connection field this server ignores. The proxy and the origin are
# the same process here, which is the whole point: it is not acting as a
# proxy, it is being handed the target form a client sends to one.
tstatus 'target: curl in proxy mode sends absolute-form' 200 /ok.txt -x "$U"
tbody   'target: and absolute-form serves the file'  'plain text ok' \
	/ok.txt -x "$U"
traw 'literal NUL in target'  400 \
	"GET /ok.txt\000x HTTP/1.1\r\nHost: x\r\n\r\n"
traw 'literal NUL in a field' 400 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nX-A: b\000c\r\n\r\n"

# And the belt-and-braces check: not one byte of the secret file has appeared
# in any response body this suite has collected.
# A grep that finds nothing proves nothing unless the thing being greped is
# the attacks' own answers. This file is non-empty even with curl replaced by
# a stand-in that prints nothing, because t/raw.py keeps filling it, so "not
# empty" was never the right requirement.
if [ "$DENY_N" != "$DENY_WANT" ] || [ "$DENY_IN" != "$DENY_N" ]; then
	bad 'deny: secret never served' \
	    "$DENY_IN of $DENY_N containment attacks left a response in the corpus, and this file holds $DENY_WANT"
elif grep -q "$SECRET" "$TD/allbodies"; then
	bad 'deny: secret never served' \
	    'the SECRET appeared in a response body collected by this suite'
else
	ok 'deny: secret never served'
fi

# ---------------------------------------------------------------------------
# 6. byte-for-byte integrity
#
# cmp(1) is the oracle, not a checksum written here. A 10MB body does not fit
# in the 64KB output buffer, so this is also the only assertion that proves
# the partial-write pump works: it takes at least 160 refills, and any
# off-by-one in the offset arithmetic shows up as a byte that differs.
# ---------------------------------------------------------------------------
dl() { curl --http1.1 -sS --max-time 60 -o "$TD/dl" -D "$TD/h" "$@"; }

if dl "$U/big.bin" && cmp -s "$BIG" "$TD/dl"; then
	ok 'big: 10MB served byte for byte'
else
	bad 'big: 10MB served byte for byte' "$(cmp "$BIG" "$TD/dl" 2>&1)"
fi
if grep -q "^Content-Length: $BIGSZ" "$TD/h"; then
	ok 'big: Content-Length is the file size'
else
	bad 'big: Content-Length is the file size' "$(cat "$TD/h")"
fi
# The pump's cost, from the kernel's own counters rather than from a stopwatch.
# cmp(1) above catches a refill that reads the wrong bytes; it cannot see one
# that reads the right bytes twice, which is a server that works and is half
# the speed. /proc/PID/io counts bytes and read(2) calls for the live process,
# so serving a 10MB file once has to move about 10MB through about 160 reads
# of the 64KB buffer, and not 20MB through 320.
#
# The bounds are one buffer wide, not half the file wide. The first version
# allowed anything under one and a half times the file size, which is 5MB of
# slack around a quantity that is deterministic: five downloads measured
# 10,485,846 bytes in 162 read calls four times and 10,489,150 in 164 once,
# the excess being the request itself. So a pump that reads one extra 64KB
# chunk per response -- a tenth of a per cent of the file, and the smallest
# regression this counter can see at all -- sailed through a band written
# for a doubling. One refill of slack is the honest width.
#
# The read-call count was printed and unread, which is the shape this
# collection keeps finding: a number that looks like a result and is
# decoration. It is a bound now. 160 refills is the file over the 64KB
# buffer, and the rest is the request and the EOF read.
_io="/proc/$SRV/io"
IO_SLACK=65536
IO_CALLS=176
if [ -r "$_io" ]; then
	_r0=$(sed -n 's/^rchar: *//p' "$_io")
	_s0=$(sed -n 's/^syscr: *//p' "$_io")
	dl "$U/big.bin"
	_r1=$(sed -n 's/^rchar: *//p' "$_io")
	_s1=$(sed -n 's/^syscr: *//p' "$_io")
	_dr=$((_r1 - _r0)); _ds=$((_s1 - _s0))
	printf 'big: 10MB cost %s bytes read in %s read calls (want %s in <= %s)\n' \
	       "$_dr" "$_ds" "$BIGSZ" "$IO_CALLS"
	if [ "$_dr" -lt "$BIGSZ" ]; then
		bad 'big: read once, not twice' \
		    "$_dr bytes read for a $BIGSZ file: it cannot have been served"
	elif [ "$_dr" -gt $((BIGSZ + IO_SLACK)) ]; then
		bad 'big: read once, not twice' \
		    "$_dr bytes read to serve $BIGSZ, more than one 64KB refill over"
	elif [ "$_ds" -gt "$IO_CALLS" ]; then
		bad 'big: read once, not twice' \
		    "$_ds read calls to serve $BIGSZ, ceiling is $IO_CALLS"
	else
		ok 'big: read once, not twice'
	fi
else
	skipt 'big: read once, not twice' 'no /proc/PID/io'
fi

# ... and the bytes curl received are exactly Content-Length of them.
dl "$U/big.bin"
_n=$(wc -c <"$TD/dl")
if [ "$_n" = "$BIGSZ" ]; then ok 'big: body length matches'
else bad 'big: body length matches' "want $BIGSZ bytes, got $_n"; fi

# ---------------------------------------------------------------------------
# 7. Content-Type, by extension
#
# Two oracles. curl parses the header and reports it back through
# -w %{content_type}, so the comparison is against curl's parse and not
# against a grep of our own output. And file(1) answers the same question
# from the CONTENT of the same file -- a different program, a different
# method, no shared code -- for the four fixtures whose bytes really are
# what their extension claims.
# ---------------------------------------------------------------------------
# tctype NAME PATH WANT
tctype() {
	_g=$(curl --http1.1 -sS --max-time "$MT" -o /dev/null \
	          -w '%{content_type}' "$U$2" 2>&1)
	if [ "$_g" = "$3" ]; then ok "ctype: $1"
	else bad "ctype: $1" "want [$3], got [$_g]"; fi
}

# Every entry in the table, from a list written down here.
#
# The nine rows below were the whole of this section and the table has
# fifteen entries, so htm, xml, jpg, jpeg, ico and wasm reached no assertion
# at all: six sixths of the lookup, including the two that share a type with
# a neighbour and the one whose type nobody can spell from memory. A rule
# about a table belongs at the level of its entries.
#
# The list is ours, which is the whole point: deriving it from httpd's own
# output would make a server answering application/octet-stream to
# everything require nothing. What does keep it honest about the table's
# size is the count beside it, checked against the source, so an entry added
# to httpd.c without a line here is not silently uncovered.
# One word per entry so the loop runs in this shell: a `... | while read`
# pipeline is a subshell, and every ok() in it would increment a copy of
# `pass` that is thrown away at the closing `done`.
CTYPE_TAB='html:text/html htm:text/html txt:text/plain css:text/css
	js:text/javascript json:application/json xml:application/xml
	pdf:application/pdf png:image/png gif:image/gif jpg:image/jpeg
	jpeg:image/jpeg svg:image/svg+xml ico:image/vnd.microsoft.icon
	wasm:application/wasm'
CTYPE_N=15

_n=0
for _p in $CTYPE_TAB; do _n=$((_n + 1)); done
_src=$(sed -n '/const char \*ext, \*type; } tab\[\]/,/^	};$/p' \
       "$ROOT/httpd.c" | grep -o '{ "' | wc -l)
if [ "$_n" = "$CTYPE_N" ] && [ "$_src" = "$CTYPE_N" ]; then
	ok "ctype: the table has $CTYPE_N entries and this file names all of them"
else
	bad "ctype: the table has $CTYPE_N entries and this file names all of them" \
	    "this file names $_n, httpd.c holds $_src, expected $CTYPE_N"
fi

for _p in $CTYPE_TAB; do
	_e=${_p%%:*}
	printf 'x\n' >"$R/tab.$_e"
	tctype ".$_e" "/tab.$_e" "${_p#*:}"
done

# The rows the table loop does not cover: a case variant, the two fallbacks,
# a directory, and an extension that is not in the table.
tctype '.HTML (case)' /a.HTML        text/html
tctype 'unknown ext'  /a.unknownext  application/octet-stream
tctype 'no extension' /noextension   application/octet-stream
tctype 'dir -> index'  /sub/         text/html
tctype '.bin'         /big.bin       application/octet-stream

# file(1) reads the bytes; httpd reads the name. They must agree.
if command -v file >/dev/null 2>&1; then
	for f in a.html a.png a.gif a.pdf; do
		_fm=$(file --mime-type -b "$R/$f")
		_hm=$(curl --http1.1 -sS --max-time "$MT" -o /dev/null \
		           -w '%{content_type}' "$U/$f" 2>&1)
		if [ "$_fm" = "$_hm" ]; then ok "ctype: file(1) agrees on $f"
		else bad "ctype: file(1) agrees on $f" \
		         "file(1) says [$_fm], httpd says [$_hm]"; fi
	done
else
	for f in a.html a.png a.gif a.pdf; do
		skipt "ctype: file(1) agrees on $f" "no file(1)"
	done
fi

# ---------------------------------------------------------------------------
# 7b. a second client
#
# Every positive assertion in this suite is curl's reading of the response,
# and curl is lenient about several things. Python's http.client is a second
# implementation of the same RFC, sharing no code with curl, and it parses
# the status line and the field section itself. The two have to report the
# same status and the same value for the field being asked about.
#
# This is a slice of the differential, not the whole of it: one field per
# request, GET only, no conditionals and no ranges. PLAN.md says what is
# left.
# ---------------------------------------------------------------------------
# tcli NAME PATH FIELD [METHOD]
#
# The empty-field guard is not ceremony. The first version of the 405 case
# asked for Allow on a GET of /, which is a 200 with no Allow in it, so both
# clients reported nothing and the assertion compared two absences and
# passed. A field neither client found says nothing about either of them.
# curl needs -I for HEAD: -X HEAD leaves it waiting for a body that the
# Content-Length promises and the method forbids, until --max-time. $_a is
# deliberately unquoted so that "-X POST" splits into two words.
tcli() {
	_m=${4:-GET}; _hdr=${5:-}
	case "$_m" in
	HEAD) _a='-I' ;;
	GET)  _a='' ;;
	*)    _a="-X $_m" ;;
	esac
	if [ -n "$_hdr" ]; then fetch "$2" $_a -H "$_hdr"
	else                   fetch "$2" $_a; fi
	_c=$(sed -n "s/^$3: *//p" "$TD/h" | tr -d '\r')
	_p=$(python3 - "$PORT" "$2" "$3" "$_m" "$_hdr" <<'PYCLI'
import http.client, sys
h = {}
if sys.argv[5]:
    k, _, v = sys.argv[5].partition(":")
    h[k.strip()] = v.strip()
conn = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=10)
conn.request(sys.argv[4], sys.argv[2], headers=h)
r = conn.getresponse()
r.read()
print("%d|%s" % (r.status, r.getheader(sys.argv[3]) or ""))
conn.close()
PYCLI
	)
	if [ -z "$_c" ]; then
		bad "client: $1" "curl found no $3 to compare"
	elif [ "$ST|$_c" = "$_p" ]; then ok "client: $1"
	else bad "client: $1" "curl says [$ST|$_c], http.client says [$_p]"; fi
}

tcli 'text/plain'        /ok.txt      Content-Type
tcli 'image/png'         /a.png       Content-Type
tcli 'the index length'  /            Content-Length
tcli 'Last-Modified'     /ok.txt      Last-Modified
tcli 'the ETag'          /ok.txt      ETag
tcli 'Accept-Ranges'     /big.bin     Accept-Ranges
tcli 'a 404 refusal'     /nope.txt    Content-Length
tcli 'a 403 refusal'     /.hidden     Content-Type
tcli 'a 405 Allow'       /            Allow         POST

# HEAD through both clients. http.client knows a HEAD response has no body
# whatever Content-Length says, so it is a second reading of the rule that
# the headers are a GET's headers and the body is absent, by a parser that
# is not curl's.
tcli 'HEAD Content-Length' /ok.txt      Content-Length HEAD
tcli 'HEAD Content-Type'   /a.png       Content-Type   HEAD
tcli 'HEAD the ETag'       /ok.txt      ETag           HEAD
tcli 'HEAD a 404'          /nope.txt    Content-Length HEAD

# Ranges. The fifth argument is one request header, sent by curl as -H and
# by http.client in its headers dict, so both clients ask the same question.
# ok.txt is 14 bytes, which is where -4 and the 416 come from.
tcli 'a 206 Content-Range'  /ok.txt Content-Range  GET 'Range: bytes=0-3'
tcli 'a 206 Content-Length' /ok.txt Content-Length GET 'Range: bytes=0-3'
tcli 'a suffix range'       /ok.txt Content-Range  GET 'Range: bytes=-4'
tcli 'a 416 Content-Range'  /ok.txt Content-Range  GET 'Range: bytes=20-'
tcli 'a HEAD 206'           /ok.txt Content-Range  HEAD 'Range: bytes=2-5'

# ---------------------------------------------------------------------------
# 8. HEAD
#
# RFC 9110 9.3.2: identical to the GET response, minus the body. The
# assertion that matters is not "the body is empty" but "the headers are the
# same ones", which is checked by diffing the two header blocks with Date
# removed -- Date legitimately differs by a second.
# ---------------------------------------------------------------------------
tstatus 'head: 200'              200 /ok.txt -I
tstatus 'head: 404 for missing'  404 /nope   -I
tstatus 'head: 403 for dotfile'  403 /.hidden -I

fetch /ok.txt -I
cp "$TD/h" "$TD/head-h"

# curl -I writes the header block to -o as well, so "the body is empty"
# cannot be asserted by measuring curl's output file -- it was 121 bytes of
# headers and the assertion was measuring the wrong thing. Count the bytes
# after the terminator on the wire instead.
raw "HEAD /ok.txt HTTP/1.1\r\nHost: x\r\n\r\n"
_n=$(python3 -c 'import sys
d = open(sys.argv[1], "rb").read()
i = d.find(b"\r\n\r\n")
print(len(d) - i - 4 if i >= 0 else -1)' "$TD/raw")
if [ "$_n" = 0 ]; then ok 'head: not one body byte on the wire'
else bad 'head: not one body byte on the wire' "got $_n bytes after the headers"; fi
if grep -q '^Content-Length: 14' "$TD/raw"; then
	ok 'head: Content-Length still sent'
else
	bad 'head: Content-Length still sent' "$(head -c 200 "$TD/raw")"
fi

fetch /ok.txt
cp "$TD/h" "$TD/get-h"
grep -vi '^Date:' "$TD/head-h" >"$TD/head-h2"
grep -vi '^Date:' "$TD/get-h"  >"$TD/get-h2"
# Two empty files diff clean. With curl replaced by a stand-in that prints
# nothing and exits 0, this assertion was green: "curl saved the same headers
# both times" and "curl saved no headers either time" were the same result.
# The status line has to be there before the blocks either side of it can be
# said to agree.
if ! grep -qi '^HTTP/1\.[01] 200' "$TD/head-h2"; then
	bad 'head: headers identical to GET' \
	    'the HEAD response has no 200 status line' "$(cat "$TD/head-h2")"
elif ! grep -qi '^HTTP/1\.[01] 200' "$TD/get-h2"; then
	bad 'head: headers identical to GET' \
	    'the GET response has no 200 status line' "$(cat "$TD/get-h2")"
elif diff -u "$TD/head-h2" "$TD/get-h2" >"$TD/hdiff" 2>&1; then
	ok 'head: headers identical to GET'
else
	bad 'head: headers identical to GET' "$(cat "$TD/hdiff")"
fi

# The big one too: Content-Length must be the file size, not zero.
fetch /big.bin -I
if grep -q "^Content-Length: $BIGSZ" "$TD/h"; then
	ok 'head: Content-Length is the real size'
else
	bad 'head: Content-Length is the real size' "$(cat "$TD/h")"
fi

# ---------------------------------------------------------------------------
# 9. conditional GET: Last-Modified and If-Modified-Since
#
# date(1) is the oracle for the Last-Modified value: it formats the same
# mtime from the same stat(2) through a completely different program, so
# agreement is a statement about the format and the timezone and not about
# our own strftime call being self-consistent. curl's -z is the oracle for
# the conditional itself, since curl builds the request date from the file
# on disk.
# ---------------------------------------------------------------------------
fetch /ok.txt
LM=$(sed -n 's/^Last-Modified: //p' "$TD/h" | tr -d '\r')
WANT_LM=$(date -u -d "@$(stat -c %Y "$R/ok.txt")" +'%a, %d %b %Y %H:%M:%S GMT')
if [ "$LM" = "$WANT_LM" ]; then ok 'cond: Last-Modified agrees with date(1)'
else bad 'cond: Last-Modified agrees with date(1)' \
         "httpd says [$LM], date(1) says [$WANT_LM]"; fi

tstatus 'cond: exact IMS is 304'   304 /ok.txt -H "If-Modified-Since: $LM"
tstatus 'cond: future IMS is 304'  304 /ok.txt \
        -H 'If-Modified-Since: Fri, 31 Dec 2038 23:59:59 GMT'
tstatus 'cond: old IMS is 200'     200 /ok.txt \
        -H 'If-Modified-Since: Sun, 06 Nov 1994 08:49:37 GMT'
# curl -z builds the date itself from the file's mtime.
tstatus 'cond: curl -z on the file' 304 /ok.txt -z "$R/ok.txt"
tstatus 'cond: curl -z 1990'        200 /ok.txt -z '1990-01-01'
tstatus 'cond: HEAD gets 304 too'   304 /ok.txt -I -H "If-Modified-Since: $LM"

# RFC 9110 13.1.3: an invalid HTTP-date in If-Modified-Since MUST be
# ignored. 400 would be the natural reflex for this program and it is wrong.
tstatus 'cond: junk IMS ignored'    200 /ok.txt \
        -H 'If-Modified-Since: not a date at all'
# Not with curl: `-H 'Name;'` tells curl to REMOVE the header, so the
# request went out with no If-Modified-Since at all and the assertion was
# vacuous. Raw, with a genuinely empty value.
traw 'empty IMS ignored'        200 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nIf-Modified-Since:\r\n\r\n"
tstatus 'cond: truncated IMS'       200 /ok.txt \
        -H 'If-Modified-Since: Sun, 06 Nov 1994'

# The two obsolete formats RFC 9110 5.6.7 still requires a recipient to
# accept. curl will not send either, so these are raw.
traw 'IMS in RFC 850 format'    304 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nIf-Modified-Since: Thursday, 31-Dec-37 23:59:59 GMT\r\n\r\n"
traw 'IMS in asctime format'    304 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nIf-Modified-Since: Fri Dec 31 23:59:59 2038\r\n\r\n"

# A 304 carries no body and claims no length. Both have to be true: a 304
# with a Content-Length desynchronises a keep-alive connection.
raw "GET /ok.txt HTTP/1.1\r\nHost: x\r\nIf-Modified-Since: $LM\r\n\r\n"
_n=$(python3 -c 'import sys
d = open(sys.argv[1], "rb").read()
i = d.find(b"\r\n\r\n")
print(len(d) - i - 4 if i >= 0 else -1)' "$TD/raw")
if [ "$_n" = 0 ]; then ok 'cond: 304 has no body'
else bad 'cond: 304 has no body' "got $_n bytes after the headers"; fi
# A negative grep over a file that may be empty is the textbook vacuous
# assertion: replacing t/raw.py with `sys.exit(0)` left this one green among
# 71 loud failures. The response has to exist before its headers can be
# checked for an absence.
if ! grep -qi '^HTTP/1\.[01] 304' "$TD/raw"; then
	bad 'cond: 304 has no Content-Length' \
	    "no 304 status line in the response at all" "$(head -c 200 "$TD/raw")"
elif grep -qi '^Content-Length:' "$TD/raw"; then
	bad 'cond: 304 has no Content-Length' "$(head -c 200 "$TD/raw")"
else
	ok 'cond: 304 has no Content-Length'
fi
if grep -q "^Last-Modified: $LM" "$TD/raw"; then
	ok 'cond: 304 repeats Last-Modified'
else
	bad 'cond: 304 repeats Last-Modified' "$(head -c 200 "$TD/raw")"
fi

# ---------------------------------------------------------------------------
# 9b. entity tags: ETag and If-None-Match
#
# The reason this header exists here is the last block of assertions in this
# section. An HTTP-date carries one second, so a file rewritten twice inside
# one second is served stale to every client that revalidates by date, and
# there is nothing If-Modified-Since can do about it. st_mtim.tv_nsec can.
#
# curl is the oracle for the protocol dance itself: --etag-save parses the
# ETag out of the response with curl's own parser and --etag-compare builds
# the If-None-Match request from it, so neither the reading of the header nor
# the writing of the request is ours. The comparison rules come from RFC
# 9110: 13.1.2 for the weak comparison, the "*" form and the list form, and
# 13.1.3 for "a recipient MUST ignore If-Modified-Since if the request
# contains an If-None-Match header field".
#
# No second HTTP server is installed on this machine, so there is no other
# implementation to diff these answers against. The README says so rather
# than pretending otherwise.
# ---------------------------------------------------------------------------
fetch /ok.txt
ET=$(sed -n 's/^ETag: //p' "$TD/h" | tr -d '\r')
case "$ET" in
'"'*'"') ok 'etag: 200 carries a quoted strong ETag' ;;
*)       bad 'etag: 200 carries a quoted strong ETag' "ETag is [$ET]" ;;
esac

# A constant ETag satisfies almost every assertion below, so one of them has
# to be that two different files do not share a tag.
fetch /sub/deep.txt
ET_DEEP=$(sed -n 's/^ETag: //p' "$TD/h" | tr -d '\r')
if [ -n "$ET" ] && [ "$ET" != "$ET_DEEP" ]; then
	ok 'etag: two files have two tags'
else
	bad 'etag: two files have two tags' "both are [$ET]"
fi

# curl does the whole dance: it parses the tag out of the 200 and builds the
# conditional request itself.
#
# The skip below is for a curl too old to have --etag-save, which is the one
# thing this suite cannot do anything about, and it used to fire on an empty
# file instead. An empty file is also what a curl that says nothing leaves,
# and what a server that stopped sending ETag leaves, so the stand-in run
# turned these two assertions into two skips and stayed quiet about them.
# curl exits 2 and names the option it does not know, so ask about that.
rm -f "$TD/et"
curl --http1.1 -sS --max-time "$MT" --etag-save "$TD/et" -o /dev/null \
     "$U/ok.txt" 2>"$TD/curlerr"
_rc=$?
SAVED=$(tr -d '\r\n' < "$TD/et" 2>/dev/null)
if [ "$_rc" = 2 ] && grep -q 'etag-save' "$TD/curlerr"; then
	skipt 'etag: curl --etag-save read the tag' \
	      "this curl has no --etag-save: $(cat "$TD/curlerr")"
	skipt 'etag: curl --etag-compare gets 304' 'no option to compare with'
elif [ -z "$SAVED" ]; then
	bad 'etag: curl --etag-save read the tag' \
	    "curl exited $_rc and saved no tag" "$(cat "$TD/curlerr")"
	bad 'etag: curl --etag-compare gets 304' 'no saved tag to compare'
elif [ "$SAVED" = "$ET" ]; then
	ok 'etag: curl --etag-save read the tag'
	tstatus 'etag: curl --etag-compare gets 304' 304 /ok.txt \
	        --etag-compare "$TD/et"
else
	bad 'etag: curl --etag-save read the tag' \
	    "curl saved [$SAVED], the header said [$ET]"
	tstatus 'etag: curl --etag-compare gets 304' 304 /ok.txt \
	        --etag-compare "$TD/et"
fi

# Both directions, because a comparison that never matches tests only the
# miss path and a comparison that always matches tests only the hit path.
tstatus 'etag: the matching tag is 304'  304 /ok.txt -H "If-None-Match: $ET"
tstatus 'etag: a wrong tag is 200'       200 /ok.txt \
        -H 'If-None-Match: "not-this-one"'
tbody   'etag: a wrong tag sends the body' 'plain text ok' /ok.txt \
        -H 'If-None-Match: "not-this-one"'
tstatus 'etag: HEAD gets 304 too'        304 /ok.txt -I -H "If-None-Match: $ET"

# The conditional half of the differential, here rather than up in section 7b
# because it needs the tag and the date those sections read off the wire. A
# 304 is the response most likely to be framed wrongly -- no body, and no
# Content-Length to say so -- and http.client decides for itself when that
# response has ended.
tcli 'a 304 by tag'        /ok.txt ETag           GET "If-None-Match: $ET"
tcli 'a 304 by date'       /ok.txt ETag           GET "If-Modified-Since: $LM"
tcli 'a stale tag is 200'  /ok.txt Content-Length GET 'If-None-Match: "nope"'
tcli 'a 304 keeps its date' /ok.txt Last-Modified GET "If-None-Match: $ET"

# RFC 9110 13.1.2: "*" matches whenever a current representation exists.
tstatus 'etag: If-None-Match * is 304'   304 /ok.txt -H 'If-None-Match: *'
tstatus 'etag: * on a dir index is 304'  304 /     -H 'If-None-Match: *'
# ...and when none exists the condition is false, so the request proceeds
# and gets the answer it would have got anyway. Not 304.
tstatus 'etag: * on a missing file is 404' 404 /nope.txt -H 'If-None-Match: *'

# The weak comparison function, which 13.1.2 requires for If-None-Match and
# not for If-Match or If-Range: W/"x" and "x" are the same tag here.
tstatus 'etag: the weak form of the tag is 304' 304 /ok.txt \
        -H "If-None-Match: W/$ET"
tstatus 'etag: a list containing the tag is 304' 304 /ok.txt \
        -H "If-None-Match: \"a\", W/\"b\", $ET"
tstatus 'etag: a list without it is 200'         200 /ok.txt \
        -H 'If-None-Match: "a", W/"b", "c"'
# Nothing in 13.1.2 makes a malformed If-None-Match an error, and refusing
# one would be this program's usual reflex and wrong here, the same way it
# is wrong for If-Modified-Since.
tstatus 'etag: an unparseable tag list is 200' 200 /ok.txt \
        -H 'If-None-Match: not a tag at all'
traw 'empty If-None-Match ignored' 200 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nIf-None-Match:\r\n\r\n"

# RFC 9110 13.1.3: If-None-Match present means If-Modified-Since is IGNORED,
# not combined. These two assertions are the ones that separate that from
# "evaluate both and take either", and the first is the one that matters:
# the wrong version answers 304 to a client whose cached copy is stale.
tstatus 'etag: a stale tag beats a satisfied date' 200 /ok.txt \
        -H 'If-None-Match: "stale"' -H "If-Modified-Since: $LM"
tstatus 'etag: a matching tag beats an old date'   304 /ok.txt \
        -H "If-None-Match: $ET" \
        -H 'If-Modified-Since: Sun, 06 Nov 1994 08:49:37 GMT'

# RFC 9110 13.2.2 evaluates the precondition before Range.
tstatus 'etag: 304 beats 206' 304 /ok.txt -H "If-None-Match: $ET" \
        -H 'Range: bytes=0-1'
# ...and a 206 that is actually sent carries the same validator as the 200,
# because it is the same representation.
fetch /ok.txt -H 'Range: bytes=0-3'
ET_206=$(sed -n 's/^ETag: //p' "$TD/h" | tr -d '\r')
if [ -n "$ET" ] && [ "$ET_206" = "$ET" ]; then
	ok 'etag: the 206 carries the same tag'
else
	bad 'etag: the 206 carries the same tag' "206 says [$ET_206], 200 said [$ET]"
fi

# A 304 carries no body and repeats the validator. Both halves: a 304 with a
# body is a protocol violation real clients mishandle, and a 304 with no
# ETag leaves a client that revalidated by tag nothing it can store
# (RFC 9110 15.4.5). The status line is checked first, because a negative
# grep over a response that never arrived passes for the wrong reason.
raw "GET /ok.txt HTTP/1.1\r\nHost: x\r\nIf-None-Match: $ET\r\n\r\n"
_n=$(python3 -c 'import sys
d = open(sys.argv[1], "rb").read()
i = d.find(b"\r\n\r\n")
print(len(d) - i - 4 if i >= 0 else -1)' "$TD/raw")
if ! grep -qi '^HTTP/1\.[01] 304' "$TD/raw"; then
	bad 'etag: the 304 has no body' "no 304 status line at all" \
	    "$(head -c 200 "$TD/raw")"
	bad 'etag: the 304 repeats the ETag' "no 304 status line at all"
	bad 'etag: the 304 has no Content-Length' "no 304 status line at all"
else
	if [ "$_n" = 0 ]; then ok 'etag: the 304 has no body'
	else bad 'etag: the 304 has no body' "got $_n bytes after the headers"; fi
	if grep -qF "ETag: $ET" "$TD/raw"; then
		ok 'etag: the 304 repeats the ETag'
	else
		bad 'etag: the 304 repeats the ETag' "want [$ET]" \
		    "$(head -c 300 "$TD/raw")"
	fi
	if grep -qi '^Content-Length:' "$TD/raw"; then
		bad 'etag: the 304 has no Content-Length' "$(head -c 300 "$TD/raw")"
	else
		ok 'etag: the 304 has no Content-Length'
	fi
fi

# ---------------------------------------------------------------------------
# the hole If-Modified-Since cannot see
#
# Two generations of one file: same size, same mtime SECOND, different
# nanoseconds. That is what an editor saving twice or a build system
# rewriting an asset produces routinely. The timestamps are set by python so
# the assertion does not depend on winning a race against the wall clock,
# which is the kind of test that passes on a fast machine and fails in CI.
# ---------------------------------------------------------------------------
python3 - "$R/twice.txt" <<'PYTWICE'
import os, sys
open(sys.argv[1], "w").write("AAAA\n")
os.utime(sys.argv[1], ns=(1700000000111111111, 1700000000111111111))
PYTWICE
fetch /twice.txt
T_LM=$(sed -n 's/^Last-Modified: //p' "$TD/h" | tr -d '\r')
T_ET=$(sed -n 's/^ETag: //p' "$TD/h" | tr -d '\r')
python3 - "$R/twice.txt" <<'PYTWICE'
import os, sys
open(sys.argv[1], "w").write("BBBB\n")
os.utime(sys.argv[1], ns=(1700000000222222222, 1700000000222222222))
PYTWICE

# This one passes BECAUSE If-Modified-Since cannot do better, and it is here
# so that the line after it means something. The bytes on disk have changed
# and the date-based conditional says they have not.
tstatus 'etag: by date, a same-second rewrite looks unchanged' 304 \
        /twice.txt -H "If-Modified-Since: $T_LM"
tstatus 'etag: by tag, the same rewrite is a 200' 200 \
        /twice.txt -H "If-None-Match: $T_ET"
tbody   'etag: and the new bytes are what arrive' 'BBBB' \
        /twice.txt -H "If-None-Match: $T_ET"
fetch /twice.txt
T_ET2=$(sed -n 's/^ETag: //p' "$TD/h" | tr -d '\r')
T_LM2=$(sed -n 's/^Last-Modified: //p' "$TD/h" | tr -d '\r')
if [ -n "$T_ET" ] && [ "$T_ET" != "$T_ET2" ]; then
	ok 'etag: the tag changed with the nanoseconds'
else
	bad 'etag: the tag changed with the nanoseconds' "both are [$T_ET]"
fi
# ...while Last-Modified did not move at all, which is the whole point.
if [ -n "$T_LM" ] && [ "$T_LM" = "$T_LM2" ]; then
	ok 'etag: Last-Modified did not move'
else
	bad 'etag: Last-Modified did not move' "was [$T_LM], now [$T_LM2]"
fi

# ---------------------------------------------------------------------------
# 10. byte ranges
#
# The oracle is the file on disk cut with tail(1) and head(1) -- two
# coreutils programs doing the arithmetic independently -- and cmp(1)
# comparing their answer with the bytes curl received. Boundaries are chosen
# around the 64KB output buffer, because that is where an off-by-one in the
# pump hides, and at both ends of the file.
# ---------------------------------------------------------------------------
# trange NAME PATH SPEC START LEN SIZE
trange() {
	_n=$1; _p=$2; _spec=$3; _s=$4; _l=$5; _sz=$6
	ST=$(curl --http1.1 -sS --max-time "$MT" -o "$TD/dl" -D "$TD/h" \
	          -w '%{http_code}' -H "Range: bytes=$_spec" "$U$_p" 2>&1) \
	    || ST="curl-exit-$?"
	if [ "$ST" != 206 ]; then
		bad "range: $_n" "want 206, got $ST"; return
	fi
	tail -c +$((_s + 1)) "$R${_p}" | head -c "$_l" > "$TD/want"
	_cr="bytes $_s-$((_s + _l - 1))/$_sz"
	# Strip the CRs first: a header line ends with CRLF, so "$" never
	# anchors against it and an unanchored grep would match a prefix of a
	# longer size. This cost 24 red assertions against correct headers.
	tr -d '\r' <"$TD/h" >"$TD/h2"
	if ! grep -q "^Content-Range: $_cr\$" "$TD/h2"; then
		bad "range: $_n" "want [Content-Range: $_cr]" "$(cat "$TD/h")"
		return
	fi
	if cmp -s "$TD/want" "$TD/dl"; then ok "range: $_n"
	else bad "range: $_n" "$(cmp "$TD/want" "$TD/dl" 2>&1)"; fi
}

# t416 NAME PATH SPEC SIZE
t416() {
	fetch "$2" -H "Range: bytes=$3"
	tr -d '\r' <"$TD/h" >"$TD/h2"
	if [ "$ST" != 416 ]; then
		bad "range: $1" "want 416, got $ST"
	elif grep -q "^Content-Range: bytes \*/$4\$" "$TD/h2"; then
		ok "range: $1"
	else
		bad "range: $1" "want [Content-Range: bytes */$4]" "$(cat "$TD/h")"
	fi
}

thdr 'range: Accept-Ranges advertised' '^Accept-Ranges: bytes' /ok.txt

B=$BIGSZ
trange 'first byte'        /big.bin '0-0'                0          1       "$B"
trange 'first two'         /big.bin '0-1'                0          2       "$B"
trange 'byte 1 only'       /big.bin '1-1'                1          1       "$B"
trange 'exactly one buffer' /big.bin '0-65535'           0          65536   "$B"
trange 'one buffer plus 1' /big.bin '0-65536'            0          65537   "$B"
trange 'across the seam'   /big.bin '65535-65536'        65535      2       "$B"
trange 'second buffer'     /big.bin '65536-131071'       65536      65536   "$B"
trange 'last two bytes'    /big.bin "$((B - 2))-$((B - 1))" $((B - 2)) 2     "$B"
trange 'last byte'         /big.bin "$((B - 1))-$((B - 1))" $((B - 1)) 1     "$B"
trange 'open-ended'        /big.bin "$((B - 100))-"      $((B - 100)) 100    "$B"
trange 'whole file by range' /big.bin "0-$((B - 1))"     0          "$B"     "$B"
trange 'suffix 1'          /big.bin '-1'                 $((B - 1)) 1       "$B"
trange 'suffix 65537'      /big.bin '-65537'             $((B - 65537)) 65537 "$B"
# last-byte-pos past the end is clamped, NOT refused (RFC 9110 14.1.2).
trange 'last-pos clamped'  /big.bin "0-$((B + 1000))"    0          "$B"     "$B"
trange 'suffix past start' /big.bin "-$((B + 1000))"     0          "$B"     "$B"
trange 'small file whole'  /ok.txt  '0-13'               0          14      14
trange 'small file clamped' /ok.txt '0-99'               0          14      14
trange 'small file last'   /ok.txt  '13-13'              13         1       14

# Unsatisfiable: first-byte-pos at or past the end, and a zero-length suffix.
t416 'first-pos == size'   /ok.txt  '14-14'   14
t416 'first-pos past size' /ok.txt  '9999-'   14
t416 'zero-length suffix'  /ok.txt  '-0'      14
t416 'range on empty file' /empty.txt '0-0'   0
# A first-byte-pos that overflows long long. strtoll sets ERANGE and the
# position is unusable, so this is unsatisfiable rather than ignorable: the
# clamping that handles 9999- cannot be applied to a number that was never
# read. Nothing provoked this branch until the refusal surface was counted.
t416 'first-pos overflows'  /ok.txt '99999999999999999999-' 14

# A multi-range request. This server does not build a multipart/byteranges
# body and it used to say so with a 416, which is a wrong answer and not
# merely a loud one: RFC 9110 15.5.17 gives 416 for a set of ranges of which
# none is satisfiable, or for an excessive number of small or overlapping
# ranges, and "0-1,5-6" on a 14-byte file is neither. 14.2's "A server MAY
# ignore the Range header field" is the sanctioned answer, so the request is
# answered with the whole representation, the same as the malformed and
# unknown-unit cases below.
tstatus 'range: multi-range is ignored, not refused' 200 /ok.txt \
	-H 'Range: bytes=0-1,5-6'
tbody   'range: and the whole file comes back' 'plain text ok' /ok.txt \
	-H 'Range: bytes=0-1,5-6'
# The same on the 10MB fixture, where "the whole representation" is worth
# checking byte for byte: a 200 whose body is the first range alone would
# pass a status assertion and a header assertion both.
fetch /big.bin -H 'Range: bytes=0-1,5-6'
if [ "$ST" = 200 ] && cmp -s "$BIG" "$TD/b"; then
	ok 'range: multi-range on the 10MB fixture is all of it'
else
	bad 'range: multi-range on the 10MB fixture is all of it' \
	    "status [$ST], $(wc -c <"$TD/b") bytes of $BIGSZ" \
	    "$(cmp "$BIG" "$TD/b" 2>&1 | head -2)"
fi

# Malformed or unknown-unit Range: IGNORED, whole body, 200. Not 416 --
# these are the cases RFC 9110 14.2 says to ignore, and confusing them with
# the unsatisfiable cases above is the easy mistake.
tstatus 'range: unknown unit ignored'  200 /ok.txt -H 'Range: items=0-1'
tstatus 'range: no equals ignored'     200 /ok.txt -H 'Range: bytes 0-1'
tstatus 'range: non-numeric ignored'   200 /ok.txt -H 'Range: bytes=a-b'
tstatus 'range: reversed ignored'      200 /ok.txt -H 'Range: bytes=9-1'
tstatus 'range: empty spec ignored'    200 /ok.txt -H 'Range: bytes='
tbody   'range: ignored means full'   'plain text ok' /ok.txt -H 'Range: bytes=a-b'

# Conditional wins over Range: RFC 9110 13.2.2 evaluates If-Modified-Since
# before Range, so this is a 304 and not a 206.
tstatus 'range: 304 beats 206' 304 /ok.txt -H "If-Modified-Since: $LM" \
        -H 'Range: bytes=0-1'

# HEAD with a Range: the 206 headers, and no body.
raw "HEAD /ok.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=0-3\r\n\r\n"
if grep -q '^Content-Range: bytes 0-3/14' "$TD/raw" &&
   grep -q '^Content-Length: 4' "$TD/raw"; then
	ok 'range: HEAD gets 206 headers'
else
	bad 'range: HEAD gets 206 headers' "$(head -c 300 "$TD/raw")"
fi

# ---------------------------------------------------------------------------
# 11. If-Range (RFC 9110 13.1.5)
#
# The only conditional in this program whose absence corrupts data instead of
# producing a wrong status code. A client resumes an interrupted download by
# sending Range: bytes=N-; the file has been rewritten since the first
# attempt; the tail of the new generation arrives on top of the head of the
# old one, and the result matches neither file. The status is 206, every
# header is correct, Content-Length agrees with the bytes that follow, and
# nothing anywhere reports a problem. The assertion
# `ifrange: without it, a changed file splices` sends exactly that request
# and requires the corruption to be there, so that the two assertions after
# it mean something.
#
# curl drives the resume cases itself: -C - reads the local file's length and
# builds the Range header from it, so the offset arithmetic a resume depends
# on is curl's and not ours, and cmp(1) decides whether the finished file is
# a generation of the fixture or a splice of two.
#
# Three rules from 13.1.5 and one from 13.2.2 are what the header-level
# assertions below are for:
#
#   - the entity-tag comparison is STRONG, so W/"x" does not match "x", which
#     is the opposite of the If-None-Match rule twenty lines up the file;
#   - the date comparison is EXACT, not the "earlier than or equal to" of
#     If-Modified-Since, so a date that would have satisfied a 304 does not
#     satisfy this;
#   - a validator that does not match means the Range header is IGNORED and
#     the whole representation goes out with 200. Not 412, not 416. A stale
#     validator on an unsatisfiable range is therefore a 200 as well, which
#     is the case that separates "ignore the header" from "ignore the 206";
#   - If-Range is evaluated after If-None-Match, so a matching tag in
#     If-None-Match is still a 304 on a range request.
# ---------------------------------------------------------------------------

# Two generations of one file, 4000 bytes each, same length and different
# bytes, with the mtimes set by python rather than by the clock: the date form
# of this header needs an mtime that is both known exactly and in the past,
# and a fixture whose timestamp is whatever the filesystem happened to write
# is a test that depends on winning a race.
IFRA="$TD/gen-a"
IFRB="$TD/gen-b"
python3 - "$R/ifr.bin" "$IFRA" "$IFRB" <<'PYIFR'
import os, sys
a, b = b"A" * 4000, b"B" * 4000
open(sys.argv[2], "wb").write(a)
open(sys.argv[3], "wb").write(b)
open(sys.argv[1], "wb").write(a)
os.utime(sys.argv[1], ns=(1700000000111111111, 1700000000111111111))
PYIFR

fetch /ifr.bin
IFR_ET=$(sed -n 's/^ETag: //p' "$TD/h" | tr -d '\r')
IFR_LM=$(sed -n 's/^Last-Modified: //p' "$TD/h" | tr -d '\r')

# ---------------------------------------------------------------------------
# which branch each request actually took
#
# An If-Range test whose requests do not carry If-Range passes vacuously, and
# this suite has already been caught by a header curl did not send: the
# "empty If-Modified-Since is ignored" assertion was green against a request
# with no such field in it, because `-H 'Name;'` does not send an empty
# field. So tifr reads curl's own trace of what it put on the wire and
# refuses to make the assertion at all if If-Range and Range are not both
# there with a value. The four counters are printed at the end of the section
# and each is required to equal the figure written down beside it, which is
# the thing that fails if a later edit stops exercising one of the branches.
#
# Non-zero was the first version of that requirement and it was nine
# assertions of slack: 13 requests carry the header, 2/5/2/4 across the four
# branches, and every one of those four can lose all but one of its
# assertions with the gate still reporting that all four branches were
# reached. The README recorded a surviving harness mutant for exactly that,
# an assertion removed from a branch that still had another one. The exact
# counts kill it.
#
# The kinds are the two the code branches on, and the split is 13.1.5's own:
# a validator whose first character is a DQUOTE is an entity-tag, anything
# else is read as a date. So `If-Range: nonsense` counts as a date, because
# that is the path it takes through the server.
# ---------------------------------------------------------------------------
ifr_tag_ok=0; ifr_tag_no=0; ifr_date_ok=0; ifr_date_no=0

# tifr NAME KIND WANT PATH [curl args...]
#   KIND  tag | date
#   WANT  200 means the validator did not match and the Range was ignored;
#         anything else means it matched and the Range was acted on.
tifr() {
	_n=$1; _k=$2; _w=$3; _p=$4; shift 4
	ST=$(curl --http1.1 -sS -v --max-time "$MT" \
	          -o "$TD/b" -D "$TD/h" -w '%{http_code}' \
	          "$@" "$U$_p" 2>"$TD/trace") || ST="curl-exit-$?"
	cat "$TD/b" >>"$TD/allbodies" 2>/dev/null
	if ! grep -qi '^> If-Range: ..*' "$TD/trace"; then
		bad "ifrange: $_n" 'curl sent no If-Range value' \
		    "$(grep '^> ' "$TD/trace")"
		return
	fi
	if ! grep -qi '^> Range: ..*' "$TD/trace"; then
		bad "ifrange: $_n" 'curl sent no Range value' \
		    "$(grep '^> ' "$TD/trace")"
		return
	fi
	case "$_k $_w" in
	'tag 200')  ifr_tag_no=$((ifr_tag_no + 1)) ;;
	'tag '*)    ifr_tag_ok=$((ifr_tag_ok + 1)) ;;
	'date 200') ifr_date_no=$((ifr_date_no + 1)) ;;
	'date '*)   ifr_date_ok=$((ifr_date_ok + 1)) ;;
	*) bad "ifrange: $_n" "tifr called with kind [$_k]"; return ;;
	esac
	if [ "$ST" = "$_w" ]; then ok "ifrange: $_n"
	else bad "ifrange: $_n" "want status $_w, got $ST" \
	         "$(grep -v '^[*<>}{] ' "$TD/trace")"; fi
}

# The tag form. A matching tag is a 206 and the bytes are the range asked
# for, so the honoured branch is checked for more than its three digits.
tifr 'a matching tag honours the range' tag 206 /ifr.bin \
     -H "If-Range: $IFR_ET" -H 'Range: bytes=0-9'
head -c 10 "$IFRA" > "$TD/want"
if cmp -s "$TD/want" "$TD/b"; then ok 'ifrange: and sends those ten bytes'
else bad 'ifrange: and sends those ten bytes' "$(cmp "$TD/want" "$TD/b" 2>&1)"; fi

tifr 'a stale tag sends the whole file' tag 200 /ifr.bin \
     -H 'If-Range: "33-1-1-1.00000000"' -H 'Range: bytes=0-9'
if [ "$(wc -c <"$TD/b")" = 4000 ]; then
	ok 'ifrange: and all 4000 bytes of it'
else
	bad 'ifrange: and all 4000 bytes of it' "got $(wc -c <"$TD/b") bytes"
fi

# Strong comparison, 13.1.5. The weak form of this server's own tag is the
# case that separates it from the If-None-Match rule, where the same bytes
# DO match: a weak validator says the representations are equivalent, which
# is not enough to cut a byte range out of one of them.
tifr 'the weak form of our own tag does not match' tag 200 /ifr.bin \
     -H "If-Range: W/$IFR_ET" -H 'Range: bytes=0-9'
tifr 'a tag that is merely a prefix does not match' tag 200 /ifr.bin \
     -H "If-Range: $(printf '%s' "$IFR_ET" | cut -c1-8)\"" \
     -H 'Range: bytes=0-9'
tifr 'a list of two tags is not a validator' tag 200 /ifr.bin \
     -H "If-Range: $IFR_ET, \"other\"" -H 'Range: bytes=0-9'

# The date form. Exact equality with Last-Modified, and nothing else.
tifr 'the exact Last-Modified honours the range' date 206 /ifr.bin \
     -H "If-Range: $IFR_LM" -H 'Range: bytes=0-9'
tifr 'a different date does not match' date 200 /ifr.bin \
     -H 'If-Range: Wed, 21 Oct 2015 07:28:00 GMT' -H 'Range: bytes=0-9'
# ... including a date that If-Modified-Since would have been satisfied by,
# which is the sentence 13.1.5 ends on: this comparison is by exact match and
# the other one is "earlier than or equal to".
tifr 'a later date does not match either' date 200 /ifr.bin \
     -H 'If-Range: Fri, 01 Jan 2100 00:00:00 GMT' -H 'Range: bytes=0-9'
tifr 'an unparseable validator does not match' date 200 /ifr.bin \
     -H 'If-Range: not a validator at all' -H 'Range: bytes=0-9'

# 13.1.5 requires the condition to be false when the date is not a strong
# validator in 8.8.2.3's sense. Half of that test is deducible from stat(2)
# and half is not, and the half that is, is that the second the date names
# must be over: while it is still running another write can land inside it
# and the date will not change. The mtime is set 60 seconds ahead rather
# than by writing the file and racing the clock, because the branch is the
# same one and this version cannot flake.
python3 - "$R/future.txt" <<'PYFUT'
import os, sys, time
open(sys.argv[1], "w").write("not yet\n")
t = int(time.time()) + 60
os.utime(sys.argv[1], ns=(t * 10**9, t * 10**9))
PYFUT
fetch /future.txt
IFR_FLM=$(sed -n 's/^Last-Modified: //p' "$TD/h" | tr -d '\r')
tifr 'a date whose second is not over is not strong' date 200 /future.txt \
     -H "If-Range: $IFR_FLM" -H 'Range: bytes=0-1'
# ... and the control, so the line above is about the strongness rule and not
# about something else being wrong with that file: the same file with its
# mtime moved into the past does honour the range.
python3 - "$R/future.txt" <<'PYPAST'
import os, sys
os.utime(sys.argv[1], ns=(1700000000333333333, 1700000000333333333))
PYPAST
fetch /future.txt
IFR_PLM=$(sed -n 's/^Last-Modified: //p' "$TD/h" | tr -d '\r')
tifr 'the same date, once that second is over, is strong' date 206 \
     /future.txt -H "If-Range: $IFR_PLM" -H 'Range: bytes=0-1'

# "Ignore the Range header field" means the whole field, not just the 206. A
# stale validator in front of an unsatisfiable range is a 200 with the whole
# file: the range is not there to be unsatisfiable any more. Checking
# If-Range after parse_range instead answers 416 here, which tells the client
# its resume failed for a reason that is not true.
tifr 'a stale tag over an unsatisfiable range is 200' tag 200 /ifr.bin \
     -H 'If-Range: "33-1-1-1.00000000"' -H 'Range: bytes=99999-'
tifr 'a matching tag over the same range is still 416' tag 416 /ifr.bin \
     -H "If-Range: $IFR_ET" -H 'Range: bytes=99999-'

# 13.1.5: a server MUST ignore If-Range when the request has no Range. The
# answer is an ordinary 200 either way, so the assertion is that no
# Content-Range came back with it.
fetch /ifr.bin -H 'If-Range: "33-1-1-1.00000000"'
if [ "$ST" = 200 ] && ! grep -qi '^Content-Range:' "$TD/h"; then
	ok 'ifrange: with no Range it is ignored'
else
	bad 'ifrange: with no Range it is ignored' "status $ST" "$(cat "$TD/h")"
fi

# 13.2.2 puts If-Range last. A matching If-None-Match is a 304 even when a
# Range and a stale If-Range are sitting next to it, and the 304 wins over
# both the 206 and the 200-with-everything.
tstatus 'ifrange: a 304 beats both answers' 304 /ifr.bin \
        -H "If-None-Match: $IFR_ET" -H 'If-Range: "33-1-1-1.00000000"' \
        -H 'Range: bytes=0-9'

# ---------------------------------------------------------------------------
# the corruption, with curl doing the resuming
#
# curl -C - is the client this header exists for. It reads the length of the
# local file, asks for the rest, and appends what arrives. cmp(1) is the
# oracle for what the finished file is.
# ---------------------------------------------------------------------------
head -c 1000 "$IFRA" > "$TD/part"
python3 - "$R/ifr.bin" "$IFRB" <<'PYGEN'
import os, shutil, sys
shutil.copyfile(sys.argv[2], sys.argv[1])
os.utime(sys.argv[1], ns=(1700000000222222222, 1700000000222222222))
PYGEN

# First, with no If-Range at all, which is what curl -C - sends on its own:
# neither curl nor wget generates this header, so this is the real default
# behaviour of both. The assertion is that the result is corrupt, because
# the two assertions after it are meaningless without it.
_rc=0
curl --http1.1 -sS --max-time "$MT" -o "$TD/part" -C - \
     -w '%{http_code}' "$U/ifr.bin" >"$TD/w" 2>"$TD/curlerr" || _rc=$?
if [ "$_rc" != 0 ]; then
	bad 'ifrange: without it, a changed file splices' "curl exit $_rc" \
	    "$(cat "$TD/curlerr")"
elif [ "$(cat "$TD/w")" != 206 ]; then
	bad 'ifrange: without it, a changed file splices' \
	    "want 206, got $(cat "$TD/w")"
elif cmp -s "$TD/part" "$IFRA" || cmp -s "$TD/part" "$IFRB"; then
	bad 'ifrange: without it, a changed file splices' \
	    'the resumed file is one of the two generations after all'
elif [ "$(wc -c <"$TD/part")" != 4000 ]; then
	bad 'ifrange: without it, a changed file splices' \
	    "resumed file is $(wc -c <"$TD/part") bytes, want 4000"
else
	ok 'ifrange: without it, a changed file splices'
fi

# Now the same resume with the validator the first attempt was given. The
# server answers 200 with the whole 4000 bytes, and curl's reaction to being
# sent a 200 for a resume is exit 33, "HTTP server does not seem to support
# byte ranges. Cannot resume." It writes nothing: the 1000 bytes on disk are
# still the 1000 bytes of generation A, untouched. That is curl's own
# verdict, not ours, and it is the whole value of the header -- a failed
# resume instead of a corrupt file.
head -c 1000 "$IFRA" > "$TD/part"
_rc=0
curl --http1.1 -sS --max-time "$MT" -o "$TD/part" -C - \
     -H "If-Range: $IFR_ET" -w '%{http_code}' "$U/ifr.bin" \
     >"$TD/w" 2>"$TD/curlerr" || _rc=$?
if [ "$_rc" != 33 ]; then
	bad 'ifrange: with it, curl refuses to resume' \
	    "want curl exit 33, got $_rc, status $(cat "$TD/w")" \
	    "$(cat "$TD/curlerr")"
else
	ok 'ifrange: with it, curl refuses to resume'
fi
head -c 1000 "$IFRA" > "$TD/want"
if cmp -s "$TD/want" "$TD/part"; then
	ok 'ifrange: and the partial file is untouched'
else
	bad 'ifrange: and the partial file is untouched' \
	    "$(cmp "$TD/want" "$TD/part" 2>&1)" \
	    "$(wc -c <"$TD/part") bytes"
fi

# And the resume that should work still works, end to end: a partial download
# of the generation that is on disk, resumed with that generation's tag,
# completes to a file cmp(1) cannot distinguish from it.
fetch /ifr.bin
IFR_ET2=$(sed -n 's/^ETag: //p' "$TD/h" | tr -d '\r')
head -c 1000 "$IFRB" > "$TD/part"
_rc=0
curl --http1.1 -sS --max-time "$MT" -o "$TD/part" -C - \
     -H "If-Range: $IFR_ET2" -w '%{http_code}' "$U/ifr.bin" \
     >"$TD/w" 2>"$TD/curlerr" || _rc=$?
if [ "$_rc" != 0 ]; then
	bad 'ifrange: a resume of the current file completes' "curl exit $_rc" \
	    "$(cat "$TD/curlerr")"
elif [ "$(cat "$TD/w")" != 206 ]; then
	bad 'ifrange: a resume of the current file completes' \
	    "want 206, got $(cat "$TD/w")"
elif cmp -s "$IFRB" "$TD/part"; then
	ok 'ifrange: a resume of the current file completes'
else
	bad 'ifrange: a resume of the current file completes' \
	    "$(cmp "$IFRB" "$TD/part" 2>&1)"
fi
# ... and the tag really did change between the two generations, or the
# assertion above is a resume against a validator that never went stale.
if [ -n "$IFR_ET" ] && [ "$IFR_ET" != "$IFR_ET2" ]; then
	ok 'ifrange: the two generations have two tags'
else
	bad 'ifrange: the two generations have two tags' "both are [$IFR_ET]"
fi

# ---------------------------------------------------------------------------
# the branch counts
#
# Printed because they are the answer to "did the new code path run": the
# numbers come from requests whose If-Range curl confirmed on the wire, and
# every one of them is paired with an asserted status above.
#
# The expected counts are written down here rather than compared against each
# other, because a total that is also its own denominator cannot report a
# discrepancy. Moving one of these four is a deliberate edit.
# ---------------------------------------------------------------------------
IFR_WANT='2 5 2 4'
printf 'ifrange branches: tag honoured %d, tag ignored %d, date honoured %d, date ignored %d\n' \
       "$ifr_tag_ok" "$ifr_tag_no" "$ifr_date_ok" "$ifr_date_no"
if [ "$ifr_tag_ok $ifr_tag_no $ifr_date_ok $ifr_date_no" = "$IFR_WANT" ]; then
	ok 'ifrange: all four branches were reached'
else
	bad 'ifrange: all four branches were reached' \
	    "want $IFR_WANT, got $ifr_tag_ok $ifr_tag_no $ifr_date_ok $ifr_date_no"
fi

# ---------------------------------------------------------------------------
# 12. request bodies: Content-Length and chunked
#
# GET has no use for a body, but a body that is not read is not gone: it
# stays in the socket and becomes the next request on a keep-alive
# connection. curl is the oracle for well-formed chunked framing -- given
# Transfer-Encoding: chunked it does the chunking itself -- and raw.py for
# the malformed cases.
# ---------------------------------------------------------------------------
tstatus 'body: CL body on GET'     200 /ok.txt -X GET -d 'hello world'
tstatus 'body: empty CL body'      200 /ok.txt -X GET -d ''
tstatus 'body: curl chunks it'     200 /ok.txt -X GET \
        -H 'Transfer-Encoding: chunked' -d 'hello world'
# 2MB through curl's chunker: more than one read, and over MAXBODY.
head -c 2097152 "$BIG" > "$TD/2mb"
tstatus 'body: 2MB chunked is 413'  413 /ok.txt -X GET \
        -H 'Transfer-Encoding: chunked' --data-binary "@$TD/2mb"
tstatus 'body: 2MB CL is 413'       413 /ok.txt -X GET \
        --data-binary "@$TD/2mb"
# Both of those are also the assertion for the lingering close. The server
# answers 413 while curl is still sending, and close(2) on a socket with
# unread data in its receive queue makes the kernel send RST -- which
# discards the response that was already on its way. Without the
# shutdown-and-drain, curl reports "(55) Send failure: Connection reset by
# peer" here and never sees the 413.
# Just under the cap must still be served, or the 413 above proves nothing.
head -c 1000000 "$BIG" > "$TD/1mb"
tstatus 'body: 1MB chunked is 200'  200 /ok.txt -X GET \
        -H 'Transfer-Encoding: chunked' --data-binary "@$TD/1mb"

traw 'chunked, one chunk'       200 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
traw 'chunked, several chunks'  200 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n2\r\nbc\r\n3\r\ndef\r\n0\r\n\r\n"
traw 'chunked, upper-case hex'  200 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nA\r\n0123456789\r\n0\r\n\r\n"
traw 'chunked, chunk-ext'       200 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5;name=value\r\nhello\r\n0\r\n\r\n"
traw 'chunked, with trailer'    200 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer: v\r\n\r\n"
traw 'chunked, empty body'      200 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"

traw 'chunk size not hex'       400 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n0\r\n\r\n"
traw 'chunk size empty'         400 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n\r\nhello\r\n0\r\n\r\n"
traw 'chunk size negative'      400 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n-5\r\nhello\r\n0\r\n\r\n"
# 17 hex digits: overflows a 64-bit size. The check is on the accumulator,
# before the multiply, so it cannot wrap.
traw 'chunk size overflows'     400 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffffff\r\nx\r\n0\r\n\r\n"
traw 'chunk size huge but sane' 413 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n7fffffff\r\nx\r\n"
traw 'no CRLF after chunk data' 400 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n"
traw 'chunk-size line too long' 400 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n000000000000000000000000000000000000000000000000000000000000000000000000000000000005\r\nhello\r\n0\r\n\r\n"

# Three refusals in the drainer that nothing provoked until the refusal
# enumeration counted them. Each is a different branch from the ones above.
#
# 17 digits that do NOT overflow: a chunk size cannot be wider than 16 hex
# digits, and the case above reaches the accumulator's overflow check
# instead, which fires at the sixteenth digit of ffff... Leading zeros get
# past that and have to be caught by the digit count.
traw 'chunk size 17 digits wide' 400 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n00000000000000005\r\nhello\r\n0\r\n\r\n"
# Over 80 bytes of chunk size with no CRLF yet. The 83-digit case above has
# its CRLF, so it is refused by the ceiling that applies once the line is
# complete; this one is refused before any CRLF arrives, which is the branch
# that stops a client dribbling a chunk-size line forever.
CHUNKNOCRLF=$(python3 -c 'print("f" * 81, end="")')
traw 'chunk size never terminated' 400 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n$CHUNKNOCRLF"
# A trailer field longer than half the buffer, with no CRLF to end it. The
# well-formed trailer two cases up is the control.
TRAILER=$(python3 -c 'print("X-Pad: " + "a" * 5000, end="")')
traw 'trailer field too long'    400 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n$TRAILER"

# An unterminated chunked body: no final zero chunk, and the peer closes.
# The server must not answer, and must not die. raw.py exits 3 when nothing
# came back.
printf '%b' "GET /ok.txt HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n" \
	| python3 "$ROOT/t/raw.py" "$PORT" >"$TD/raw" 2>&1
_rc=$?
if [ "$_rc" = 3 ] && [ ! -s "$TD/raw" ]; then
	ok 'raw: unterminated chunked gets no response'
else
	bad 'raw: unterminated chunked gets no response' \
	    "raw.py exit $_rc, output: $(head -c 200 "$TD/raw")"
fi

# ---------------------------------------------------------------------------
# 13. keep-alive
#
# curl is the oracle, and a good one here: %{num_connects} is curl's own
# count of TCP connections it had to open. Give curl several URLs on one
# command line and it reuses the connection if the server lets it -- so the
# expected output is "1" for the first transfer and "0" for every one after.
# Nothing about this is visible in a status code.
# ---------------------------------------------------------------------------
# tconn NAME WANT-DIGITS [curl args...]
#
# Every URL needs its own -o: curl maps -o options to URLs positionally, so a
# single "-o /dev/null" sends the first body to the bin and every later body
# to stdout -- where it lands in the middle of the %{num_connects} digits
# this assertion reads. That is how it failed the first time.
tconn() {
	_n=$1; _w=$2; shift 2
	_g=$(curl --http1.1 -sS --max-time "$MT" \
	         -w '%{num_connects}' "$@" 2>&1)
	if [ "$_g" = "$_w" ]; then ok "keep: $_n"
	else bad "keep: $_n" "want num_connects [$_w], got [$_g]"; fi
}
N=/dev/null

tconn 'two requests, one connection'  10 -o $N "$U/ok.txt" -o $N "$U/a.css"
tconn 'five requests, one connection' 10000 \
	-o $N "$U/ok.txt" -o $N "$U/a.css" -o $N "$U/a.js" \
	-o $N "$U/sub/deep.txt" -o $N "$U/index.html"
tconn 'HEAD then GET reuse'           10 -I -o $N "$U/ok.txt" -o $N "$U/a.css"
tconn 'a 206 does not close'          10 -H 'Range: bytes=0-3' \
	-o $N "$U/ok.txt" -o $N "$U/a.css"
tconn '304 does not close'            10 -H "If-Modified-Since: $LM" \
	-o $N "$U/ok.txt" -o $N "$U/ok.txt"
# A body on the first request must be drained, or the second request is read
# out of the first one's body.
tconn 'after a CL body'               10 -X GET -d 'hello' \
	-o $N "$U/ok.txt" -o $N "$U/a.css"
tconn 'after a chunked body'          10 -X GET \
	-H 'Transfer-Encoding: chunked' -d 'hello' \
	-o $N "$U/ok.txt" -o $N "$U/a.css"
# ... and the controls: Connection: close really does close, so curl has to
# open a second connection.
tconn 'Connection: close closes'      11 -H 'Connection: close' \
	-o $N "$U/ok.txt" -o $N "$U/a.css"
tconn 'HTTP/1.0 closes by default'    11 --http1.0 \
	-o $N "$U/ok.txt" -o $N "$U/a.css"
tconn 'HTTP/1.0 + keep-alive reuses'  10 --http1.0 \
	-H 'Connection: keep-alive' -o $N "$U/ok.txt" -o $N "$U/a.css"
# A refusal closes, deliberately: it is answered before the body drainer has
# run, so the connection cannot be trusted to hold another request.
tconn '404 closes'                    11 -o $N "$U/nope" -o $N "$U/ok.txt"

thdr 'keep: Connection: keep-alive sent' '^Connection: keep-alive' /ok.txt
thdr 'keep: Connection: close honoured'  '^Connection: close' /ok.txt \
     -H 'Connection: close'

# Pipelining: two requests in one write, two responses, in order. This is
# the assertion that the body drainer leaves the stream aligned -- the
# chunked body of the first request must not be read as the second request.
rawcount() {   # rawcount NAME WANT-RESPONSES REQUEST
	raw "$3"
	_g=$(grep -c '^HTTP/1\.1 ' "$TD/raw")
	if [ "$_g" = "$2" ]; then ok "pipeline: $1"
	else bad "pipeline: $1" "want $2 responses, got $_g" \
	         "$(head -c 400 "$TD/raw")"; fi
}
rawcount 'two GETs in one write' 2 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\n\r\nGET /sub/deep.txt HTTP/1.1\r\nHost: x\r\n\r\n"
rawcount 'three GETs in one write' 3 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\n\r\nGET /ok.txt HTTP/1.1\r\nHost: x\r\n\r\nGET /ok.txt HTTP/1.1\r\nHost: x\r\n\r\n"
rawcount 'chunked body then a GET' 2 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\nGET /sub/deep.txt HTTP/1.1\r\nHost: x\r\n\r\n"
rawcount 'CL body then a GET' 2 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhelloGET /sub/deep.txt HTTP/1.1\r\nHost: x\r\n\r\n"
# The smuggling shape: if the body were NOT drained, "GET /secret" inside it
# would be answered as a second request. Exactly one response, and the
# second "request" stays a body.
rawcount 'body is not a request' 1 \
	"GET /ok.txt HTTP/1.1\r\nHost: x\r\nContent-Length: 39\r\n\r\nGET /sub/deep.txt HTTP/1.1\r\nHost: x\r\n\r\n"

# ---------------------------------------------------------------------------
# 14. concurrency, and clients that misbehave
#
# One process, one thread, poll(2). None of the properties in this section
# are visible in a single request's status code: the question is whether the
# server is still there afterwards.
# ---------------------------------------------------------------------------
# NCLI simultaneous connections through curl --parallel, 100 at the default
# cap. Each transfer gets its own -o line in the config file, and the
# assertion counts the 200s -- "curl exited 0" would also be true if it had
# run them one at a time.
: >"$TD/par.cfg"
i=0
while [ "$i" -lt "$NCLI" ]; do
	printf 'url = "%s/big.bin"\noutput = "%s"\nrange = "0-4095"\n' \
	       "$U" "$TD/par.$i" >>"$TD/par.cfg"
	i=$((i + 1))
done
curl --http1.1 -sS --max-time 60 --parallel --parallel-max "$NCLI" \
     -K "$TD/par.cfg" -w '%{http_code}\n' >"$TD/par.out" 2>"$TD/par.err"
_n=$(grep -c '^206$' "$TD/par.out")
if [ "$_n" = "$NCLI" ]; then ok "conc: $NCLI parallel transfers all 206"
else bad "conc: $NCLI parallel transfers all 206" \
         "only $_n of $NCLI were 206" "$(head -3 "$TD/par.err")"; fi
# ... and every one of them got the right 4096 bytes.
head -c 4096 "$BIG" >"$TD/par.want"
_bad=0
i=0
while [ "$i" -lt "$NCLI" ]; do
	cmp -s "$TD/par.want" "$TD/par.$i" || _bad=$((_bad + 1))
	i=$((i + 1))
done
if [ "$_bad" = 0 ]; then ok "conc: all $NCLI bodies byte-identical"
else bad "conc: all $NCLI bodies byte-identical" "$_bad of $NCLI differed"; fi

# The same count of connections held open at once, each doing two keep-alive
# requests, as background curls rather than one parallel curl -- a different
# shape of concurrency, and the one that fills the poll(2) array from that
# many separate processes.
i=0
BGPIDS=
while [ "$i" -lt "$NCLI" ]; do
	curl --http1.1 -sS --max-time 30 -o /dev/null "$U/ok.txt" \
	     -o /dev/null "$U/a.css" -w '%{num_connects}' \
	     >"$TD/bg.$i" 2>&1 &
	BGPIDS="$BGPIDS $!"
	i=$((i + 1))
done
# NOT a bare `wait`: the server is a background job of this same shell, so
# `wait` with no arguments waits for httpd too and the suite hangs forever.
# That is exactly the failure mode the Makefile promises cannot happen, and
# it happened here first.
for _p in $BGPIDS; do wait "$_p"; done
# Per file, not `cat ... | grep -c`: curl's -w output has no trailing
# newline, so concatenating a hundred of them makes one 200-character line
# and the count is always 0.
_reuse=0
i=0
while [ "$i" -lt "$NCLI" ]; do
	[ "$(cat "$TD/bg.$i")" = 10 ] && _reuse=$((_reuse + 1))
	i=$((i + 1))
done
if [ "$_reuse" = "$NCLI" ]; then ok "conc: $NCLI background curls, all reused"
else bad "conc: $NCLI background curls, all reused" \
         "$_reuse of $NCLI reported num_connects 10" "$(cat "$TD/bg".0)"; fi

# A client that walks away in the middle of a 10MB response. raw.py --abort
# reads 100 bytes and then closes with SO_LINGER 0, so the kernel sends RST
# and the server's next write(2) fails. Five times, because the first one
# could be survived by luck.
# Each abort has to have actually read something, or this asserts only that
# raw.py exits 0 and the server is alive -- which `sys.exit(0)` in place of
# t/raw.py satisfies, no connection required. --abort 100 reads 100 bytes
# before resetting, so 100 bytes is what each round must report.
_ok=1
_got=0
i=0
while [ "$i" -lt 5 ]; do
	if printf '%b' "GET /big.bin HTTP/1.1\r\nHost: x\r\n\r\n" \
		| python3 "$ROOT/t/raw.py" "$PORT" --abort 100 >"$TD/abort.out" 2>&1
	then
		_n=$(wc -c < "$TD/abort.out")
		[ "$_n" -ge 100 ] && _got=$((_got + 1))
	else
		_ok=0
	fi
	i=$((i + 1))
done
if [ "$_ok" = 1 ] && [ "$_got" = 5 ] && kill -0 "$SRV" 2>/dev/null; then
	ok 'conc: survives 5 mid-response disconnects'
else
	bad 'conc: survives 5 mid-response disconnects' \
	    "$_got of 5 rounds read their 100 bytes" \
	    "server alive: $(kill -0 "$SRV" 2>/dev/null && echo yes || echo NO)"
fi
# And it still works afterwards, which "still running" alone does not prove.
tbody 'conc: serves correctly after RSTs' 'plain text ok' /ok.txt

# SIGPIPE. Writing to a peer that has gone must be an errno and not a
# signal, and the kernel is the authority on whether this process is
# ignoring it: bit 12 of SigIgn in /proc/PID/status is signal 13.
_mask=$(sed -n 's/^SigIgn:\s*//p' "/proc/$SRV/status" 2>/dev/null)
if [ -n "$_mask" ] && [ "$(python3 -c "print(int('$_mask', 16) >> 12 & 1)")" = 1 ]
then
	ok 'conc: SIGPIPE is ignored (per /proc/PID/status)'
else
	bad 'conc: SIGPIPE is ignored (per /proc/PID/status)' \
	    "SigIgn mask is [$_mask]"
fi

# ---------------------------------------------------------------------------
# 15. slow loris, and the reaping rule
#
# These need a server with a one-second deadline, so there is a second
# instance on its own ephemeral port. Both are killed from the trap.
#
# The rule being asserted: while a request is still arriving the deadline is
# on the REQUEST, not on inactivity. A plain idle timeout does not stop a
# loris, because one byte every N-1 seconds resets it forever.
# ---------------------------------------------------------------------------
"$HTTPD" -r "$R" -t 1 >"$TD/port2" 2>"$TD/log2" &
SRV2=$!
trap 'kill "$SRV" "$SRV2" 2>/dev/null; wait "$SRV" "$SRV2" 2>/dev/null' \
	EXIT INT TERM
PORT2=
i=0
while [ "$i" -lt 100 ]; do
	PORT2=$(sed -n 's/^listening [0-9.]*:\([0-9][0-9]*\)$/\1/p' "$TD/port2")
	[ -n "$PORT2" ] && break
	sleep 0.05
	i=$((i + 1))
done
if [ -z "$PORT2" ]; then
	bad 'loris: second server started' "$(cat "$TD/log2")"
else
	ok 'loris: second server started'

	# raw2 REQUEST [args...] -- against the -t 1 server
	raw2() {
		_q=$1; shift
		printf '%b' "$_q" \
			| python3 "$ROOT/t/raw.py" "$PORT2" "$@" \
			  >"$TD/raw2" 2>"$TD/raw2err"
		RST2=$(sed -n '1s|^HTTP/1\.[01] \([0-9][0-9]*\).*|\1|p' \
		       "$TD/raw2" | tr -d '\r')
	}
	REQ="GET /ok.txt HTTP/1.1\r\nHost: x\r\n\r\n"

	# Control first: the -t 1 server answers a normal request, and
	# answers one dripped fast enough to beat the deadline. Without
	# these two, "the loris was refused" is also true of a server that
	# refuses everything.
	raw2 "$REQ"
	if [ "$RST2" = 200 ]; then ok 'loris: fast request is 200'
	else bad 'loris: fast request is 200' "got [$RST2]"; fi

	raw2 "$REQ" --drip 5
	if [ "$RST2" = 200 ]; then ok 'loris: 5ms/byte drip is 200'
	else bad 'loris: 5ms/byte drip is 200' "got [$RST2]"; fi

	# The loris: 38 bytes at 100ms apiece is 3.8 seconds, which is past
	# the one-second deadline even though the connection is never idle
	# for more than 100ms. 408, or a close with no response -- both are
	# refusals, and the assertion is that it is not a 200.
	#
	# 100ms and not 60ms: the deadline is checked against time(2) in
	# whole seconds, so with -t 1 it can fire anywhere between 1.0 and
	# 2.0 seconds after the first byte. At 60ms the request finished at
	# 2.16s, which left 160ms of margin and failed intermittently under
	# load. The deadline is the thing under test, not the clock's
	# resolution.
	# 408 is the refusal. An empty $RST2 -- no response at all -- used to
	# be accepted here too, which means a raw client that did nothing
	# passed: t/raw.py replaced by `sys.exit(0)` left this green. httpd
	# does answer 408, so that is what is required; a closed connection
	# with no status line is a different behaviour and wants saying.
	raw2 "$REQ" --drip 100
	if [ "$RST2" = 408 ]; then
		ok 'loris: 100ms/byte drip is refused'
	elif [ -z "$RST2" ]; then
		bad 'loris: 100ms/byte drip is refused' \
		    "no response at all -- the connection closed without a status line"
	else
		bad 'loris: 100ms/byte drip is refused' \
		    "got [$RST2], which means the deadline was reset by each byte"
	fi

	# An idle keep-alive connection is reaped. The -t 1 server must drop
	# it within 3 seconds; the -t 5 server must still be holding it
	# after 1 second -- the control that stops "CLOSED" from being the
	# answer to every question.
	raw2 "$REQ" --linger 3
	if grep -q CLOSED "$TD/raw2"; then
		ok 'loris: idle keep-alive reaped at -t 1'
	else
		bad 'loris: idle keep-alive reaped at -t 1' \
		    "$(tail -1 "$TD/raw2")"
	fi
	raw "$REQ" --linger 1
	if grep -q OPEN "$TD/raw"; then
		ok 'loris: idle keep-alive held at -t 5'
	else
		bad 'loris: idle keep-alive held at -t 5' \
		    "$(tail -1 "$TD/raw")"
	fi

	# A connection that says nothing at all is reaped too, and silently:
	# there is no request to answer with 408. raw.py exits 3 when the
	# server closed without sending a byte.
	printf '' | python3 "$ROOT/t/raw.py" "$PORT2" --keep --timeout 4 \
		>"$TD/raw2" 2>&1
	_rc=$?
	if [ "$_rc" = 3 ]; then ok 'loris: silent connection reaped'
	else bad 'loris: silent connection reaped' \
	         "raw.py exit $_rc, output [$(cat "$TD/raw2")]"; fi

	# The connection cap. At the default MAXCONN of 256 the machine never
	# gets near it, so the branch that stops polling the listener at
	# nconn == MAXCONN had never run in a test. CAP sockets that connect
	# and then say nothing fill every slot; the client after them can
	# only be accepted once the deadline has reaped one, which on this
	# server is a second away. A listener that stopped polling and did
	# not start again leaves that client waiting until --max-time.
	#
	# CAP comes from the environment, so `make test-maxconn` reaches the
	# same branch from a build with eight slots instead of 256.
	#
	# Done twice, at CAP and at CAP - 1, because "the next client is
	# served" is true of both and says nothing about the cap. What
	# distinguishes them is how long that client waits: one slot short of
	# the cap it is accepted at once, and at the cap it cannot be
	# accepted until the deadline reaps one, which on this -t 1 server is
	# a second away. Without the pair, telling the suite a cap of 8
	# against a 256-slot binary passed, so `make test-maxconn` would have
	# stayed green with its own -DMAXCONN doing nothing. Measured: 0.00s
	# at CAP - 1 and 1.01s at CAP, against a threshold of 0.5s.
	#
	# hold_and_time N -> $_st, $_ms (curl's time_total in milliseconds)
	hold_and_time() {
		python3 - "$PORT2" "$1" >"$TD/hold" 2>&1 <<'PYHOLD' &
import socket, sys, time
port = int(sys.argv[1])
held = [socket.create_connection(("127.0.0.1", port), timeout=5)
        for _ in range(int(sys.argv[2]))]
print("ready")
sys.stdout.flush()
time.sleep(30)
PYHOLD
		HOLD=$!
		i=0
		while [ "$i" -lt 100 ]; do
			grep -q ready "$TD/hold" 2>/dev/null && break
			sleep 0.05; i=$((i + 1))
		done
		_w=$(curl --http1.1 -sS --max-time "$MT" -o "$TD/b" \
		          -w '%{http_code} %{time_total}' \
		          "http://127.0.0.1:$PORT2/ok.txt" 2>"$TD/curlerr") \
			|| _w="curl-exit-$? 0"
		kill "$HOLD" 2>/dev/null; wait "$HOLD" 2>/dev/null
		_st=${_w% *}
		_ms=$(python3 -c "print(int(float('${_w##* }') * 1000))")
	}

	hold_and_time $((CAP - 1))
	if [ "$_st" = 200 ] && [ "$(cat "$TD/b")" = 'plain text ok' ] &&
	   [ "$_ms" -lt 500 ]; then
		ok "conc: $((CAP - 1)) held, one short of the cap, served in ${_ms}ms"
	else
		bad "conc: $((CAP - 1)) held, one short of the cap, served at once" \
		    "status [$_st] after ${_ms}ms" "$(head -c 200 "$TD/hold")" \
		    "$(cat "$TD/curlerr")"
	fi

	hold_and_time "$CAP"
	if [ "$_st" = 200 ] && [ "$(cat "$TD/b")" = 'plain text ok' ] &&
	   [ "$_ms" -ge 500 ]; then
		ok "conc: $CAP held connections fill the cap, and the next client waits ${_ms}ms and is served"
	else
		bad "conc: $CAP held connections fill the cap, and the next client waits and is served" \
		    "status [$_st] after ${_ms}ms" "$(head -c 200 "$TD/hold")" \
		    "$(cat "$TD/curlerr")"
	fi

	# And the slow server is still serving afterwards.
	raw2 "$REQ"
	if [ "$RST2" = 200 ]; then ok 'loris: still serving after all that'
	else bad 'loris: still serving after all that' "got [$RST2]"; fi
fi

# ---------------------------------------------------------------------------
# 15b. -t 0
#
# The smallest deadline the option can carry, and it is not "no timeout".
# The reap test is `now - rstart > idle_timeout` against a time_t of whole
# seconds, so at 0 a request has until the end of the second it arrived in,
# and a connection that says nothing is closed at the first poll tick after
# that second ends.
#
# Three mutants, all of them in how -t 0 is read, and one survives.
# Treating 0 as "no timeout", which is the convention plenty of servers
# use, fails the second assertion and nothing else in the suite: 330 passed,
# 1 failed. `>=` instead of `>` fails the first, and also the 5ms drip
# against the -t 1 server, so it had a witness already. Clamping 0 up to 1
# survives both, and that is the granularity rather than a weak assertion:
# the deadline is whole seconds against a 1000ms poll tick, so nothing
# observable from outside separates a deadline of 0 from one of 1.
#
# The request is sent just after a second boundary on purpose. A request
# issued at .997 of a second really does get a few milliseconds of deadline
# and would really be reaped, which is the server behaving as written and a
# flake in a test that did not ask for it.
# ---------------------------------------------------------------------------
"$HTTPD" -r "$R" -t 0 >"$TD/port3" 2>"$TD/log3" &
SRV3=$!
trap 'kill "$SRV" "$SRV2" "$SRV3" 2>/dev/null
      wait "$SRV" "$SRV2" "$SRV3" 2>/dev/null' EXIT INT TERM
PORT3=
i=0
while [ "$i" -lt 100 ]; do
	PORT3=$(sed -n 's/^listening [0-9.]*:\([0-9][0-9]*\)$/\1/p' "$TD/port3")
	[ -n "$PORT3" ] && break
	sleep 0.05
	i=$((i + 1))
done
if [ -z "$PORT3" ]; then
	bad 'zero: a -t 0 server started' "$(cat "$TD/log3")"
	bad 'zero: a silent connection is reaped' 'no server'
else
	# Just past a second boundary, so the whole second is available.
	python3 -c 'import time; time.sleep(1.02 - time.time() % 1.0)'
	_st=$(curl --http1.1 -sS --max-time "$MT" -o "$TD/b" \
	           -w '%{http_code}' "http://127.0.0.1:$PORT3/ok.txt" \
	           2>"$TD/curlerr") || _st="curl-exit-$?"
	if [ "$_st" = 200 ] && [ "$(cat "$TD/b")" = 'plain text ok' ]; then
		ok 'zero: at -t 0 a request inside its own second is answered'
	else
		bad 'zero: at -t 0 a request inside its own second is answered' \
		    "status [$_st]" "$(cat "$TD/curlerr")"
	fi
	# ... and a connection that says nothing at all is closed at the
	# first tick after that second, which is sooner than the -t 1 server
	# four assertions above manages.
	printf '' | python3 "$ROOT/t/raw.py" "$PORT3" --keep --timeout 3 \
		>"$TD/raw3" 2>&1
	_rc=$?
	if [ "$_rc" = 3 ]; then ok 'zero: at -t 0 a silent connection is reaped'
	else bad 'zero: at -t 0 a silent connection is reaped' \
	         "raw.py exit $_rc, output [$(cat "$TD/raw3")]"; fi
fi

# ---------------------------------------------------------------------------
# 15c. a document root long enough that the join overflows PATH_MAX
#
# resolve() builds docroot + "/" + segment into a PATH_MAX buffer and answers
# 414 when that does not fit. With a root of a few dozen characters, which is
# every other server in this suite, the target would have to be longer than
# MAXTARGET to get there, and parse_reqline refuses that first -- so the
# refusal could not fire at any input this suite could send. It needs a root
# of its own: thirteen components of 190 characters, about 2.5KB, and then a
# 2047-character target reaches the limit from the other side.
#
# This is the last of the fifteen refusals the first refusal-surface
# measurement found unprovoked that any request can reach at all.
# ---------------------------------------------------------------------------
DEEP="$TD/deep"
i=0
while [ "$i" -lt 13 ]; do
	DEEP="$DEEP/$(python3 -c 'print("d" * 190, end="")')"
	i=$((i + 1))
done
mkdir -p "$DEEP"
printf 'deep ok\n' > "$DEEP/ok.txt"
"$HTTPD" -r "$DEEP" -t 5 >"$TD/port4" 2>"$TD/log4" &
SRV4=$!
trap 'kill "$SRV" "$SRV2" "$SRV3" "$SRV4" 2>/dev/null
      wait "$SRV" "$SRV2" "$SRV3" "$SRV4" 2>/dev/null' EXIT INT TERM
PORT4=
i=0
while [ "$i" -lt 100 ]; do
	PORT4=$(sed -n 's/^listening [0-9.]*:\([0-9][0-9]*\)$/\1/p' "$TD/port4")
	[ -n "$PORT4" ] && break
	sleep 0.05
	i=$((i + 1))
done
if [ -z "$PORT4" ]; then
	bad 'deep: a server with a 2.5KB root started' "$(cat "$TD/log4")"
else
	_long=$(python3 -c 'print("a" * 2047, end="")')
	_st=$(curl --http1.1 -sS --max-time "$MT" -o "$TD/b" \
	           -w '%{http_code}' "http://127.0.0.1:$PORT4/$_long" \
	           2>"$TD/curlerr") || _st="curl-exit-$?"
	# The control is the same server answering an ordinary request, so a
	# 414 cannot be this server failing to serve anything at all.
	_ok=$(curl --http1.1 -sS --max-time "$MT" -o "$TD/b2" \
	           -w '%{http_code}' "http://127.0.0.1:$PORT4/ok.txt" \
	           2>>"$TD/curlerr") || _ok="curl-exit-$?"
	if [ "$_st" = 414 ] && [ "$_ok" = 200 ]; then
		ok 'deep: root plus target past PATH_MAX is 414'
	else
		bad 'deep: root plus target past PATH_MAX is 414' \
		    "the long target gave [$_st], /ok.txt gave [$_ok]" \
		    "$(cat "$TD/curlerr")"
	fi
fi

# ---------------------------------------------------------------------------
# 16. a second hop
#
# Every smuggling refusal in section 3 is asserted against this server's own
# status code, and justified by what a NEXT hop would do with the same bytes.
# That is an argument, not a measurement. This section puts a real
# intermediary in front of the -t 5 server and asks the pair instead: one
# message in at the front, and the question is how many requests come out the
# far side and whether any of them is one the client never sent.
#
# haproxy is the intermediary because it is a different program, written by
# other people, that has to frame the same messages in order to forward them.
# It does not have to be installed: three packages out of the Debian archive,
# unpacked into a directory, no root and nothing on the system path.
#
#   apt-get download haproxy libopentracing-c-wrapper0t64 libopentracing1
#   for f in *.deb; do dpkg-deb -x "$f" root; done
#
# 2.7MB, measured. Point HAPROXY at a two-line wrapper that sets
# LD_LIBRARY_PATH to root/usr/lib/x86_64-linux-gnu and execs
# root/usr/sbin/haproxy, or at an installed one.
#
# What the pair can and cannot see, measured with haproxy 3.0.11: of the
# shapes in section 3, haproxy answers its own 400 to two Transfer-Encoding
# fields, to "Transfer-Encoding: gzip", to two Host fields and to a control
# byte in the query. For those httpd is never consulted at all, so a defect
# planted in its refusal of them would leave this section green -- the
# shapes reach the first hop and stop there. The three that do reach httpd
# are a Content-Length body, a chunked body, and the CL + TE message that
# haproxy resolves to chunked before forwarding, and they are what the
# desynchronisation assertions below use.
#
# The smuggled request is "GET /sub/deep.txt", whose body is the single line
# "deep", and that is the string each assertion greps for: a response the
# client did not ask for is the whole of the defect, and the response COUNT
# does not always move when it happens. Measured with the drainer broken two
# ways, each in a scratch copy: with the Content-Length drain not consuming,
# the client gets two 200s and one of them carries "deep"; with the chunk
# data drain not consuming, it gets a 400 and one 200. Each plant turns
# exactly one assertion here red, and neither touches the CL + TE one,
# because for that shape the ambiguity is resolved by the front hop.
# ---------------------------------------------------------------------------
# ${HAPROXY-...} and not ${HAPROXY:-...}: HAPROXY set to the empty string
# means "no second hop, do not go looking", which is what `make test-stub`
# passes so that its two counts cannot move with an optional package.
HAP=${HAPROXY-$(command -v haproxy 2>/dev/null)}
# A path that is not a runnable haproxy counts as absent, and the version
# line is how that is established rather than by testing for a file.
[ -n "$HAP" ] && { "$HAP" -v >/dev/null 2>&1 || HAP=; }
HOPPORT=
if [ -z "$HAP" ]; then
	_why='no haproxy: set HAPROXY to one, see the comment above'
	skipt 'hop: the pair serves an ordinary request'   "$_why"
	skipt 'hop: a Content-Length body stays a body'    "$_why"
	skipt 'hop: a chunked body stays a body'           "$_why"
	skipt 'hop: CL and TE together is resolved by the front hop' "$_why"
	skipt 'hop: the front hop refuses two TE fields itself' "$_why"
	skipt 'hop: the front hop refuses a control byte itself' "$_why"
	skipt 'hop: an empty line before the request line is absorbed by the front hop' "$_why"
else
	# haproxy has no "bind an ephemeral port and tell me which", so the
	# port is chosen by binding one and letting it go. That is a race
	# with anything else on the machine, so it is retried rather than
	# assumed, and a failure to start prints haproxy's own stderr.
	i=0
	while [ "$i" -lt 5 ]; do
		_p=$(python3 -c 'import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()')
		cat >"$TD/hap.cfg" <<EOF
global
	daemon
	pidfile $TD/hap.pid
defaults
	mode http
	timeout connect 2s
	timeout client 10s
	timeout server 10s
frontend in
	bind 127.0.0.1:$_p
	default_backend origin
backend origin
	server s1 127.0.0.1:$PORT
EOF
		: >"$TD/hap.err"
		rm -f "$TD/hap.pid"
		if "$HAP" -f "$TD/hap.cfg" 2>"$TD/hap.err" &&
		   python3 -c 'import socket, sys
socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=2).close()' \
			"$_p" 2>/dev/null; then
			HOPPORT=$_p
			break
		fi
		[ -f "$TD/hap.pid" ] && kill "$(cat "$TD/hap.pid")" 2>/dev/null
		i=$((i + 1))
	done
	# The front hop joins the trap, so a failure below cannot leave a
	# proxy listening after the run.
	trap 'kill "$SRV" "$SRV2" "$SRV3" "$SRV4" 2>/dev/null
	      [ -f "$TD/hap.pid" ] && kill "$(cat "$TD/hap.pid")" 2>/dev/null
	      wait "$SRV" "$SRV2" "$SRV3" "$SRV4" 2>/dev/null' EXIT INT TERM
fi
if [ -n "$HAP" ] && [ -z "$HOPPORT" ]; then
	bad 'hop: the pair serves an ordinary request' \
	    'haproxy would not start on five chosen ports' \
	    "$(head -c 400 "$TD/hap.err")"
elif [ -n "$HOPPORT" ]; then
	# hop NAME WANT-200s REQUEST -- through the front hop. Every
	# response must be a 200, there must be exactly WANT of them, and
	# none of them may carry the smuggled target's body.
	hop() {
		printf '%b' "$3" \
			| python3 "$ROOT/t/raw.py" "$HOPPORT" --timeout 8 \
			  >"$TD/hop" 2>"$TD/hoperr"
		_rc=$?
		_all=$(grep -c '^HTTP/1\.[01] ' "$TD/hop")
		_n200=$(grep -c '^HTTP/1\.1 200 OK' "$TD/hop")
		_deep=$(grep -c '^deep$' "$TD/hop")
		if [ "$_rc" != 0 ]; then
			bad "hop: $1" \
			    "raw.py exited $_rc (3: nothing came back, 4: timeout)" \
			    "$(head -c 300 "$TD/hop")" "$(cat "$TD/hoperr")"
		elif [ "$_deep" != 0 ]; then
			bad "hop: $1" \
			    "the smuggled target's body came back: the pair is desynchronised" \
			    "$(head -c 400 "$TD/hop")"
		elif [ "$_all" != "$2" ] || [ "$_n200" != "$2" ]; then
			bad "hop: $1" \
			    "want $2 responses all 200, got $_all responses and $_n200 of them 200" \
			    "$(head -c 400 "$TD/hop")"
		else
			ok "hop: $1"
		fi
	}

	# hopref NAME REQUEST -- the front hop refuses it on its own, and
	# says which hop answered in the reason phrase: haproxy writes "400
	# Bad request" where this server writes "400 Bad Request", so the
	# capital letter is the evidence that the request never arrived
	# here. Measured with haproxy 3.0.11; a version that spells it
	# differently fails this and wants reading, not loosening.
	hopref() {
		printf '%b' "$2" \
			| python3 "$ROOT/t/raw.py" "$HOPPORT" --timeout 8 \
			  >"$TD/hop" 2>"$TD/hoperr"
		_first=$(head -1 "$TD/hop" | tr -d '\r')
		if [ "$_first" = 'HTTP/1.1 400 Bad request' ]; then
			ok "hop: $1"
		else
			bad "hop: $1" "first line is [$_first]" \
			    "$(head -c 300 "$TD/hop")"
		fi
	}

	# The control, and it is not ceremony: a frontend that cannot reach
	# the backend answers 503, which is one response carrying no
	# smuggled body, and three of the five assertions below would pass
	# against it.
	printf '%b' "GET /ok.txt HTTP/1.1\r\nHost: x\r\n\r\n" \
		| python3 "$ROOT/t/raw.py" "$HOPPORT" --timeout 8 \
		  >"$TD/hop" 2>"$TD/hoperr"
	if [ "$(head -1 "$TD/hop" | tr -d '\r')" = 'HTTP/1.1 200 OK' ] &&
	   grep -q '^plain text ok$' "$TD/hop"; then
		ok 'hop: the pair serves an ordinary request'
	else
		bad 'hop: the pair serves an ordinary request' \
		    "$(head -c 300 "$TD/hop")" "$(cat "$TD/hap.err")"
	fi

	# One message with a request hidden in its body, then a second real
	# request. Two responses, both for /ok.txt, and "deep" nowhere: the
	# hidden request stayed a body at both hops.
	hop 'a Content-Length body stays a body' 2 \
		"GET /ok.txt HTTP/1.1\r\nHost: x\r\nContent-Length: 39\r\n\r\nGET /sub/deep.txt HTTP/1.1\r\nHost: x\r\n\r\nGET /ok.txt HTTP/1.1\r\nHost: x\r\n\r\n"
	# The same with the body chunked -- 0x27 is 39 -- which is the
	# framing haproxy re-encodes rather than passes through.
	hop 'a chunked body stays a body' 2 \
		"GET /ok.txt HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n27\r\nGET /sub/deep.txt HTTP/1.1\r\nHost: x\r\n\r\n\r\n0\r\n\r\nGET /ok.txt HTTP/1.1\r\nHost: x\r\n\r\n"
	# CL + TE, which this server answers 400 on its own. haproxy does
	# not refuse it: it drops the Content-Length, reads the body as
	# chunked and forwards one unambiguous request, so httpd serves a
	# 200 and the bytes after the terminating chunk are discarded by
	# the front hop rather than becoming a second request. One
	# response, and the refusal in section 3 is what makes this server
	# safe behind a hop that resolves the ambiguity the other way.
	hop 'CL and TE together is resolved by the front hop' 1 \
		"GET /ok.txt HTTP/1.1\r\nHost: x\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /sub/deep.txt HTTP/1.1\r\nHost: x\r\n\r\n"
	# The two shapes this server refuses and the front hop refuses too,
	# recorded because they are the two framing bugs this repository
	# found: two Transfer-Encoding fields were served 200 with one
	# layer drained, and a control byte in the query reached no check.
	# An independent implementation calls both of them malformed, which
	# is the outside authority those refusals did not have. It also
	# says that neither shape is a measurement of httpd behind a hop:
	# the request stops at the front.
	hopref 'the front hop refuses two TE fields itself' \
		"GET /ok.txt HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
	hopref 'the front hop refuses a control byte itself' \
		"GET /ok.txt?\001 HTTP/1.1\r\nHost: x\r\n\r\n"
	# The other direction, and the only one here where httpd is the
	# stricter hop: RFC 9112 2.2 says a server SHOULD ignore an empty
	# line before a request line and this one answers 400, while haproxy
	# ignores it and forwards a request with no empty line in front of
	# it. So the deviation is invisible from in front of a proxy, which
	# is worth knowing before anyone decides it matters.
	hop 'an empty line before the request line is absorbed by the front hop' 1 \
		"\r\nGET /ok.txt HTTP/1.1\r\nHost: x\r\n\r\n"

	kill "$(cat "$TD/hap.pid")" 2>/dev/null
	rm -f "$TD/hap.pid"
fi

# ---------------------------------------------------------------------------
# 17. a fuzzer over the request parser, seeded with this file's own requests
#
# A hundred hand-written malformed requests cover the cases somebody thought
# of. The seeds here are every request string in this file that contains a
# CRLF, pulled out of it with sed, which is 78 of them: every shape anyone
# thought to hand this server becomes a starting point, including the
# malformed ones, and a case added tomorrow becomes a seed without anyone
# deciding to make it one.
#
# What is asserted of each reply is deliberately little, because a fuzzer
# that knows what the answer should be is a second implementation of the
# server. Either nothing came back, which is legal for a request that never
# completed, or the reply begins with a status line of the right shape and
# its header section ends. The secret file never appears. The server is
# still there afterwards, by a curl request rather than by kill -0.
#
# This runs inside the suite rather than in a target of its own, so `make
# test-asan`, which runs this whole file against the sanitised build, is a
# fuzz run under ASan and UBSan without a second harness. Section 18's
# stderr assertions come after it on purpose: a sanitizer report provoked
# here lands in the log they read.
#
# HTTPD_FUZZ sets the mutation count, default 2000, which takes about a
# second: 400 connect-send-receive round trips on loopback measure 0.06s.
# A longer run is the same command with a bigger number, and what a long one
# found is in the README rather than in the suite's running time.
# ---------------------------------------------------------------------------
FUZZN=${HTTPD_FUZZ:-2000}
# The floor under the seed count is the point of this assertion. A sed that
# matches nothing produces an empty seed list, and a fuzzer with no seeds
# reports "0 anomalies" like any other clean run, which is the shape this
# collection keeps finding: a harness silently doing nothing. t/fuzz.py
# refuses an empty list as well, and both guards were watched by pointing
# the sed at a pattern that matches no line.
sed -n 's/.*"\([A-Z][A-Z]*  *[^"]*\\r\\n[^"]*\)".*/\1/p' "$ROOT/t/run.sh" \
	| sort -u | grep -v '\$' >"$TD/seeds"
_ns=$(wc -l <"$TD/seeds")
if [ "$_ns" -ge 60 ]; then
	ok "fuzz: $_ns request seeds taken out of t/run.sh"
else
	bad 'fuzz: request seeds taken out of t/run.sh' \
	    "only $_ns seeds, floor is 60: the extraction matched nothing much"
fi

python3 "$ROOT/t/fuzz.py" "$PORT" "$FUZZN" 20261213 "$SECRET" \
	<"$TD/seeds" >"$TD/fuzz" 2>&1
_frc=$?
_fsum=$(sed -n 's/^fuzz: \([0-9].*\)$/\1/p' "$TD/fuzz")
_freplies=$(printf '%s' "$_fsum" | sed -n 's/.*, \([0-9]*\) replies.*/\1/p')
# The reply count is read and floored because "0 anomalies" is also true of
# a run that reached nothing. A truncating mutation gets no reply by right,
# so the floor is a quarter of the mutations rather than all of them;
# measured, 1727 of 2000 were answered.
if [ "$_frc" != 0 ]; then
	bad "fuzz: $FUZZN mutations, no anomalies" "$(head -11 "$TD/fuzz")"
elif [ -z "$_freplies" ] || [ "$_freplies" -lt $((FUZZN / 4)) ]; then
	bad "fuzz: $FUZZN mutations, no anomalies" \
	    "only $_freplies of $FUZZN mutations were answered at all" \
	    "$(cat "$TD/fuzz")"
else
	ok "fuzz: $_fsum"
fi

# And the server is still serving. A fuzzer that killed it on its last
# mutation would otherwise be reported by nothing until the kill -0 at the
# end of the file, which cannot tell a live server from a wedged one.
tstatus 'fuzz: the server still serves afterwards' 200 /ok.txt

# ---------------------------------------------------------------------------
# 18. nothing on stderr
#
# Under `make test-asan` this is where a sanitizer report lands, and a report
# that does not happen to kill the process would otherwise go unnoticed.
# Under an ordinary build the log must simply be empty: this server has no
# reason to say anything.
#
# One assertion per server, and that is the point of the change. It used to
# be one assertion over all of them: a single grep across every log, a
# single "is any of them non-empty", and so one failure whichever server had
# spoken and no way to tell which from the line that failed. The property is
# per server, the deadlines differ between them, and the third was added
# without being added to the grep at all. A per-item property counted once
# per run is the same mistake four times over in `zstdf`.
# ---------------------------------------------------------------------------
# tquiet NAME LOGFILE
tquiet() {
	if grep -qE 'AddressSanitizer|LeakSanitizer|UndefinedBehaviorSanitizer|runtime error|SUMMARY:' \
	         "$2" 2>/dev/null; then
		bad "stderr: $1 said nothing" \
		    "$(grep -hE -m5 'AddressSanitizer|LeakSanitizer|runtime error|SUMMARY:' "$2")"
	elif [ -s "$2" ]; then
		bad "stderr: $1 said nothing" "$(head -c 400 "$2")"
	else
		ok "stderr: $1 said nothing"
	fi
}

tquiet 'the -t 5 server' "$TD/log"
tquiet 'the -t 1 server' "$TD/log2"
tquiet 'the -t 0 server' "$TD/log3"
tquiet 'the deep-root server' "$TD/log4"

# ---------------------------------------------------------------------------
# 19. the other half of the refusal surface: what it says on stderr
#
# A server that answers every request with a status code still has a second
# way of refusing, which is to refuse to start. Those messages had no
# assertion of any kind, and three of them are one bad argument away.
#
# The last assertion here is the enumeration, and it is what stops this
# section rotting: it reads the diagnostics out of httpd.c and compares them
# against the list written down below, so a message added without an
# assertion fails the run and so does a message deleted. The four that
# cannot be provoked are named rather than left out: socket(2), listen(2),
# getsockname(2) on a socket just bound, and poll(2) on a set this program
# built are failures no argument can arrange.
#
# timeout(1) on every one of these, because a run that unexpectedly succeeds
# is a server that listens forever and this file promises not to hang.
# ---------------------------------------------------------------------------
# tdiag NAME WANT-EXIT PATTERN [args...]
tdiag() {
	_n=$1; _x=$2; _p=$3; shift 3
	: >"$TD/diag"
	timeout 5 "$HTTPD" "$@" >/dev/null 2>"$TD/diag"
	_rc=$?
	if [ "$_rc" != "$_x" ]; then
		bad "diag: $_n" "want exit $_x, got $_rc" "$(cat "$TD/diag")"
	elif grep -q "$_p" "$TD/diag"; then
		ok "diag: $_n"
	else
		bad "diag: $_n" "want a line matching [$_p]" "$(cat "$TD/diag")"
	fi
}

tdiag 'an unknown option is usage'  2 '^usage: httpd \[-a addr\]' -Z
tdiag 'a root that is not there'    1 '^httpd: /nonexistent/x: ' -r /nonexistent/x
tdiag 'an address that is not one'  2 '^httpd: bad address 300\.1\.2\.3$' \
	-a 300.1.2.3
# Port 1 is privileged, so bind(2) fails with EACCES and die() names the
# call. As root this would start a server instead, and the assertion says so
# by failing rather than by passing.
tdiag 'a port we may not bind'      1 '^bind: ' -p 1

# The enumeration. Two shapes: die(), which is perror and names the call,
# and fprintf(stderr, ...), which is the three messages about arguments.
_die=$(grep -o 'die("[a-z]*")' "$ROOT/httpd.c" \
       | sed 's/die("//; s/")//' | LC_ALL=C sort | tr '\n' ' ')
_nfp=$(grep -c 'fprintf(stderr' "$ROOT/httpd.c")
if [ "$_die" = 'bind getsockname listen poll socket ' ] &&
   [ "$_nfp" = 3 ]; then
	ok 'diag: 8 diagnostics in httpd.c, 4 of them provoked above'
else
	bad 'diag: 8 diagnostics in httpd.c, 4 of them provoked above' \
	    "die() names [$_die], want [bind getsockname listen poll socket ]" \
	    "fprintf(stderr) sites [$_nfp], want 3"
fi

# ---------------------------------------------------------------------------
# the server is still alive after everything above
# --------------------------------------------------- the refusals, in full
# Every assertion above checks a refusal's status code. None checked the rest
# of the response -- so stripping the reason phrase, the Content-Type and the
# whole body out of `reply()` left 226 passed, 0 failed. These check what
# reply() actually sends: the reason phrase in the status line, the
# "CODE reason" body, a Content-Length that matches it, and text/plain.
#
# Only the codes curl can provoke on its own are here; the ones that need a
# hand-built request (400, 408, 501, 505) are driven through traw elsewhere
# and reach the same reply().
terr 'refusal in full: 404' 404 'Not Found'            /nope.txt
terr 'refusal in full: 403' 403 'Forbidden'            /.hidden
terr 'refusal in full: 405' 405 'Method Not Allowed'   / -X POST
terr 'refusal in full: 413' 413 'Content Too Large'    /ok.txt -X GET \
	-H 'Content-Length: 2097152' --data-binary @"$TD/2mb"

# ---------------------------------------------------------------------------
if kill -0 "$SRV" 2>/dev/null; then ok 'server: still running'
else bad 'server: still running' "it died; stderr: $(cat "$TD/log")"; fi

# ---------------------------------------------------------------------------
# the suite's own arithmetic
#
# An assertion that is never reached is not reported as missing, it just does
# not appear, and the total is the only place that shows it. A skip keeps the
# total: without file(1) the four ctype rows are four skips, and a curl with
# no --etag-save turns two assertions into two skips, so both of those runs
# still add up. Deleting one of those skip lines does not, and before this
# nothing read the number.
#
# This is a floor and not an equality, so the loris section failing to start
# its second server -- 1 assertion where there are otherwise 9 -- is reported
# once by the assertion that noticed, not twice.
TOTAL=370
_tot=$((pass + fail + skip))
printf '\nsuite: %d assertions ran, this file holds %d\n' "$_tot" "$TOTAL"
if [ "$_tot" -lt "$TOTAL" ]; then
	bad 'suite: every assertion was reached' \
	    "$_tot ran, $TOTAL expected: something was never reached"
fi

printf '\n%d passed, %d failed, %d skipped\n' "$pass" "$fail" "$skip"
[ "$fail" -eq 0 ]
