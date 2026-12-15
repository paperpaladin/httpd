#!/usr/bin/env python3
"""Mutate the suite's own requests and send them at a running server.

    fuzz.py PORT COUNT SEED SECRET < seeds

One seed per line, with CR and LF written as the two-character escapes the
shell writes them as in t/run.sh, which is where the seeds come from: the
point of taking them out of that file is that every shape anyone thought to
hand this server becomes a starting point, including the malformed ones.

What is asserted of each reply, and it is deliberately little, because a
fuzzer that knows what the answer should be is a second implementation:

  * either nothing came back and the connection closed, which is a refusal
    by silence and legal for a request that never completed, or the reply
    starts with "HTTP/1.1 " and three digits and a space, and has a CRLF
    CRLF in it somewhere. A truncated status line or a header section that
    never ends is an anomaly whatever the request was.
  * the secret never appears in it. That is the suite's own fixture outside
    the document root, passed in rather than written here.
  * the connection was accepted at all, on one of two attempts 50ms apart.
    Once the server is gone, every later mutation gets ECONNREFUSED, so the
    first one is the finding and the rest are noise: the run stops there.
    One refusal is not a finding, because a server at its connection cap
    refuses and recovers.
  * the reply arrived. The client shuts its write side after sending, so a
    server that cannot decide has EOF to decide on and a timeout means it
    is still waiting for bytes that will never come.

Prints one line per anomaly, up to ten, then a summary line carrying the
mutation count, the seed count, how many mutations were answered at all and
how many anomalies there were. Exits 0 when
there were none, 1 when there were, 2 if the arguments or the seeds are
unusable. A run with no seeds is exit 2 and not a clean pass: a grep that
matched nothing is the failure mode this is most likely to have.
"""
import random
import socket
import sys
import time

if len(sys.argv) != 5:
    sys.exit(__doc__.strip().splitlines()[2].strip())
port, count, seed, secret = (int(sys.argv[1]), int(sys.argv[2]),
                             int(sys.argv[3]), sys.argv[4].encode())

seeds = []
for line in sys.stdin:
    line = line.rstrip("\n")
    if not line:
        continue
    seeds.append(line.replace("\\r", "\r").replace("\\n", "\n")
                     .replace("\\t", "\t").replace("\\000", "\0")
                     .encode("latin-1", "replace"))
if not seeds:
    print("fuzz: no seeds on stdin")
    sys.exit(2)

rng = random.Random(seed)


def mutate(b):
    """One edit, chosen from the eight shapes a request can be damaged in."""
    b = bytearray(b)
    what = rng.randrange(8)
    if not b:
        return bytes(b)
    i = rng.randrange(len(b))
    if what == 0:                                  # flip one bit
        b[i] ^= 1 << rng.randrange(8)
    elif what == 1:                                # any byte, including NUL
        b[i] = rng.randrange(256)
    elif what == 2:                                # insert
        b.insert(i, rng.randrange(256))
    elif what == 3:                                # delete
        del b[i]
    elif what == 4:                                # truncate
        del b[i:]
    elif what == 5:                                # repeat a line
        lines = bytes(b).split(b"\r\n")
        j = rng.randrange(len(lines))
        lines.insert(j, lines[j])
        b = bytearray(b"\r\n".join(lines))
    elif what == 6:                                # splice another seed
        b = bytearray(bytes(b)[:i] + rng.choice(seeds))
    else:                                          # a digit becomes another
        digits = [k for k, c in enumerate(b) if 0x30 <= c <= 0x39]
        if digits:
            b[rng.choice(digits)] = rng.randrange(0x30, 0x3a)
    return bytes(b)


bad = []
sent = 0
replied = 0
for _ in range(count):
    req = mutate(rng.choice(seeds))
    sent += 1
    # Twice, 50ms apart, before calling a refused connection a finding. A
    # server at its connection cap refuses and the suite says elsewhere that
    # a client which cannot be accepted is not evidence about anything: at
    # MAXCONN=8, which `make test-maxconn` builds, these 2000 sequential
    # connections can meet a full accept queue. A server that is gone fails
    # both attempts, so the thing this is here to catch still fails.
    s = None
    for _attempt in (0, 1):
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=4)
            break
        except OSError as e:
            why = e
            time.sleep(0.05)
    if s is None:
        bad.append("connect failed twice after %d mutations: %s" % (sent, why))
        break
    try:
        s.sendall(req)
        s.shutdown(socket.SHUT_WR)
        out = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            out += chunk
            if len(out) > 1 << 20:      # a 10MB body is not the interesting
                break                   # part and this is not a download
    except socket.timeout:
        bad.append("timed out with %r" % req[:60])
        continue
    except OSError as e:
        bad.append("%s with %r" % (e, req[:60]))
        continue
    finally:
        s.close()
    if not out:
        continue
    replied += 1
    head = out[:13]
    if not (head.startswith(b"HTTP/1.1 ") and head[9:12].isdigit()
            and head[12:13] == b" "):
        bad.append("reply starts %r for %r" % (out[:40], req[:60]))
    elif b"\r\n\r\n" not in out:
        bad.append("header section never ends for %r" % req[:60])
    if secret in out:
        bad.append("THE SECRET CAME BACK for %r" % req[:60])

for line in bad[:10]:
    print("fuzz: " + line)
# The reply count is in the summary because "0 anomalies" is true of a run
# that reached nothing at all, which is the failure this is most likely to
# have: a seed extraction that matched no requests, or a port with nothing
# behind it. A mutation that truncates a request legitimately gets no reply,
# so the figure is not the mutation count and the caller holds the floor.
print("fuzz: %d mutations of %d seeds, %d replies, %d anomalies"
      % (sent, len(seeds), replied, len(bad)))
sys.exit(1 if bad else 0)
