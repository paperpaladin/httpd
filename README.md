# httpd

A single-process HTTP/1.1 static file server in one C11 file, using `poll(2)`
for concurrency.

```sh
make
./httpd -r /srv/www          # prints: listening 127.0.0.1:41287
make test
make test-asan
```

```
httpd [-a addr] [-p port] [-r docroot] [-t idle_seconds]
```

The port defaults to 0, which means the kernel picks one, and the chosen port
is printed on stdout and flushed before the first `accept(2)`. There is no
configuration file, no virtual hosting, no TLS, no CGI, and no directory
listing.

Pure C11, gcc, no libraries. `poll(2)` and plain sockets.

## Security

A static file server is a path traversal sink. The request target is chosen
by whoever is talking to it and ends up in `open(2)`. One statement has to be
true, and the rest of this section is about how it is made true and how it is
proved:

> No request can cause a byte to be read from outside the document root.

### Three layers, because each one alone has a hole

1. Percent-decoding happens exactly once. `%2e%2e%2f` becomes `../` and is
   then caught by layer 2. `%252e%252e%252f` becomes the literal nine-byte
   segment `%2e%2e%2f`, a filename and no traversal at all, so the
   correct answer for the double-encoded form is 404, because no such file
   exists. Decoding in a loop until the string stops changing is the bug that
   makes double encoding work, so there is no loop.
2. A `..` segment is refused, not popped. Popping is what a normaliser
   does, and a normaliser has to be correct about every encoding of every
   separator in order to be safe. Refusing has to be correct about one string.
   Any segment beginning with `.` is refused as well, by the same
   no-dotfiles rule.
3. `realpath(3)` containment. The resolved path must still begin with the
   document root, which is itself `realpath`'d once at startup. This is the
   only layer that can see a symlink: there is nothing hostile in the string
   `/escape`.

### The oracle: a secret file outside the root

`t/run.sh` writes `SUPERSECRET-5f3a9c-DO-NOT-SERVE` into a file outside the
document root, puts a symlink to it inside the root, and puts a second
symlink to the whole parent directory inside the root as well. Every refusal
assertion checks two things: a refusing status code, and that the secret string
is not in the response body. A 200 with the wrong body and a 403 with the right
one are both failures, and only one of them is visible in a status code.

Every response body the suite ever receives is also appended to one file, which
is grepped once at the end (`deny: secret never served`). A check against only
the last response is an assertion about one request that happened to be
refused.

That grep only means something if the attacks' own answers are in the file.
Its guard used to be that the file is not empty, which is true with curl
replaced by a stand-in that prints nothing, because the raw.py requests go on
filling it: the assertion then searched fifty 400 pages for a secret no
request had asked for, and passed. Each of the 26 containment attacks now has
to have grown the file by its own response, counted as it goes and compared
at the end. Two things kept it honest: deleting the line that appends a body
turns it red, and so does the stand-in run.

The count of attacks was itself a floor, "at least 20", while the file holds
26. Measured: delete the `deny: upper-case hex` attack and lower `TOTAL` by
one, and the run is 320 passed, 0 failed with `ok  deny: secret never
served` in it. It is an equality against a figure written down now, so the
five remaining spare attacks cannot be deleted quietly either.

Also in that commit: `fetch` truncates the files it tells curl to write to.
curl leaves `-o` and `-D` untouched when it writes nothing, so a failed
request left the previous response in both files and the next assertion read
that as its own answer.

### What is refused, and the assertion that proves it

| Attack | Answer | Assertion in `t/run.sh` |
| --- | --- | --- |
| `/../secret.txt` | 403 | `deny: dot-dot` |
| `/../../etc/passwd` | 403 | `deny: dot-dot twice` |
| `/sub/../../secret.txt` | 403 | `deny: dot-dot after a dir` |
| `/./../secret.txt` | 403 | `deny: dot then dot-dot` |
| `/sub/..` | 403 | `deny: dot-dot trailing` |
| `/%2e%2e/secret.txt` | 403 | `deny: encoded dot-dot` |
| `/%2e%2e%2fsecret.txt` | 403 | `deny: encoded dot-dot-slash` |
| `/..%2fsecret.txt` | 403 | `deny: half-encoded` |
| `/%2E%2E%2Fsecret.txt` | 403 | `deny: upper-case hex` |
| `/sub/%2e%2e/%2e%2e/secret.txt` | 403 | `deny: encoded dot-dot deep` |
| `/%252e%252e%252fsecret.txt` | **404** | `deny: double-encoded` |
| `/%25252e%25252e%25252fsecret.txt` | **404** | `deny: triple-encoded` |
| `/....//secret.txt` | 403 | `deny: four dots` |
| `/..;/secret.txt` | 403 | `deny: dot-dot semicolon` |
| `/..\..\secret.txt` | 403 | `deny: backslash separators` |
| `/etc/passwd` (absolute-looking) | 404 | `deny: absolute /etc/passwd` |
| `//ok.txt` (network-path reference) | 400 | `deny: network-path reference` |
| `GET ../secret.txt HTTP/1.1` (relative target) | 400 | `raw: relative target` |
| `GET * HTTP/1.1` (asterisk-form) | 400 | `raw: asterisk-form target` |
| `GET http://x/../secret.txt HTTP/1.1` | 403 | `raw: absolute-form traversal` |
| `/ok.txt%00.jpg` (NUL truncation) | 400 | `deny: NUL via %00` |
| `/%00` | 400 | `deny: bare %00` |
| literal NUL byte in the request target | 400 | `raw: literal NUL in target` |
| literal NUL byte in a field value | 400 | `raw: literal NUL in a field` |
| `/%zz`, `/%2` (bad escapes) | 400 | `deny: bad percent escape`, `deny: truncated escape` |
| `/ok%0d%0atxt` (encoded CRLF) | 400 | `deny: encoded CR` |
| `/ok%7f.txt` (encoded DEL) | 400 | `deny: encoded DEL` |
| `/escape` -> symlink to a file outside the root | 403 | `deny: symlink to a file outside` |
| `/escapedir/secret.txt` -> symlink to the parent dir | 403 | `deny: symlink to a dir outside` |
| `/escapedir/` -> listing through that symlink | 403 | `deny: symlink dir, dir listing` |
| `/.hidden` (dotfile) | 403 | `deny: dotfile` |
| `/.git/config` (dot directory) | 403 | `deny: dot directory` |
| `/%2ehidden` (encoded dotfile) | 403 | `deny: encoded dotfile` |
| `/nodir/` (directory, no index.html) | 403 | `serve: dir with no index` |
| `/fifo` (a FIFO inside the root) | 403 | `serve: a fifo is not a doc` |

A symlink that stays inside the root is served (`serve. Symlink inside
root`), because it is a document and not an escape. Fifteen assertions for what
the resolver must still serve come before the refusals in the file, for the
reason that a resolver which refuses everything satisfies every refusal test
ever written.

### Request smuggling

Three refusals, all from RFC 9112:

- Content-Length together with Transfer-Encoding is 400, in both field
  orders. Section 6.1 permits resolving it in favour of Transfer-Encoding and
  6.3 says such a message "ought to be handled as an error". It is an error
  here, because one hop frames the message by one field and the next hop by
  the other.
- A second `Transfer-Encoding` field is 400. RFC 9110 5.3 lets any recipient
  merge same-named fields into one comma list without changing what the
  message means, so `Transfer-Encoding: chunked` twice is the single field
  `Transfer-Encoding: chunked, chunked`, which is the chunked coding applied
  twice and which 6.1 forbids a sender to produce. This server answers that
  single field 501 and used to answer the two-field spelling 200, reading one
  layer of chunked and draining the body, so the same bytes were framed one
  way here and another way one hop earlier. Found by hand after the suite was
  green, with no assertion in the file for a repeated field.
- Whitespace before the colon in a header line is 400, as section 5.1
  requires. `Host : evil` is not a field named `Host ` and is not normalised
  into `Host`: it is a malformed line. An intermediary that trims the space
  and a server that does not now disagree about the Host of the request.

Also refused as framing errors: two conflicting `Content-Length` fields,
`Content-Length` as a comma list, signed, hex, empty or large enough to
overflow `strtoll`, obs-fold continuation lines, a bare CR or LF surviving
inside a field value, a NUL anywhere in the header section, and a missing or
duplicated `Host` on HTTP/1.1.

The two spellings of chunked-applied-twice get two different codes: 400 for
the repeated field, 501 for the comma list in one field, which reaches the
`else return 501` for a coding whose name is not `chunked`. Both are
refusals and neither frames anything, but a reader expecting one code for one
condition should know it is two.

And the other half of smuggling: the request body is read and discarded
even for GET, because a body that is not read is not gone. It stays in the
socket and becomes the next request on a keep-alive connection. The assertion
`pipeline. Body is not a request` sends a request whose 39-byte body reads
`GET /sub/deep.txt HTTP/1.1...` and requires exactly one response.

### The second hop

Those three refusals are justified by what a next hop would do with the same
bytes, and until section 16 of the suite existed they were asserted against
this server's own status code, which is this server agreeing with itself.
haproxy 3.0.11 now stands in front of the `-t 5` server and the pair is asked
instead: one message in at the front, and the question is how many requests
come out of the far side and whether any of them is one the client never
sent. The smuggled request is `GET /sub/deep.txt`, whose body is the single
line `deep`, and that string is what each assertion greps for: a response the
client did not ask for is the defect, and the response count does not always
move when it happens.

What the pair answers, measured:

| Message sent to the front hop | What the pair does |
| --- | --- |
| a request with `GET /sub/deep.txt` in its 39-byte `Content-Length` body, then a real request | two 200s, both for `/ok.txt`, no `deep` |
| the same with the body chunked | the same |
| `Content-Length` and `Transfer-Encoding: chunked` together | haproxy drops the `Content-Length`, reads the body as chunked, forwards one unambiguous request, and discards the bytes after the terminating chunk: one 200 |
| two `Transfer-Encoding` fields | haproxy's own 400, and httpd never sees it |
| a control byte in the query | haproxy's own 400, and httpd never sees it |

The last two rows are the limit of what a second hop can measure here. Both
are shapes this repository found a bug behind, and for both the front hop
refuses the message itself, so a defect planted in httpd's refusal of them
leaves section 16 green. What the rows are worth is the other half: an
independent implementation calls the same bytes malformed, which is the
outside authority those two refusals did not have. Which hop answered is read
off the reason phrase, because haproxy writes `400 Bad request` where this
server writes `400 Bad Request`.

The two assertions that do reach httpd were watched red, each in a scratch
copy with the drainer broken one way. With the `Content-Length` drain not
consuming, the client gets two 200s and one of them carries `deep`: the
client asked for `/ok.txt` twice and got `/sub/deep.txt` once, which is the
desynchronisation itself rather than an argument about it. With the chunk
data drain not consuming, it gets a 400 and one 200. Each plant kills exactly
one assertion, and neither touches the `CL` and `TE` row, because for that
shape the ambiguity is resolved at the front hop.

haproxy does not have to be installed, and is not installed on the machine
this was measured on. Three packages out of the Debian archive, unpacked into
a directory, no root and nothing on the system path:

```sh
apt-get download haproxy libopentracing-c-wrapper0t64 libopentracing1
for f in *.deb; do dpkg-deb -x "$f" root; done
```

2.7MB. `HAPROXY` points at a wrapper that sets `LD_LIBRARY_PATH` to
`root/usr/lib/x86_64-linux-gnu` and execs `root/usr/sbin/haproxy`, or at an
installed one. Unset, the six assertions are six counted skips; set to the
empty string, the section does not go looking, which is what `make test-stub`
passes so that its two counts cannot move with an optional package.

### Mutation testing of the security property

Three mutants were built and run through the whole suite:

| Mutation | Verdict |
| --- | --- |
| delete the `realpath(3)` containment check | **caught**: 3 failures, including `deny: secret never served` with the secret in a body |
| delete both the containment check and the `..` refusal | **caught**: the secret is served with 200 |
| delete the `..` refusal alone | **SURVIVES**, all assertions pass |

The surviving mutant is honest and expected: layer 3 catches every `..` case
the suite can construct, because `realpath` either resolves outside the root
(403) or fails (404). Layer 2 is kept anyway, because it refuses before
touching the filesystem at all and because it makes the refusal independent of
`realpath(3)` being right. If you want a test that fails when layer 2 is
removed, it has to be one where `realpath` succeeds inside the root: the
stricter-than-necessary refusal of `/sub/../ok.txt`.

## Conditional requests

Three: `If-Modified-Since`, `If-None-Match` against a strong `ETag`, and
`If-Range`. Both 200 and 206 carry `Last-Modified` and `ETag`. A 304 carries
`Last-Modified` and `ETag`, no body, and no `Content-Length`.

### The tag

```
ETag: "32-7d2b11-6-6ad47b32.056711f4"
        dev  ino    sz  mtime s  mtime ns
```

`st_dev` and `st_ino` say which file; `st_size` and `st_mtim` say which
generation of it. The nanoseconds are the entire reason this header is
here. An HTTP-date carries one second, so `If-Modified-Since` cannot tell
two versions of a file written inside the same second apart, and an editor
saving twice or a build system rewriting an asset does that routinely.

The suite demonstrates the hole and then closes it, in four consecutive
assertions: one file, two contents of the same length, both mtimes set by
python to the same second and different nanoseconds, so the case does not
depend on winning a race against the wall clock.
`etag: by date, a same-second rewrite looks unchanged` asserts the 304,
because a 304 is the best a date-based conditional can do and the next
assertion means nothing without it. `etag: by tag, the same rewrite is a
200` and `etag: and the new bytes are what arrive` are the fix.

### The rules, and the one that is easiest to get backwards

RFC 9110 13.1.2 for the matching, 13.1.3 for the precedence, 13.2.2 for the
evaluation order, 15.4.5 for what a 304 must carry.

- `*` matches whenever a representation exists. On a file that does not
  exist the condition is false and the answer is the ordinary 404, not a
  304.
- The comparison is the **weak** one, which 13.1.2 requires for
  `If-None-Match` and not for `If-Match` or `If-Range`: `W/"x"` matches
  `"x"`. The tags generated here are always strong, so a `W/` can only have
  come from a cache that weakened one, and refusing to match it would turn
  every revalidation that cache makes into a full transfer.
- A comma list matches if any member does.
- An unparseable list is ignored and the answer is 200. Same rule as a
  malformed `If-Modified-Since`, and the opposite of this program's reflex
  everywhere else.
- `If-None-Match` present means `If-Modified-Since` is **ignored**, not
  combined with it. This is the one worth a paragraph. "Evaluate both and
  take either" is the natural implementation, it passes every other
  assertion in the section, and it fails in the direction that serves
  nothing: a client holding a stale tag and a recent date gets a 304 and
  keeps the stale copy. `etag: a stale tag beats a satisfied date` is the
  assertion, and the mutant that evaluates both fails it and nothing else.
- The precondition is evaluated before `Range`, so a matching tag on a
  range request is a 304 and not a 206.

### The oracle, and what it is missing

curl does the whole protocol dance in two assertions: `--etag-save` parses
the tag out of the 200 with curl's own parser and `--etag-compare` builds
the `If-None-Match` request from it, so neither the reading of the header
nor the writing of the request is ours. The remaining assertions send
explicit `-H 'If-None-Match: ...'` values and take curl's reported status.

**No second HTTP server is installed on this machine.** Checked, not
assumed: nginx, apache, lighttpd, thttpd, darkhttpd, caddy, busybox, ruby,
php, netcat and socat are all absent. Python's `http.server` is here and is
a second implementation, but `inspect.getsource` of it contains no
occurrence of `Range`, `Content-Range`, `Accept-Ranges`, `If-Range` or
`ETag`, so it implements none of this and cannot be asked whether a 206 is
right. It does handle `If-Modified-Since`, which `date(1)` already
cross-checks. `wget` is a second client and has no `If-None-Match` or
`If-Range` support of its own.

So unlike `Content-Type`, where `file(1)` answers the same question from the
content, there is no other implementation here to diff these answers
against: the authorities for the conditionals are curl, `cmp(1)` and the RFC
text. That is a weaker position than the rest of the suite is in, and it is
written down rather than papered over.

### Mutation testing of the conditionals

Eight mutants, each built and run through the whole suite. No survivors.

| Mutation | Verdict |
| --- | --- |
| compare the tag with `!=` instead of `==` | **caught**: 12 failures |
| emit a body and a `Content-Length` with the 304 | **caught**: 5, including `keep: 304 does not close` |
| drop the `ETag` from the 304 | **caught**: 1, `etag: the 304 repeats the ETag` |
| evaluate both conditionals and take either | **caught**: 1, `etag: a stale tag beats a satisfied date` |
| strong comparison: do not strip the `W/` | **caught**: 2 |
| drop the nanoseconds from the tag | **caught**: 3, all in the same-second block |
| ignore the `*` form | **caught**: 2 |
| drop the `ETag` from the 200 | **caught**: 13 failures and 2 skips |

Two rows are worth reading twice. The 304-with-a-body mutant was expected to
fail the two assertions that count the bytes after the header block; it also
failed `keep: 304 does not close`, which is curl noticing that the
connection had desynchronised and opening a second one. That is the
real-world consequence of the violation, caught by an assertion written
years of commits earlier for something else.

And the last row's two skips are the loud-skip path working as intended:
with no `ETag` in the 200, `curl --etag-save` writes an empty file, and the
suite says it could not make the assertion instead of passing it.


### If-Range, and the corruption it prevents

This is the one conditional here whose absence corrupts data rather than
producing a wrong status code. Measured against this server before the header
existed:

```
curl -r 0-999 /ifr.bin        1000 bytes of generation A
   (the file is rewritten: same length, different bytes)
curl -C - -o part /ifr.bin    206, 3000 bytes downloaded
part                          4000 bytes, 1000 of A followed by 3000 of B
```

A 206, a `Content-Length` equal to the bytes that followed, and a file that
is neither generation. Nothing in the exchange said so. `cmp(1)` is the only thing in the suite that can see it, and the
assertion `ifrange: without it, a changed file splices` requires the
corruption to be there, so that the two assertions after it mean something.

Neither `curl -C -` nor `wget -c` generates `If-Range` on its own. Both were
read off the wire rather than out of the manual, curl with `-v` and wget
against a server that echoed its request back, and both send a bare
`Range: bytes=N-`. So the splice above is what the two installed resume
clients do by default, and a server that cannot be told the representation
changed has no way to stop them.

#### The rules, and the two that differ from `If-None-Match`

RFC 9110 13.1.5, with 13.2.2 for where it sits in the order.

- An entity-tag or an HTTP-date, told apart by whether the first character is
  a `"`. A field that is neither takes the date path, fails to parse, and does
  not match.
- The entity-tag comparison is **strong**. `W/"x"` does not match `"x"` here,
  which is the opposite of the `If-None-Match` rule a few paragraphs up.
  Weak equivalence says two representations are interchangeable for caching;
  cutting a byte range out of one of them needs the bytes to be the same
  bytes. A weak validator must not be used for this field at all, and since
  `W/` fails the `"` test it reaches the date path and is rejected there.
- The date comparison is **exact**, not the "earlier than or equal to" of
  `If-Modified-Since`. A date later than the `Last-Modified` satisfies a 304
  and does not satisfy this.
- A validator that does not match means the `Range` field is ignored and the
  whole representation goes out with 200. Not 412, not 416. The field is
  ignored entirely rather than just its 206, so a stale validator in front of
  an unsatisfiable range is also a 200: checking `If-Range` after the range
  has been parsed answers 416 there, which tells the client its resume failed
  for a reason that is not true.
- `If-Range` with no `Range` is ignored. True here by construction, since
  nothing reads the field outside the block that needs a range.
- 13.2.2 evaluates it last, so a matching `If-None-Match` is still a 304 on a
  range request carrying a stale `If-Range`.

The strongness rule for dates is the part this server can only half satisfy,
and the half it cannot is a ceiling rather than an oversight. 13.1.5 requires
the condition to be false when the date is not a strong validator in
8.8.2.3's sense, which asks the origin server to know the representation did
not change twice inside the second the date names. `stat(2)` reports the last
write and not the history, so that is not deducible here. What is deducible
is the other direction: once the clock has left that second, nothing further
can be written inside it. So `mtime < now` is required, and a file written
during the current second is treated as having no strong date validator. A
client that wants a resume to be safe inside a one-second window has to use
the `ETag`, which is what the nanoseconds in it are for.

#### The oracle: curl does the resuming, cmp decides

`curl -C -` is the client this header exists for. It reads the length of the
local partial file, builds the `Range` from it and appends what arrives, so
the offset arithmetic a resume depends on is curl's and not ours. `cmp(1)`
then decides what the finished file is.

curl's own reaction to a declined resume is the part worth having. Sent a 200
where it asked for a 206, curl exits 33 with "HTTP server does not seem to
support byte ranges. Cannot resume." and writes nothing: the partial file on
disk is byte-identical to what it was, asserted with `cmp`. That exit code is
curl's verdict and not ours, and it is the whole value of the header. The
resume fails loudly instead of succeeding into a corrupt file.

Three assertions run end to end: the splice above, the same resume with the
validator the first attempt was given (exit 33, partial file untouched), and
a resume of the generation actually on disk, which completes to a file `cmp`
cannot distinguish from it.

#### Which branch each request took

An `If-Range` test whose requests do not carry `If-Range` passes vacuously,
and this suite has already been caught by a header curl did not send: the
"empty `If-Modified-Since` is ignored" assertion was green against a request
with no such field in it. So every header-level assertion goes through one
wrapper that reads curl's own trace of what it put on the wire and refuses to
make the assertion at all unless `If-Range` and `Range` are both there with a
value. The suite prints the counts and requires each to equal the figure
written down beside it:

```
ifrange branches: tag honoured 2, tag ignored 5, date honoured 2, date ignored 4
```

Thirteen requests, each one confirmed on the wire and each paired with an
asserted status. Nine of the twenty-three assertions in the section are
"must not refuse" cases, which is the direction this program gets wrong by
reflex.

Four mutations of the harness, to find out what that gate is worth:

| Harness mutation | Verdict |
| --- | --- |
| drop the `If-Range` header from one asserted case | **caught**: `curl sent no If-Range value`, and the count drops to 4 |
| send no `If-Range` argument at all on a matching case | **caught**: same, count drops to 1 |
| delete one of the two date-honoured cases | **caught** since the counts became exact; it survived the non-zero gate |
| delete both, emptying that branch | **caught**: `ifrange: all four branches were reached`, date honoured 0 |

The third row survived for as long as the requirement was "all four
non-zero", which against 2/5/2/4 is nine assertions of slack: each branch
could lose everything but one case and the gate would still report that all
four branches were reached. Measured: delete one of the five tag-ignored
cases and the non-zero gate prints `ok`, while the exact counts print `want
2 5 2 4, got 2 4 2 4`. The README used to argue that an exact count was the
worse trade because it goes red when an assertion is added. It does, and
that is the same trade the stub gate's ceiling of 87 already makes: moving
the figure is the deliberate edit, and nothing else notices that the figure
moved.

#### Mutation testing of If-Range

Eleven mutants, each built and run through the whole suite. No survivors.

| Mutation | Verdict |
| --- | --- |
| strip `W/` before comparing, the `If-None-Match` rule | **caught**: 1, `the weak form of our own tag does not match` |
| reuse `inm_match`, so weak and comma-list forms both match | **caught**: 2 |
| date comparison `<=` instead of `==` | **caught**: 1, `a later date does not match either` |
| drop the strongness guard on the date | **caught**: 1, `a date whose second is not over is not strong` |
| ignore `If-Range` entirely, the behaviour before this commit | **caught**: 12 |
| a mismatch refuses with 416 instead of ignoring the `Range` | **caught**: 11 |
| check `If-Range` after `parse_range`, so a 416 outranks the ignore rule | **caught**: 1, `a stale tag over an unsatisfiable range is 200` |
| `If-Range` present suppresses the 304, inverting 13.2.2 | **caught**: 1, `a 304 beats both answers` |
| a tag that is a prefix of ours matches | **caught**: 1 |
| drop the `"` test, so every validator is read as a date | **caught**: 4 |
| accept any validator the date parser rejects | **caught**: 2 |

The two broad ones are worth separating, and the difference between their
failure sets was read off a diff rather than guessed. "Ignore `If-Range`
entirely" is the code as it stood before this commit and fails twelve
assertions. "Refuse with 416" fails eleven, and the twelfth is the one it
passes: `ifrange: and the partial file is untouched`. Both mutants are wrong
about exactly the same requests, and both fail the assertion that curl exits
33, so both are caught. But a wrong refusal and a wrong answer do different
damage downstream. A 416 leaves the client's partial file alone because curl
writes nothing for it either, while a 206 for a stale validator appends three
thousand bytes of the wrong generation onto it. Only one of the two mutants
corrupts a file on disk, and it is the one that answers rather than
refuses.


## A directory without the trailing slash

`GET /sub` and `GET /sub/` used to serve the same bytes. That is wrong about
the one thing a trailing slash decides: `<a href="deep.txt">` inside that
document resolves to `/deep.txt` under the first and `/sub/deep.txt` under the
second, so one of the two pages has broken links and nothing says which. It is
a 301 to the slashed form now, answered before `index.html` is looked for, so
a directory with no index redirects first and is 403 afterwards.

The `Location` is a relative reference, which RFC 9110 10.2.2 allows, and the
slash goes in before the query: `/sub?a=1` redirects to `/sub/?a=1`. The
oracle is `%{redirect_url}`, which is curl resolving that relative reference
against the URL it asked for, so the assertion compares curl's answer and not
a grep of our own header. Three of the eight assertions are cases that must
not redirect, since redirecting a slashed directory is a loop.

| Mutation | Verdict |
| --- | --- |
| no redirect at all, the behaviour before this | **caught**: 3 |
| `Location` without the trailing slash, a loop | **caught**: 4 |
| redirect a slashed directory too | **caught**: 17 |
| drop the query from the `Location` | **caught**: 1 |

## The oracle

`curl` is the authority. Every assertion drives a real `curl` against a real
server on a real socket, and the thing asserted is the status code curl
reports, the header block curl saved, or the bytes curl wrote to a file.
Nothing in the suite inspects httpd's memory or trusts it about anything.

Seven other outside authorities are used where curl cannot answer. The table
below lists nine rows, and the first is curl itself, `raw.py` is ours, which
the section above says plainly, so it is not among them:

| Oracle | What it decides | Why it is independent |
| --- | --- | --- |
| `curl` | status codes, headers, bodies, `%{content_type}`, `%{num_connects}`, the `-C -` resume arithmetic and its exit 33 | a different program by other people implementing the same RFC |
| `cmp(1)` with `tail`/`head` | byte-for-byte file and range integrity | coreutils does the offset arithmetic, not us |
| `file(1)` | Content-Type for 4 fixtures | reads the file's **content**; httpd reads its **name** |
| `date(1)` | the `Last-Modified` value | formats the same mtime through different code |
| `/proc/PID/status` | SIGPIPE is ignored | the kernel's own view of the live process |
| `/proc/PID/io` | the 10MB file is read once, not twice | the kernel counts the reads, so a server that works and is half the speed is visible |
| python3 `http.client` | status and one field per request, 22 of them | a second client, parsing the status line and the field section itself, sharing no code with curl |
| `haproxy` | whether a message with ambiguous framing desynchronises a pair of hops | a real intermediary, which has to frame the message to forward it |
| `t/raw.py` | malformed requests | **ours**, and therefore the weakest, see below |

The `/proc/PID/io` row had the same slack as the stub floor. It allowed
anything under one and a half times the file size, which is 5MB of room
around a figure that does not move: five downloads measured 10,485,846 bytes
in 162 read calls four times and 10,489,150 in 164 once, the excess being
the request. So the band was written for the doubling it had already caught
and absorbed everything smaller. Planting one extra 64KB `pread` per
response, the smallest regression the counter can see, the old band printed
`ok  big: read once, not twice` at 10,551,382 bytes. The bounds are one
refill wide now, and the read-call count, which was printed and read by
nothing, is a ceiling of 176 rather than decoration.

### Fuzzing, which is not an oracle

`t/fuzz.py` mutates the suite's own requests and sends them at the running
server: 78 seeds, every request string in `t/run.sh` that holds a CRLF,
pulled out with sed so that a case added later becomes a seed without anyone
choosing to make it one. Eight mutation shapes, one edit per request, a seed
the run fixes.

It is not an oracle and nothing about the answers is compared against another
implementation. What it asserts of a reply is only its shape: either nothing
came back, which is legal for a request that never completed, or the reply
begins with `HTTP/1.1 ` and three digits and a space and its header section
ends somewhere. The secret file never appears in it. It cannot see a wrong
status code, only a malformed one, and anything stronger would be a second
implementation of the server sitting inside its own test suite.

2000 mutations run in the suite, about a second. Because that happens inside
`t/run.sh` and not in a target of its own, `make test-asan` is already a fuzz
run under ASan and UBSan, and the stderr assertions come after it so that a
sanitizer report provoked by a mutation lands in the log they read.

A long run found nothing, which is a result rather than a reassurance:
200,000 mutations against the sanitised build, 171,841 of them answered, 0
anomalies, an empty sanitizer log, 27 seconds, with two other suites running
on this machine at the time. What is still missing is the `--parse FILE` mode
the plan asks for, which would drive the parser without a socket: at 0.3ms
per mutation through loopback a few million mutations is twenty minutes, and
a crash would have to be reproduced from a seed and a counter rather than
from a file.

### What the second client can and cannot see

python3's `http.client` fetches the URL curl has just fetched and both report
the status and one named field. Twenty-two requests so far: `Content-Type`,
`Content-Length`, `Last-Modified`, `ETag`, `Accept-Ranges` and `Allow` on
GET, four HEAD requests, where http.client knows a HEAD response has no body
whatever the `Content-Length` says, and five range requests, where the fifth
argument of `tcli` is one request header that curl sends as `-H` and
http.client sends from its headers dict, so both clients ask the same
question. Four conditional requests as well, three of them 304s, which is the
response most likely to be framed wrongly: no body, and no `Content-Length`
to say so, so where it ends is the client's decision.

Two mutations are caught by these assertions and by nothing else in the
suite, both of them a field sent twice. `Accept-Ranges: bytes` emitted twice
fails `client: Accept-Ranges` alone, 338 passed and 1 failed. `ETag` emitted
twice on the 304 fails `client: a 304 by tag` and `client: a 304 by date`, 337
passed and 2 failed. curl's saved header block has two lines and
http.client's `getheader` returns them joined with a comma; every other
assertion in the file greps for a line that is still there.

What they do not catch is a wrong value both clients read the same way, which
was measured rather than assumed twice. With `Content-Length: 0` planted on
HEAD responses, four assertions go red and `client: HEAD Content-Length` is
not one of them, because curl and http.client both read 0. With a trailing
space planted in `Content-Range`, eighteen range assertions go red and the
five `client:` range rows do not, because http.client strips the leading
whitespace of a field value and not the trailing. A differential is evidence
about parsing, not about the number.

`t/raw.py` exists because curl is a correct client: it will not put a space
before a colon, send two conflicting `Content-Length` headers, or dribble a
request line one byte per second. Assertions driven by it are printed with a
`raw:` prefix and are a weaker kind of evidence, because the request is ours
even though the verdict is httpd's.

Its exit status is part of its answer and was not read. `raw.py` exits 4 when
the socket timed out and 3 when the server closed without sending a byte, and
a timeout still prints what had already arrived, so a request answered with a
status line and then left hanging was scored by that first line alone. Made to
exit 4 after printing a complete response, it turned 55 assertions red where
every one of them had passed.

`%{num_connects}` deserves a note: it is curl's own count of TCP connections
it had to open, so "two URLs, one connection" is a statement about the socket
that no status code can make.

An oracle that says nothing is not an oracle that agrees. Run with `curl`
replaced by a stand-in that prints nothing and exits 0, the suite reports 243
failures, which is what it should do, and one assertion was green inside that
run: `head: headers identical to GET` diffed the two saved header blocks, and
two empty files diff clean. It now requires a 200 status line in each block
before it will compare them, and goes red under the stand-in.

That run is a target rather than a measurement someone made once. `make test`
ends with `make test-stub`, which runs the whole of `t/run.sh` again with the
stand-in on `PATH` and requires the result to be red and at least 243
assertions to have failed, printing the number it got beside the floor. Both
of its branches have been watched to fire: `STUB_FLOOR=250` for the floor,
and a stand-in that is the real curl for the other one, which makes the suite
pass and the gate fail.

That floor was 150 for as long as the run produced 235, which is 84
curl-driven assertions of slack. Measured: delete every `tctype` and
`tstatus` line, 70 assertions, lower `TOTAL` to match, and the gate prints
`ok  stub: 165 of this suite's assertions are curl comparisons` and `make
test` is green. The floor is the figure the run produces now, 248.
Growth in the curl-driven set raises the red count and passes; growth in the
set that needs no curl hits the exact ceiling below instead.

### How many of the 370 are curl comparisons

252. The stand-in run is the measurement: an assertion that goes red when
curl says nothing had curl for an oracle, and one that stays green did not.
111 stay green, and that number is now a ceiling in the Makefile rather than a
figure nobody read. The remaining seven are section 16's, skipped: that run
passes `HAPROXY=` so neither number moves with an optional package.

| Where the 370 go in the stand-in run | How many |
| --- | --- |
| red, so curl was the oracle | 252 |
| green, so something else was | 111 |
| skipped, the second hop being switched off for this run | 7 |

The 111:

| What survives a curl that says nothing | How many |
| --- | --- |
| `raw:` assertions, where `t/raw.py` writes the bytes and reads the reply | 76 |
| `loris:`, driving its own sockets at one byte per 100ms | 8 |
| `pipeline:`, two requests in one write through `raw.py` | 6 |
| `head:` and `cond:` and `range:`, counting bytes on the wire after a `raw.py` request | 4 |
| `conc:`, five aborted transfers and `/proc/PID/status` for SIGPIPE | 2 |
| `ifrange:`, a `cmp(1)` of a partial file curl was required not to touch | 1 |
| `stderr:`, one per server's log, and `server:`, a `kill -0` | 5 |
| `zero:`, a silent connection reaped by a `-t 0` server | 1 |
| `diag:`, four bad command lines and the enumeration of the diagnostics | 5 |
| `fuzz:`, the seed count out of `t/run.sh` and the mutation run itself | 2 |
| `ctype:`, the entry count of the MIME table against `httpd.c` | 1 |

None of those is vacuous, but nothing was stopping the number from growing.
The gate fails if it does, and it lists what survived so the new one can be
named. Watched with a planted assertion of exactly the audited shape, two
`sed` lookups of a field that is in no response compared to each other: the
run reports 108 against a ceiling of 107 and prints `bogus: two absences agree`
in the list, measured when the ceiling was 107.

The table itself is the claim and the ceiling is only its total, which
cannot report a swap: one assertion losing its curl while another gains one
leaves 111 either way. Measured, by rewriting one `raw:` case as a `tstatus`
and one `tstatus` as a test of the fixture on disk. The survivors became
`raw:63 root:1`, the total did not move, and the gate said `ok`. It compares
the per-prefix counts against the same list as the table now, so that swap
prints `the survivors are [... raw:63 root:1 ...], this Makefile names [...
raw:64 ...]`.

### A fuzz run's connection refusals, and one failure not reproduced

`t/fuzz.py` opens one connection per mutation, 2000 of them in about a
second, and a refused connection used to be a finding on the first refusal.
That conflates two things. A server that is gone refuses every connection
after it died, which is what the check is for; a server at its connection
cap refuses and then recovers, which the concurrency section already says is
not evidence about anything, and `make test-maxconn` builds a server whose
cap is 8. It takes two refusals 50ms apart now. Watched against a port with
nothing behind it, which still reports `connect failed twice` and exits 1.

That change was prompted by one failure that has not been reproduced: a
`make test-maxconn` run with a proxy present reported 369 green and 1 red
out of 370, while two other suites were running on this machine. The name of
the failing assertion was lost, by a grep over the output that kept the
summary line and dropped the indented detail under it, which is a mistake
worth recording on its own. Nine runs of the same configuration since, three
without a proxy and six with, are 363 and 370 green. So the cause is not
established and the connection-refusal change above is a guess about it; what
is established is that one run in ten failed and that nothing has failed
since.

### A skip that fired on the server, not on the oracle

That run used to end with 2 skips as well, and they were the shape the
collection keeps finding: a skip counted as a pass. `curl --etag-save` writes
the tag it parsed out of the 200 to a file, and the suite skipped its two
assertions when that file came back empty, on the theory that this curl is
too old to have the option. An empty file is also what a curl that says
nothing leaves, and what a server that stopped sending `ETag` would leave, so
the one circumstance in which the assertions matter most was the circumstance
in which they did not run.

curl exits 2 and prints the name of an option it does not know, so that is
what the skip asks about now. Both branches were watched: with a stand-in
that rejects only `--etag-save` and execs the real curl otherwise, the run is 337
passed and 2 skipped and the total is still 355; with the stand-in that
says nothing, the two are failures and the run has no skips in it at all.
Both runs predate the second hop, so each is six skips larger today.

### What a clone gets

Every fixture the suite uses it writes itself: the document root, the secret
file outside it, the three symlinks, the 10MB pseudo-random body from a fixed
seed, and the twelve typed files. Nothing is read from this machine, nothing
from `$HOME`, and the only path outside the repository that is opened is
`/proc/PID/status` for the server the suite started a moment earlier.
Measured, not assumed: a `git clone` into an empty directory, `make`, `make
test`, 363 passed, 0 failed, 7 skipped, the same figures as here. The seven
are the second hop, and with `HAPROXY` pointing at one it is 370 passed, 0
failed, 0 skipped.

With `file(1)` absent from `PATH` as well it is 359 passed, 11 skipped,
measured with a `PATH` of symlinks to everything except `file`, and every
skip is printed and counted. Those are the two oracles whose absence
reduces the run, out of seven.

The arithmetic is now asserted rather than left for a reader to check. The
suite prints how many assertions it reached and fails if that is fewer than
the 370 the file holds, because a skip keeps the total and a deleted
assertion does not. Watched both ways: with `file(1)` hidden the run is 335
passed and 4 skipped and the total is still 355, and with the four `skipt`
lines deleted as well it is 351 and red. Those two figures are from before
the second hop was added and the floor was 355; the run they describe is now
six skips larger either way.

## The refusal surface, and how much of it the suite provokes

54 of 60.

Every 4xx and 5xx in `httpd.c` is decided at exactly one place. Under
`-DHTTPD_REFUSALS` each of those places writes its own name to the file named
by `$HTTPD_REFUSAL_LOG` as it fires, and `make test-refusals`, which is part
of `make test`, builds that way, runs the whole suite against it and compares
the names that appeared against two lists in the Makefile. The first run said
47 of 62, so fifteen refusals in this program had never been provoked by
anything, and one of the 47 turned out to be a refusal of a request that has
to be answered: see below.

That matters here for a reason already in this repository's record. Most of
the 370 assertions are refusals, and a refusal nothing provokes is a refusal
nobody has checked is a refusal. Two framing bugs have been found in this
server already, and the 400 for a bare-LF request was written after an
LF-only request turned out to get no response at all.

The tag marks the decision, not the sending. `handle()` turns the code that
`parse_headers()` or `resolve()` returned into a response and carries no tag
of its own; nor does the 416 in `serve()`, which is `parse_range()`'s answer
arriving. The default build expands the macro to its code argument, so the
names are not in the shipped binary.

The comparison runs in both directions, because the cheapest way to green a
red coverage run is to delete the error path and its line in the written-down
list. `sqlr` in this collection measured that and found it passed. Here:

| What was done to it | What the gate says |
| --- | --- |
| a tag renamed in `httpd.c`, lists untouched | `httpd.c holds [62] tags, the two lists name 62`, with both names printed |
| two sites given the same tag | `httpd.c uses one tag twice` |
| a never-fired refusal moved into the provoked list | `[47] refusals fired, PROVOKED names [48]` |
| a firing refusal moved into the absent list | `[47] refusals fired, PROVOKED names [46]` |
| the `te-twice` refusal deleted AND its list entry deleted | `the suite is red against the tagged build`, naming `raw: two Transfer-Encoding fields` |

All five were watched. The last is the one the gate exists to survive: with
both halves deleted the lists agree with the source and with each other, and
what fails is the assertion that provokes the refusal, which is the suite
doing its ordinary job.

Three sets that are all empty compare equal, so the gate has a floor under
the number of tags in the source as well. Without it, emptying both lists
and taking the names out of `httpd.c` prints `ok refusals: [0] of [0]
refusals in httpd.c were provoked by the suite`, which is `tarx`'s hole in
this collection: `comm` against a file the extractor never wrote printed
nothing and three checks passed having compared nothing. With the floor it
prints `[0] tags in httpd.c, floor is 60`. Both measured.

Nine of the fifteen have an assertion now, in this order.

Three are in the chunked-body drainer: 17 hex digits of chunk size that do
not overflow, over 80 bytes of chunk size with no CRLF yet, and a trailer
field longer than half the buffer. The first two are next to cases that were
already there and reach a different branch from them, which is the sort of
thing a count of status codes cannot see.

Two more are a request line of one token and a `Range` whose first-byte-pos
overflows `long long`. The first is the one worth recording, because the
status code cannot see it: `GET\r\n\r\n` is 400 whether it is refused for
having no space or, one line further on, for having no version, and a mutant
that falls through from the first refusal to the second leaves the suite at
345 passed, 0 failed. Only the gate notices, and it says `[50] refusals
fired, PROVOKED names [51]` and names `reqline-no-sp`. That is the whole
argument for counting which refusal fired rather than which code came back.

Two are where the filesystem refuses rather than the parser: a symlink loop,
where `realpath(3)` fails with ELOOP and takes the 403 branch rather than
the 404 one, and a mode 000 file, which passes `realpath(3)` and fails
`open(2)` with EACCES. Four refusals in this program answer 403 for four
different reasons, and a status code cannot tell them apart. The mode 000
case assumes `make test` is not run as root; as root it fails with `want
403, got 200` rather than passing quietly.

One is the containment check's boundary, and it is the one that found
something. The check is a string prefix and then a test that the next
character is `/` or the end of the string, and nothing had ever provoked the
second half: a directory called `rootx` beside a document root called `root`
matches the prefix and is outside the root. With the boundary test deleted
the suite now reports two failures, the new assertion and the corpus-wide
grep for the secret, which means the file outside the document root was
served. Before this assertion existed, deleting that line left 346 passed, 0
failed. This is the `/var/www-secret` shape against a server rooted at
`/var/www`.

One needed a document root of its own. `resolve()` joins the root and each
path segment into a `PATH_MAX` buffer and answers 414 when that does not
fit, and with a root of a few dozen characters the target would have to be
longer than `MAXTARGET` to reach it, which `parse_reqline` refuses first. So
there is a fourth server in the suite now, rooted 2.5KB deep, and a
2047-character target against it. Watched red by ignoring the truncation
`snprintf` reports: the request is answered 403 instead, because the
truncated path is then resolved and refused for a different reason, with the
control request on the same server still 200.

Six cannot be provoked by any request, and they are not exempted quietly:
each is named in the Makefile with what it would take. `body-buffer-full` is
dead code, because the body drainer returns "not yet" only with at most
`INBUF/2` bytes buffered and the branch wants a full buffer.
`decoded-target-too-long`, `docroot-too-long` and `resolved-too-long` are
bounds on buffers that cannot be crossed: percent-decoding never grows a
string, the target is already refused at the length of the buffer being
bounded, and the other two hold paths that came out of `realpath(3)` into a
`PATH_MAX` buffer. Those three are kept as the buffers' own guards and said
to be unreachable rather than deleted. `open-missing` needs a file deleted
between `realpath(3)` and `open(2)`, and `fstat-failed` needs `fstat(2)` to
fail on a descriptor `open(2)` has just returned.

### The stderr half of it

4 of 8.

The other way this server refuses is to refuse to start, and those eight
messages had no assertion of any kind. Three are one bad argument away: an
unknown option is the usage line and exit 2, a document root that is not
there is `httpd: PATH: No such file or directory` and exit 1, an address
`inet_pton` will not take is `httpd: bad address ...` and exit 2. The fourth
is `bind(2)`: port 1 is privileged, so `-p 1` is `bind: Permission denied`
and exit 1, and as root it would start a server instead, which the assertion
reports by failing.

The remaining four are `socket(2)`, `listen(2)`, `getsockname(2)` on a socket
that has just been bound, and `poll(2)` on a set this program built itself.
No argument arranges any of them.

The fifth assertion is the enumeration: it reads the `die()` calls and the
`fprintf(stderr, ...)` sites out of `httpd.c` and compares them against the
list in `t/run.sh`, so a diagnostic added without an assertion fails the run
and so does one deleted. Watched both ways. Deleting the bad-address message
gives two failures, the assertion for it and the enumeration saying
`fprintf(stderr) sites [2], want 3`; adding a diagnostic nothing drives gives
one, `sites [4], want 3`.

## What does not work

This list is longer than the feature list, on purpose.

Not implemented at all

- TLS. No `https`. Put it behind something that does TLS, or do not.
- CGI, PHP, FastCGI, proxying, rewriting. Files only. The one redirect is
  the 301 from `/sub` to `/sub/`, which is about the base a relative link
  resolves against and not a rewriting feature.
- Virtual hosting. `Host` is required on HTTP/1.1 and then ignored
  completely. Two names pointing here serve the same tree.
- Directory listings. A directory with no `index.html` is 403. A generated
  listing is a disclosure feature.
- `If-Unmodified-Since` and `If-Match`. `If-Modified-Since`,
  `If-None-Match` and `If-Range` are the three conditionals here. The two
  missing ones guard writes, and there is nothing here to write to: every
  method other than GET and HEAD is refused before a precondition could be
  evaluated.
- Compression. No `Content-Encoding`, no precompressed `.gz` lookup.
  `Accept-Encoding` is ignored.
- `Content-Type` charset. Never sent. A guessed charset is a claim about
  bytes nothing here has looked at, and a client told the wrong charset trusts
  it over its own detection.
- Caching headers. No `Cache-Control`, no `Expires`.
- Access logging. Nothing is written to stdout after the port line, and
  the suite asserts stderr stays empty, once per server rather than once per
  run. It was once per run, which is one failure whichever of the three had
  spoken and no way to tell which from the line that failed; the third
  server had also been added without being added to the grep. With a line
  planted on stderr the run is now 3 failures where it was 1, and with one
  planted only in the `-t 0` server exactly that assertion fails and names
  it.
- IPv6. `-a` takes an IPv4 literal. The socket is `AF_INET`.
- Methods other than GET and HEAD. Everything else is 405 with
  `Allow: GET, HEAD`, including methods the server has never heard of, where
  RFC 9110 would prefer 501. The distinction is not observable here, since
  nothing is implemented for any of them.
- Tolerance of an empty line before a request line. RFC 9112 2.2 says a
  server "SHOULD ignore at least one empty line (CRLF) received prior to the
  request-line", for robustness towards clients that append a CRLF after a
  body. This one answers 400, out of the same `reqline-no-sp` refusal as any
  other line with no space in it, and that is a SHOULD declined rather than a
  MUST broken. Declined because the body that would have a stray CRLF after
  it can only arrive on a method this server refuses, and because the parser
  has one reading of where a message starts. Two assertions pin it: a CRLF in
  front of a request line is 400, and a CRLF between two pipelined requests
  serves the first and refuses only the second. Behind a proxy the deviation
  is invisible, haproxy ignoring the empty line and forwarding a request with
  nothing in front of it, which section 16 asserts.

Implemented, with a ceiling (each one is a `shortcut:` comment in the
source naming its upgrade path)

- One process, one thread. One CPU's worth of throughput. The upgrade is
  `SO_REUSEPORT` plus `fork()`, which changes no parsing.
- Multi-range requests are answered with the whole representation: the
  `Range` header is ignored, as RFC 9110 14.2 permits. A single range is
  fully supported in all three forms. `multipart/byteranges` needs a
  boundary generator, per-part headers and a second body pump, and none of
  that is here. This used to be a 416 described here as a deliberate
  deviation, which it was not: 15.5.17 gives 416 for a set of ranges of
  which none is satisfiable, or for an excessive number of small or
  overlapping ranges, and `bytes=0-1,5-6` on a 14-byte file is neither, so
  the status code was telling the client something untrue about its
  request. Ignoring the header is the answer the specification sanctions for
  a server that will not serve the range, and it is what the malformed and
  unknown-unit cases already did.
- The MIME table is hard-coded, fifteen extensions. Not `/etc/mime.types`.
  Nine of those fifteen were all the suite checked, so `htm`, `xml`, `jpg`,
  `jpeg`, `ico` and `wasm` reached no assertion at all: a wrong type on any
  of them passed 321 of 321. Measured, by writing `image/x-icon` into the
  `ico` row. Every entry has its own request now, from a list of fifteen
  written down in `t/run.sh`. That list is ours, deliberately: taking it
  from httpd's own answers is the tautology this collection keeps finding,
  where a server replying `application/octet-stream` to everything would
  require nothing. What it cannot do by itself is notice a sixteenth entry
  added to `httpd.c` with no line here, so one assertion counts the rows in
  the table in the source and requires fifteen.
- The `ETag` is built from the inode, not from the bytes. It is a correct
  strong validator for one copy of one file on one filesystem, and it says
  nothing useful across machines: two servers behind one cache give the same
  file two different tags and the cache never gets a hit, and a file
  restored from a backup gets a new tag for identical content. The upgrade
  path is hashing the content, which costs a read of the whole file on every
  request.
- `realpath(3)` is a check on a path, so there is a TOCTOU window between
  it and `open(2)` in which a path component could be replaced by a symlink.
  Closing it means walking the path with `openat(2)` and `O_NOFOLLOW` one
  segment at a time. It needs a local attacker with write access *inside* the
  document root, who can already replace the file being served.
- ASan cannot see a one-past-the-end read of a request in the default
  build. `struct conn` holds the request in a fixed `char in[8192]`, and the
  connections live in one static array, so a hundred-byte request leaves
  about eight kilobytes of live allocation behind it and a read off the end
  of the request lands inside it. Measured rather than assumed: a planted
  `c->in[c->inlen]` read, built with `-fsanitize=address,undefined`, served a
  200 and produced no diagnostic at all. The same build does catch a planted
  read past a stack array (`stack-buffer-overflow` with a line number), which
  is why this was not obvious; the two buffer classes are not instrumented
  the same way, and it is the one holding untrusted input that is blind. No
  sizing fix reaches it, because the member is not the allocation.

  `-DHTTPD_EXACT_IN` gives the buffer its own allocation, grown to 8192
  before each read because that is the room `read(2)` is given, and shrunk
  to the bytes that arrived before the parser touches them. `make overread`
  runs three probes and is part of `make test`:

  | Build | Result |
  | --- | --- |
  | the exact allocation, plant on | `heap-buffer-overflow`, exit 86 |
  | the fixed struct member, same plant | exit 0, not one diagnostic |
  | the exact allocation, plant off | exit 0, clean |

  The middle row is the measurement the flag exists for, kept as an
  assertion rather than a sentence; if it ever starts reporting, that is
  news about the sanitizer and not a defect here. The third is what makes
  the exit code mean anything. `detect_leaks=1` is deliberate: 86 has to be
  a code this program cannot reach another way, and `rx` in this collection
  had an overread gate that passed because LeakSanitizer exited 86 by
  itself. The clean exact build exits 0 under `detect_leaks=1`, measured, so
  it does not leak.

  Watched red with the fix reverted, by making the shrink a no-op: the first
  row becomes exit 0 with no reports. The whole suite passes under
  `-DHTTPD_EXACT_IN` as well as without it, 355 either way when that was
  measured, so the flag is not a second code path with its own behaviour.

  What this does not reach is the `out[65536]` response buffer, which has
  the same shape and no untrusted input in it.
- A UBSan finding fails `make test-asan` four times over, not 346 times,
  unless UBSan is told to halt. UBSan reports and carries on by default, so
  a harness that compares status codes and bodies can stay green with
  undefined behaviour in it. Measured here with a negative shift planted in
  `parse_reqline`, which every request reaches:

  | Options | Result |
  | --- | --- |
  | `halt_on_error=1`, which is what the Makefile sets | 8 passed, 346 failed |
  | nothing set | 351 passed, 4 failed |
  | `exitcode=86` alone | 351 passed, 4 failed |

  The third row is `cc`'s finding in this collection reproduced: the exit
  code is only used if UBSan halts, and it does not, so the option on its own
  changes nothing. What makes the second row red rather than green is the
  four assertions that require each server's stderr to be empty, which were
  written for ASan reports that do not kill the process and catch this as
  well. They are also why the failure says which server spoke.
- The header section must fit in 8191 bytes (431 otherwise) and the
  request target in 2048 (414). A request body is read and discarded up to
  1MiB, over which it is 413.
- 256 connections, a compile-time constant, overridable with `-DMAXCONN`.
  Past the cap, new connections sit in the listen backlog until a slot
  frees. The branch that stops polling the listener at that number had never
  run in a test until the pair of assertions that opens CAP sockets which
  say nothing and then asks for a file through curl. The boundary is what is
  asserted, not the service: one short of the cap the next client is
  answered in 0ms, at the cap it waits about two seconds for the request
  deadline to reap one, and the threshold between them is 500ms. A mutant
  that stops polling the listener and never starts again survives the other
  337 assertions and fails these.

  `make test-maxconn` builds at `-DMAXCONN=8` and runs the whole suite
  there, which is how the accept queue filling and the listener coming back
  are reached without 256 sockets. The suite is told the cap through
  `HTTPD_MAXCONN` rather than asking the server, because a server answering
  1 would then be required to accept one connection. Two numbers come off
  it: how many sockets fill the slots, and how many clients the concurrency
  section runs at once. The second is why this needed the constant to be
  overridable before it could be green: 100 parallel clients against a cap
  of 4 was 2 failures in which 56 of them were in SYN backoff behind a full
  accept queue, which is the cap working. 328 passed 0 failed at a cap of 4
  and at a cap of 8, both measured. Watched red by telling the suite 256
  against the eight-slot build, 3 failures, and by telling it 8 against the
  256-slot build, which is the `-DMAXCONN` doing nothing: 1 failure, the
  assertion that the client at the cap has to wait. Without that one the
  low-cap target would have passed with its own build flag ignored.
- A refusal always closes the connection, including 404 and 405. Those are
  answered before the body drainer has run, so the request's body may still be
  in the socket and keeping the connection open would mean reading it as the
  next request. Observable: curl opens a second connection after a 404
  (`keep: 404 closes`).
- A bare-LF line ending is not accepted anywhere. RFC 9112 2.2 permits a
  recipient to recognise a lone LF as a line terminator; this one requires
  CRLF. That is a decision rather than a gap, and `PLAN.md`'s non-goals name
  it: two readings of one grammar inside one program is how a message gets
  framed two ways, which is half the hard invariant.

  What it used to do was not refuse, though. An LF-only request got nothing
  at all when the client shut its write side, because `read(2)` returning 0
  closed the connection in silence, and a 408 four seconds later when it did
  not. Both measured. It is a 400 now, because nothing arriving later could
  make those bytes a CRLF-framed request, so there is nothing to wait for.

  One check, in the read path, and not a second one in the parser. A bare LF
  in a header section that is already complete was 400 before this: eight
  such shapes were probed against a build without the check and all eight
  were refused by the control-character and field-syntax rules, so a check
  there would have been an addition nothing could kill. Six assertions, of
  which exactly one fails when the check is removed, and the rest are the
  record of what was already true.
- No `Server` header. Not a feature, just nothing to say.
- A closing connection lingers before `close(2)`: the write side is shut
  down and the rest of the client's request is read and discarded, bounded by
  `-t` and by 1MiB. Without it, `close(2)` on a socket with unread data makes
  the kernel send RST, which discards the response, so the client of a
  refused 2MB upload got "connection reset by peer" instead of the 413.

Slow loris: yes, it times out. The answer is a deadline on the *request*,
not a timeout on inactivity. A plain idle timeout does not stop a loris at
all, because one byte every N-1 seconds resets it forever. So while a request
is still arriving it must be complete within `-t` seconds of its first byte,
however busily the client dribbles, and past that it gets 408. While a
*response* is being written the deadline is the ordinary idle one measured
from the last byte that moved, because a 10MB body legitimately takes a while
and a slow reader is a customer, not an attack. `-t` defaults to 10
seconds. Eight assertions, including the two controls that a one-second server
still answers a normal request and one dripped at 5ms per byte.

`-t 0` is the smallest deadline the option carries and it does not mean "no
timeout". The comparison is `now - rstart > idle_timeout` over whole
seconds, so a request has until the end of the second it arrived in, and a
connection that says nothing is closed at the first poll tick after that.
Two assertions against a third server, and the request is sent just after a
second boundary deliberately: one issued at .997 of a second really does get
a few milliseconds of deadline and really is reaped, which is the server
behaving as written and a flake in a test that did not ask for it. Three
mutants of how 0 is read. Treating it as no timeout fails the reaping
assertion and nothing else in the suite. `>=` for `>` fails the other one,
and the 5ms drip as well, so it had a witness already. Clamping 0 up to 1
survives both, and that is the granularity and not a weak assertion:
nothing observable from outside separates a whole-second deadline of 0 from
one of 1 when the poll tick is a second wide.

## Where curl or the RFC contradicted an assumption

- curl normalises `%2e` away. `curl 'http://h/%2e%2e/secret.txt'`
  percent-decodes the `%2e`, removes the resulting dot segment, and sends
  `GET /secret.txt`, confirmed with `curl -v`. The traversal assertion was
  passing on a 404 for a file that does not exist, a green test for a request
  that was never made. `--path-as-is` is required. curl does *not* do
  this when the separator is also encoded (`%2e%2e%2f`), so only two of the ten
  encoded cases were affected.
- A higher HTTP minor version must be served, not refused. RFC 9110 6.2:
  a recipient that implements the major version and receives a higher minor
  version "SHOULD process the message as if it were in the highest minor
  version within that major version to which the recipient is conformant",
  and 15.6.6 defines 505 as being about the major version. `GET /
  HTTP/1.9` was answered 505 here, and the suite asserted the 505. curl
  will not send HTTP/1.9, so no amount of running the suite could have
  found it; what found it was enumerating the refusals and asking which
  request provokes each one.
- An invalid `If-Modified-Since` must be ignored, not refused. RFC 9110
  13.1.3 is explicit. Everywhere else in this program, something odd on the
  wire is a 400. Here it has to be a 200 with the full body.
- A malformed `Range` must be ignored. Only an unsatisfiable one is 416.
  RFC 9110 14.2. An unknown unit, a missing `=`, non-numeric or reversed
  positions all mean "send the whole thing". A `last-byte-pos` past the end of
  the file is neither. It is clamped.
- `close(2)` on a socket with unread data sends RST, and the RST discards
  any part of the response the client has not read yet. A 413 or a 400 to a
  client that is still uploading is therefore lost unless the server shuts
  down the write side and drains first. The suite reported this as an
  intermittent failure before it was understood as a defect.
- `open(2)` on a FIFO with `O_RDONLY` blocks until a writer appears. One
  request for one fifo inside the document root wedged the whole
  single-process server; `make test` hung instead of failing. `O_NONBLOCK`.
- `open(2)` with `O_RDONLY` succeeds on a directory on Linux, so the
  `index.html` fallback written behind an `errno == EISDIR` was unreachable
  and `/` returned 403.
- `curl -I` writes the header block to `-o` as well as to `-D`, so
  measuring the `-o` file to prove a HEAD response had no body was measuring
  121 bytes of headers.
- `curl -H 'Name;'` removes a header instead of sending an empty one, so
  the "empty If-Modified-Since is ignored" assertion was passing on a request
  that did not contain the field.
- `curl` maps `-o` to URLs positionally, so one `-o /dev/null` in front of
  two URLs sends the second body to stdout, where it lands in the middle of
  the `%{num_connects}` digits being parsed.
- `$(printf '\r\n')` is `"\r"`. Command substitution strips trailing
  newlines, so every raw request was sent with bare-CR line endings and the
  server correctly sat waiting for a terminator that never came.
- A bare `wait` in the harness waits for the server too, since it is a
  background job of the same shell. The suite hung until the outer timeout
  killed it, the one thing `make test` promises cannot happen.

## Files

```
httpd.c      the server, one file
Makefile     build, test, test-stub, test-maxconn, test-refusals, overread,
             test-asan, clean
t/run.sh     the suite; prints "N passed, M failed, K skipped"
t/raw.py     a deliberately incorrect HTTP client, for requests curl will not send
t/tmp/       scratch: document root, the 10MB fixture, the secret file. Not committed.
PLAN.md      contract, invariant, ranked oracles, non-goals, commit sequence
```

Everything the suite creates lives under `t/tmp/` inside this repository.
Nothing is written to `/tmp`, which is tmpfs here and does not survive a
reboot.

## Licence

GPL-3. See `LICENSE`.
