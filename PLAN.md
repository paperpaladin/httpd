# PLAN

## Contract

```
httpd [-a addr] [-p port] [-r docroot] [-t idle_seconds]
```

A single-process HTTP/1.1 static file server in one C11 file, concurrent
through `poll(2)` and nothing else. It binds one TCP socket on `-a`
(default 127.0.0.1) and `-p` (default 0, meaning the kernel chooses), prints
`listening ADDR:PORT` on stdout and flushes it before the first `accept(2)`,
and then says nothing else for the rest of its life. The printed port is part
of the interface: the suite reads it, and a fixed port would collide with
anything else on the machine.

GET and HEAD, served from `-r` (default `.`). Everything else is 405 with
`Allow: GET, HEAD`.

On the wire:

- `Content-Length` on every response that has a body, always equal to the
  bytes that follow.
- `Content-Type` from the file extension, from a table of fifteen. No
  sniffing, no charset parameter.
- `Last-Modified` on every 200 and 206, in IMF-fixdate. `If-Modified-Since`
  in any of RFC 9110 5.6.7's three formats turns into 304 when the mtime is
  not newer. An unparseable value is ignored, not refused.
- A strong `ETag` on every 200 and 206, built from `st_dev`, `st_ino`,
  `st_size` and `st_mtim` to the nanosecond, and `If-None-Match` in all
  three forms: `*`, one tag, a comma list. The comparison is the weak one
  RFC 9110 13.1.2 requires, so `W/"x"` matches `"x"`. When `If-None-Match`
  is present `If-Modified-Since` is ignored entirely, per 13.1.3, and an
  unparseable list is ignored rather than refused. A 304 repeats the `ETag`
  and carries no body and no `Content-Length`.
- `If-Range` in both forms RFC 9110 13.1.5 allows, an entity-tag compared
  strongly and an HTTP-date compared exactly, told apart by the leading
  quote. A validator that does not match means the `Range` is ignored and the
  whole representation goes out with 200, never 412 or 416. A date is only
  treated as a validator once the second it names is over.
- `Accept-Ranges: bytes`, and single byte ranges in all three forms:
  `bytes=a-b`, `bytes=a-`, `bytes=-n`: answered 206 with `Content-Range`.
  Unsatisfiable is 416 with `Content-Range: bytes */size`. Malformed is
  ignored and the whole representation is sent; a `last-byte-pos` past the end
  is clamped.
- HEAD gets byte-identical headers to GET, `Content-Length` included, and no
  body.
- Keep-alive by default on HTTP/1.1, off on HTTP/1.0 unless asked for, with
  pipelining. Request bodies: `Content-Length` or chunked, are read and
  discarded so the stream stays aligned.
- A directory serves `index.html` or 403. Never a listing.

- A control character anywhere in the request target is 400, in the query
  as well as in the path. The path is decoded byte by byte and was already
  checked; the query was not looked at by anything.
- A bare LF in the header section is 400, and 400 while the request is still
  arriving rather than silence until the deadline. CRLF is the only line
  terminator; RFC 9112 2.2 permits recognising a lone LF and the non-goals
  below say why this does not. A body carries whatever bytes its length says.
- `Content-Type` comes from fifteen extensions and every one of them has its
  own assertion, from a list written down in `t/run.sh` and a count checked
  against the table in `httpd.c`.

- A higher HTTP/1.x minor version is served as HTTP/1.1, which RFC 9110 6.2
  requires, and 505 is for a major version other than 1, which is what
  15.6.6 says 505 means. This answered HTTP/1.9 with 505 until the refusals
  were enumerated.

Status codes are part of the contract because the suite asserts them: 200,
206, 301, 304, 400, 403, 404, 405, 408, 413, 414, 416, 431, 501, 505. Each
one is also decided at exactly one place in `httpd.c` and the 4xx and 5xx
places are counted: 60 of them, and the suite provokes 54. The six it does
not are named in the Makefile with what each would take, and five of those
cannot be provoked by any request at all. The eight messages httpd can print
on stderr are enumerated the same way and four of them are provoked.

## Hard invariant

**No request can cause a byte to be read from outside the document root, and
no request can make two parties disagree about where it ends.**

Two halves, and both are checked by something outside this program.

1. Containment. The request target is attacker-controlled and ends up in
   `open(2)`. Percent-decoding happens exactly once, so `%252e` is a filename
   and not a traversal; a `..` segment is refused, not popped; and
   `realpath(3)` of the result must still begin with the `realpath(3)` of the
   document root, the only check that can see a symlink. A secret
   file outside the root, a symlink to it inside the root, and a symlink to
   the parent directory inside the root are the oracle: 35 attacks each assert
   a refusing status code AND that the secret string is absent from the body,
   and every body the suite collects is grepped once at the end.
2. Framing. `Content-Length` with `Transfer-Encoding` is 400 in both
   orders; a second `Transfer-Encoding` field is 400, because a hop that
   merges the two lines reads the chunked coding applied twice; whitespace
   before a colon is 400; conflicting `Content-Length` is
   400, and the request body is drained even for GET, because a body left in
   the socket becomes the next request. The assertion that ties the two
   together sends one request whose body reads like a second request and
   requires exactly one response.

If either half fails the program is worthless. A static file server that can
be made to read `/etc/shadow` is a vulnerability with an HTTP interface, and
one that disagrees with its own proxy about message boundaries is a
vulnerability in everything in front of it.

## Oracle

Ranked by how little of each is ours.

1. `curl`. A different program, written by other people, implementing the
   same RFC. Every assertion in the suite is a real `curl` against a real
   socket, and the verdict is curl's reported status code, curl's saved header
   block, or the bytes curl wrote to a file. Two of its report fields are
   oracles nothing else here can replace: `%{content_type}` is curl's *parse*
   of the header, not a grep of our output, and `%{num_connects}` is
   curl's own count of TCP connections opened: the only way to assert
   keep-alive at all, since reuse and reconnection produce identical status
   codes. `--path-as-is` is required for the encoded-traversal cases, because
   curl normalises `%2e%2e/` away on the client side.

2. `cmp(1)`, with `tail(1)` and `head(1)`. Byte-for-byte integrity of a
   10MB body and of nineteen ranges within it. The slice is cut by coreutils,
   so the offset arithmetic the assertion depends on is not the offset
   arithmetic under test. 10MB is 160 trips through the 64KB output buffer,
   which makes this the only assertion that sees the partial-write pump.

3. `file(1)`, `date(1)`, and `/proc/PID/status`. Three narrow oracles that
   each answer a question curl cannot. `file --mime-type` reads the file's
   *content* where httpd reads its *name*, for four fixtures whose bytes
   really are what their extension claims. `date(1)` formats the same mtime
   from the same `stat(2)` through different code, so agreement about
   `Last-Modified` is evidence about the format and the timezone,
   not about our `strftime` being self-consistent. `/proc/PID/status` is the
   kernel's own view of the live process, and bit 12 of `SigIgn` is the only
   way to distinguish "ignores SIGPIPE" from "has not been sent one yet".

4. `haproxy`. A real intermediary, which has to frame a message in order to
   forward it, so for a message with two framings it has to pick one. That
   makes it the only oracle here that can answer the question the smuggling
   refusals are about, which is not what this server answers but whether two
   hops can be made to disagree. Optional, and three unpacked packages away
   rather than installed; section 16 of the suite says how. Its limit is that
   it refuses the most interesting shapes itself, so httpd is never consulted
   for them.

5. `t/raw.py`. The weakest, and necessary. curl is a correct client: it
   will not put a space before a colon, send two conflicting
   `Content-Length` fields, write an 83-digit chunk size, or dribble a request
   line one byte per second. These assertions are printed with a `raw:` prefix
   to mark that the request is ours even though the verdict is httpd's.

6. The refusal surface, enumerated out of `httpd.c`. Not an outside
   authority, and not a comparison: it answers the one question the five
   oracles above cannot, which is whether anything provoked a given refusal
   at all. `make test-refusals` builds with every refusal naming itself,
   runs the whole suite against it, and compares the names that fired
   against two written-down lists in both directions. It is listed here
   because it found a refusal that should not exist (505 for HTTP/1.9) and
   a containment check whose second half nothing reached.

7. Mutation testing, by hand, recorded in README.md. Not an oracle for the
   program but for the suite. Thirty-four mutants of the program so far:
   deleting the `realpath` containment check, deleting it together with the
   `..` refusal, deleting the `..` refusal alone (survives, and the README
   says why), skewing the `pread` offset by one, reverting the request
   deadline to a plain idle timeout, planting a stack overread for
   `make test-asan`, eight against `If-None-Match` and the ETag, eleven
   against `If-Range`, one wrong MIME type, one entry deleted from the MIME
   table, one extra 64KB `pread` per response, three against how `-t 0` is
   read, one against each half of the bare-LF refusal, and one against the
   shrink that `make overread` rests on. Each one was built and run through
   the whole suite and the verdict written down. Two survive and both are
   named: the `..` refusal alone, and clamping `-t 0` up to 1, which nothing
   outside the process can distinguish at one-second granularity.

   A UBSan finding was also measured rather than assumed, with a negative
   shift planted in `parse_reqline`. `halt_on_error=1`, which the Makefile
   sets, gives 8 passed and 346 failed; nothing set gives 351 passed and 4
   failed, those four being the per-server stderr assertions; and
   `exitcode=86` on its own gives the same 351 and 4, because the exit code
   is only used if UBSan halts and it does not. The option without the flag
   is decoration, which is what `cc` found in this collection.

   Eight of the harness as well. Four against the gate that counts which
   `If-Range` branch each request reached; the fourth of those used to
   survive, because it removed an assertion from a branch that still had
   another one, and the branch counts are exact figures now rather than
   "non-zero", so it is caught. Four more are the floors: 70 curl-driven
   assertions deleted past a floor of 150, one containment attack deleted
   past a floor of 20, one extra 64KB read inside a band one and a half
   times the file size, and one assertion swapped between the curl-driven
   and no-curl sets under a ceiling that was only a total. All four were
   watched to pass before the figures were tightened and to fail after.

## Non-goals

- TLS. Not "later": not here. A TLS stack in the same file as a
  hand-written HTTP parser is two attack surfaces sharing a buffer.
- CGI, FastCGI, proxying, rewriting, redirects. Files only. The missing
  301 from `/sub` to `/sub/` is documented, not fixed.
- Virtual hosting. `Host` is required on HTTP/1.1 and then ignored.
- Directory listings. 403. A generated listing is a disclosure feature,
  and the one thing a static server should never invent.
- Being nginx. No config file, no modules, no `Cache-Control`, no
  compression, no access log, no IPv6, no `sendfile(2)`. There is an `ETag`,
  because an entity-tag is a correctness fix and not a tuning knob.
- A second parsing path. No fallback parser, no lenient mode, no
  `--allow-bare-lf`. Two parsers for one grammar is how smuggling happens
  inside a single program.
- Normalising a hostile path instead of refusing it. A normaliser has to
  be right about every encoding of every separator. A refusal has to be right
  about one string.
- Threads or processes. One `poll(2)` loop. Named as a ceiling, with
  `SO_REUSEPORT` plus `fork()` as the upgrade path.
- Run-time configuration of the connection cap. `MAXCONN` is overridable at
  build time with `-DMAXCONN`, which exists so the cap can be reached, not
  so it can be tuned.
- A library. One program, one job.

## Commit sequence

Eighteen commits, every one of which builds and passes the assertions that
existed at that point.

- [x] `Makefile`, `LICENSE`, `.gitignore`, and `httpd.c` with the listening
      socket, the `poll(2)` loop and the connection state machine.
      why: four decisions here cannot be changed cheaply afterwards: the
      ephemeral port read back with `getsockname(2)`, every socket
      non-blocking, `SIGPIPE` ignored before anything else happens, and
      connections processed before `accept(2)` and backwards so that
      `revents` still maps to the connection it was polled for. The last one
      was written the other two ways first and both are silent.
- [x] `t/run.sh`: curl as the oracle, before any HTTP parsing exists.
      why: landing the harness second means every commit after it is gated by
      an outside program, not by review. The `port: announced port
      accepts` and `server: still running` assertions are there because a
      suite whose server died reports a row of connection failures as
      ordinary assertion failures and buries the cause.
- [x] Request line parsing, and `t/raw.py` as the incorrect client.
      why: RFC 9112 section 3 is one line of grammar and most of the refusals
      in the program. Found two harness bugs immediately, including
      `$(printf '\r\n')` being `"\r"`.
- [x] Header parsing, and the two request smuggling refusals.
      why: fifteen of the twenty assertions are refusals and four are the
      cases next to them that must still be accepted, because a parser that
      rejects everything passes every refusal test ever written. Found that
      `GET / HTTP/1.1` with no header line skipped the whole header parser
      and with it the Host requirement.
- [x] The path resolver: three layers of refusal, and the secret file outside
      the root.
      why: the security property gets its own commit. Also the commit that
      found `open(2)` blocking on a FIFO, `O_RDONLY` succeeding on a
      directory, and curl normalising `%2e%2e/` away on the client side.
- [x] Byte-for-byte integrity: a 10MB body, `cmp(1)` as the oracle.
      why: 160 trips through the output buffer is the only thing that
      exercises the partial-write pump, and a checksum computed by the same
      program that served the bytes proves nothing.
- [x] `Content-Type` from the extension, cross-checked against `file(1)`.
      why: `file(1)` answers the same question from the content, and that is the
      only independent check available for a lookup table.
- [x] HEAD: identical headers, not one body byte.
      why: "identical" is the part that gets implemented wrongly.
      `Content-Length` must still be the length a GET would have sent.
- [x] Conditional GET: `Last-Modified`, `If-Modified-Since`, three date
      formats.
      why: the one place in this program where something odd on the wire must
      be ignored, not refused, and the comparison has to be `<=`
      because an HTTP-date carries one second of resolution.
- [x] Byte ranges: 206, `Content-Range`, and the difference between ignoring
      and 416.
      why: nineteen boundaries around the buffer seam and both ends of the
      file, and four assertions in each direction for the ignore-versus-416
      rule, which is easy to get backwards.
- [x] Request bodies: `Content-Length` and chunked, read and discarded.
      why: a body that is not read is not gone. It becomes the next request on
      a keep-alive connection, the other half of smuggling.
- [x] Keep-alive and pipelining, with `num_connects` as the oracle.
      why: "the connection stayed open" and "the connection was reopened and
      nobody noticed" produce identical status codes.
- [x] Concurrency, mid-response disconnects, and SIGPIPE.
      why: none of these are visible in a status code; the question each one
      asks is whether the server is still there afterwards. Found a bare
      `wait` in the harness that waited for the server itself.
- [x] Slow loris: a deadline on the request, not a timeout on inactivity.
      why: an idle timeout does not stop a loris at all, because one byte
      every N-1 seconds resets it forever. Watched the assertion fail against
      the idle-timeout version.
- [x] `make test-asan`, and an orderly exit so LeakSanitizer can run.
      why: every byte of a request is untrusted input parsed with pointer
      arithmetic over fixed buffers. A server that is always killed outright
      is a server whose leak check can never fire.
- [x] `README.md`.
      why: the "what does not work" list is longer than everything else in it,
      and the attack-to-assertion table is the part someone needs in order to
      check any security claim in it against one grep.
- [x] `PLAN.md`.
      why: the contract, the ranked oracles and the forward order belong in a
      different document from the transcript.
- [x] Lingering close.
      why: two intermittent failures in a clean run, and the first was a real
      defect being reported as flakiness. `close(2)` on a socket with unread
      data makes the kernel send RST, which discards the response, so every
      refused upload reached its client as "connection reset", not as
      the status code explaining why.

### Milestone 1: close the gaps that cost nothing conceptually

- [x] `If-None-Match` and a strong ETag built from `st_dev`, `st_ino`,
      `st_size` and `st_mtim` including nanoseconds.
      why: `If-Modified-Since` has one second of resolution, so a file
      rewritten twice in the same second is served stale to every client that
      asks conditionally. That is a correctness hole the suite can demonstrate
      today and cannot fix, and the oracle is immediate: curl's `--etag-save`
      and `--etag-compare` do the whole protocol dance from the other side.
      done: 28 assertions, 230 -> 258. The hole is now demonstrated and then
            closed in four consecutive assertions: one file written twice with
            python setting both mtimes to the same second and different
            nanoseconds, where the date-based conditional answers 304 with
            the old bytes still cached and the tag-based one answers 200 with
            the new bytes, and `Last-Modified` is asserted not to have moved.
            curl does the protocol dance itself in two of them, parsing the
            tag out of the 200 with `--etag-save` and building the request
            with `--etag-compare`.
            RFC 9110 13.1.3 was the rule most likely to be got wrong and has
            its own pair: `If-None-Match` present means `If-Modified-Since` is
            IGNORED, not combined, so a stale tag with a satisfied date is a
            200. "Evaluate both and take either" is the natural wrong version
            and it survives every other assertion in the section.
            Eight mutants, all caught. No second HTTP server is installed on
            this machine, so curl and the RFC are the whole oracle for this
            one and the README says so.
- [x] `If-Range`, so a resumed download of a file that changed restarts
      instead of splicing two generations together.
      why: this is a data-corruption bug in the one feature people use
      ranges for. `curl -C -` on a file modified between attempts is the
      test, and it currently produces a corrupt result that cmp(1) can see.
      done: 23 assertions, 258 -> 281. The corruption was measured first and
            is now an assertion that must keep reproducing: 1000 bytes of one
            generation followed by 3000 of another, answered 206 with a
            correct `Content-Range` and a `Content-Length` matching the bytes
            that followed, and nothing in the exchange saying so.
            Two rules invert the `If-None-Match` ones next door and each has
            its own assertion: the tag comparison is strong, so the weak form
            of this server's own tag does not match, and the date comparison
            is exact, so a date that satisfies a 304 does not satisfy this.
            The rule most likely to be written the easy wrong way is that a
            mismatch ignores the whole `Range` field: a stale validator in
            front of an unsatisfiable range is a 200 and not a 416, and the
            mutant that checks `If-Range` after `parse_range` fails that one
            assertion and nothing else.
            Half of 13.1.5's strongness requirement for dates is not
            deducible from `stat(2)` and is a documented ceiling; the half
            that is, that the second the date names must be over, is enforced
            and has an assertion with a control.
            curl is the oracle for more than a status code here. `-C -`
            builds the resume request from the local file's length, so the
            offset arithmetic is curl's, and curl's exit 33 on being sent a
            200 where it asked for a 206 is its own verdict that the resume
            was declined, with the partial file left untouched and checked
            with `cmp`. Neither `curl -C -` nor `wget -c` sends `If-Range` on
            its own, both read off the wire, so the splice is the default
            behaviour of both installed resume clients.
            Thirteen requests carry the header, counted per branch and
            printed, with every one confirmed on the wire because a header
            curl silently did not send has already produced a vacuous green
            assertion in this suite once.
            Eleven mutants, no survivors.
- [x] A 301 from `/sub` to `/sub/`.
      why: the README documents serving both as the same `index.html` and
      admits relative links in that document resolve differently. curl's
      `-L` plus `%{redirect_url}` is the oracle, and it is five lines.
      done: 8 assertions, 286 -> 294. The oracle is `%{redirect_url}`, which
            is curl resolving our relative `Location` against the URL it
            asked for, so the comparison is against curl's resolver rather
            than a grep of our own header. Three of the eight are the cases
            that must NOT redirect, because redirecting a slashed directory
            is a loop and that is the natural wrong version: `/sub/`, `/` and
            a plain file. The redirect is answered on the connection it
            arrived on and `%{num_connects}` is 1 through the `-L`.
            The slash goes in before the query, so `/sub?a=1` lands on
            `/sub/?a=1`; the mutant that drops the query fails one assertion
            and nothing else. Four mutants, no survivors: no redirect at all
            (3), a `Location` without the trailing slash, which is a loop (4),
            redirecting a slashed directory as well (17), and the query
            dropped (1).
- [ ] `multipart/byteranges` for multi-range requests.
      why: a single range is served in all three forms and two ranges are
      not served at all. This was the only RFC feature answered with a
      status code the RFC does not sanction for the case, and that half is
      done: the Range header is ignored now and the whole representation is
      sent, which 14.2 permits.
      premise: the why: used to end "`curl --range 0-1,5-6` parses the
            multipart body itself, so the oracle exists and is in use
            already". It does not, and a check written to that sentence
            would have compared the wrong bytes. Measured against a
            canned 206 from a socket that answers one request: curl 8.14.1
            writes all 145 bytes of the multipart body to the output file,
            boundary lines, per-part `Content-Type` and `Content-Range`
            included, and splits nothing. There is no option that changes
            it. So this item has no oracle yet, which is the reason it is
            not next: the body format is the whole of the feature, and
            writing a parser for it in `t/run.sh` would be checking our
            bytes with our reading of them.
      oracle: two candidates, neither in use. python3's `email` parser knows
            multipart syntax from RFC 2046 and shares no code with curl or
            with this server, which is the same standing as the
            `http.client` differential already here. Stronger, and the one
            to try first: a server that does build the body. nginx is a
            candidate package on this machine by `apt-cache policy`, and
            the same three-command download-and-unpack that got haproxy in
            front of this server would get one to compare part boundaries
            against. Not measured: only haproxy was unpacked, and the
            nginx download attempted here 404'd on a security-pool URL for
            a version the index had already moved past.
- [x] ~~Accept a bare LF as a line terminator, behind a flag that defaults
      off~~ -- struck. Refuse it with an answer instead.
      why: RFC 9112 2.2 permits recognising it, the README lists refusing it
      as a ceiling, and an LF-only request currently hangs until the request
      deadline instead of being answered. The interesting assertion is the
      one that the lenient mode and the strict mode disagree.
      struck: this item asks for exactly what the non-goals above forbid, by
            name: "no lenient mode, no `--allow-bare-lf`. Two parsers for
            one grammar is how smuggling happens inside a single program."
            The non-goal wins. It is the project's position and it is half
            the hard invariant, and a flag that makes two builds frame one
            message differently is the thing that invariant is about. The
            item should not have been written.
      done: the real defect inside it, 333 -> 339. Refusing by silence is
            not refusing. An LF-only request got no response at all when the
            client shut its write side, because `read(2)` returning 0 closed
            the connection without a word, and a 408 four seconds later when
            it did not; both measured. It is a 400 now, since nothing
            arriving later can make those bytes a CRLF-framed request.
            One check, in the read path. A bare LF in a header section that
            is already complete was 400 before this: eight shapes probed
            against a build without the check and all eight refused by the
            control-character and field-syntax rules, so the check in the
            parser was an addition nothing could kill and was taken back
            out. Six assertions, exactly one of which fails when the
            remaining check is removed; the other five are the record of
            what was already true, including the control that a CRLF request
            on the same `--keep` socket is still served and that a bare LF
            in a BODY is not refused.

### Milestone 2: oracles the current suite cannot reach

- [x] Parse the request out of an allocation sized to the bytes that actually
      arrived, behind a build flag, with a `make overread` target that plants
      a one-past-the-end read and fails unless the sanitizer reports it.
      why: measured, not suspected. `struct conn` holds the request in a
      fixed `char in[8192]` and the connections are one static array, so a
      planted `c->in[c->inlen]` read under
      `-fsanitize=address,undefined` served a 200 and produced no diagnostic
      at all, while a planted read past a stack array in the same build was
      caught with a line number. The buffer holding untrusted input is the
      blind one. This comes before the fuzzer because a fuzzer over a parser
      whose sanitizer cannot see a read one byte past the request is the most
      expensive way to find nothing: `derx` deleted a bounds check and got 33
      wrong answers with zero sanitizer reports. `jsonc`'s
      `-DJSONC_ARENA_DEBUG` is the pattern, and the gate wants an exit code
      the program cannot otherwise produce, the way `tzf` uses 86.
      done: no assertions added to `t/run.sh`; the work is a build flag and
            a `make overread` target inside `make test`. `-DHTTPD_EXACT_IN`
            makes `in` its own allocation, grown to INBUF before each read
            and shrunk to `inlen` before the parser touches it. Three
            probes, all measured: the exact allocation with a planted
            `c->in[c->inlen]` read gives heap-buffer-overflow and exit 86,
            the fixed struct member with the same plant gives exit 0 and no
            diagnostic at all, and the exact allocation with no plant is
            clean. The middle one is the measurement the flag exists for and
            is kept as an assertion, so a change there is visible rather
            than assumed away. `detect_leaks=1`, because 86 has to be a code
            this program cannot reach any other way and `rx` had a gate that
            passed on LeakSanitizer's own 86; the clean build exits 0 with
            leak detection on, so it does not leak.
            Watched red with the shrink made a no-op: the first probe goes
            to exit 0 with no reports. The whole suite passes under the flag
            as well as without it, 339 either way, so this is not a second
            code path with behaviour of its own.
            Not reached: `out[65536]`, the same shape with no untrusted
            input in it.

- [ ] A fuzzer over the request parser, seeded with every fixture in
      `t/run.sh`, under ASan and UBSan, with a `--parse FILE` mode so the
      parser can be driven without a socket.
      why: a hundred hand-written malformed requests cover the cases that were
      thought of. The parser is small enough that a few million mutations
      would be a stronger statement than any list, and `--parse` would also
      make the parser testable without the 100-connection machinery. This is
      the single largest gap in the suite.
      landed: 3 assertions, 367 -> 370, `t/fuzz.py` over the socket. The
            seeds are every request string in `t/run.sh` holding a CRLF,
            78 of them, extracted with sed, so a case added later becomes a
            seed without anyone choosing to make it one. Eight mutation
            shapes, one edit per request, a fixed seed. 2000 mutations in
            the suite, which is about a second, and because it runs inside
            `t/run.sh` rather than in a target of its own, `make test-asan`
            is a fuzz run under ASan and UBSan already. A long run found
            nothing and that is the result: 200,000 mutations against the
            sanitised build, 171,841 answered, 0 anomalies, an empty
            sanitizer log.
      remains: `--parse FILE`, so the parser can be driven without a socket.
            That is the half that would make a few million mutations cheap
            and would let a crash be reproduced from a file rather than
            from a seed and a counter. The socket costs about 0.3ms per
            mutation on loopback, so 200,000 is 27 seconds and a few
            million is twenty minutes, which is why the suite's default is
            2000 and the long run is a command rather than a target.
            Also remaining: what the fuzzer checks of a reply is only its
            shape, because anything stronger is a second implementation of
            the server. It cannot see a wrong status code, only a malformed
            one.
- [x] A second HTTP client as a differential: `wget`, `nghttp`, or python's
      `http.client`, run against the same fixtures.
      why: every positive assertion here is curl's reading of the response. A
      header curl is lenient about, and curl is lenient about several, is
      a header this suite cannot see is wrong.
      done: 22 assertions, in four steps: 295 -> 304, 307 -> 311,
            311 -> 316 and 316 -> 320. python's `http.client` fetches the
            same URL curl just fetched and both report the status and one
            field: `Content-Type` for a 200 and for a 403, `Content-Length`
            for the index and for a 404, `Last-Modified`, `ETag`,
            `Accept-Ranges`, and `Allow` on a 405; four HEAD requests, whose
            field section http.client parses knowing there is no body to
            follow whatever the `Content-Length` says; five range requests
            including the 416; and four conditionals, three of them 304s,
            where no `Content-Length` is sent and the end of the response is
            the client's own decision.
            Two mutations are caught here and nowhere else in the suite, both
            of them one field sent twice: `Accept-Ranges` on the 200, which
            fails one assertion of 321, and `ETag` on the 304, which fails
            two.
            curl saves two lines and http.client joins them with a comma,
            while every other assertion greps for a line that is still there.
            Two more mutations were measured and are NOT caught: a
            `Content-Length: 0` on HEAD responses and a trailing space in
            `Content-Range`. Both clients read the same wrong value and
            agree, and the suite's own value assertions are what go red. A
            differential is evidence about parsing, not about the number, and
            the README says so.
            The first version of the 405 case asked for `Allow` on a GET of
            `/`, where there is none, so both clients reported nothing and
            the comparison passed on two absences. The helper refuses to
            compare a field curl did not find.
            Not covered, and not coverable by this item: the malformed
            requests. http.client is a correct client, like curl, and will
            not send a space before a colon or two conflicting
            `Content-Length` fields. Those are `t/raw.py`'s, which is ours
            and which the README ranks last for that reason.
- [ ] A real intermediary in front of it for the smuggling cases: two
      instances with one proxying to the other.
      why: the smuggling refusals are justified by what a *next hop* would do
      and asserted only against this server's own status code. Putting a
      second hop behind it turns "we refuse this" into "the pair cannot be
      desynchronised".
      premise: this item was never written down as blocked, but it read as
            one, on the assumption that an intermediary means installing a
            server. It does not. `apt-cache policy` reports nginx, haproxy,
            varnish and squid all as candidates on this machine, and
            haproxy runs from three packages downloaded and unpacked into a
            directory with `dpkg-deb -x`: no root, nothing on the system
            path, 2.7MB, the libopentracing pair being the only
            dependencies it does not already find. That is the fourth
            BLOCKED-shaped premise in this collection to come apart on one
            command.
      landed: 6 assertions, 355 -> 361, haproxy 3.0.11 in front of the
            `-t 5` server. A request hidden in a Content-Length body and
            one hidden in a chunked body stay bodies at both hops; CL and
            TE together is resolved to chunked at the front hop and
            forwarded once; two Transfer-Encoding fields and a control byte
            in the query are refused by the front hop itself. Watched red
            with the Content-Length drain and the chunk data drain each
            broken in a scratch copy, one assertion apiece. Unset, HAPROXY
            makes the six counted skips; set empty, the section does not
            look, which is what test-stub passes.
      remains: the two shapes this repository found bugs behind are the two
            the front hop refuses itself, so httpd is not consulted for
            them and a defect planted in its refusal leaves the section
            green. What the pair measures is the drainer. A second
            intermediary that forwards more than haproxy does, varnish or
            squid, would be the way to reach those two from behind a hop;
            both are candidates by the same `apt-cache policy`. And httpd
            proxying to httpd, which is what this item's title asks for, is
            still not possible, there being no proxy mode here and no plan
            for one.
- [x] `strace -c` or `/proc/PID/io` in the suite, asserting that serving a
      10MB file does not read it twice.
      why: the pump's efficiency is currently unmeasured, and the obvious
      regression, re-reading from offset zero on every refill, was caught
      by `cmp` only because the bytes came out wrong. A version that is merely
      slow would pass.
      done: 1 assertion, 294 -> 295, from `/proc/PID/io` rather than from
            `strace`, because the counters are already there and need no
            second process attached to the one under test. Serving the 10MB
            fixture moves 10,485,846 bytes through 162 `read` calls, which is
            the file plus the request and 160 trips through the 64KB buffer;
            the assertion wants at least the file size and less than one and
            a half times it, and prints what it measured. Watched red with a
            `pread` duplicated in `refill()`: 20,971,606 bytes in 322 calls,
            with every other assertion still green, which is the shape the
            item was written for. A server that is merely twice as slow
            passes everything else.
- [x] Run the suite with `-t 0` and with `MAXCONN` lowered to 4, to reach the
      backlog and reaping paths the machine never makes happen.
      why: the `nconn == MAXCONN` branch that stops polling the listener has
      never executed in a test run.
      landed: 1 assertion, 320 -> 321, reaching that branch without a second
            build. 256 sockets connect to the one-second server and say
            nothing, filling every slot, and the client after them is
            answered once the deadline has reaped one. The boundary was
            measured either side: 255 held and the next client waits 0.00s,
            256 held and it waits 2.01s. A latch that stops polling the
            listener and never starts again passes the other 320 assertions
            and fails this one, so it was an unkillable mutant until now.
      landed: the lowered-MAXCONN build, 328 -> 329. `MAXCONN` is now
            `#ifndef`-guarded, the suite takes the cap from `HTTPD_MAXCONN`,
            and `make test-maxconn` builds at `-DMAXCONN=8` and runs the
            whole of `t/run.sh` there as part of `make test`. Two numbers
            come off the cap: how many sockets fill the slots, and how many
            clients the concurrency section runs at once. The second was the
            blocker: 100 parallel clients against a cap of 4 was 2 failures
            in which 56 of them were in SYN backoff behind a full accept
            queue, which is the cap working and not a defect. Green at 4 and
            at 8, both measured.
            The held-connection assertion became two, because "the next
            client is still served" is true one slot short of the cap as
            well and so says nothing about the cap. What distinguishes them
            is the wait: 0ms one short, about two seconds at the cap while
            the deadline reaps one, threshold 500ms. That pair is what
            stops the new target passing with its own `-DMAXCONN` ignored:
            telling the suite 8 against the 256-slot build fails exactly
            that one assertion, and before the pair existed it passed.
      done: `-t 0`, 329 -> 331. Running the whole suite at it is not a
            meaningful run: every connection is reaped as soon as a second
            of wall clock passes, so the keep-alive and 10MB assertions
            would fail for reasons that are the flag working. Two
            assertions against a third server instead. `-t 0` does not mean
            "no timeout" here: the comparison is `now - rstart >
            idle_timeout` over whole seconds, so a request has until the
            end of the second it arrived in and a silent connection is
            closed at the first tick after that. The request is sent just
            past a second boundary on purpose, because one issued at .997
            of a second really is reaped and that is the server working,
            not a defect to test around. Three mutants: 0 read as no
            timeout fails the reaping assertion alone, `>=` for `>` fails
            the other one and the 5ms drip too, and clamping 0 up to 1
            survives, which is the one-second granularity rather than a
            weak assertion.

- [x] A check that reads every status-code refusal out of the source and
      compares it against what the suite provoked.
      why: the most productive idea in this collection and this repository
      has not had it. Measured elsewhere: sqlr reached 28 of 68, zipc 32 of
      75, derx 47 of 67, cc 21 of 110 in the most mature repository here, and
      between them it found a segfault where a refusal was documented, four
      false rejects and twelve refusals that cannot fire at any input. For a
      server the surface is the set of status codes it can emit and its
      stderr log. The argument for doing it here rather than anywhere else is
      that this suite has found two framing bugs, and a refusal nobody has
      provoked is a refusal nobody has checked is a refusal: the 400 for a
      bare LF was written after an LF-only request turned out to get no
      response at all.
      done: 47 of 62, no assertions added. Every 4xx and 5xx is decided at
            one place and under -DHTTPD_REFUSALS each of those places names
            itself in $HTTPD_REFUSAL_LOG; `make test-refusals` runs the whole
            suite against that build and compares the names that fired
            against two lists in the Makefile. Fifteen refusals in this
            program had never been provoked by anything.
            The comparison is in both directions, because the cheapest way to
            green a red coverage run is to delete the error path and its line
            in the written-down list, which is what sqlr measured passing.
            Five directions watched red: a tag renamed in the source, two
            sites sharing one tag, a never-fired refusal claimed as provoked,
            a firing refusal claimed absent, and the `te-twice` refusal
            deleted together with its list entry -- the last fails because
            the assertion that provokes it goes red, which is the suite doing
            its ordinary job and the answer to the sqlr hazard.

- [x] HTTP/1.9 was answered 505, which refuses a request that has to be
      answered.
      why: the first thing the refusal enumeration asked of each refusal was
      which request provokes it, and for this one the answer was a raw
      request asserting the wrong status code. RFC 9110 6.2 says a recipient
      that implements the major version SHOULD process a higher minor version
      as the highest minor version it is conformant with; 15.6.6 says 505 is
      about the major version. Both sides of the RFC say the same thing and
      the program said otherwise.
      done: the minor version is clamped to 1 and the request is served,
            339 -> 340. Two assertions where there was one: the status, and
            that the response is persistent, which is what distinguishes
            "processed as HTTP/1.1" from "processed as HTTP/1.0" -- a clamp
            to 0 passes the first and fails the second. 505 is still
            answered for a major version other than 1, which is the case
            15.6.6 describes and which the suite has already.
            The refusal surface goes 47 of 62 to 46 of 61: the fix deletes a
            refusal, and the deletion failed the gate until its line in the
            Makefile's list was removed as well, which is the direction that
            check exists for.

- [x] Three refusals in the chunked-body drainer that nothing provoked.
      why: all three were in the first refusal-surface measurement's list of
      fifteen, and all three are next to a case the suite already had: the
      83-digit chunk size reaches the ceiling that applies once the line is
      complete, not the one that applies before any CRLF has arrived, and the
      18-f chunk size reaches the accumulator's overflow check rather than the
      digit count. A status code cannot tell those apart, which is why nobody
      had noticed.
      done: 3 assertions, 340 -> 343, and the refusal surface 46 of 61 to 49
            of 61. 17 hex digits with leading zeros, 81 bytes of chunk size
            with no CRLF, and a trailer field of 5000 bytes with no CRLF.
            Watched red with all three branches neutered at once: three
            failures, one per new assertion, and nothing else in the suite
            moved.

- [x] A request line of one token, and a `Range` first-byte-pos that
      overflows.
      why: both were in the fifteen. The first is the interesting one: two
      refusals one line apart in `parse_reqline` both answer 400, so no
      status code can tell them apart and the suite had a case for the second
      only.
      done: 2 assertions, 343 -> 345, and 49 of 61 to 51 of 61. The overflow
            case was watched red by ignoring ERANGE: one failure. The
            one-token case was watched the other way, with the refusal left
            in the source but made unreachable so the request falls through
            to the no-version refusal: the suite reports 345 passed, 0
            failed, and the refusal gate is the only thing that fails,
            printing [50] refusals fired against a list of 51 and naming the
            one that did not.

- [x] The two refusals where the filesystem says no, not the parser.
      why: `realpath(3)` failing with something other than ENOENT, and
      `open(2)` failing after `realpath(3)` has succeeded. Both answer 403,
      as do the dotfile rule and the containment check, so four 403s in this
      program had two provoking requests between them.
      done: 2 assertions, 345 -> 347, and 51 of 61 to 53 of 61. A symlink
            loop for the first, which is ELOOP and works whoever runs the
            suite, and a mode 000 file for the second, which does not work as
            root and says so in the README rather than skipping quietly.
            Watched red by collapsing both refusals onto their 404 branch:
            two failures, one each.

- [x] The containment check's boundary, which nothing had provoked.
      why: the check is a prefix comparison and then a test that the
      character after the prefix is `/` or the end of the string. Every
      containment assertion in the suite went through the prefix half. The
      second half is what refuses a sibling directory whose name starts with
      the document root's name, which is `/var/www-secret` against a server
      rooted at `/var/www`.
      done: 1 assertion, 347 -> 348, and 53 of 61 to 54 of 61. A directory
            `rootx` beside the root `root`, holding the secret, reached
            through a symlink inside the root. Watched red by deleting the
            boundary test: two failures, the new assertion and the
            corpus-wide grep for the secret, so the file outside the root
            really was served. The same deletion before this assertion
            existed left 346 passed, 0 failed.

- [x] A document root deep enough to reach the 414 from the join.
      why: the last of the fifteen unprovoked refusals that any request can
      reach. `resolve()` answers 414 when the root plus a segment does not
      fit in `PATH_MAX`, and against a short root that needs a target longer
      than `MAXTARGET`, which `parse_reqline` refuses one function earlier.
      The refusal was unreachable from this suite rather than from the
      program.
      done: 2 assertions, 348 -> 350, and 54 of 61 to 55 of 61. A fourth
            server, rooted thirteen 190-character components deep, and a
            2047-character target, with an ordinary request to the same
            server as the control so that a 414 cannot be the deep server
            failing to serve anything. Its log is checked for silence like
            the other three. Watched red by ignoring what `snprintf` reports
            about truncation: the answer becomes 403, since the truncated
            path is resolved and refused for another reason, and the control
            stays 200.

- [x] The stderr half of the refusal surface.
      why: a server refuses a request with a status code and refuses to start
      with a message, and the eight messages in this program had no assertion
      of any kind. Three are one bad argument away and a fourth is a
      privileged port.
      done: 5 assertions, 350 -> 355, 4 of the 8 provoked. The unknown
            option, the missing document root, the unparseable address and
            `bind(2)` on port 1, each with its exit code as well as its
            message. The fifth assertion reads the `die()` calls and the
            `fprintf(stderr, ...)` sites out of httpd.c and compares them
            against the list in `t/run.sh`, which is what makes this section
            fail when a diagnostic is added without an assertion as well as
            when one is deleted: watched both ways, two failures for the
            deletion and one for the addition.
            The four left are `socket(2)`, `listen(2)`, `getsockname(2)` on a
            socket just bound and `poll(2)` on a set this program built. No
            argument arranges any of them, and they are named in the suite
            rather than left out of the count.

- [x] A floor under the refusal gate, because three empty sets compare
      equal.
      done: the gate's three-way comparison is satisfied by a source with no
            refusals in it and two empty lists, which is `tarx`'s hole:
            `comm` against a file nothing wrote printed nothing and three of
            its checks passed having compared nothing. Measured here rather
            than reasoned about: emptying both lists and stripping the tags
            out of httpd.c printed `ok refusals: [0] of [0]`, and with the
            floor it prints `[0] tags in httpd.c, floor is 61`.
