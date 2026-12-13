CC      ?= gcc
# -ffile-prefix-map is not optional: -g writes the compiler's working directory
# into DWARF .debug_line_str and the build stops being byte-reproducible.
CFLAGS  ?= -std=c11 -g -O2 -Wall -Wextra -Wpedantic -D_FORTIFY_SOURCE=2 \
           -fstack-protector-strong -ffile-prefix-map=$(CURDIR)=.

all: httpd

httpd: httpd.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

# The stub gate runs first so that the suite's own summary is the last line
# of `make test`. The collection's status tool prints the last line of a suite
# run as its result, and with the gate second it printed the gate's verdict
# instead of "281 passed, 0 failed, 0 skipped".
test: all
	@$(MAKE) --no-print-directory test-stub
	@$(MAKE) --no-print-directory test-maxconn
	@$(MAKE) --no-print-directory overread
	@$(MAKE) --no-print-directory test-refusals
	@t/run.sh

# The suite's own witness, and it runs as part of `make test` because a
# target nobody runs rots in place.
#
# Almost every assertion in t/run.sh is curl's answer to a request. The
# question that cannot be asked from inside the file is what it reports when
# curl answers nothing at all, and the answer used to include one green
# assertion: two saved header blocks, both empty, diffed clean. So the whole
# file is run again with a stand-in curl on PATH that prints nothing and
# exits 0, and that run has to come out red.
#
# The floor is there because "exits non-zero" would still be satisfied by a
# suite that had quietly lost two hundred curl-driven assertions. The
# measured value is printed beside it. Nothing here prints a line of the
# shape "N passed, M failed": the collection's extractor reads the last such
# line in a suite's output as its result.
#
# The floor was 150 against a measured 235, so 84 curl-driven assertions
# could disappear and the gate would still say ok. Measured rather than
# reasoned about: deleting every `tctype` and `tstatus` line, 70 assertions,
# and lowering TOTAL to match, the gate printed "ok 165 of this suite's
# assertions are curl comparisons" and `make test` was green. It is the
# figure the run produces now, so the only slack left is in the
# safe direction: a new curl assertion raises the red count and a new one
# that needs no curl hits the exact ceiling below.
#
# Both branches of the gate have been watched to fire, which is why the
# stand-in's body is a variable. `make test-stub STUB_FLOOR=250` takes the
# floor branch: "only [241] assertions went red". And
# `make test-stub STUB='exec /usr/bin/curl "$$@"'` makes the stand-in the real
# curl, so the suite passes and the gate takes its other branch. The absolute
# path is not optional there: the stand-in is first on PATH, so a bare `curl`
# execs the stand-in, which execs itself, forever, in one process that no
# --max-time can interrupt.
#
# The other half of the same run is the number nobody had read: what SURVIVES
# a curl that says nothing. 96 assertions do, and they are the ones whose
# oracle is not curl -- 70 raw.py requests, the loris and pipeline sockets,
# /proc/PID/status, kill -0 -- so the run is also the measurement of how many
# of this suite's assertions are curl comparisons. 243 of 339 are. The
# ceiling is exact because the interesting direction is growth: an assertion
# added tomorrow that passes without curl is either a new raw.py case, which
# wants the number moved deliberately, or it is vacuous.
#
# The ceiling is a total, and what the README claims is a composition: 70
# raw.py requests, 8 loris, 5 pipeline, and so on down to one each. A total
# cannot report a swap. One assertion losing its curl and another gaining
# one leaves 96 either way, and the README's table of who survives is prose
# nothing reads. So the survivors are counted per name prefix and compared
# against the list below, which is where "nothing here is vacuous" is
# actually recorded.
#
# HAPROXY is cleared for this run, so both numbers are reproducible on a
# machine that has a proxy installed and on one that does not. Section 16's
# six assertions need no curl, so counting them here would move the ceiling
# and the survivor list with an optional package rather than with the suite
# -- which is `zstdf`'s defect, a figure that describes the machine. They are
# gated by the suite proper, where they are assertions rather than skips.
STUB_FLOOR = 248
STUB_CEIL  = 107
STUB_WHO = conc:2 cond:1 ctype:1 diag:5 head:2 ifrange:1 loris:8 pipeline:5 \
           range:1 raw:75 server:1 stderr:4 zero:1
STUB = exit 0

test-stub: all
	@d=`mktemp -d`; \
	printf '%s\n' '#!/bin/sh' '$(STUB)' >$$d/curl; chmod +x $$d/curl; \
	HAPROXY= PATH="$$d:$$PATH" t/run.sh >$$d/out 2>&1; rc=$$?; \
	n=`sed -n 's/^[0-9]* passed, \([0-9]*\) failed.*/\1/p' $$d/out`; \
	g=`sed -n 's/^\([0-9]*\) passed, .*/\1/p' $$d/out`; \
	w=`grep '^ok ' $$d/out | sed 's/^ok  *//; s/:.*//' | LC_ALL=C sort | uniq -c \
	   | awk '{printf "%s:%s ", $$2, $$1}' | sed 's/ $$//'`; \
	if [ "$$rc" = 0 ]; then \
		echo "FAIL  stub: the suite is green against a curl that says nothing"; \
		tail -3 $$d/out | sed 's/^/      | /'; rm -rf $$d; exit 1; \
	elif [ -z "$$n" ] || [ "$$n" -lt $(STUB_FLOOR) ]; then \
		echo "FAIL  stub: only [$$n] assertions went red, floor is $(STUB_FLOOR)"; \
		tail -3 $$d/out | sed 's/^/      | /'; rm -rf $$d; exit 1; \
	elif [ -z "$$g" ] || [ "$$g" -gt $(STUB_CEIL) ]; then \
		echo "FAIL  stub: [$$g] assertions survive a curl that says nothing, ceiling is $(STUB_CEIL)"; \
		grep '^ok ' $$d/out | sed 's/^/      | /'; rm -rf $$d; exit 1; \
	elif [ "$$w" != "$(STUB_WHO)" ]; then \
		echo "FAIL  stub: the survivors are [$$w], this Makefile names [$(STUB_WHO)]"; \
		grep '^ok ' $$d/out | sed 's/^/      | /'; rm -rf $$d; exit 1; \
	else \
		echo "ok    stub: $$n of this suite's assertions are curl comparisons; $$g need no curl, by name: $$w"; \
		rm -rf $$d; \
	fi

# The connection cap, reached from a build that has one.
#
# MAXCONN is 256 and nothing on this machine opens 256 sockets at once, so
# the branch that stops polling the listener at nconn == MAXCONN was reached
# only by the suite's own 256 silent sockets, and the cap itself -- the
# accept queue filling, a slot being freed by the deadline, the listener
# coming back -- happened at a boundary no ordinary run goes near. The
# constant is overridable now and this builds at 8 and runs the whole suite
# there.
#
# The suite is told the cap through HTTPD_MAXCONN rather than asking the
# server for it: a server that answered 1 would then be required to accept
# one connection and the assertion would be whatever the server says it is.
# Two numbers come off it, how many sockets fill every slot and how many
# clients the concurrency section runs at once, and 100 clients against a
# cap of 4 was 2 failures that said nothing about the server: 56 of them
# were in SYN backoff behind a full accept queue.
#
# Measured at 8 and at 4, both 328 passed 0 failed. Watched red by passing
# HTTPD_MAXCONN=256 to the low build, which is the suite believing the
# default against a server with eight slots: 2 failed, the parallel section
# and the held-connection probe.
#
# This prints its own one-line verdict instead of the suite's summary. A
# second "N passed, M failed" line in one `make test` is what made `sqlwal`
# report three times its own size to the collection's extractor.
MAXCONN_LOW = 8

test-maxconn: httpd.c
	@$(CC) $(CFLAGS) -DMAXCONN=$(MAXCONN_LOW) -o httpd-low httpd.c $(LDFLAGS)
	@d=`mktemp -d`; \
	HTTPD_MAXCONN=$(MAXCONN_LOW) t/run.sh $(CURDIR)/httpd-low \
		>$$d/out 2>&1; rc=$$?; \
	n=`sed -n 's/^\([0-9]*\) passed, [0-9]* failed.*/\1/p' $$d/out`; \
	f=`sed -n 's/^[0-9]* passed, \([0-9]*\) failed.*/\1/p' $$d/out`; \
	if [ "$$rc" = 0 ] && [ "$$f" = 0 ]; then \
		echo "ok    maxconn: the whole suite against a MAXCONN of $(MAXCONN_LOW), [$$n] green"; \
		rm -rf $$d; \
	else \
		echo "FAIL  maxconn: the suite at a MAXCONN of $(MAXCONN_LOW) is [$$n] green, [$$f] red"; \
		grep '^FAIL' $$d/out | sed 's/^/      | /'; rm -rf $$d; exit 1; \
	fi

# The refusal surface, enumerated out of the source and compared against what
# the suite provoked.
#
# Every 4xx and 5xx in httpd.c is decided at exactly one place, and under
# -DHTTPD_REFUSALS each of those places writes its own name into
# $HTTPD_REFUSAL_LOG when it fires. This builds that way, runs the whole
# suite against it, and compares three sets: the names in the source, the
# names in the two lists below, and the names that actually appeared.
#
# The reason for doing it at all is in this repository's record. The suite
# has 339 assertions and most of them are refusals, and a refusal no request
# provokes is a refusal nobody has checked is a refusal. Two framing bugs
# have been found here already, and the 400 for a bare-LF request was added
# after an LF-only request turned out to get no response at all.
#
# First measurement: 47 of 62. The fifteen that nothing provoked are below
# with what each one needs.
#
# The comparison runs in both directions on purpose, because the cheapest way
# to green a red coverage run is to delete the error path and its line in the
# written-down list. `sqlr` in this collection measured that: it passed. So a
# name in the source that is in neither list fails the run, a name in a list
# that is not in the source fails it, a name in PROVOKED that nothing
# provoked fails it, and a name in ABSENT that something DID provoke fails it
# too -- that last one is how a tag moves from one list to the other, as a
# deliberate edit rather than a quiet one.
#
# The source is also checked for a repeated name. `jrnl` had one entry twice
# in a list of required constructs and the check was satisfied twice over,
# which read as one more construct covered than there were constructs.
#
# And there is a floor under the number of tags in the source, which the two
# lists cannot supply: emptying BOTH of them agrees with a source that has no
# refusals in it at all, and three sets that are all empty compare equal.
# That is `tarx`'s hole, where `comm` against a file the extractor never
# wrote printed nothing and three checks passed having compared nothing. The
# floor is the measured figure, so it moves deliberately.
REFUSALS_FLOOR = 61
REFUSALS_PROVOKED = bare-lf chunk-body-too-large chunk-data-no-crlf \
	chunk-not-hex chunk-overflow chunk-size-digits chunk-size-empty \
	chunk-size-line-long chunk-size-no-crlf chunk-trailer-long \
	clen-body-too-large clen-conflicting clen-not-digits \
	clen-out-of-range dir-no-index docroot-prefix-partial \
	field-embedded-crlf \
	field-name-not-tchar field-no-colon field-obs-fold header-section-nul \
	header-section-too-large host-missing host-twice joined-too-long \
	method-not-allowed \
	method-not-tchar not-regular-file open-denied outside-docroot \
	pct-control-byte \
	pct-not-hex pct-nul range-first-overflow range-first-past-end \
	range-multiple range-suffix-zero reqline-no-sp reqline-no-version \
	request-timeout resolve-denied resolve-missing \
	segment-dotdot segment-dotfile target-control-byte \
	target-empty-or-space target-network-path target-not-origin-form \
	target-too-long te-not-chunked te-twice te-with-clen \
	version-major-not-1 version-malformed version-not-http

# What is left of the fifteen nothing provoked on the first run, and what
# each one would take. Seven of them have since been driven; the first
# measurement and what closed each is in README.md.
#
#   body-buffer-full         nothing: the drainer returns 0 only with at
#                            most INBUF/2 bytes buffered, so a full buffer
#                            cannot reach it
#   decoded-target-too-long  nothing: percent-decoding never grows a string
#                            and parse_reqline already refuses a target
#                            longer than the buffer this bounds
#   docroot-too-long         nothing: docroot came out of realpath(3) into a
#                            PATH_MAX buffer
#   resolved-too-long        nothing: so did the path this bounds
#   open-missing             a file deleted between realpath(3) and open(2)
#   fstat-failed             fstat(2) failing on a descriptor open(2) just
#                            returned
REFUSALS_ABSENT = body-buffer-full decoded-target-too-long \
	docroot-too-long fstat-failed open-missing resolved-too-long

test-refusals: httpd.c
	@$(CC) $(CFLAGS) -DHTTPD_REFUSALS -o httpd-ref httpd.c $(LDFLAGS)
	@d=`mktemp -d`; : >$$d/tags; \
	grep -o 'REFUSE("[a-z0-9-]*"' httpd.c \
	  | sed 's/^REFUSE("//; s/"$$//' | LC_ALL=C sort >$$d/raw; \
	LC_ALL=C sort -u $$d/raw >$$d/src; \
	printf '%s %s\n' '$(REFUSALS_PROVOKED)' '$(REFUSALS_ABSENT)' \
	  | tr ' ' '\n' | sed '/^$$/d' | LC_ALL=C sort -u >$$d/want; \
	printf '%s\n' '$(REFUSALS_PROVOKED)' \
	  | tr ' ' '\n' | sed '/^$$/d' | LC_ALL=C sort -u >$$d/prov; \
	HTTPD_REFUSAL_LOG=$$d/tags t/run.sh $(CURDIR)/httpd-ref \
		>$$d/out 2>&1; rc=$$?; \
	LC_ALL=C sort -u $$d/tags >$$d/got; \
	n=`wc -l <$$d/src`; m=`wc -l <$$d/got`; p=`wc -l <$$d/prov`; \
	if [ "$$rc" != 0 ]; then \
		echo "FAIL  refusals: the suite is red against the tagged build"; \
		grep '^FAIL' $$d/out | sed 's/^/      | /'; rm -rf $$d; exit 1; \
	elif [ "$$n" -lt $(REFUSALS_FLOOR) ]; then \
		echo "FAIL  refusals: [$$n] tags in httpd.c, floor is $(REFUSALS_FLOOR)"; \
		rm -rf $$d; exit 1; \
	elif ! cmp -s $$d/raw $$d/src; then \
		echo "FAIL  refusals: httpd.c uses one tag twice"; \
		uniq -d $$d/raw | sed 's/^/      | /'; rm -rf $$d; exit 1; \
	elif ! cmp -s $$d/src $$d/want; then \
		echo "FAIL  refusals: httpd.c holds [$$n] tags, the two lists name `wc -l <$$d/want`"; \
		echo "      | left column: in httpd.c and in neither list"; \
		echo "      | right column: named in this Makefile, not in httpd.c"; \
		comm -3 $$d/src $$d/want | sed 's/^/      | /'; \
		rm -rf $$d; exit 1; \
	elif ! cmp -s $$d/got $$d/prov; then \
		echo "FAIL  refusals: [$$m] refusals fired, PROVOKED names [$$p]"; \
		echo "      | left column: fired, but listed as absent"; \
		echo "      | right column: listed as provoked, fired by nothing"; \
		comm -3 $$d/got $$d/prov | sed 's/^/      | /'; \
		rm -rf $$d; exit 1; \
	else \
		echo "ok    refusals: [$$m] of [$$n] refusals in httpd.c were provoked by the suite"; \
		rm -rf $$d; \
	fi

# The sanitizer's blind spot, and the build flag that closes it.
#
# `struct conn` holds the request in a fixed `char in[INBUF]` and the
# connections are one static array, so a read at `c->in[c->inlen]` is one
# byte past the DATA and still inside the same object. Nothing can see it.
# Measured here, not reasoned about: the same planted read, same compiler,
# same -fsanitize=address,undefined, differs only in whether the buffer is
# the struct member or its own allocation.
#
#     the fixed struct member    exit 0, not one diagnostic
#     an exact allocation        heap-buffer-overflow, exit 86
#
# No sizing fix reaches the first of those, because the member is not the
# allocation, which is what makes this different from the ordinary
# over-allocated buffer. -DHTTPD_EXACT_IN gives the buffer its own
# allocation, grown to INBUF before each read and shrunk to the bytes that
# arrived before the parser touches them, and the whole suite passes that way
# as well as the default way.
#
# Three runs, because one is not a gate. The plant with the flag must be
# reported; the plant without it must not be, since that is the measurement
# the flag exists for and a change there is news rather than a defect; and
# the flag with no plant must be clean, or the exit code means nothing.
#
# detect_leaks=1 on purpose. 86 has to be a code this program cannot produce
# any other way, and `rx` in this collection had an overread gate that passed
# because LeakSanitizer exited 86 by itself. Measured: the exact build with
# no plant exits 0 under detect_leaks=1, so it does not leak and 86 cannot
# arrive from there.
OVERSAN = -std=c11 -g -O1 -fsanitize=address,undefined \
          -fno-omit-frame-pointer -ffile-prefix-map=$(CURDIR)=.
OVEROPT = ASAN_OPTIONS=detect_leaks=1:exitcode=86 \
          UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1

# overread_probe NAME, CFLAGS, WANT-EXIT, WANT-REPORTS
define overread_probe
	@$(CC) $(OVERSAN) $(2) -o httpd-over httpd.c $(LDFLAGS)
	@d=`mktemp -d`; printf 'x\n' >$$d/ok.txt; \
	$(OVEROPT) ./httpd-over -r $$d -t 3 >$$d/port 2>$$d/err & \
	pid=$$!; i=0; \
	while [ $$i -lt 25 ]; do \
		p=`sed -n 's/^listening [0-9.]*:\([0-9]*\)$$/\1/p' $$d/port`; \
		[ -n "$$p" ] && break; \
		i=`expr $$i + 1`; sleep 0.2; \
	done; \
	curl -sS --max-time 5 -o /dev/null "http://127.0.0.1:$$p/ok.txt" \
		>/dev/null 2>&1; \
	kill -TERM $$pid 2>/dev/null; wait $$pid; rc=$$?; \
	n=`grep -c 'ERROR: AddressSanitizer' $$d/err`; \
	if [ "$$rc" = "$(3)" ] && [ "$$n" = "$(4)" ]; then \
		echo "ok    overread: $(1): exit $$rc, $$n ASan reports"; \
		rm -rf $$d; \
	else \
		echo "FAIL  overread: $(1): exit $$rc, $$n ASan reports, want exit $(3) and $(4)"; \
		head -5 $$d/err | sed 's/^/      | /'; rm -rf $$d; exit 1; \
	fi
endef

overread: httpd.c
	$(call overread_probe,an exact allocation with the plant,-DHTTPD_EXACT_IN -DHTTPD_OVERREAD,86,1)
	$(call overread_probe,the fixed struct member with the same plant,-DHTTPD_OVERREAD,0,0)
	$(call overread_probe,an exact allocation with no plant,-DHTTPD_EXACT_IN,0,0)

# Every byte of a request is untrusted input, and this program parses it with
# pointer arithmetic over a fixed buffer. The whole suite has to pass with
# the sanitizers on, not a subset of it.
#
# halt_on_error for UBSan is load-bearing: without it, UBSan prints a
# diagnostic and carries on with whatever value the undefined operation
# produced, so the suite would go green with a signed overflow in it. ASan's
# own default already aborts.
#
# The suite's last assertion greps both servers' stderr for sanitizer
# diagnostics, so a report that does not happen to kill the process still
# fails the run. And httpd exits cleanly on SIGTERM precisely so that
# LeakSanitizer -- which only runs at normal exit -- gets to run at all.
SANFLAGS = -std=c11 -g -O1 -fsanitize=address,undefined \
           -fno-omit-frame-pointer -Wall -Wextra -Wpedantic \
           -ffile-prefix-map=$(CURDIR)=.
SANOPT   = ASAN_OPTIONS=detect_leaks=1 \
           UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1

test-asan: httpd.c
	$(CC) $(SANFLAGS) -o httpd-san httpd.c $(LDFLAGS)
	@$(SANOPT) t/run.sh $(CURDIR)/httpd-san

clean:
	rm -f httpd httpd-san httpd-low httpd-over httpd-ref
	rm -rf t/tmp

.PHONY: all test test-stub test-maxconn test-refusals overread test-asan clean
