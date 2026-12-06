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
# a curl that says nothing. 88 assertions do, and they are the ones whose
# oracle is not curl -- 64 raw.py requests, the loris and pipeline sockets,
# /proc/PID/status, kill -0 -- so the run is also the measurement of how many
# of this suite's assertions are curl comparisons. 243 of 331 are. The
# ceiling is exact because the interesting direction is growth: an assertion
# added tomorrow that passes without curl is either a new raw.py case, which
# wants the number moved deliberately, or it is vacuous.
#
# The ceiling is a total, and what the README claims is a composition: 64
# raw.py requests, 8 loris, 5 pipeline, and so on down to one each. A total
# cannot report a swap. One assertion losing its curl and another gaining
# one leaves 88 either way, and the README's table of who survives is prose
# nothing reads. So the survivors are counted per name prefix and compared
# against the list below, which is where "nothing here is vacuous" is
# actually recorded.
STUB_FLOOR = 243
STUB_CEIL  = 88
STUB_WHO = conc:2 cond:1 ctype:1 head:2 ifrange:1 loris:8 pipeline:5 \
           range:1 raw:64 server:1 stderr:1 zero:1
STUB = exit 0

test-stub: all
	@d=`mktemp -d`; \
	printf '%s\n' '#!/bin/sh' '$(STUB)' >$$d/curl; chmod +x $$d/curl; \
	PATH="$$d:$$PATH" t/run.sh >$$d/out 2>&1; rc=$$?; \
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
	rm -f httpd httpd-san httpd-low httpd-over
	rm -rf t/tmp

.PHONY: all test test-stub test-maxconn overread test-asan clean
