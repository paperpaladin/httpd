/*
 * httpd -- a single-process HTTP/1.1 static file server, poll(2) only.
 *
 * shortcut: single process, single thread. A fork-per-core model would use
 * the other seven cores; the ceiling is one CPU's worth of throughput, and
 * the upgrade path is SO_REUSEPORT plus fork(), which changes no parsing.
 */
#define _GNU_SOURCE   /* memmem(3), accept4(2) */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/*
 * MAXCONN is overridable at build time so the cap can be reached on a
 * machine that will never open 256 sockets at once. The branch that stops
 * polling the listener at nconn == MAXCONN is the one this is for, and
 * `make test-maxconn` builds at 8 and runs the whole suite there.
 */
#ifndef MAXCONN
#define MAXCONN   256     /* poll(2) slots for clients, plus the listener */
#endif
#define INBUF     8192    /* header section limit; also the read buffer */
#define OUTBUF    65536
#define MAXTARGET 2048
#define MAXBODY   (1 << 20)   /* a GET body this server will read and discard */

enum state { S_HEAD, S_BODY, S_WRITE, S_LINGER, S_DONE };

/* Where the chunked-body drainer is in RFC 9112 7.1's grammar. */
enum chunk_state { CH_SIZE, CH_DATA, CH_CRLF, CH_TRAILER };

struct conn {
	int   fd;
	int   state;
#ifdef HTTPD_EXACT_IN
	char  *in;            /* exactly inlen bytes while the request is parsed */
#else
	char  in[INBUF];
#endif
	size_t inlen;
	char  out[OUTBUF];
	size_t outlen, outoff;
	int   closing;        /* send this response, then hang up */
	int   keep;           /* this request may be followed by another */
	int   body_mode;      /* 0 none, 1 Content-Length, 2 chunked */
	long long body_left;  /* Content-Length bytes still to discard */
	long long body_total; /* chunked: total payload seen, against MAXBODY */
	long long ch_left;    /* chunked: bytes left in the current chunk */
	int   ch_state;
	int   filefd;         /* body source, or -1 */
	off_t fileoff, fileend;
	time_t last;          /* last progress of any kind */
	time_t rstart;        /* when the current request started arriving */
};

/* One parsed request. Points into conn.in, which is NUL-punched in place. */
struct req {
	char *method;
	char *target;
	int   minor;          /* HTTP/1.minor */
	char *head;           /* first header line, or NULL */
	long long clen;       /* Content-Length, or -1 if absent */
	const char *ims;      /* If-Modified-Since, unparsed */
	const char *inm;      /* If-None-Match, unparsed */
	const char *ifr;      /* If-Range, unparsed */
	const char *range;    /* Range, unparsed */
	int   te_chunked;     /* Transfer-Encoding: chunked */
	int   te_seen;        /* how many Transfer-Encoding fields arrived */
	int   nhost;
	int   want_close;     /* Connection: close */
	int   want_keep;      /* Connection: keep-alive */
};

static struct conn conns[MAXCONN];
static int nconn;
static int idle_timeout = 10;   /* seconds; -t changes it */

/* The document root, as realpath(3) sees it: absolute, no symlinks left in
 * it, no trailing slash. Every served path must be inside this string. */
static char docroot[PATH_MAX];
static size_t docroot_len;

static volatile sig_atomic_t stopping;

static void on_term(int sig) { (void)sig; stopping = 1; }

static void die(const char *m) { perror(m); exit(1); }

/* ---- the refusal surface ------------------------------------------------- */
/*
 * Every 4xx and 5xx in this program is decided at exactly one place, and
 * under -DHTTPD_REFUSALS each of those places names itself in the file
 * $HTTPD_REFUSAL_LOG when it fires. `make test-refusals` runs the whole
 * suite against such a build and compares the names that appeared against
 * the list written down in the Makefile: a refusal no request provokes is
 * a refusal nobody has checked is a refusal, and this repository has
 * already found two framing bugs behind refusals that looked tested.
 *
 * The tag is the decision, not the emission. handle() turns the code that
 * parse_headers() or resolve() returned into a response and is not tagged
 * itself; nor is the 416 in serve(), which is parse_range()'s answer
 * arriving.
 *
 * The default build expands REFUSE to its code argument and the strings are
 * not compiled in, so this costs nothing on the wire or in the binary.
 */
#ifdef HTTPD_REFUSALS
static FILE *reflog;

static int refused(const char *tag, int code)
{
	if (reflog) {
		fprintf(reflog, "%s\n", tag);
		fflush(reflog);
	}
	return code;
}
#define REFUSE(tag, code) refused((tag), (code))
#else
#define REFUSE(tag, code) (code)
#endif

/* ---- connection bookkeeping ---------------------------------------------- */

/*
 * The request buffer, and why -DHTTPD_EXACT_IN exists.
 *
 * By default the request lives in a fixed `char in[INBUF]` inside struct
 * conn, and the connections are one static array. A read at `c->in[c->inlen]`
 * there is one byte past the DATA and still inside the same object, so no
 * sanitizer can see it: measured, a planted read of exactly that shape
 * served a 200 under -fsanitize=address,undefined and printed nothing at
 * all, while a planted read past a stack array in the same build was
 * reported with a line number. Sizing a buffer that is a struct member
 * cannot help, because the member is not the allocation.
 *
 * So under -DHTTPD_EXACT_IN the buffer is its own allocation: grown to
 * INBUF before each read, because that is what read(2) is given room for,
 * and shrunk to the bytes that actually arrived before the parser touches
 * them. The parser then runs against an allocation whose end is where the
 * request ends, and a one-byte overread crosses it. `make overread` builds
 * it that way with a deliberate overread planted and requires ASan to
 * report; the same plant without the flag reports nothing, which is the
 * measurement the whole thing rests on.
 *
 * The default build is unchanged: no allocator in the connection path.
 */
#ifdef HTTPD_EXACT_IN
static int in_room(struct conn *c)
{
	char *p = realloc(c->in, INBUF);

	if (!p) return 0;
	c->in = p;
	return 1;
}

static void in_exact(struct conn *c)
{
	char *p = realloc(c->in, c->inlen ? c->inlen : 1);

	/* A failed shrink leaves a larger allocation, which is only a blinder
	 * sanitizer and never a wrong answer, so there is nothing to do. */
	if (p) c->in = p;
}

static void in_free(struct conn *c) { free(c->in); c->in = NULL; }
#else
static int  in_room(struct conn *c)  { (void)c; return 1; }
static void in_exact(struct conn *c) { (void)c; }
static void in_free(struct conn *c)  { (void)c; }
#endif

/*
 * An LF in the header section that is not the second byte of a CRLF.
 *
 * RFC 9112 2.2 lets a recipient recognise a bare LF as a line terminator.
 * PLAN.md's non-goals rule that out by name: two readings of one grammar
 * inside one program is how a message gets framed two ways, which is the
 * hard invariant here. So this is a refusal, and a refusal is all it is.
 *
 * What it replaces is not an answer either. A bare-LF request used to get
 * nothing at all when the client shut its write side, because read(2)
 * returning 0 closed the connection in silence, and a 408 four seconds
 * later when it did not. Measured both ways. No continuation of those bytes
 * can become a CRLF-framed request, so there is nothing to wait for and 400
 * is the answer the client can act on.
 *
 * One caller, deliberately. A bare LF in a header section that is already
 * COMPLETE needs nothing new: eight shapes were probed against a build
 * without this check and all eight were already 400, from the control
 * character and field syntax rules. A check there is an unkillable
 * addition, so there is not one. What this reaches is the case the rest of
 * the parser cannot: a request that has no CRLF in it at all and so never
 * arrives.
 *
 * The header section only. A body, chunked or not, carries whatever bytes
 * its length says it does.
 */
static int bare_lf(const char *p, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (p[i] == '\n' && (i == 0 || p[i - 1] != '\r'))
			return 1;
	return 0;
}

static void conn_close(int i)
{
	if (conns[i].filefd >= 0) close(conns[i].filefd);
	close(conns[i].fd);
	in_free(&conns[i]);
	conns[i] = conns[--nconn];
}

static void out_add(struct conn *c, const char *fmt, ...)
{
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(c->out + c->outlen, OUTBUF - c->outlen, fmt, ap);
	va_end(ap);
	if (n > 0 && (size_t)n < OUTBUF - c->outlen)
		c->outlen += (size_t)n;
}

static void date_hdr(char *buf, size_t n, time_t t)
{
	struct tm tm;

	gmtime_r(&t, &tm);
	strftime(buf, n, "%a, %d %b %Y %H:%M:%S GMT", &tm);
}

/*
 * Every response that is not a file body goes through here. The body is the
 * status line in text so that a human driving curl by hand sees what
 * happened, and `extra` carries the headers a particular status requires
 * (Allow: for 405, Content-Range: for 416).
 */
static void reply(struct conn *c, int code, const char *reason,
                  const char *extra, int close_now)
{
	char body[128], date[64];
	int blen;

	/* A prepared 200 can be overwritten by a 400 from the body drainer,
	 * and its descriptor would leak once per request if this were not
	 * here. */
	if (c->filefd >= 0) {
		close(c->filefd);
		c->filefd = -1;
	}
	c->fileoff = c->fileend = 0;

	blen = snprintf(body, sizeof body, "%d %s\n", code, reason);
	date_hdr(date, sizeof date, time(NULL));

	c->outlen = c->outoff = 0;
	out_add(c, "HTTP/1.1 %d %s\r\n", code, reason);
	out_add(c, "Date: %s\r\n", date);
	out_add(c, "Content-Type: text/plain\r\n");
	out_add(c, "Content-Length: %d\r\n", blen);
	if (extra)
		out_add(c, "%s", extra);
	out_add(c, "Connection: %s\r\n\r\n",
	        close_now ? "close" : "keep-alive");
	out_add(c, "%s", body);

	c->closing = close_now;
	c->state = S_WRITE;
}

/* ---- request line -------------------------------------------------------- */

/* RFC 9110 5.6.2 tchar. Anything else in a method is a malformed request. */
static int is_tchar(unsigned char ch)
{
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
	       (ch >= '0' && ch <= '9') ||
	       !!strchr("!#$%&'*+-.^_`|~", ch);
}

static int all_tchar(const char *s)
{
	if (!*s) return 0;
	for (; *s; s++)
		if (!is_tchar((unsigned char)*s)) return 0;
	return 1;
}

/*
 * Split the request line in place. Returns 0 on success, or the status code
 * to send. RFC 9112 3: exactly one SP between the three fields -- no tabs,
 * no runs of spaces, no leading whitespace. A server that is generous here
 * disagrees with the next hop about where the target ends, which is one of
 * the two classic request smuggling primitives.
 */
static int parse_reqline(char *line, struct req *r)
{
	char *sp1, *sp2, *v;

	sp1 = strchr(line, ' ');
	if (!sp1) return REFUSE("reqline-no-sp", 400);
	*sp1 = '\0';
	sp2 = strchr(sp1 + 1, ' ');
	/* HTTP/0.9 style, not supported */
	if (!sp2)
		return REFUSE("reqline-no-version", 400);
	*sp2 = '\0';

	r->method = line;
	r->target = sp1 + 1;
	v = sp2 + 1;

	if (!all_tchar(r->method)) return REFUSE("method-not-tchar", 400);
	if (!*r->target || strchr(r->target, ' '))
		return REFUSE("target-empty-or-space", 400);
	if (strlen(r->target) > MAXTARGET)
		return REFUSE("target-too-long", 414);
	/* A request-target is a URI and a URI has no control characters in
	 * it. resolve() rejects them in the path because it decodes that
	 * byte by byte, but it stops at the first '?', so a control byte in
	 * the query reached no check at all and the file was served. The
	 * byte survives into whatever a next hop logs or parses, and the
	 * argument is the one behind the smuggling refusals: a message that
	 * two parties can read differently is refused here. */
	for (v = r->target; *v; v++)
		if ((unsigned char)*v < 0x20 || (unsigned char)*v == 0x7f)
			return REFUSE("target-control-byte", 400);
	v = sp2 + 1;

	/* HTTP-version is exactly "HTTP/" DIGIT "." DIGIT. */
	if (strncmp(v, "HTTP/", 5) != 0)
		return REFUSE("version-not-http", 400);
	if (strlen(v) != 8 || v[6] != '.' ||
	    v[5] < '0' || v[5] > '9' || v[7] < '0' || v[7] > '9')
		return REFUSE("version-malformed", 400);
	/* HTTP/2 and HTTP/0.9 over TCP */
	if (v[5] != '1')
		return REFUSE("version-major-not-1", 505);
	r->minor = v[7] - '0';
	/* A higher MINOR version is not a refusal. RFC 9110 6.2: "A recipient
	 * that receives a message with a major version number that it
	 * implements and a minor version number higher than what it
	 * implements SHOULD process the message as if it were in the highest
	 * minor version within that major version to which the recipient is
	 * conformant." 15.6.6 agrees from the other side: 505 is about the
	 * MAJOR version the server will not serve. This answered HTTP/1.9
	 * with 505, which is a refusal of a request a conforming server has
	 * to answer, and the assertion for it had the wrong number in it.
	 * Found by enumerating the refusals rather than by a request: curl
	 * will not send HTTP/1.9. */
	if (r->minor > 1)
		r->minor = 1;
	return 0;
}

/* ---- header section (RFC 9112 section 5) --------------------------------- */

static int lc(int ch) { return ch >= 'A' && ch <= 'Z' ? ch + 32 : ch; }

/* Field names are case-insensitive; `want` must be given in lower case. */
static int name_is(const char *name, const char *want)
{
	size_t i;

	for (i = 0; name[i] && want[i]; i++)
		if (lc((unsigned char)name[i]) != want[i]) return 0;
	return !name[i] && !want[i];
}

static int all_digits(const char *s)
{
	if (!*s) return 0;
	for (; *s; s++)
		if (*s < '0' || *s > '9') return 0;
	return 1;
}

/*
 * Walk the header section in place. Returns 0, or the status code to send.
 *
 * Every refusal in here is a message-framing refusal, which is why this runs
 * before the method is even looked at: if two parties can disagree about
 * where this request ends, nothing about the next one is knowable, and
 * answering 405 to a smuggling attempt would mean having parsed it.
 */
static int parse_headers(char *p, struct req *r)
{
	r->clen = -1;

	while (*p) {
		char *line = p, *nl, *colon, *v;
		size_t vl;

		nl = strstr(p, "\r\n");
		if (nl) { *nl = '\0'; p = nl + 2; }
		else      p = line + strlen(line);

		if (!*line) continue;

		/* obs-fold. RFC 9112 5.2 lets a server reject it, and
		 * accepting it means a header value can contain a line that
		 * the next hop reads as a header of its own. */
		if (*line == ' ' || *line == '\t')
			return REFUSE("field-obs-fold", 400);

		/* A bare CR or LF inside a field. The section was split on
		 * CRLF, so anything left is an embedded line terminator --
		 * the other half of the smuggling pair. */
		if (strpbrk(line, "\r\n"))
			return REFUSE("field-embedded-crlf", 400);

		colon = strchr(line, ':');
		if (!colon) return REFUSE("field-no-colon", 400);
		*colon = '\0';

		/* This single check is what rejects "Host : x". The space is
		 * not a tchar, so it is not part of a field name, so the line
		 * is malformed -- not a header named "Host " and not a header
		 * named "Host". RFC 9112 5.1 requires rejecting it. */
		if (!all_tchar(line))
			return REFUSE("field-name-not-tchar", 400);

		v = colon + 1;
		while (*v == ' ' || *v == '\t') v++;
		vl = strlen(v);
		while (vl && (v[vl - 1] == ' ' || v[vl - 1] == '\t'))
			v[--vl] = '\0';

		if (name_is(line, "content-length")) {
			long long n;
			char *end;

			/* No sign, no whitespace, no comma list. A
			 * comma-separated list of identical values is legal
			 * per RFC 9110 8.6 and is refused anyway: it exists
			 * only because something upstream merged two fields,
			 * which is the case worth refusing. */
			if (!all_digits(v))
				return REFUSE("clen-not-digits", 400);
			errno = 0;
			n = strtoll(v, &end, 10);
			if (errno || *end)
				return REFUSE("clen-out-of-range", 400);
			if (r->clen >= 0 && r->clen != n)
				return REFUSE("clen-conflicting", 400);
			r->clen = n;
		} else if (name_is(line, "transfer-encoding")) {
			r->te_seen++;
			if (name_is(v, "chunked")) r->te_chunked = 1;
			else return REFUSE("te-not-chunked", 501);
		} else if (name_is(line, "host")) {
			r->nhost++;
		} else if (name_is(line, "range")) {
			r->range = v;
		} else if (name_is(line, "if-modified-since")) {
			r->ims = v;
		} else if (name_is(line, "if-none-match")) {
			r->inm = v;
		} else if (name_is(line, "if-range")) {
			r->ifr = v;
		} else if (name_is(line, "connection")) {
			if (strcasestr(v, "close")) r->want_close = 1;
			if (strcasestr(v, "keep-alive")) r->want_keep = 1;
		}
	}

	/* The smuggling refusal. RFC 9112 6.1: if a message has both, the
	 * Transfer-Encoding overrides Content-Length -- and 6.3 says such a
	 * message "ought to be handled as an error", because one hop will
	 * frame it by one field and the next hop by the other. Refuse. */
	if (r->te_seen && r->clen >= 0) return REFUSE("te-with-clen", 400);

	/* Two Transfer-Encoding fields. RFC 9110 5.3 lets any recipient
	 * combine same-named fields into one comma list without changing
	 * the meaning, so two "chunked" lines are the single line
	 * "chunked, chunked", which is the chunked coding applied twice and
	 * which RFC 9112 6.1 forbids a sender to produce. This program
	 * refuses that single line already. Reading the two-line spelling
	 * as one layer of chunked framed the message differently from the
	 * way the same message read after one hop had merged the fields,
	 * which is the disagreement the framing invariant is about. */
	if (r->te_seen > 1) return REFUSE("te-twice", 400);

	/* HTTP/1.1 requires exactly one Host. Two Host fields is a routing
	 * ambiguity in front of any virtual host, here or downstream. */
	if (r->nhost > 1) return REFUSE("host-twice", 400);
	if (r->minor >= 1 && r->nhost != 1) return REFUSE("host-missing", 400);

	return 0;
}

/* ---- the path resolver --------------------------------------------------- */
/*
 * This is the security property of the whole program. A static file server is
 * a path traversal sink: the request target is attacker-controlled and ends up
 * in open(2). Everything below exists to make one statement true --
 *
 *   no request can cause a byte to be read from outside the document root --
 *
 * and it is stated three times over, because each layer alone has a known
 * hole:
 *
 *   1. Percent-decoding happens exactly once. "%2e%2e%2f" becomes "../" and
 *      is then caught by layer 2; "%252e%252e%252f" becomes the literal
 *      seven-character segment "%2e%2e%2f", which is a filename, not a
 *      traversal. Decoding in a loop until nothing changes is the bug that
 *      makes double encoding work.
 *   2. A ".." segment is refused outright rather than popped. Popping is what
 *      a normaliser does, and a normaliser has to be correct about every
 *      encoding of every separator to be safe. Refusing needs to be correct
 *      about one string.
 *   3. realpath(3) resolves the result and the answer must still begin with
 *      the document root. This is the layer that catches a symlink, which the
 *      first two cannot see at all: nothing in "/link/secret" looks hostile.
 *
 * shortcut: layer 3 is a check on the path, so there is a TOCTOU window
 * between realpath(3) and open(2) in which a component could be replaced by a
 * symlink. Closing it means walking the path with openat(2) and O_NOFOLLOW
 * one segment at a time and keeping the directory fd; that is the upgrade
 * path. It needs a local attacker with write access inside the document root,
 * who can already replace the file being served.
 */

static int hexval(int ch)
{
	if (ch >= '0' && ch <= '9') return ch - '0';
	if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
	if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
	return -1;
}

/* Returns 0 and fills `out`, or the status code to refuse with. */
static int resolve(const char *target, char *out, size_t outsz)
{
	char dec[MAXTARGET + 1], joined[PATH_MAX], real[PATH_MAX];
	const char *p = target;
	char *seg, *save;
	size_t n = 0, jlen;
	int jn;

	/* absolute-form. RFC 9112 3.2.2: "a server MUST accept the
	 * absolute-form in requests". Skip scheme and authority, keep the
	 * path; a target of "http://host" with no path means "/". */
	if (strncasecmp(p, "http://", 7) == 0) {
		const char *slash = strchr(p + 7, '/');
		p = slash ? slash : "/";
	}

	/* Everything else must be origin-form. asterisk-form is only for
	 * OPTIONS, authority-form only for CONNECT, and a target that does
	 * not start with "/" is a relative path -- which is exactly how a
	 * traversal is written when the leading slash is in the way. */
	if (*p != '/') return REFUSE("target-not-origin-form", 400);

	/* "//host/path" is a network-path reference: an authority this server
	 * would silently read as a directory called "host". */
	if (p[1] == '/') return REFUSE("target-network-path", 400);

	for (; *p && *p != '?' && *p != '#'; p++) {
		int ch = (unsigned char)*p;

		if (ch == '%') {
			int hi = hexval((unsigned char)p[1]);
			int lo = hexval((unsigned char)p[2]);

			if (hi < 0 || lo < 0)
				return REFUSE("pct-not-hex", 400);
			ch = hi * 16 + lo;
			p += 2;
		}
		/* A decoded NUL ends the string for every C interface after
		 * this point: "/public.html%00.jpg" would be checked as a
		 * .jpg and opened as "/public.html". Refuse it instead. */
		if (ch == 0) return REFUSE("pct-nul", 400);
		if (ch < 0x20 || ch == 0x7f)
			return REFUSE("pct-control-byte", 400);
		if (n + 1 >= sizeof dec)
			return REFUSE("decoded-target-too-long", 414);
		dec[n++] = (char)ch;
	}
	dec[n] = '\0';

	jlen = strlen(docroot);
	if (jlen >= sizeof joined) return REFUSE("docroot-too-long", 414);
	memcpy(joined, docroot, jlen + 1);

	for (seg = strtok_r(dec, "/", &save); seg;
	     seg = strtok_r(NULL, "/", &save)) {
		if (strcmp(seg, ".") == 0) continue;
		if (strcmp(seg, "..") == 0)
			return REFUSE("segment-dotdot", 403);
		/* No dotfiles, ever. ".git", ".env", ".htpasswd" and
		 * ".ssh" are the reason, and "..." or "..\\.." are caught
		 * here too rather than by a cleverer ".." test. */
		if (seg[0] == '.') return REFUSE("segment-dotfile", 403);
		jn = snprintf(joined + jlen, sizeof joined - jlen, "/%s", seg);
		if (jn < 0 || (size_t)jn >= sizeof joined - jlen)
			return REFUSE("joined-too-long", 414);
		jlen += (size_t)jn;
	}

	if (!realpath(joined, real))
		return (errno == ENOENT || errno == ENOTDIR)
		       ? REFUSE("resolve-missing", 404)
		       : REFUSE("resolve-denied", 403);

	/* The containment check. Layers 1 and 2 are defence in depth; this is
	 * the property itself, and it is the only one that sees a symlink. */
	if (strncmp(real, docroot, docroot_len) != 0)
		return REFUSE("outside-docroot", 403);
	if (real[docroot_len] != '\0' && real[docroot_len] != '/')
		return REFUSE("docroot-prefix-partial", 403);

	if (strlen(real) >= outsz) return REFUSE("resolved-too-long", 414);
	strcpy(out, real);
	return 0;
}

/* ---- HTTP dates ---------------------------------------------------------- */
/*
 * RFC 9110 5.6.7 defines one format to send -- IMF-fixdate -- and three to
 * accept, the other two being obsolete and still in the wild. All three are
 * tried here, because the alternative is answering 200 to a conditional
 * request that an old client framed correctly for its own era.
 *
 * An unparseable date is NOT an error. RFC 9110 13.1.3: "A recipient MUST
 * ignore the If-Modified-Since header field if the received field-value is
 * not a valid HTTP-date". Refusing it with 400 would be the natural thing to
 * do in a program whose other rule is to refuse everything odd, and it would
 * be wrong.
 */
static int parse_http_date(const char *s, time_t *out)
{
	static const char *fmt[] = {
		"%a, %d %b %Y %H:%M:%S GMT",    /* IMF-fixdate */
		"%A, %d-%b-%y %H:%M:%S GMT",    /* obsolete RFC 850 */
		"%a %b %d %H:%M:%S %Y",         /* obsolete asctime() */
	};
	size_t i;

	for (i = 0; i < sizeof fmt / sizeof fmt[0]; i++) {
		struct tm tm;
		char *end;

		memset(&tm, 0, sizeof tm);
		end = strptime(s, fmt[i], &tm);
		if (end && !*end) {
			*out = timegm(&tm);
			return 0;
		}
	}
	return -1;
}

/* ---- entity tags (RFC 9110 8.8.3 and 13.1.2) ----------------------------- */
/*
 * A strong validator, built from the four things that change when the bytes
 * change: the device and inode identify the file, the size and the mtime say
 * which generation of it this is. The nanoseconds are the whole point of
 * this header existing here. Last-Modified carries one second of resolution,
 * so a file rewritten twice within one second is served stale to every
 * client that asks conditionally, and there is nothing If-Modified-Since can
 * do about it. st_mtim.tv_nsec can.
 *
 * Strong, not weak: these bytes are byte-for-byte the representation, so the
 * tag may be used for range requests too. It is quoted here, once, so that
 * every comparison downstream is against the quoted form the wire carries.
 *
 * shortcut: the tag is metadata, not content. Two different files with the
 * same inode generation cannot exist, but a file restored from a backup onto
 * a different filesystem gets a different tag for identical bytes, and a
 * cache in front of two servers with different inode numbers will never see
 * a hit. The upgrade path is hashing the content, which costs a read of the
 * whole file on every request.
 */
static void etag_hdr(char *buf, size_t n, const struct stat *st)
{
	snprintf(buf, n, "\"%llx-%llx-%llx-%llx.%08lx\"",
	         (unsigned long long)st->st_dev,
	         (unsigned long long)st->st_ino,
	         (unsigned long long)st->st_size,
	         (unsigned long long)st->st_mtim.tv_sec,
	         (unsigned long)st->st_mtim.tv_nsec);
}

/*
 * If-None-Match, RFC 9110 13.1.2. The field is either "*", which matches
 * whenever a representation exists at all, or a comma-separated list of
 * entity-tags. Returns 1 if any of them matches `etag`.
 *
 * The comparison is the WEAK one, which 13.1.2 requires for If-None-Match
 * specifically: W/"x" and "x" are the same tag here, even though they are
 * not for If-Match or If-Range. So the W/ prefix is stripped from the
 * candidate before the opaque-tag bytes are compared. The tags this server
 * generates are always strong, so the only way a W/ arrives is from a cache
 * that weakened it, and refusing to match it would turn every one of that
 * cache's revalidations into a full transfer.
 *
 * Anything that is not an entity-tag ends the walk with no match, which is
 * the conservative answer: the response is then the ordinary 200.
 */
static int inm_match(const char *list, const char *etag)
{
	const char *p = list;
	size_t tlen = strlen(etag);

	while (*p == ' ' || *p == '\t') p++;
	if (*p == '*') return 1;

	for (;;) {
		const char *q;
		size_t len;

		while (*p == ' ' || *p == '\t' || *p == ',') p++;
		if (!*p) return 0;
		if (p[0] == 'W' && p[1] == '/') p += 2;
		if (*p != '"') return 0;
		q = strchr(p + 1, '"');
		if (!q) return 0;
		len = (size_t)(q - p) + 1;
		if (len == tlen && memcmp(p, etag, len) == 0) return 1;
		p = q + 1;
	}
}

/*
 * If-Range, RFC 9110 13.1.5. Returns 1 if the Range may be honoured and 0 if
 * it must be ignored, in which case the whole representation goes out with
 * 200. A mismatch is not an error: refusing it with 412 or 416 would be the
 * reflex everywhere else in this program and it is wrong here, because the
 * client asked a question whose answer is "here is all of it".
 *
 * This is the only conditional in the program whose absence corrupts data
 * rather than producing a wrong status code. A client resuming a download
 * sends Range: bytes=N-, the file has been rewritten since the first
 * attempt, and the tail of the new generation lands on the head of the old
 * one. The result matches neither file, no status code says so, and the
 * measured case is in the README: 1000 bytes of one file and 3000 of
 * another, answered 206, nothing anywhere reporting a problem.
 *
 * Two rules in 13.1.5 are not the same as the If-None-Match ones next door:
 *
 * 1. The comparison is STRONG. W/"x" does not match "x" here, and a weak
 *    validator must not be used at all. Picking a range out of a
 *    representation needs the bytes to be the same bytes, which is more than
 *    weak equivalence promises. The DQUOTE test 13.1.5 gives for telling an
 *    entity-tag from a date does the work: a field starting W/ is not a
 *    valid entity-tag for this field, so the condition is false.
 * 2. The date comparison is EXACT, not the "earlier than or equal to" of
 *    If-Modified-Since. 13.1.5 says so in as many words. An older date is a
 *    different generation, not a satisfied condition.
 *
 * The strongness rule for dates is the part this server can only half
 * satisfy. 13.1.5 requires the condition to be false if the date is not a
 * strong validator in 8.8.2.3's sense, which asks the origin server to know
 * that the representation did not change twice inside the second the date
 * covers. stat(2) reports the last write, not the history, so that is not
 * deducible here. What IS deducible is the half about the future: once the
 * clock has left that second nothing further can be written inside it, so
 * mtime < now is required and a file written during the current second is
 * treated as having no strong date validator. The other half is in the
 * README as a ceiling, with the ETag as the answer for a client that wants
 * a resume to be safe inside a one-second window.
 */
static int ifrange_ok(const char *v, const char *etag,
                      const struct stat *st, time_t now)
{
	time_t d;

	while (*v == ' ' || *v == '\t') v++;

	/* 13.1.5: "A valid entity-tag can be distinguished from a valid
	 * HTTP-date by examining the first two characters for a DQUOTE." */
	if (*v == '"')
		return strcmp(v, etag) == 0;

	if (parse_http_date(v, &d) != 0) return 0;   /* garbage: no match */
	return d == st->st_mtime && st->st_mtime < now;
}

/* ---- byte ranges (RFC 9110 14) ------------------------------------------- */
/*
 * Returns 0 to ignore the header and send the whole thing, 1 having set
 * *first and *last, or 416 to refuse.
 *
 * The 0 and 416 cases are different rules and are easy to swap. RFC 9110
 * 14.2: an unsatisfiable range -- one whose first-byte-pos is at or past the
 * end -- is 416. A range that is merely malformed, or in a unit this server
 * does not know, is IGNORED and the whole representation is sent. Returning
 * 416 for a typo would break a client that sent a Range it did not need.
 *
 * shortcut: one range only. A multi-range request is answered with the whole
 * representation rather than with multipart/byteranges, which needs a
 * boundary generator, a per-part header block and a second body pump. The
 * upgrade path is that body pump; the status code is not part of it.
 *
 * It used to be 416, called a deliberate deviation in the README, and that
 * was a wrong answer rather than a loud one. RFC 9110 15.5.17 defines 416
 * for a set of ranges of which none is satisfiable, or for an excessive
 * number of small or overlapping ranges; "bytes=0-1,5-6" on a 14-byte file
 * is neither, so the code asserted something untrue about the request. The
 * sanctioned answer for a server that will not serve a range is 14.2's "A
 * server MAY ignore the Range header field", which is a 200 with everything
 * in it, and which is what the malformed and unknown-unit cases already do.
 */
static int parse_range(const char *v, off_t size, off_t *first, off_t *last)
{
	const char *p = v, *dash;
	char fb[32];
	long long a, b;

	if (strncasecmp(p, "bytes", 5) != 0) return 0;   /* unknown unit */
	p += 5;
	while (*p == ' ' || *p == '\t') p++;
	if (*p != '=') return 0;
	p++;
	while (*p == ' ' || *p == '\t') p++;

	if (strchr(p, ',')) return 0;                    /* multiple ranges */

	if (*p == '-') {                                 /* suffix-length */
		p++;
		if (!all_digits(p)) return 0;
		errno = 0;
		b = strtoll(p, NULL, 10);
		if (errno) b = size;                     /* absurdly large */
		if (b == 0 || size == 0)
			return REFUSE("range-suffix-zero", 416);
		if (b > size) b = size;
		*first = size - (off_t)b;
		*last = size - 1;
		return 1;
	}

	dash = strchr(p, '-');
	if (!dash || (size_t)(dash - p) >= sizeof fb) return 0;
	memcpy(fb, p, (size_t)(dash - p));
	fb[dash - p] = '\0';
	if (!all_digits(fb)) return 0;
	errno = 0;
	a = strtoll(fb, NULL, 10);
	if (errno)
		return REFUSE("range-first-overflow", 416); /* past any size */

	if (dash[1]) {
		if (!all_digits(dash + 1)) return 0;
		errno = 0;
		b = strtoll(dash + 1, NULL, 10);
		if (errno) b = size - 1;
	} else {
		b = size - 1;
	}

	if (size == 0 || a >= size) return REFUSE("range-first-past-end", 416);
	if (b < a) return 0;                             /* "bytes=5-1" */
	if (b > size - 1) b = size - 1;                  /* clamp, not 416 */
	*first = (off_t)a;
	*last = (off_t)b;
	return 1;
}

/* ---- Content-Type -------------------------------------------------------- */
/*
 * By extension, and only by extension. Sniffing the content is what makes a
 * browser render an uploaded "image" as HTML, and this server has no idea
 * what the bytes are for.
 *
 * shortcut: a hard-coded table, not /etc/mime.types. Fifteen entries covers
 * what a static site is made of; the upgrade path is reading the system file
 * at startup into the same lookup, and it is a page of parsing for a list
 * that nobody here needs.
 *
 * No charset parameter. A guessed charset is a claim about bytes this server
 * has not looked at, and getting it wrong is worse than saying nothing: a
 * client that is told the wrong charset trusts it over its own detection.
 */
static const char *ctype(const char *path)
{
	static const struct { const char *ext, *type; } tab[] = {
		{ "html", "text/html" },      { "htm",  "text/html" },
		{ "txt",  "text/plain" },     { "css",  "text/css" },
		{ "js",   "text/javascript" },{ "json", "application/json" },
		{ "xml",  "application/xml" },{ "pdf",  "application/pdf" },
		{ "png",  "image/png" },      { "gif",  "image/gif" },
		{ "jpg",  "image/jpeg" },     { "jpeg", "image/jpeg" },
		{ "svg",  "image/svg+xml" },  { "ico",  "image/vnd.microsoft.icon" },
		{ "wasm", "application/wasm" },
	};
	const char *slash = strrchr(path, '/');
	const char *dot = strrchr(slash ? slash : path, '.');
	size_t i;

	if (!dot || !dot[1]) return "application/octet-stream";
	for (i = 0; i < sizeof tab / sizeof tab[0]; i++) {
		size_t j;

		for (j = 0; tab[i].ext[j]; j++)
			if (lc((unsigned char)dot[1 + j]) != tab[i].ext[j]) break;
		if (!tab[i].ext[j] && !dot[1 + j]) return tab[i].type;
	}
	return "application/octet-stream";
}

/* ---- serving a file ------------------------------------------------------ */

static void refill(struct conn *c)
{
	size_t want;
	ssize_t n;

	if (c->filefd < 0 || c->fileoff >= c->fileend) return;
	want = (size_t)(c->fileend - c->fileoff);
	if (want > OUTBUF) want = OUTBUF;
	n = pread(c->filefd, c->out, want, c->fileoff);
	if (n <= 0) {       /* truncated under us; the length is already sent */
		c->state = S_DONE;
		return;
	}
	c->fileoff += n;
	c->outlen = (size_t)n;
	c->outoff = 0;
}

static void serve(struct conn *c, struct req *r, const char *path)
{
	char date[64], lmod[64], etag[96], idx[PATH_MAX];
	const char *served = path;
	const char *tpath = r->target;
	struct stat st;
	size_t tlen;
	off_t first, last;
	time_t now;
	int fd, partial = 0, notmod;

	/* The path part of the target, the way resolve() reads it: an
	 * absolute-form target keeps only what follows the authority, and
	 * everything from the first '?' or '#' is not path. */
	if (strncasecmp(tpath, "http://", 7) == 0) {
		const char *slash = strchr(tpath + 7, '/');
		tpath = slash ? slash : "/";
	}
	tlen = strcspn(tpath, "?#");

	/* O_NOFOLLOW is a second, independent refusal for the final
	 * component: even if realpath(3) were wrong, a symlink here is
	 * ELOOP rather than an open file.
	 *
	 * O_NONBLOCK is not optional either, and not for the usual reason:
	 * open(2) on a FIFO with O_RDONLY blocks until a writer appears. A
	 * single-process server that does that has been killed by one request
	 * for one fifo inside the document root -- every later connection is
	 * accepted by the kernel and never answered. Found by the assertion
	 * for /fifo, which hung the whole suite.
	 */
	fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0) {
		reply(c, errno == ENOENT || errno == ENOTDIR
		      ? REFUSE("open-missing", 404)
		      : REFUSE("open-denied", 403),
		      errno == ENOENT || errno == ENOTDIR ? "Not Found"
		                                          : "Forbidden",
		      NULL, 1);
		return;
	}

	/* fstat on the descriptor, not stat on the path: the size that goes
	 * into Content-Length has to be the size of the file being read. */
	if (fstat(fd, &st) < 0) {
		close(fd);
		reply(c, REFUSE("fstat-failed", 403), "Forbidden", NULL, 1);
		return;
	}

	/* A directory serves index.html if it is there, and never a listing.
	 * open(2) with O_RDONLY succeeds on a directory on Linux, so this has
	 * to be decided from fstat and not from an EISDIR that never comes. */
	if (S_ISDIR(st.st_mode)) {
		int jn;

		/* A directory whose target has no trailing slash is a
		 * different base for every relative link in the document it
		 * serves: <a href="deep.txt"> under /sub resolves to /deep.txt
		 * and under /sub/ to /sub/deep.txt. Serving the same bytes for
		 * both, which is what this did, makes one of the two pages
		 * quietly wrong. 301 to the slashed form instead.
		 *
		 * The Location is a relative reference, which RFC 9110 10.2.2
		 * allows, built from the target as it arrived: the slash goes
		 * in before the query so that /sub?a=1 lands on /sub/?a=1.
		 * Nothing is re-encoded, because the bytes that arrived are
		 * the ones that resolved, and parse_reqline has already
		 * refused a control character anywhere in them.
		 */
		if (tpath[tlen - 1] != '/') {
			char loc[MAXTARGET + 32];

			close(fd);
			snprintf(loc, sizeof loc, "Location: %.*s/%s\r\n",
			         (int)tlen, tpath, tpath + tlen);
			reply(c, 301, "Moved Permanently", loc, !c->keep);
			return;
		}

		jn = snprintf(idx, sizeof idx, "%s/index.html", path);

		close(fd);
		fd = (jn > 0 && (size_t)jn < sizeof idx)
		     ? open(idx, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
		     : -1;
		if (fd < 0 || fstat(fd, &st) < 0) {
			if (fd >= 0) close(fd);
			reply(c, REFUSE("dir-no-index", 403),
			      "Forbidden", NULL, 1);
			return;
		}
		served = idx;   /* the type comes from index.html, not the dir */
	}

	/* A fifo, a device or a socket inside the root is not a document.
	 * Serving one would block the whole process on a read. */
	if (!S_ISREG(st.st_mode)) {
		close(fd);
		reply(c, REFUSE("not-regular-file", 403),
		      "Forbidden", NULL, 1);
		return;
	}

	now = time(NULL);
	date_hdr(date, sizeof date, now);
	date_hdr(lmod, sizeof lmod, st.st_mtime);
	etag_hdr(etag, sizeof etag, &st);

	/* Conditional GET, in the order RFC 9110 13.2.2 fixes: If-None-Match
	 * first, and only If-Modified-Since when there is no If-None-Match.
	 * 13.1.3 is explicit that If-Modified-Since MUST be ignored when
	 * If-None-Match is present -- not combined with it. Evaluating both
	 * and taking either as sufficient is the obvious wrong version, and
	 * it is wrong in the direction that serves stale bytes: the client
	 * sending both is saying "here is the tag, and here is the date in
	 * case you have no tags", and the tag is the better answer.
	 *
	 * For If-Modified-Since the comparison is at one-second resolution,
	 * because that is all an HTTP-date carries, so `mtime <= ims` and
	 * not `<`.
	 */
	notmod = 0;
	if (r->inm) {
		notmod = inm_match(r->inm, etag);
	} else if (r->ims) {
		time_t ims;

		notmod = parse_http_date(r->ims, &ims) == 0
		         && st.st_mtime <= ims;
	}
	if (notmod) {
		close(fd);
		c->outlen = c->outoff = 0;
		out_add(c, "HTTP/1.1 304 Not Modified\r\n");
		out_add(c, "Date: %s\r\n", date);
		out_add(c, "Last-Modified: %s\r\n", lmod);
		/* RFC 9110 15.4.5: a 304 carries the same validators a 200
		 * would have carried. A 304 with no ETag tells a client that
		 * revalidated by tag nothing it can store. */
		out_add(c, "ETag: %s\r\n", etag);
		/* No Content-Length and no body: a 304 that claims a
		 * length desynchronises a keep-alive connection. */
		out_add(c, "Connection: %s\r\n\r\n",
		        c->keep ? "keep-alive" : "close");
		c->filefd = -1;
		c->closing = !c->keep;
		c->state = S_WRITE;
		return;
	}

	first = 0;
	last = st.st_size ? st.st_size - 1 : 0;
	/* If-Range is evaluated here and not with the two conditionals above,
	 * because RFC 9110 13.2.2 puts it last, after the 304 decision: a
	 * matching If-None-Match is still a 304 even on a range request.
	 *
	 * A failed If-Range means the Range header is ignored ENTIRELY, so
	 * the whole block is skipped and not merely its 206: an unsatisfiable
	 * range behind a stale validator is a 200, never a 416. Checking
	 * If-Range inside parse_range's result instead would answer 416
	 * there, which is the easy version to write and tells the client its
	 * resume failed for the wrong reason.
	 *
	 * 13.1.5 also requires If-Range to be ignored when there is no Range
	 * at all. That is true here by construction, since nothing reads
	 * r->ifr outside this block. */
	if (r->range && (!r->ifr || ifrange_ok(r->ifr, etag, &st, now))) {
		int rc = parse_range(r->range, st.st_size, &first, &last);

		if (rc == 416) {
			char extra[64];

			close(fd);
			snprintf(extra, sizeof extra,
			         "Content-Range: bytes */%lld\r\n",
			         (long long)st.st_size);
			reply(c, 416, "Range Not Satisfiable", extra, 1);
			return;
		}
		partial = rc;
	}

	c->outlen = c->outoff = 0;
	out_add(c, "HTTP/1.1 %s\r\n",
	        partial ? "206 Partial Content" : "200 OK");
	out_add(c, "Date: %s\r\n", date);
	out_add(c, "Last-Modified: %s\r\n", lmod);
	out_add(c, "ETag: %s\r\n", etag);
	out_add(c, "Content-Type: %s\r\n", ctype(served));
	out_add(c, "Accept-Ranges: bytes\r\n");
	if (partial)
		out_add(c, "Content-Range: bytes %lld-%lld/%lld\r\n",
		        (long long)first, (long long)last,
		        (long long)st.st_size);
	out_add(c, "Content-Length: %lld\r\n",
	        partial ? (long long)(last - first + 1)
	                : (long long)st.st_size);
	out_add(c, "Connection: %s\r\n\r\n",
	        c->keep ? "keep-alive" : "close");

	c->filefd = fd;
	c->fileoff = partial ? first : 0;
	c->fileend = partial ? last + 1 : st.st_size;

	/* HEAD. RFC 9110 9.3.2: the response is identical to the GET
	 * response except that there is no body. Identical means the
	 * Content-Length is still the length the GET would have sent -- it
	 * is NOT zero, and it is not omitted. Everything above this line is
	 * the same code for both methods precisely so the two cannot drift. */
	if (strcmp(r->method, "HEAD") == 0) {
		close(fd);
		c->filefd = -1;
		c->fileend = 0;
	}
	c->closing = !c->keep;
	c->state = S_WRITE;
}

/* ---- request bodies (RFC 9112 6 and 7) ----------------------------------- */
/*
 * GET and HEAD are the only methods here, and neither has any use for a
 * body -- but a body that is not read is not gone. It sits in the socket and
 * becomes the next request on a keep-alive connection, which is the second
 * half of request smuggling. So it is read and discarded, and anything
 * malformed in its framing is a 400 that closes the connection.
 *
 * The response is built BEFORE the body is drained, because it does not
 * depend on it, and sent AFTER -- a server that answers before reading the
 * request tends to find the client has stopped reading. A drain error
 * overwrites the prepared response.
 */
static void consume(struct conn *c, size_t n)
{
	memmove(c->in, c->in + n, c->inlen - n);
	c->inlen -= n;
}

/* 0 need more bytes, 1 done, otherwise the status code to refuse with. */
static int drain_body(struct conn *c)
{
	if (c->body_mode == 1) {
		size_t take = c->inlen < (size_t)c->body_left
		            ? c->inlen : (size_t)c->body_left;

		consume(c, take);
		c->body_left -= (long long)take;
		return c->body_left == 0;
	}

	for (;;) {
		char *nl;
		size_t n, take;

		switch (c->ch_state) {
		case CH_SIZE:
			nl = memmem(c->in, c->inlen, "\r\n", 2);
			if (!nl)      /* a chunk-size line cannot be this long */
				return c->inlen > 80
				       ? REFUSE("chunk-size-no-crlf", 400) : 0;
			n = (size_t)(nl - c->in);
			/* The same 80-byte ceiling has to apply when the CRLF
			 * HAS arrived, or an 83-digit chunk size padded with
			 * leading zeros parses fine and the cap above only
			 * catches a client that never sends the CRLF at all.
			 * Found by the assertion for exactly that. */
			if (n > 80) return REFUSE("chunk-size-line-long", 400);
			{
				long long sz = 0;
				size_t i;

				for (i = 0; i < n; i++) {
					int h;

					/* chunk-ext, which is legal and
					 * ignored. */
					if (c->in[i] == ';') break;
					h = hexval((unsigned char)c->in[i]);
					if (h < 0)
						return REFUSE("chunk-not-hex", 400);
					/* A chunk size that overflows is the
					 * oldest chunked-encoding bug there
					 * is. */
					if (sz > (LLONG_MAX - h) / 16)
						return REFUSE("chunk-overflow", 400);
					sz = sz * 16 + h;
				}
				/* no hex digits */
				if (i == 0)
					return REFUSE("chunk-size-empty", 400);
				/* cannot be 64-bit */
				if (i > 16)
					return REFUSE("chunk-size-digits", 400);
				consume(c, n + 2);
				c->body_total += sz;
				if (c->body_total > MAXBODY)
					return REFUSE("chunk-body-too-large", 413);
				c->ch_left = sz;
				c->ch_state = sz ? CH_DATA : CH_TRAILER;
			}
			break;

		case CH_DATA:
			take = c->inlen < (size_t)c->ch_left
			     ? c->inlen : (size_t)c->ch_left;
			consume(c, take);
			c->ch_left -= (long long)take;
			if (c->ch_left) return 0;
			c->ch_state = CH_CRLF;
			break;

		case CH_CRLF:
			if (c->inlen < 2) return 0;
			if (c->in[0] != '\r' || c->in[1] != '\n')
				return REFUSE("chunk-data-no-crlf", 400);
			consume(c, 2);
			c->ch_state = CH_SIZE;
			break;

		default:  /* CH_TRAILER: fields, then an empty line */
			nl = memmem(c->in, c->inlen, "\r\n", 2);
			if (!nl)
				return c->inlen > INBUF / 2
				       ? REFUSE("chunk-trailer-long", 400) : 0;
			n = (size_t)(nl - c->in);
			consume(c, n + 2);
			if (n == 0) return 1;
			break;
		}
	}
}

/* ---- request handling ---------------------------------------------------- */

static void handle(struct conn *c)
{
	char *eoh, *line, *nl;
	char empty[1] = "", path[PATH_MAX];
	size_t headlen;
	struct req r;
	int code;

	memset(&r, 0, sizeof r);

	eoh = memmem(c->in, c->inlen, "\r\n\r\n", 4);
	headlen = (size_t)(eoh - c->in) + 4;

#ifdef HTTPD_OVERREAD
	/*
	 * A deliberate read one byte past the request, for `make overread`.
	 * The sink is volatile so no optimiser can decide the read is
	 * pointless, and the value is thrown away so behaviour is unchanged:
	 * the only difference between this build and its control is whether
	 * the byte is touched.
	 */
	{
		static volatile char sink;

		sink = c->in[c->inlen];
	}
#endif

	/* A NUL anywhere in the header section. Everything after this point
	 * treats the section as C strings, so a NUL would silently truncate a
	 * target or a field value -- and the bytes behind it would be read by
	 * the next hop as something else entirely. */
	if (memchr(c->in, '\0', (size_t)(eoh - c->in))) {
		reply(c, REFUSE("header-section-nul", 400),
		      "Bad Request", NULL, 1);
		return;
	}
	*eoh = '\0';                     /* the header section is now a string */
	line = c->in;
	nl = strstr(line, "\r\n");
	if (nl) {
		*nl = '\0';
		r.head = nl + 2;
	}

	code = parse_reqline(line, &r);
	/* parse_headers() runs even when there is no header line at all: the
	 * "exactly one Host" rule is enforced at its end, and skipping the
	 * call for "GET / HTTP/1.1" with an empty section let that request
	 * through with no Host. Found by the assertion for it. */
	if (!code)
		code = parse_headers(r.head ? r.head : empty, &r);
	if (code) {
		reply(c, code, code == 400 ? "Bad Request"
		            : code == 414 ? "URI Too Long"
		            : code == 501 ? "Not Implemented"
		                          : "HTTP Version Not Supported",
		      NULL, 1);
		return;
	}

	/*
	 * Persistence. RFC 9112 9.3: HTTP/1.1 is persistent unless the
	 * request says "Connection: close"; HTTP/1.0 is the other way round
	 * and needs an explicit "keep-alive". Everything that refuses the
	 * request closes regardless -- once the framing is in doubt, the
	 * bytes after this request cannot be assumed to be another one.
	 */
	c->keep = r.minor >= 1 ? !r.want_close : r.want_keep;

	/* Note that every refusal from here down closes the connection, even
	 * the harmless-looking ones. They return before the body drainer has
	 * run, so the request's body -- if it had one -- is still in the
	 * socket, and keeping the connection open would mean reading it as
	 * the next request. 404 and 405 are not framing errors, but they are
	 * answered before the framing has been dealt with. */
	if (strcmp(r.method, "GET") != 0 && strcmp(r.method, "HEAD") != 0) {
		reply(c, REFUSE("method-not-allowed", 405),
		      "Method Not Allowed", "Allow: GET, HEAD\r\n", 1);
		return;
	}

	code = resolve(r.target, path, sizeof path);
	if (code) {
		reply(c, code, code == 400 ? "Bad Request"
		            : code == 403 ? "Forbidden"
		            : code == 414 ? "URI Too Long"
		                          : "Not Found", NULL, 1);
		return;
	}
	serve(c, &r, path);

	/* The response is in c->out. Now the body, if the request declared
	 * one: drop the header section and let the drainer run. */
	consume(c, headlen);
	headlen = 0;
	if (r.clen > MAXBODY) {
		reply(c, REFUSE("clen-body-too-large", 413),
		      "Content Too Large", NULL, 1);
		return;
	}
	if (r.te_chunked) {
		c->body_mode = 2;
		c->ch_state = CH_SIZE;
	} else if (r.clen > 0) {
		c->body_mode = 1;
		c->body_left = r.clen;
	} else {
		return;                  /* no body: c->state is S_WRITE */
	}

	code = drain_body(c);
	if (code > 1) {
		reply(c, code, code == 413 ? "Content Too Large"
		                           : "Bad Request", NULL, 1);
		c->body_mode = 0;
	} else if (code == 0) {
		c->state = S_BODY;       /* wait for the rest of it */
	}
}

/* ---- the state machine --------------------------------------------------- */

static void on_readable(int i)
{
	struct conn *c = &conns[i];
	ssize_t n;

	if (c->state == S_LINGER) {
		char junk[4096];

		n = read(c->fd, junk, sizeof junk);
		if (n > 0) {
			c->last = time(NULL);
			c->body_total += n;
			if (c->body_total > MAXBODY)
				c->state = S_DONE;
			return;
		}
		if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK ||
		              errno == EINTR))
			return;
		c->state = S_DONE;
		return;
	}

	if (!in_room(c)) {                 /* out of memory: no request */
		c->state = S_DONE;
		return;
	}
	n = read(c->fd, c->in + c->inlen, INBUF - 1 - c->inlen);
	if (n < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
			return;
		c->state = S_DONE;
		return;
	}
	if (n == 0) {                      /* peer finished sending */
		c->state = S_DONE;
		return;
	}
	c->inlen += (size_t)n;
	c->last = time(NULL);
	in_exact(c);

	if (c->state == S_BODY) {
		int code = drain_body(c);

		if (code > 1) {
			reply(c, code, code == 413 ? "Content Too Large"
			                           : "Bad Request", NULL, 1);
			c->body_mode = 0;
		} else if (code == 1) {
			c->state = S_WRITE;
		} else if (c->inlen == INBUF - 1) {
			/* The drainer could not make progress on a full
			 * buffer: a chunk-size line or a trailer field longer
			 * than the whole buffer. */
			reply(c, REFUSE("body-buffer-full", 400),
			      "Bad Request", NULL, 1);
		}
		return;
	}

	if (memmem(c->in, c->inlen, "\r\n\r\n", 4))
		handle(c);
	else if (bare_lf(c->in, c->inlen))
		/* No continuation of these bytes can become a CRLF-framed
		 * request, so waiting for the deadline answers nothing. */
		reply(c, REFUSE("bare-lf", 400), "Bad Request", NULL, 1);
	else if (c->inlen == INBUF - 1)
		/* The whole header section, request line included, has to fit
		 * in one buffer. 431 rather than silently truncating: a
		 * truncated header section is a different request. */
		reply(c, REFUSE("header-section-too-large", 431),
		      "Request Header Fields Too Large", NULL, 1);
}

static void on_writable(int i)
{
	struct conn *c = &conns[i];
	ssize_t n;

	n = write(c->fd, c->out + c->outoff, c->outlen - c->outoff);
	if (n < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
			return;
		c->state = S_DONE;          /* EPIPE/ECONNRESET: peer went away */
		return;
	}
	c->outoff += (size_t)n;
	c->last = time(NULL);
	if (c->outoff < c->outlen)
		return;
	if (c->filefd >= 0 && c->fileoff < c->fileend) {
		refill(c);                  /* more of the body */
		return;
	}
	if (c->filefd >= 0) {
		close(c->filefd);
		c->filefd = -1;
	}
	if (c->closing) {
		/*
		 * Lingering close. close(2) on a socket that still has
		 * unread data in its receive queue makes the kernel send
		 * RST, and an RST discards whatever of our response has not
		 * yet been read -- so the client of a refused 2MB upload saw
		 * "connection reset by peer" instead of the 413 that was
		 * sent to it. Shut down the write side, keep reading and
		 * discarding until the peer is finished, then close.
		 *
		 * Bounded two ways: the idle timeout applies, and
		 * body_total counts the bytes being thrown away.
		 */
		shutdown(c->fd, SHUT_WR);
		c->body_total = 0;
		c->last = time(NULL);
		c->state = S_LINGER;
		return;
	}

	/* Keep-alive: the same connection, a fresh request. Everything that
	 * described the last one is cleared here; c->in is NOT, because
	 * anything still in it is the next request. A client is allowed to
	 * send several without waiting, so if a whole one is already
	 * buffered it is answered now rather than after another poll(2). */
	c->outlen = c->outoff = 0;
	c->fileoff = c->fileend = 0;
	c->body_mode = 0;
	c->body_left = c->body_total = c->ch_left = 0;
	c->ch_state = CH_SIZE;
	c->keep = 0;
	c->rstart = time(NULL);
	c->state = S_HEAD;
	if (memmem(c->in, c->inlen, "\r\n\r\n", 4))
		handle(c);
}

static int listen_on(const char *addr, int port)
{
	struct sockaddr_in sa;
	socklen_t sl = sizeof sa;
	int fd, one = 1;

	fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	if (fd < 0) die("socket");
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

	memset(&sa, 0, sizeof sa);
	sa.sin_family = AF_INET;
	sa.sin_port = htons((uint16_t)port);
	if (inet_pton(AF_INET, addr, &sa.sin_addr) != 1) {
		fprintf(stderr, "httpd: bad address %s\n", addr);
		exit(2);
	}
	if (bind(fd, (struct sockaddr *)&sa, sizeof sa) < 0) die("bind");
	if (listen(fd, 128) < 0) die("listen");

	/* Port 0 means "kernel, you pick"; read it back and announce it. A
	 * fixed port would collide with anything else on the machine. */
	if (getsockname(fd, (struct sockaddr *)&sa, &sl) < 0) die("getsockname");
	printf("listening %s:%d\n", addr, ntohs(sa.sin_port));
	fflush(stdout);
	return fd;
}

int main(int argc, char **argv)
{
	struct pollfd pfd[MAXCONN + 1];
	const char *addr = "127.0.0.1";
	const char *root = ".";
	int port = 0, lfd, opt;

#ifdef HTTPD_REFUSALS
	{
		const char *rl = getenv("HTTPD_REFUSAL_LOG");

		/* Append, because the suite runs three servers at once and
		 * all three write their refusals into one file. No fallback
		 * to stderr: the suite's last assertions require every
		 * server's stderr to be empty, and a build that broke them
		 * would be measuring itself. */
		if (rl) reflog = fopen(rl, "a");
	}
#endif
	/* Writing to a peer that has closed must be an errno, not a death. */
	signal(SIGPIPE, SIG_IGN);

	/* An orderly exit on SIGTERM is not politeness. LeakSanitizer only
	 * runs at normal process exit, so a server that is always killed
	 * outright is a server whose `make test-asan` can never report a
	 * leak -- the target would be unable to detect one of the two defect
	 * classes it exists for. */
	signal(SIGTERM, on_term);
	signal(SIGINT, on_term);

	while ((opt = getopt(argc, argv, "a:p:r:t:")) != -1) {
		switch (opt) {
		case 'a': addr = optarg; break;
		case 'r': root = optarg; break;
		case 'p': port = atoi(optarg); break;
		case 't': idle_timeout = atoi(optarg); break;
		default:
			fprintf(stderr, "usage: httpd [-a addr] [-p port] "
			                "[-r docroot] [-t idle_seconds]\n");
			return 2;
		}
	}

	/* Resolve the root once, at startup, with no symlinks left in it.
	 * Comparing a request's realpath against an unresolved root would
	 * fail for every root reached through a symlink -- and /tmp is one
	 * on plenty of systems. */
	if (!realpath(root, docroot)) {
		fprintf(stderr, "httpd: %s: %s\n", root, strerror(errno));
		return 1;
	}
	docroot_len = strlen(docroot);
	if (docroot_len == 1)       /* root is "/": every path is inside it */
		docroot_len = 0;

	lfd = listen_on(addr, port);

	while (!stopping) {
		int n, i;
		time_t now;

		pfd[0].fd = lfd;
		pfd[0].events = nconn < MAXCONN ? POLLIN : 0;
		pfd[0].revents = 0;
		for (i = 0; i < nconn; i++) {
			pfd[i + 1].fd = conns[i].fd;
			pfd[i + 1].events = conns[i].state == S_WRITE
			                  ? POLLOUT : POLLIN;
			pfd[i + 1].revents = 0;
		}

		n = poll(pfd, (nfds_t)nconn + 1, 1000);
		if (n < 0) {
			if (errno == EINTR) continue;
			die("poll");
		}

		/* Connections first, so that pfd[i + 1] still describes conns[i].
		 * Walking backwards keeps that true across conn_close(), which
		 * moves the last slot down into the one it just freed. */
		for (i = nconn - 1; i >= 0; i--) {
			short r = pfd[i + 1].revents;

			if (r & POLLOUT)
				on_writable(i);
			else if (r & (POLLERR | POLLNVAL))
				conns[i].state = S_DONE;
			else if (r & (POLLIN | POLLHUP))
				on_readable(i);

			if (conns[i].state == S_DONE)
				conn_close(i);
		}

		if (pfd[0].revents & POLLIN) {
			int cfd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK);
			if (cfd >= 0) {
				memset(&conns[nconn], 0, sizeof conns[0]);
				conns[nconn].fd = cfd;
				conns[nconn].filefd = -1;
				conns[nconn].state = S_HEAD;
				conns[nconn].last = conns[nconn].rstart = time(NULL);
				nconn++;
			}
		}

		/*
		 * Reaping, and the distinction here is the whole slow-loris
		 * answer. A plain idle timeout -- "close if nothing has
		 * arrived for N seconds" -- does not stop a loris at all,
		 * because one byte every N-1 seconds resets it forever. So
		 * while a request is still arriving, the deadline is on the
		 * REQUEST: it must be complete within idle_timeout seconds of
		 * its first byte, however busily the client dribbles.
		 *
		 * While a response is being written the deadline is the
		 * ordinary idle one, measured from the last byte that moved,
		 * because a large body legitimately takes a long time and a
		 * slow reader is a customer rather than an attack.
		 */
		now = time(NULL);
		for (i = nconn - 1; i >= 0; i--) {
			struct conn *c = &conns[i];

			if (c->state == S_WRITE || c->state == S_LINGER) {
				if (now - c->last > idle_timeout)
					conn_close(i);
			} else if (now - c->rstart > idle_timeout) {
				if (c->inlen == 0) {
					/* An idle keep-alive connection that
					 * never started another request.
					 * Nothing to answer; just close. */
					conn_close(i);
				} else {
					reply(c, REFUSE("request-timeout", 408),
					      "Request Timeout",
					      NULL, 1);
				}
			}
		}
	}

	while (nconn) conn_close(nconn - 1);
	close(lfd);
	return 0;
}
