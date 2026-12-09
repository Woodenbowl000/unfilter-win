/*
 * The local proxy (core/ProxyServer.kt). One port speaks SOCKS5, SOCKS4/4a and HTTP (CONNECT for HTTPS, and
 * plain "GET http://..." requests), because the Windows proxy setting that browsers follow is an HTTP proxy.
 *
 * Each new connection gets a short-lived thread for the handshake and the first packet, which is cut up
 * according to the strategy (or a pinned site rule), with auto mode retrying blocked sites. After that the
 * connection goes to the IOCP relay and the thread ends.
 */
#include "engine.h"

#define MAX_TRIES 6
#define FIRST_CAP (16384 + 5)

struct proxy {
    SOCKET ls;
    int port;
    HANDLE accept_thread;
    SRWLOCK lock;
    strategy_t strategy;
    volatile LONG auto_mode;
    bool use_rules;
    int auto_timeout_ms;
    int auto_ports[4];
    int nauto_ports;
    relay_t *relay;
    volatile LONG stopping;
    volatile LONG threads;
    volatile LONG64 up, down;
};

proxy_cfg_t proxy_cfg_default(void)
{
    proxy_cfg_t c;
    memset(&c, 0, sizeof c);
    c.port = 1080;
    presets_init();
    c.strategy = preset_by_id(DEFAULT_PRESET)->s;
    c.auto_mode = true;
    c.use_rules = true;
    c.native_relay = true;
    c.auto_timeout_ms = 4000;
    c.auto_ports[0] = 80;
    c.auto_ports[1] = 443;
    c.nauto_ports = 2;
    return c;
}

int proxy_port(proxy_t *p) { return p->port; }

void proxy_set_strategy(proxy_t *p, const strategy_t *s)
{
    AcquireSRWLockExclusive(&p->lock);
    p->strategy = *s;
    ReleaseSRWLockExclusive(&p->lock);
}

static strategy_t current(proxy_t *p)
{
    AcquireSRWLockShared(&p->lock);
    strategy_t s = p->strategy;
    ReleaseSRWLockShared(&p->lock);
    return s;
}

void proxy_set_auto(proxy_t *p, bool on) { InterlockedExchange(&p->auto_mode, on); }

void proxy_get_stats(proxy_t *p, proxy_stats_t *st)
{
    uint64_t ru = 0, rd = 0;
    long ra = 0;
    if (p->relay)
        relay_stats(p->relay, &ru, &rd, &ra);
    st->up = (uint64_t)p->up + ru;
    st->down = (uint64_t)p->down + rd;
    st->connecting = p->threads;
    st->relayed = ra;
}

/* ---------------------------------------------------------------- small socket helpers */

/* 1 readable, 0 timeout, -1 shutting down or error. Waits in short slices so stopping is quick. */
static int wait_read(proxy_t *px, SOCKET s, int timeout_ms)
{
    uint64_t end = now_ms() + (uint64_t)timeout_ms;
    for (;;) {
        if (px->stopping)
            return -1;
        uint64_t now = now_ms();
        if (now >= end)
            return 0;
        long left = (long)MIN(end - now, 250);
        fd_set r;
        FD_ZERO(&r);
        FD_SET(s, &r);
        struct timeval tv = {0, left * 1000};
        int n = select(0, &r, NULL, NULL, &tv);
        if (n < 0)
            return -1;
        if (n > 0)
            return 1;
    }
}

typedef struct {
    proxy_t *px;
    SOCKET s;
    int len, pos;
    uint8_t b[FIRST_CAP];
} reader_t;

static int rd_avail(reader_t *r) { return r->len - r->pos; }

/* Makes sure [k] bytes are buffered; -1 if the client went away or took too long. */
static int rd_need(reader_t *r, int k, int timeout_ms)
{
    if (k > (int)sizeof r->b)
        return -1;
    while (rd_avail(r) < k) {
        if (r->pos > 0 && r->len == (int)sizeof r->b) {
            memmove(r->b, r->b + r->pos, (size_t)rd_avail(r));
            r->len -= r->pos;
            r->pos = 0;
        }
        if (wait_read(r->px, r->s, timeout_ms) <= 0)
            return -1;
        int n = recv(r->s, (char *)r->b + r->len, (int)sizeof r->b - r->len, 0);
        if (n <= 0)
            return -1;
        r->len += n;
    }
    return 0;
}

static void set_blocking(SOCKET s, bool on)
{
    u_long nb = on ? 0 : 1;
    ioctlsocket(s, FIONBIO, &nb);
}

static void nodelay(SOCKET s)
{
    BOOL one = TRUE;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
}

/* Connects to the first one or two addresses, 10 s each. */
static SOCKET open_remote(proxy_t *px, const addrs_t *ta)
{
    for (int i = 0; i < MIN(ta->n, 2); i++) {
        const struct sockaddr *a = (const struct sockaddr *)&ta->a[i];
        SOCKET s = socket(a->sa_family, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET)
            continue;
        set_blocking(s, false);
        bool ok = false;
        if (connect(s, a, ta->len[i]) == 0) {
            ok = true;
        } else if (WSAGetLastError() == WSAEWOULDBLOCK) {
            uint64_t end = now_ms() + 10000;
            while (!px->stopping && now_ms() < end) {
                fd_set w, e;
                FD_ZERO(&w);
                FD_ZERO(&e);
                FD_SET(s, &w);
                FD_SET(s, &e);
                struct timeval tv = {0, 250000};
                int n = select(0, NULL, &w, &e, &tv);
                if (n < 0)
                    break;
                if (n == 0)
                    continue;
                if (FD_ISSET(s, &w)) {
                    int err = 0, el = sizeof err;
                    getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&err, &el);
                    ok = err == 0;
                }
                break;
            }
        }
        if (ok) {
            set_blocking(s, true);
            nodelay(s);
            return s;
        }
        closesocket(s);
    }
    return INVALID_SOCKET;
}

/* ---------------------------------------------------------------- the first packet */

static int send_first(proxy_t *px, SOCKET r, const uint8_t *first, size_t n, const strategy_t *st)
{
    InterlockedAdd64(&px->up, (LONG64)n);
    strategy_t s = *st;
    if (strategy_needs_distance(&s)) {
        struct sockaddr_storage peer;
        int pl = sizeof peer;
        int hops = -1;
        if (getpeername(r, (struct sockaddr *)&peer, &pl) == 0)
            hops = hops_distance((struct sockaddr *)&peer, pl);
        s = strategy_for_server(st, hops);
        if (g_log_level >= 2) {
            char a[64];
            addr_to_str((struct sockaddr *)&peer, a, sizeof a);
            bool fake = false;
            for (int i = 0; i < s.ncuts; i++)
                fake |= s.cuts[i].method == M_FAKE;
            ulog("decoy range for %s: %d hops -> ttl %d%s", a, hops, s.fake_ttl, fake ? "" : " (too close, split instead)");
        }
    }
    plan_t pl;
    plan_make(first, n, &s, &pl);
    int rc = (pl.count == 1 && pl.seg[0].method == M_NONE) ? wire_send_all(r, pl.buf, pl.n) : wire_send_plan(r, &pl, &s);
    plan_free(&pl);
    return rc;
}

/* The app's first chunk: what's already buffered, else one read; for TLS, waits briefly for the whole hello. */
static int read_first(reader_t *rd, uint8_t *out, int cap)
{
    if (rd_avail(rd) == 0 && rd_need(rd, 1, 60000) < 0)
        return 0;
    if (rd_avail(rd) >= 6 && tls_is_client_hello(rd->b + rd->pos, (size_t)rd_avail(rd))) {
        int need = (int)MIN(tls_record_size(rd->b + rd->pos), (size_t)cap);
        if (rd_avail(rd) < need)
            rd_need(rd, need, 500); /* a timeout just means we go with what we have */
    }
    int n = MIN(rd_avail(rd), cap);
    memcpy(out, rd->b + rd->pos, (size_t)n);
    rd->pos += n;
    return n;
}

/*
 * Auto mode: sends the first packet with each method in turn until the server's first answer looks real,
 * then passes that answer to the app. The last method is used without judging, so a site that is simply
 * down behaves exactly as it would without Unfilter.
 */
static SOCKET send_with_retries(proxy_t *px, SOCKET first_sock, const uint8_t *first, size_t n, const autocheck_t *chk,
                                const char *site, const addrs_t *ta, SOCKET client)
{
    strategy_t preferred = current(px);
    strategy_t order[MAX_TRIES];
    int no = automem_order(site, &preferred, order, MAX_TRIES);
    SOCKET s = first_sock;
    static __thread uint8_t buf[16384];
    for (int i = 0; i < no; i++) {
        SOCKET sock = s != INVALID_SOCKET ? s : open_remote(px, ta);
        s = INVALID_SOCKET;
        if (sock == INVALID_SOCKET)
            return INVALID_SOCKET;
        char why[300], desc[200];
        const char *problem = NULL;
        int got = 0;
        if (send_first(px, sock, first, n, &order[i]) < 0) {
            problem = "send failed";
        } else if (i == no - 1) {
            if (i > 0) {
                strategy_describe(&order[i], desc, sizeof desc);
                ulog("auto: %s, trying the last method (%s)", site, desc);
                automem_forget(site);
            }
            return sock;
        } else {
            int w = wait_read(px, sock, px->auto_timeout_ms);
            if (w < 0) {
                closesocket(sock);
                return INVALID_SOCKET;
            }
            if (w == 0) {
                problem = "no answer";
            } else {
                got = recv(sock, (char *)buf, sizeof buf, 0);
                if (got < 0) {
                    snprintf(why, sizeof why, "reset (%d)", WSAGetLastError());
                    problem = why;
                } else {
                    problem = autocheck_problem(chk, buf, got, why, sizeof why);
                }
            }
        }
        if (!problem) {
            if (wire_send_all(client, buf, (size_t)got) < 0) {
                closesocket(sock);
                return INVALID_SOCKET;
            }
            InterlockedAdd64(&px->down, got);
            if (strategy_eq(&order[i], &preferred))
                automem_forget(site);
            else
                automem_remember(site, &order[i]);
            if (i > 0) {
                strategy_describe(&order[i], desc, sizeof desc);
                ulog("auto: %s works with %s", site, desc);
            }
            return sock;
        }
        strategy_describe(&order[i], desc, sizeof desc);
        ulog("auto: %s blocked with %s (%s)", site, desc, problem);
        closesocket(sock);
    }
    return INVALID_SOCKET;
}

/* ---------------------------------------------------------------- relaying the rest */

/* Plain relay on this thread, used when the IOCP relay is off or unavailable. */
static void relay_inline(proxy_t *px, SOCKET a, SOCKET b)
{
    bool open[2] = {true, true};
    SOCKET s[2] = {a, b};
    static __thread char buf[32768];
    while ((open[0] || open[1]) && !px->stopping) {
        fd_set r;
        FD_ZERO(&r);
        for (int i = 0; i < 2; i++)
            if (open[i])
                FD_SET(s[i], &r);
        struct timeval tv = {0, 250000};
        int n = select(0, &r, NULL, NULL, &tv);
        if (n < 0)
            break;
        for (int i = 0; i < 2 && n > 0; i++) {
            if (!open[i] || !FD_ISSET(s[i], &r))
                continue;
            int k = recv(s[i], buf, sizeof buf, 0);
            if (k < 0)
                return;
            if (k == 0) {
                open[i] = false;
                shutdown(s[1 - i], SD_SEND);
                continue;
            }
            if (wire_send_all(s[1 - i], buf, (size_t)k) < 0)
                return;
            InterlockedAdd64(i == 0 ? &px->up : &px->down, k);
        }
    }
}

/* Hands both sockets over (they are then owned elsewhere); returns with both closed or given away. */
static void relay_rest(proxy_t *px, reader_t *rd, SOCKET *client, SOCKET *remote)
{
    /* Bytes the app already sent past the first packet go out first */
    if (rd_avail(rd) > 0) {
        if (wire_send_all(*remote, rd->b + rd->pos, (size_t)rd_avail(rd)) < 0)
            return;
        InterlockedAdd64(&px->up, rd_avail(rd));
        rd->pos = rd->len;
    }
    if (px->relay) {
        relay_add(px->relay, *client, *remote);
        *client = *remote = INVALID_SOCKET;
        return;
    }
    relay_inline(px, *client, *remote);
}

/* 1: the app spoke first (normal), 0: the server did (mail, SSH...), -1: gone or stopping. */
static int who_speaks_first(proxy_t *px, SOCKET c, SOCKET r)
{
    for (;;) {
        if (px->stopping)
            return -1;
        fd_set rs;
        FD_ZERO(&rs);
        FD_SET(c, &rs);
        FD_SET(r, &rs);
        struct timeval tv = {0, 250000};
        int n = select(0, &rs, NULL, NULL, &tv);
        if (n < 0)
            return -1;
        if (n == 0)
            continue;
        if (FD_ISSET(c, &rs))
            return 1;
        return 0;
    }
}

/* ---------------------------------------------------------------- the client handshake */

enum { K_SOCKS5, K_SOCKS4, K_CONNECT, K_PLAIN };

static void reply_ok(SOCKET c, int kind)
{
    static const uint8_t s5[] = {5, 0, 0, 1, 0, 0, 0, 0, 0, 0};
    static const uint8_t s4[] = {0, 0x5a, 0, 0, 0, 0, 0, 0};
    static const char http[] = "HTTP/1.1 200 Connection established\r\n\r\n";
    if (kind == K_SOCKS5)
        wire_send_all(c, s5, sizeof s5);
    else if (kind == K_SOCKS4)
        wire_send_all(c, s4, sizeof s4);
    else if (kind == K_CONNECT)
        wire_send_all(c, http, sizeof http - 1);
}

static void reply_fail(SOCKET c, int kind, int socks_rep)
{
    uint8_t s5[] = {5, (uint8_t)socks_rep, 0, 1, 0, 0, 0, 0, 0, 0};
    static const uint8_t s4[] = {0, 0x5b, 0, 0, 0, 0, 0, 0};
    static const char http[] = "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: 34\r\n"
                               "Connection: close\r\n\r\nUnfilter could not reach the site.";
    if (kind == K_SOCKS5)
        wire_send_all(c, s5, sizeof s5);
    else if (kind == K_SOCKS4)
        wire_send_all(c, s4, sizeof s4);
    else
        wire_send_all(c, http, sizeof http - 1);
}

typedef struct {
    int kind;
    char host[256];
    int port;
    uint8_t *first; /* for plain HTTP: the rewritten request */
    int first_len;
} target_t;

static int parse_hostport(const char *s, size_t n, char *host, size_t hcap, int def_port)
{
    char t[300];
    if (n >= sizeof t)
        return -1;
    memcpy(t, s, n);
    t[n] = 0;
    int port = def_port;
    if (t[0] == '[') { /* [v6]:port */
        char *e = strchr(t, ']');
        if (!e)
            return -1;
        *e = 0;
        if (e[1] == ':')
            port = atoi(e + 2);
        str_copy(host, t + 1, hcap);
    } else {
        char *c = strrchr(t, ':');
        if (c && strchr(t, ':') == c) {
            *c = 0;
            port = atoi(c + 1);
        }
        str_copy(host, t, hcap);
    }
    return (port > 0 && port < 65536 && host[0]) ? port : -1;
}

/* "GET http://host/path HTTP/1.1" -> "GET /path HTTP/1.1", proxy headers dropped, one request per connection. */
static bool http_plain(const uint8_t *req, int hlen, target_t *t)
{
    const char *r = (const char *)req;
    const char *sp1 = memchr(r, ' ', (size_t)hlen);
    if (!sp1)
        return false;
    const char *uri = sp1 + 1;
    const char *eol = strstr(uri, "\r\n");
    if (!eol)
        return false;
    const char *sp2 = NULL;
    for (const char *p = eol - 1; p > uri; p--)
        if (*p == ' ') {
            sp2 = p;
            break;
        }
    if (!sp2 || !str_iprefix(uri, "http://"))
        return false;
    const char *hp = uri + 7;
    const char *path = hp;
    while (path < sp2 && *path != '/')
        path++;
    t->port = parse_hostport(hp, (size_t)(path - hp), t->host, sizeof t->host, 80);
    if (t->port < 0)
        return false;
    size_t cap = (size_t)hlen + 64;
    char *o = malloc(cap);
    if (!o)
        return false;
    size_t k = 0;
    memcpy(o, r, (size_t)(sp1 - r) + 1);
    k = (size_t)(sp1 - r) + 1;
    if (path == sp2)
        o[k++] = '/';
    memcpy(o + k, path, (size_t)(eol - path) + 2);
    k += (size_t)(eol - path) + 2;
    bool host_seen = false;
    for (const char *line = eol + 2; line < r + hlen;) {
        const char *le = strstr(line, "\r\n");
        if (!le || le == line)
            break;
        size_t ll = (size_t)(le - line) + 2;
        if (str_iprefix(line, "host:"))
            host_seen = true;
        if (!str_iprefix(line, "proxy-connection:") && !str_iprefix(line, "proxy-authorization:") &&
            !str_iprefix(line, "connection:") && !str_iprefix(line, "keep-alive:")) {
            memcpy(o + k, line, ll);
            k += ll;
        }
        line = le + 2;
    }
    if (!host_seen) {
        char *grown = realloc(o, cap + strlen(t->host) + 16);
        if (!grown) {
            free(o);
            return false;
        }
        o = grown;
        cap += strlen(t->host) + 16;
        k += (size_t)snprintf(o + k, cap - k, "Host: %s\r\n", t->host);
    }
    memcpy(o + k, "Connection: close\r\n\r\n", 21);
    k += 21;
    t->first = (uint8_t *)o;
    t->first_len = (int)k;
    return true;
}

static void status_page(SOCKET c)
{
    char body[200];
    int bl = snprintf(body, sizeof body, "Unfilter %s is running. Use this address as a SOCKS5 or HTTP proxy.\n", UNF_VERSION);
    char resp[400];
    int n = snprintf(resp, sizeof resp, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n"
                                        "Connection: close\r\n\r\n%s", bl, body);
    wire_send_all(c, resp, (size_t)n);
}

/* Reads the proxy request. False if the client sent nothing usable (an answer was given if possible). */
static bool handshake(reader_t *rd, target_t *t)
{
    SOCKET c = rd->s;
    if (rd_need(rd, 1, 20000) < 0)
        return false;
    uint8_t v = rd->b[rd->pos];
    if (v == 5) {
        t->kind = K_SOCKS5;
        if (rd_need(rd, 2, 20000) < 0)
            return false;
        int nm = rd->b[rd->pos + 1];
        if (rd_need(rd, 2 + nm, 20000) < 0)
            return false;
        bool noauth = memchr(rd->b + rd->pos + 2, 0, (size_t)nm) != NULL;
        rd->pos += 2 + nm;
        uint8_t m[2] = {5, noauth ? 0 : 0xff};
        wire_send_all(c, m, 2);
        if (!noauth)
            return false;
        if (rd_need(rd, 4, 20000) < 0)
            return false;
        uint8_t cmd = rd->b[rd->pos + 1], atyp = rd->b[rd->pos + 3];
        rd->pos += 4;
        uint8_t *p;
        if (atyp == 1) {
            if (rd_need(rd, 6, 20000) < 0)
                return false;
            p = rd->b + rd->pos;
            inet_ntop(AF_INET, p, t->host, sizeof t->host);
            t->port = (p[4] << 8) | p[5];
            rd->pos += 6;
        } else if (atyp == 4) {
            if (rd_need(rd, 18, 20000) < 0)
                return false;
            p = rd->b + rd->pos;
            inet_ntop(AF_INET6, p, t->host, sizeof t->host);
            t->port = (p[16] << 8) | p[17];
            rd->pos += 18;
        } else if (atyp == 3) {
            if (rd_need(rd, 1, 20000) < 0)
                return false;
            int l = rd->b[rd->pos];
            if (rd_need(rd, 1 + l + 2, 20000) < 0)
                return false;
            p = rd->b + rd->pos + 1;
            memcpy(t->host, p, (size_t)l);
            t->host[l] = 0;
            t->port = (p[l] << 8) | p[l + 1];
            rd->pos += 1 + l + 2;
        } else {
            reply_fail(c, K_SOCKS5, 8);
            return false;
        }
        if (cmd != 1) { /* only CONNECT; browsers and apps on Windows don't use SOCKS UDP */
            reply_fail(c, K_SOCKS5, 7);
            return false;
        }
        return true;
    }
    if (v == 4) {
        t->kind = K_SOCKS4;
        if (rd_need(rd, 9, 20000) < 0)
            return false;
        uint8_t *p = rd->b + rd->pos;
        if (p[1] != 1) {
            reply_fail(c, K_SOCKS4, 0);
            return false;
        }
        t->port = (p[2] << 8) | p[3];
        bool v4a = p[4] == 0 && p[5] == 0 && p[6] == 0 && p[7] != 0;
        inet_ntop(AF_INET, p + 4, t->host, sizeof t->host);
        int i = 8, nul = 0;
        for (;;) { /* user id, then (4a) host name, each NUL-terminated */
            if (rd_need(rd, i + 1, 20000) < 0)
                return false;
            p = rd->b + rd->pos;
            if (p[i] == 0) {
                nul++;
                if (nul == 1 && v4a) {
                    int start = i + 1, j = start;
                    for (;; j++) {
                        if (rd_need(rd, j + 1, 20000) < 0 || j - start >= 255)
                            return false;
                        if (rd->b[rd->pos + j] == 0)
                            break;
                    }
                    memcpy(t->host, rd->b + rd->pos + start, (size_t)(j - start));
                    t->host[j - start] = 0;
                    i = j;
                }
                break;
            }
            if (++i > 300)
                return false;
        }
        rd->pos += i + 1;
        return true;
    }
    /* HTTP: read the whole request head */
    int hlen = -1;
    for (int scanned = 0;;) {
        int avail = rd_avail(rd);
        for (int i = MAX(0, scanned - 3); i + 3 < avail; i++)
            if (!memcmp(rd->b + rd->pos + i, "\r\n\r\n", 4)) {
                hlen = i + 4;
                break;
            }
        if (hlen > 0)
            break;
        scanned = avail;
        if (rd_need(rd, avail + 1, 20000) < 0)
            return false;
    }
    char *head = malloc((size_t)hlen + 1);
    if (!head)
        return false;
    memcpy(head, rd->b + rd->pos, (size_t)hlen);
    head[hlen] = 0;
    bool ok = false;
    if (str_iprefix(head, "CONNECT ")) {
        const char *hp = head + 8;
        size_t l = strcspn(hp, " \r");
        t->kind = K_CONNECT;
        t->port = parse_hostport(hp, l, t->host, sizeof t->host, 443);
        ok = t->port > 0;
        rd->pos += hlen;
        if (!ok)
            reply_fail(c, K_CONNECT, 0);
    } else if (http_is_request((uint8_t *)head, (size_t)hlen)) {
        t->kind = K_PLAIN;
        ok = http_plain((uint8_t *)head, hlen, t);
        rd->pos += hlen;
        if (!ok && strchr(head, ' ') && strchr(head, ' ')[1] == '/')
            status_page(c);
        else if (!ok)
            reply_fail(c, K_PLAIN, 0);
    }
    free(head);
    return ok;
}

/* ---------------------------------------------------------------- one connection */

static bool is_auto_port(proxy_t *px, int port)
{
    for (int i = 0; i < px->nauto_ports; i++)
        if (px->auto_ports[i] == port)
            return true;
    return false;
}

static void serve(proxy_t *px, SOCKET c)
{
    reader_t *rd = calloc(1, sizeof *rd);
    uint8_t *first = malloc(FIRST_CAP + 4096);
    target_t t;
    memset(&t, 0, sizeof t);
    SOCKET r = INVALID_SOCKET;
    if (!rd || !first)
        goto done;
    rd->px = px;
    rd->s = c;
    if (!handshake(rd, &t))
        goto done;

    addrs_t ta;
    if (dns_resolve(t.host, t.port, &ta) == 0) {
        reply_fail(c, t.kind, 4);
        goto done;
    }
    r = open_remote(px, &ta);
    if (r == INVALID_SOCKET) {
        char a[64];
        addr_to_str((struct sockaddr *)&ta.a[0], a, sizeof a);
        ulog("connect failed: %s (%s) port %d", t.host, a, t.port);
        reply_fail(c, t.kind, 5);
        goto done;
    }
    reply_ok(c, t.kind);
    vlog("connect %s:%d", t.host, t.port);

    bool web = is_auto_port(px, t.port);
    int n;
    if (t.kind == K_PLAIN) {
        /* The request is already here; anything the app sent after the head follows it */
        n = t.first_len;
        memcpy(first, t.first, (size_t)n);
    } else {
        if (!web && rd_avail(rd) == 0) {
            int who = who_speaks_first(px, c, r);
            if (who < 0)
                goto done;
            if (who == 0) { /* the server talks first: nothing to reshape */
                relay_rest(px, rd, &c, &r);
                goto done;
            }
        }
        n = read_first(rd, first, FIRST_CAP);
        if (n <= 0)
            goto done;
    }

    char site[256];
    if (!site_name(first, (size_t)n, site, sizeof site))
        str_copy(site, t.host, sizeof site);
    strategy_t pinned;
    if (px->use_rules && rules_match(site, &pinned)) {
        vlog("rule: %s", site);
        if (send_first(px, r, first, (size_t)n, &pinned) == 0)
            relay_rest(px, rd, &c, &r);
        goto done;
    }
    autocheck_t chk;
    if (!px->auto_mode || !web || !autocheck_of(first, (size_t)n, &chk)) {
        strategy_t st = current(px);
        if (send_first(px, r, first, (size_t)n, &st) == 0)
            relay_rest(px, rd, &c, &r);
        goto done;
    }
    r = send_with_retries(px, r, first, (size_t)n, &chk, site, &ta, c);
    if (r != INVALID_SOCKET)
        relay_rest(px, rd, &c, &r);

done:
    if (r != INVALID_SOCKET)
        closesocket(r);
    if (c != INVALID_SOCKET)
        closesocket(c);
    free(t.first);
    free(first);
    free(rd);
}

typedef struct {
    proxy_t *px;
    SOCKET c;
} job_t;

static DWORD WINAPI conn_main(LPVOID arg)
{
    job_t *j = arg;
    proxy_t *px = j->px;
    serve(px, j->c);
    free(j);
    InterlockedDecrement(&px->threads);
    return 0;
}

static DWORD WINAPI accept_main(LPVOID arg)
{
    proxy_t *px = arg;
    while (!px->stopping) {
        fd_set r;
        FD_ZERO(&r);
        FD_SET(px->ls, &r);
        struct timeval tv = {0, 250000};
        int n = select(0, &r, NULL, NULL, &tv);
        if (n <= 0)
            continue;
        SOCKET c = accept(px->ls, NULL, NULL);
        if (c == INVALID_SOCKET)
            continue;
        nodelay(c);
        job_t *j = malloc(sizeof *j);
        if (!j) {
            closesocket(c);
            continue;
        }
        j->px = px;
        j->c = c;
        InterlockedIncrement(&px->threads);
        HANDLE h = CreateThread(NULL, 256 * 1024, conn_main, j, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        if (!h) {
            InterlockedDecrement(&px->threads);
            closesocket(c);
            free(j);
            continue;
        }
        CloseHandle(h);
    }
    closesocket(px->ls);
    return 0;
}

proxy_t *proxy_start(const proxy_cfg_t *cfg, char *err, size_t cap)
{
    proxy_t *px = calloc(1, sizeof *px);
    if (!px)
        return NULL;
    InitializeSRWLock(&px->lock);
    px->strategy = cfg->strategy;
    px->auto_mode = cfg->auto_mode;
    px->use_rules = cfg->use_rules;
    px->auto_timeout_ms = cfg->auto_timeout_ms > 0 ? cfg->auto_timeout_ms : 4000;
    px->nauto_ports = MIN(cfg->nauto_ports, 4);
    memcpy(px->auto_ports, cfg->auto_ports, sizeof px->auto_ports);

    px->ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((u_short)cfg->port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    BOOL excl = TRUE; /* no other program may take over our port */
    setsockopt(px->ls, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&excl, sizeof excl);
    if (px->ls == INVALID_SOCKET || bind(px->ls, (struct sockaddr *)&a, sizeof a) != 0 || listen(px->ls, SOMAXCONN) != 0) {
        int e = WSAGetLastError();
        if (err)
            snprintf(err, cap, e == WSAEADDRINUSE ? "Port %d is already in use by another program." : "Could not open port %d (error %d).",
                     cfg->port, e);
        if (px->ls != INVALID_SOCKET)
            closesocket(px->ls);
        free(px);
        return NULL;
    }
    int al = sizeof a;
    getsockname(px->ls, (struct sockaddr *)&a, &al);
    px->port = ntohs(a.sin_port);
    if (cfg->native_relay)
        px->relay = relay_create();
    px->accept_thread = CreateThread(NULL, 0, accept_main, px, 0, NULL);
    if (!px->accept_thread) {
        closesocket(px->ls);
        relay_destroy(px->relay);
        free(px);
        if (err)
            snprintf(err, cap, "Could not start a thread.");
        return NULL;
    }
    return px;
}

void proxy_stop(proxy_t *px)
{
    if (!px)
        return;
    InterlockedExchange(&px->stopping, 1);
    WaitForSingleObject(px->accept_thread, 5000);
    CloseHandle(px->accept_thread);
    for (int i = 0; i < 100 && px->threads > 0; i++) /* handshakes notice "stopping" within 250 ms */
        Sleep(50);
    if (px->threads > 0) {
        /* A thread is stuck in a slow call (a DNS lookup): leave everything to it rather than free it under it */
        ulog("proxy: %ld connection(s) still finishing", px->threads);
        return;
    }
    relay_destroy(px->relay);
    free(px);
}
