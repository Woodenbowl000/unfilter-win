/*
 * Unfilter engine tests (no network needed: everything runs against local servers).
 * Ports of the Android PlannerTest, SiteRulesTest, AutoTest, and the relay checks from RelayBenchTest.
 */
#include "engine.h"
#include "config.h"

static int failures, checks;
#define CHECK(cond, ...) do { checks++; if (!(cond)) { failures++; printf("  FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define TEST(name) static void name(void)
#define RUN(name) do { printf("%s\n", #name); uint64_t _t = now_ms(); name(); printf("  (%llu ms)\n", (unsigned long long)(now_ms() - _t)); } while (0)

/* ---------------------------------------------------------------- planner */

/* Joins the segments, then reads the TLS records back: the handshake bytes must be exactly the original. */
static bool unframe(const uint8_t *b, size_t n, uint8_t *out, size_t *outn, int *records, int want_ver)
{
    size_t p = 0, o = 0;
    *records = 0;
    while (p < n) {
        if (p + 5 > n || b[p] != 0x16)
            return false;
        int ver = (b[p + 1] << 8) | b[p + 2];
        if (want_ver >= 0 && ver != want_ver)
            return false;
        size_t len = ((size_t)b[p + 3] << 8) | b[p + 4];
        if (p + 5 + len > n)
            return false;
        memcpy(out + o, b + p + 5, len);
        o += len;
        p += 5 + len;
        (*records)++;
    }
    *outn = o;
    return true;
}

TEST(every_preset_keeps_the_handshake_bytes)
{
    const char *names[] = {"youtube.com", "www.wikipedia.org", "x.com", "a-very-long-subdomain.of-something.example.co.uk"};
    for (int last = 0; last < 2; last++)
        for (size_t k = 0; k < sizeof names / sizeof *names; k++) {
            uint8_t hello[1024];
            size_t n = tls_build_hello(names[k], last, hello, sizeof hello);
            CHECK(n > 0, "hello built");
            int off, len;
            CHECK(tls_find_sni(hello, n, &off, &len) && len == (int)strlen(names[k]) && !memcmp(hello + off, names[k], (size_t)len),
                  "SNI found in %s", names[k]);
            for (int i = 0; i < preset_count(); i++) {
                const preset_t *pr = preset_at(i);
                strategy_t s = strategy_for_server(&pr->s, 10);
                plan_t pl;
                plan_make(hello, n, &s, &pl);
                uint8_t joined[2048];
                size_t jn = 0;
                for (int g = 0; g < pl.count; g++) {
                    CHECK(pl.seg[g].len > 0, "%s: empty segment", pr->id);
                    memcpy(joined + jn, pl.buf + pl.seg[g].off, pl.seg[g].len);
                    jn += pl.seg[g].len;
                }
                uint8_t body[2048];
                size_t bn;
                int recs;
                bool ok = unframe(joined, jn, body, &bn, &recs, pr->s.rv13 ? 0x0304 : -1);
                CHECK(ok && bn == n - 5 && !memcmp(body, hello + 5, n - 5), "%s/%s/%s: handshake bytes changed", pr->id, names[k], last ? "last" : "first");
                CHECK(recs == 1 + (int)(pr->s.nrecs > 0 ? pr->s.nrecs : 0) || (pr->s.nrecs && recs >= 2), "%s: %d records", pr->id, recs);
                int cuts = 0;
                for (int c = 0; c < s.ncuts; c++)
                    cuts++;
                CHECK(pl.count == cuts + 1, "%s/%s: %d segments for %d cuts", pr->id, names[k], pl.count, cuts);
                if (pl.fake) { /* the decoy: same size, a harmless name of the same length where the SNI is */
                    CHECK(!memcmp(pl.fake, pl.buf, 5), "%s: decoy header", pr->id);
                    int doff, dlen;
                    uint8_t unf[2048];
                    size_t un;
                    int r2;
                    CHECK(unframe(pl.fake, pl.n, unf, &un, &r2, -1), "%s: decoy frames", pr->id);
                    uint8_t re[2048];
                    re[0] = 0x16; re[1] = 3; re[2] = 1; re[3] = (uint8_t)(un >> 8); re[4] = (uint8_t)un;
                    memcpy(re + 5, unf, un);
                    CHECK(tls_find_sni(re, un + 5, &doff, &dlen) && dlen == len && memcmp(re + doff, names[k], (size_t)len) != 0,
                          "%s: decoy name differs", pr->id);
                }
                plan_free(&pl);
            }
        }
}

TEST(record_split_lands_inside_the_name)
{
    uint8_t hello[1024];
    size_t n = tls_build_hello("blocked.test", false, hello, sizeof hello);
    plan_t pl;
    plan_make(hello, n, &preset_by_id("tlsrec")->s, &pl);
    CHECK(pl.count == 1, "one TCP piece");
    /* "b" + 5-byte header + "locked.test": the name is never contiguous */
    bool contiguous = false;
    for (size_t i = 0; i + 12 <= pl.n; i++)
        if (!memcmp(pl.buf + i, "blocked.test", 12))
            contiguous = true;
    CHECK(!contiguous, "name split by a record header");
    plan_free(&pl);
}

TEST(decoy_names)
{
    for (int len = 1; len < 300; len++) {
        char *nm = malloc((size_t)len + 1);
        bool ok = decoy_name_of_length(len, nm);
        if (len < 6) {
            CHECK(!ok, "len %d has no decoy", len);
        } else {
            CHECK(ok && (int)strlen(nm) == len, "decoy of length %d: %s", len, ok ? nm : "-");
            const char *p = nm;
            while (ok && *p) { /* labels at most 63 */
                size_t l = strcspn(p, ".");
                CHECK(l >= 1 && l <= 63, "label length %zu in %s", l, nm);
                p += l;
                if (*p) p++;
            }
        }
        free(nm);
    }
    char d[32];
    CHECK(decoy_name_of_length(10, d) && !strcmp(d, "google.com"), "exact base");
    CHECK(decoy_name_of_length(14, d) && !strcmp(d, "www.google.com"), "www base");
}

TEST(http_tricks)
{
    const char *req = "GET /x HTTP/1.1\r\nHost: example.org\r\nUser-Agent: t\r\n\r\n";
    size_t n = strlen(req), on;
    int off, len;
    CHECK(http_is_request((const uint8_t *)req, n), "is request");
    CHECK(http_find_host((const uint8_t *)req, n, &off, &len) && len == 11 && !memcmp(req + off, "example.org", 11), "host found");
    uint8_t *d = http_disguise((const uint8_t *)req, n, &on);
    CHECK(on == n - 1 && strstr((char *)d, "hOsT:example.org") == NULL ? false : true, "disguised");
    CHECK(on == n - 1, "one byte shorter");
    CHECK(!memcmp(d + 17, "hOsT:example.org", 16), "hOsT:example.org");
    free(d);
    plan_t pl;
    plan_make((const uint8_t *)req, n, &preset_by_id("split")->s, &pl);
    CHECK(pl.count == 2 && pl.seg[0].len == 17 + 5 + 1, "split after the first letter of the host (%zu)", pl.seg[0].len);
    plan_free(&pl);
    char site[64];
    CHECK(site_name((const uint8_t *)req, n, site, sizeof site) && !strcmp(site, "example.org"), "site name");
}

TEST(unknown_protocols_pass_through)
{
    const uint8_t ssh[] = "SSH-2.0-OpenSSH_9.6\r\n";
    plan_t pl;
    plan_make(ssh, sizeof ssh - 1, &preset_by_id("heavy")->s, &pl);
    CHECK(pl.count == 1 && pl.seg[0].method == M_NONE && pl.n == sizeof ssh - 1, "untouched");
    plan_free(&pl);
}

TEST(strategies_encode_like_android)
{
    for (int i = 0; i < preset_count(); i++) {
        char e[300];
        strategy_t back;
        strategy_encode(&preset_at(i)->s, e, sizeof e);
        CHECK(strategy_decode(e, &back) && strategy_eq(&back, &preset_at(i)->s), "%s round trip: %s", preset_at(i)->id, e);
    }
    char e[300];
    strategy_encode(&preset_by_id("mixed")->s, e, sizeof e);
    CHECK(!strcmp(e, "cuts=DISORDER@START+1;tlsrec=HOST+1;http=1"), "mixed = %s", e);
    strategy_encode(&preset_by_id(DEFAULT_PRESET)->s, e, sizeof e);
    CHECK(!strcmp(e, "cuts=DISORDER@START+1;http=1;rv13=1"), "default = %s", e);
    strategy_t s;
    CHECK(strategy_decode("cuts=FAKE@HOST_END+1;http=1;fttl=0;md5=1", &s) && strategy_eq(&s, &preset_by_id("fake")->s), "Android text decodes");
    char d[200];
    strategy_describe(&preset_by_id("fake-mixed")->s, d, sizeof d);
    CHECK(!strcmp(d, "fake@end+1 ttl-auto \xC2\xB7 tlsrec@host+1 \xC2\xB7 http-case"), "describe: %s", d);
}

TEST(decoy_range)
{
    CHECK(hops_decoy_ttl(10) == 8, "10 hops -> 8");
    CHECK(hops_decoy_ttl(28) == 12, "capped at 12");
    CHECK(hops_decoy_ttl(3) == -1, "too close");
    strategy_t s = strategy_for_server(&preset_by_id("fake")->s, 3);
    CHECK(s.cuts[0].method == M_SPLIT, "close server gets a split");
    s = strategy_for_server(&preset_by_id("fake")->s, -1);
    CHECK(s.fake_ttl == HOPS_FALLBACK_TTL, "unknown distance -> fallback");
}

/* ---------------------------------------------------------------- rules, auto check, dns */

TEST(site_rules)
{
    rule_t r[3] = {{"youtube.com", "tlsrec"}, {"https://music.youtube.com/watch", RULE_DIRECT}, {"*.x.com", "split"}};
    rules_set(r, 3);
    strategy_t s;
    CHECK(rules_match("www.youtube.com", &s) && strategy_eq(&s, &preset_by_id("tlsrec")->s), "subdomain");
    CHECK(rules_match("music.youtube.com", &s) && strategy_passthrough(&s), "most specific wins");
    CHECK(!rules_match("notyoutube.com", &s), "no lookalikes");
    CHECK(rules_match("X.COM.", &s) && strategy_eq(&s, &preset_by_id("split")->s), "case and trailing dot");
    char v[300];
    strategy_t odd = preset_by_id("split")->s;
    odd.fake_ttl = 7;
    rules_value_for(&odd, v, sizeof v);
    CHECK(!strncmp(v, "s:", 2), "non-preset stored encoded: %s", v);
    rules_set(NULL, 0);
    CHECK(!rules_match("youtube.com", &s), "cleared");
}

TEST(auto_check)
{
    autocheck_t c;
    uint8_t hello[1024];
    size_t n = tls_build_hello("site.com", false, hello, sizeof hello);
    CHECK(autocheck_of(hello, n, &c) && c.tls && !strcmp(c.host, "site.com"), "tls check");
    char why[300];
    uint8_t sh[] = {0x16, 3, 3, 0, 1, 2};
    uint8_t al[] = {0x15, 3, 3, 0, 2, 2, 40};
    CHECK(!autocheck_problem(&c, sh, sizeof sh, why, sizeof why), "server hello ok");
    CHECK(autocheck_problem(&c, al, sizeof al, why, sizeof why), "alert blocked");
    CHECK(autocheck_problem(&c, sh, 0, why, sizeof why), "closed blocked");
    const char *get = "GET / HTTP/1.1\r\nHost: www.site.com\r\n\r\n";
    CHECK(autocheck_of((const uint8_t *)get, strlen(get), &c) && !c.tls && !strcmp(c.host, "www.site.com"), "http check");
    const char *post = "POST / HTTP/1.1\r\nHost: a\r\n\r\n";
    CHECK(!autocheck_of((const uint8_t *)post, strlen(post), &c), "POST is not replayed");
    autocheck_of((const uint8_t *)get, strlen(get), &c);
    const char *same = "HTTP/1.1 301 Moved\r\nLocation: https://m.site.com/\r\n\r\n";
    const char *away = "HTTP/1.1 302 Found\r\nlocation: http://warning.isp.example/blocked\r\n\r\n";
    const char *rel = "HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n";
    CHECK(!autocheck_problem(&c, (const uint8_t *)same, (int)strlen(same), why, sizeof why), "same-site redirect ok");
    CHECK(autocheck_problem(&c, (const uint8_t *)away, (int)strlen(away), why, sizeof why) && strstr(why, "warning.isp.example"), "block page redirect");
    CHECK(!autocheck_problem(&c, (const uint8_t *)rel, (int)strlen(rel), why, sizeof why), "relative redirect ok");
}

TEST(dns_wire_format)
{
    uint8_t q[300];
    size_t qn = dns_build_query("example.com", 1, q, sizeof q);
    CHECK(qn == 12 + 13 + 4, "query size %zu", qn);
    uint8_t r[512];
    memcpy(r, q, qn);
    r[2] = 0x81; r[3] = 0x80; r[7] = 2; /* response, 2 answers */
    size_t p = qn;
    for (int i = 0; i < 2; i++) {
        uint8_t rr[] = {0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 93, 184, 215, (uint8_t)(14 + i)};
        memcpy(r + p, rr, sizeof rr);
        p += sizeof rr;
    }
    addrs_t a;
    memset(&a, 0, sizeof a);
    uint32_t ttl;
    CHECK(dns_parse_answer(r, p, &a, &ttl) == 2 && ttl == 120, "two addresses");
    char s[64];
    addr_to_str((struct sockaddr *)&a.a[1], s, sizeof s);
    CHECK(!strcmp(s, "93.184.215.15"), "address %s", s);
    memset(&a, 0, sizeof a);
    CHECK(dns_parse_answer(r, p - 3, &a, &ttl) == 1, "truncated answer is safe");
    struct sockaddr_storage ss;
    int l;
    CHECK(ip_literal("[::1]", 80, &ss, &l) && ss.ss_family == AF_INET6, "v6 literal");
}

/* ---------------------------------------------------------------- local servers */

typedef struct {
    SOCKET ls;
    int port;
    int mode;
    volatile LONG stop;
    HANDLE thread;
    volatile LONG resets;
    char last_req[2048];
} server_t;

enum { SRV_ECHO, SRV_BANNER, SRV_COUNT_THEN_REPLY, SRV_FILTERED, SRV_HTTP };

static int recv_all_until(SOCKET s, char *b, int cap, int ms)
{
    int n = 0;
    uint64_t end = now_ms() + (uint64_t)ms;
    while (n < cap && now_ms() < end) {
        fd_set r;
        FD_ZERO(&r);
        FD_SET(s, &r);
        struct timeval tv = {0, 50000};
        if (select(0, &r, NULL, NULL, &tv) <= 0) {
            if (n > 0)
                break;
            continue;
        }
        int k = recv(s, b + n, cap - n, 0);
        if (k <= 0)
            break;
        n += k;
    }
    return n;
}

static DWORD WINAPI server_conn(LPVOID p)
{
    void **a = p;
    server_t *sv = a[0];
    SOCKET c = (SOCKET)(uintptr_t)a[1];
    free(a);
    static __thread char buf[65536];
    if (sv->mode == SRV_BANNER) {
        send(c, "220 hello\r\n", 11, 0);
        int k = recv(c, buf, sizeof buf, 0);
        if (k > 0)
            send(c, buf, k, 0);
    } else if (sv->mode == SRV_ECHO) {
        for (;;) {
            int k = recv(c, buf, sizeof buf, 0);
            if (k <= 0)
                break;
            if (wire_send_all(c, buf, (size_t)k))
                break;
        }
        shutdown(c, SD_SEND);
    } else if (sv->mode == SRV_COUNT_THEN_REPLY) { /* half-close: read to EOF, then answer */
        long total = 0;
        for (;;) {
            int k = recv(c, buf, sizeof buf, 0);
            if (k <= 0)
                break;
            total += k;
        }
        char r[64];
        int n = snprintf(r, sizeof r, "got %ld", total);
        send(c, r, n, 0);
        shutdown(c, SD_SEND);
    } else if (sv->mode == SRV_FILTERED) {
        /* A stand-in filtered server: a hello carrying "blocked.test" in one piece gets a reset */
        Sleep(100);
        int k = recv_all_until(c, buf, sizeof buf, 1000);
        bool whole = false;
        for (int i = 0; i + 12 <= k; i++)
            if (!memcmp(buf + i, "blocked.test", 12))
                whole = true;
        if (whole) {
            InterlockedIncrement(&sv->resets);
            struct linger lg = {1, 0};
            setsockopt(c, SOL_SOCKET, SO_LINGER, (const char *)&lg, sizeof lg);
        } else {
            uint8_t sh[] = {0x16, 3, 3, 0, 4, 2, 0, 0, 0};
            send(c, (const char *)sh, sizeof sh, 0);
            Sleep(200);
        }
    } else if (sv->mode == SRV_HTTP) {
        int k = recv_all_until(c, sv->last_req, sizeof sv->last_req - 1, 1000);
        sv->last_req[k > 0 ? k : 0] = 0;
        const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        send(c, resp, (int)strlen(resp), 0);
        shutdown(c, SD_SEND);
        Sleep(50);
    }
    closesocket(c);
    return 0;
}

static DWORD WINAPI server_main(LPVOID p)
{
    server_t *sv = p;
    while (!sv->stop) {
        fd_set r;
        FD_ZERO(&r);
        FD_SET(sv->ls, &r);
        struct timeval tv = {0, 100000};
        if (select(0, &r, NULL, NULL, &tv) <= 0)
            continue;
        SOCKET c = accept(sv->ls, NULL, NULL);
        if (c == INVALID_SOCKET)
            continue;
        void **a = malloc(2 * sizeof(void *));
        a[0] = sv;
        a[1] = (void *)(uintptr_t)c;
        HANDLE h = CreateThread(NULL, 0, server_conn, a, 0, NULL);
        if (h)
            CloseHandle(h);
    }
    closesocket(sv->ls);
    return 0;
}

static server_t *server_start(int mode, int port)
{
    server_t *sv = calloc(1, sizeof *sv);
    sv->mode = mode;
    sv->ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons((u_short)port);
    if (bind(sv->ls, (struct sockaddr *)&a, sizeof a) || listen(sv->ls, 256)) {
        closesocket(sv->ls);
        free(sv);
        return NULL;
    }
    int al = sizeof a;
    getsockname(sv->ls, (struct sockaddr *)&a, &al);
    sv->port = ntohs(a.sin_port);
    sv->thread = CreateThread(NULL, 0, server_main, sv, 0, NULL);
    return sv;
}

static void server_stop(server_t *sv)
{
    sv->stop = 1;
    WaitForSingleObject(sv->thread, 2000);
    CloseHandle(sv->thread);
    free(sv);
}

static SOCKET tcp_connect(int port)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons((u_short)port);
    if (connect(s, (struct sockaddr *)&a, sizeof a)) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    BOOL one = TRUE;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
    DWORD to = 10000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&to, sizeof to);
    return s;
}

static bool recv_exact(SOCKET s, void *b, int n)
{
    int got = 0;
    while (got < n) {
        int k = recv(s, (char *)b + got, n - got, 0);
        if (k <= 0)
            return false;
        got += k;
    }
    return true;
}

/* A SOCKS5 connection to 127.0.0.1:[target] through the proxy. */
static SOCKET socks_open(int proxy, const char *host, int target)
{
    SOCKET s = tcp_connect(proxy);
    if (s == INVALID_SOCKET)
        return s;
    uint8_t r[16];
    send(s, "\x05\x01\x00", 3, 0);
    if (!recv_exact(s, r, 2) || r[1] != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    uint8_t req[300];
    size_t hl = strlen(host), n = 0;
    req[n++] = 5; req[n++] = 1; req[n++] = 0; req[n++] = 3; req[n++] = (uint8_t)hl;
    memcpy(req + n, host, hl);
    n += hl;
    req[n++] = (uint8_t)(target >> 8);
    req[n++] = (uint8_t)target;
    send(s, (const char *)req, (int)n, 0);
    if (!recv_exact(s, r, 10) || r[1] != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

static proxy_t *test_proxy(const char *preset, bool auto_mode, int auto_port)
{
    proxy_cfg_t c = proxy_cfg_default();
    c.port = 0;
    c.strategy = preset ? preset_by_id(preset)->s : strategy_default();
    c.auto_mode = auto_mode;
    c.use_rules = true;
    c.auto_timeout_ms = 1500;
    if (auto_port) {
        c.auto_ports[0] = auto_port;
        c.nauto_ports = 1;
    }
    return proxy_start(&c, NULL, 0);
}

TEST(socks5_and_http_connect_echo)
{
    server_t *sv = server_start(SRV_ECHO, 0);
    proxy_t *px = test_proxy("split", false, 0);
    SOCKET s = socks_open(proxy_port(px), "127.0.0.1", sv->port);
    CHECK(s != INVALID_SOCKET, "socks5 connect");
    char b[64];
    send(s, "hello", 5, 0);
    CHECK(recv_exact(s, b, 5) && !memcmp(b, "hello", 5), "echo through socks5");
    closesocket(s);

    s = tcp_connect(proxy_port(px));
    char req[128];
    int n = snprintf(req, sizeof req, "CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", sv->port, sv->port);
    send(s, req, n, 0);
    n = recv(s, b, 39, 0);
    CHECK(n == 39 && !memcmp(b, "HTTP/1.1 200", 12), "CONNECT answered");
    send(s, "world", 5, 0);
    CHECK(recv_exact(s, b, 5) && !memcmp(b, "world", 5), "echo through CONNECT");
    closesocket(s);

    s = tcp_connect(proxy_port(px)); /* SOCKS4a */
    uint8_t s4[64] = {4, 1, (uint8_t)(sv->port >> 8), (uint8_t)sv->port, 0, 0, 0, 1, 'u', 0};
    memcpy(s4 + 10, "127.0.0.1", 10);
    send(s, (const char *)s4, 20, 0);
    CHECK(recv_exact(s, b, 8) && b[1] == 0x5a, "socks4a granted");
    send(s, "x", 1, 0);
    CHECK(recv_exact(s, b, 1) && b[0] == 'x', "echo through socks4a");
    closesocket(s);
    proxy_stop(px);
    server_stop(sv);
}

TEST(plain_http_proxy_request_is_rewritten)
{
    server_t *sv = server_start(SRV_HTTP, 0);
    proxy_t *px = test_proxy("split", false, 0);
    SOCKET s = tcp_connect(proxy_port(px));
    char req[256];
    int n = snprintf(req, sizeof req, "GET http://127.0.0.1:%d/path?q=1 HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                                      "Proxy-Connection: keep-alive\r\n\r\n", sv->port, sv->port);
    send(s, req, n, 0);
    char b[256];
    n = recv_all_until(s, b, sizeof b - 1, 3000);
    b[n > 0 ? n : 0] = 0;
    CHECK(strstr(b, "200 OK") && strstr(b, "\r\n\r\nok"), "answer relayed: %s", b);
    CHECK(!strncmp(sv->last_req, "GET /path?q=1 HTTP/1.1\r\n", 24), "origin-form: %.40s", sv->last_req);
    CHECK(!str_istr(sv->last_req, "Proxy-Connection") && str_istr(sv->last_req, "Connection: close"), "proxy headers dropped");
    CHECK(str_istr(sv->last_req, "hOsT:127.0.0.1") != NULL, "HTTP trick applied: %s", sv->last_req);
    closesocket(s);
    proxy_stop(px);
    server_stop(sv);
}

TEST(server_first_protocols_work)
{
    server_t *sv = server_start(SRV_BANNER, 0);
    proxy_t *px = test_proxy("mixed", true, 0);
    SOCKET s = socks_open(proxy_port(px), "127.0.0.1", sv->port);
    char b[16];
    CHECK(s != INVALID_SOCKET && recv_exact(s, b, 11) && !memcmp(b, "220 hello\r\n", 11), "banner arrives before the app speaks");
    send(s, "QUIT", 4, 0);
    CHECK(recv_exact(s, b, 4) && !memcmp(b, "QUIT", 4), "then the app's data");
    closesocket(s);
    proxy_stop(px);
    server_stop(sv);
}

TEST(half_close_is_passed_on)
{
    server_t *sv = server_start(SRV_COUNT_THEN_REPLY, 0);
    proxy_t *px = test_proxy("split", false, 0);
    SOCKET s = socks_open(proxy_port(px), "127.0.0.1", sv->port);
    char data[100000];
    memset(data, 'z', sizeof data);
    wire_send_all(s, data, sizeof data);
    shutdown(s, SD_SEND); /* the app is done sending but still wants the answer */
    char b[64];
    int n = recv_all_until(s, b, sizeof b - 1, 5000);
    b[n > 0 ? n : 0] = 0;
    CHECK(!strcmp(b, "got 100000"), "answer after half-close: '%s'", b);
    closesocket(s);
    proxy_stop(px);
    server_stop(sv);
}

TEST(tiny_first_packet_arrives_intact)
{
    server_t *sv = server_start(SRV_ECHO, 0);
    proxy_t *px = test_proxy("disorder", false, 0);
    int ok = 0;
    for (int i = 0; i < 20; i++) {
        SOCKET s = socks_open(proxy_port(px), "127.0.0.1", sv->port);
        char msg[1001];
        for (int j = 0; j < 1001; j++)
            msg[j] = (char)('a' + (i + j) % 26);
        send(s, msg, 1, 0); /* one byte, then the rest right away */
        send(s, msg + 1, 1000, 0);
        char b[1001];
        if (recv_exact(s, b, 1001) && !memcmp(b, msg, 1001))
            ok++;
        closesocket(s);
    }
    CHECK(ok == 20, "%d/20 intact", ok);
    proxy_stop(px);
    server_stop(sv);
}

typedef struct {
    int proxy, target;
    uint32_t seed;
    bool ok;
} bulk_t;

static DWORD WINAPI bulk_main(LPVOID p)
{
    bulk_t *b = p;
    SOCKET s = socks_open(b->proxy, "127.0.0.1", b->target);
    if (s == INVALID_SOCKET)
        return 0;
    const int N = 4 << 20;
    uint8_t *out = malloc(N), *in = malloc(N);
    uint32_t x = b->seed;
    for (int i = 0; i < N; i++) {
        x = x * 1664525u + 1013904223u;
        out[i] = (uint8_t)(x >> 24);
    }
    /* write and read at the same time, like a real transfer */
    int sent = 0, got = 0;
    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);
    uint64_t end = now_ms() + 30000;
    while (got < N && now_ms() < end) {
        fd_set r, w;
        FD_ZERO(&r);
        FD_ZERO(&w);
        FD_SET(s, &r);
        if (sent < N)
            FD_SET(s, &w);
        struct timeval tv = {0, 100000};
        if (select(0, &r, sent < N ? &w : NULL, NULL, &tv) <= 0)
            continue;
        if (sent < N && FD_ISSET(s, &w)) {
            int k = send(s, (const char *)out + sent, MIN(65536, N - sent), 0);
            if (k > 0)
                sent += k;
        }
        if (FD_ISSET(s, &r)) {
            int k = recv(s, (char *)in + got, N - got, 0);
            if (k <= 0)
                break;
            got += k;
        }
    }
    b->ok = got == N && !memcmp(in, out, N);
    free(out);
    free(in);
    closesocket(s);
    return 0;
}

TEST(parallel_bulk_transfers_are_intact)
{
    server_t *sv = server_start(SRV_ECHO, 0);
    proxy_t *px = test_proxy("mixed", false, 0);
    bulk_t b[32];
    HANDLE h[32];
    uint64_t t = now_ms();
    for (int i = 0; i < 32; i++) {
        b[i] = (bulk_t){proxy_port(px), sv->port, (uint32_t)i * 7919u + 1, false};
        h[i] = CreateThread(NULL, 0, bulk_main, &b[i], 0, NULL);
    }
    WaitForMultipleObjects(32, h, TRUE, 60000);
    int ok = 0;
    for (int i = 0; i < 32; i++) {
        ok += b[i].ok;
        CloseHandle(h[i]);
    }
    uint64_t ms = now_ms() - t;
    proxy_stats_t st;
    proxy_get_stats(px, &st);
    printf("  32 x 4 MB echoed in %llu ms (%.0f MB/s each way)\n", (unsigned long long)ms, 128.0 / (ms / 1000.0));
    CHECK(ok == 32, "%d/32 transfers intact", ok);
    CHECK(st.up >= 128ull << 20 && st.down >= 128ull << 20, "traffic counted");
    proxy_stop(px);
    server_stop(sv);
}

TEST(auto_mode_recovers_and_remembers)
{
    automem_clear();
    server_t *sv = server_start(SRV_FILTERED, 0);
    /* preferred: no tricks, which the stand-in filter resets; auto mode must move on and learn */
    proxy_t *px = test_proxy(NULL, true, sv->port);
    SOCKET s = socks_open(proxy_port(px), "127.0.0.1", sv->port);
    uint8_t hello[1024];
    size_t n = tls_build_hello("blocked.test", false, hello, sizeof hello);
    wire_send_all(s, hello, n);
    uint8_t b[16];
    CHECK(recv_exact(s, b, 9) && b[0] == 0x16, "the app gets the real answer");
    closesocket(s);
    CHECK(sv->resets >= 1, "the first try was reset (%ld)", sv->resets);
    strategy_t learned;
    CHECK(automem_get("blocked.test", &learned) && !strategy_passthrough(&learned), "the working method is remembered");
    LONG before = sv->resets;
    s = socks_open(proxy_port(px), "127.0.0.1", sv->port);
    n = tls_build_hello("blocked.test", true, hello, sizeof hello);
    wire_send_all(s, hello, n);
    CHECK(recv_exact(s, b, 9) && b[0] == 0x16, "second connection works");
    CHECK(sv->resets == before, "and starts with the learned method (no new reset)");
    closesocket(s);

    /* an open site needs one connection and nothing is learned */
    s = socks_open(proxy_port(px), "127.0.0.1", sv->port);
    n = tls_build_hello("open.test", false, hello, sizeof hello);
    wire_send_all(s, hello, n);
    CHECK(recv_exact(s, b, 9) && b[0] == 0x16, "open site");
    CHECK(!automem_get("open.test", &learned), "nothing learned for an open site");
    closesocket(s);

    /* a pinned site skips auto mode: "No tricks" gets the reset through to the app */
    rule_t r = {"blocked.test", RULE_DIRECT};
    rules_set(&r, 1);
    before = sv->resets;
    s = socks_open(proxy_port(px), "127.0.0.1", sv->port);
    n = tls_build_hello("blocked.test", false, hello, sizeof hello);
    wire_send_all(s, hello, n);
    CHECK(!recv_exact(s, b, 1), "pinned 'No tricks' is not retried");
    CHECK(sv->resets == before + 1, "exactly one attempt");
    closesocket(s);
    rules_set(NULL, 0);
    automem_clear();
    proxy_stop(px);
    server_stop(sv);
}

TEST(memory_round_trip)
{
    automem_clear();
    automem_remember("a.com", &preset_by_id("tls13")->s);
    automem_remember("b.org", &preset_by_id("fake")->s);
    size_t n;
    char *d = automem_dump(&n);
    automem_clear();
    automem_load(d);
    free(d);
    strategy_t s;
    CHECK(automem_count() == 2 && automem_get("b.org", &s) && strategy_eq(&s, &preset_by_id("fake")->s), "saved and loaded");
    strategy_t order[6], pref = preset_by_id("split")->s;
    int k = automem_order("a.com", &pref, order, 6);
    CHECK(k == 6 && strategy_eq(&order[0], &preset_by_id("tls13")->s) && strategy_eq(&order[1], &pref), "learned first, then preferred");
    automem_clear();
}

int main(void)
{
    WSADATA w;
    WSAStartup(MAKEWORD(2, 2), &w);
    log_init();
    g_log_level = 0;
    presets_init();
    dns_init();
    RUN(every_preset_keeps_the_handshake_bytes);
    RUN(record_split_lands_inside_the_name);
    RUN(decoy_names);
    RUN(http_tricks);
    RUN(unknown_protocols_pass_through);
    RUN(strategies_encode_like_android);
    RUN(decoy_range);
    RUN(site_rules);
    RUN(auto_check);
    RUN(dns_wire_format);
    RUN(memory_round_trip);
    RUN(socks5_and_http_connect_echo);
    RUN(plain_http_proxy_request_is_rewritten);
    RUN(server_first_protocols_work);
    RUN(half_close_is_passed_on);
    RUN(tiny_first_packet_arrives_intact);
    RUN(parallel_bulk_transfers_are_intact);
    RUN(auto_mode_recovers_and_remembers);
    printf("\n%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
