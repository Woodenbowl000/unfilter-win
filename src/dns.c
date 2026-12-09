/*
 * Name lookups for the proxy. Many ISPs block at the DNS level too, which packet tricks can't fix, so names
 * are resolved over DNS-over-HTTPS (WinHTTP) by default, with plain DNS and then Windows as fallbacks.
 * Port of core/Dns.kt.
 */
#include "engine.h"
#include <winhttp.h>

static const struct {
    const char *name, *blurb;
    const wchar_t *host, *path;
    const char *plain;
} MODES[DNS_MODE_COUNT] = {
    {"Cloudflare", "Fast, private (encrypted)", L"1.1.1.1", L"/dns-query", "1.1.1.1"},
    {"Google", "Reliable (encrypted)", L"8.8.8.8", L"/dns-query", "8.8.8.8"},
    {"Quad9", "Blocks known malware sites (encrypted)", L"dns.quad9.net", L"/dns-query", "9.9.9.9"},
    {"AdGuard", "Blocks most ads and trackers (encrypted)", L"dns.adguard-dns.com", L"/dns-query", "94.140.14.14"},
    {"Plain DNS", "Unencrypted 1.1.1.1: your ISP can see and alter it", NULL, NULL, "1.1.1.1"},
    {"Windows DNS", "Whatever Windows uses (usually your ISP's)", NULL, NULL, NULL},
};

const char *dns_mode_name(int m) { return (m >= 0 && m < DNS_MODE_COUNT) ? MODES[m].name : "?"; }
const char *dns_mode_blurb(int m) { return (m >= 0 && m < DNS_MODE_COUNT) ? MODES[m].blurb : ""; }

int dns_mode_by_name(const char *name)
{
    for (int i = 0; i < DNS_MODE_COUNT; i++)
        if (!_stricmp(name, MODES[i].name) || (i == DNS_SYSTEM && !_stricmp(name, "system")) ||
            (i == DNS_PLAIN && !_stricmp(name, "plain")))
            return i;
    return -1;
}

static volatile LONG mode = DNS_CLOUDFLARE;
static HINTERNET session;
static HINTERNET conns[DNS_MODE_COUNT];
static SRWLOCK conn_lock = SRWLOCK_INIT;

/* ---------------------------------------------------------------- cache */

#define NBUCKETS 1024
#define MAX_ENTRIES 4000

typedef struct centry {
    char name[256];
    addrs_t a;
    uint64_t exp;
    struct centry *next;
} centry_t;

static centry_t *buckets[NBUCKETS];
static int nentries;
static SRWLOCK cache_lock = SRWLOCK_INIT;

static unsigned hash(const char *s)
{
    unsigned h = 2166136261u;
    for (; *s; s++)
        h = (h ^ (unsigned char)*s) * 16777619u;
    return h % NBUCKETS;
}

void dns_flush(void)
{
    AcquireSRWLockExclusive(&cache_lock);
    for (int i = 0; i < NBUCKETS; i++) {
        centry_t *e = buckets[i];
        while (e) {
            centry_t *n = e->next;
            free(e);
            e = n;
        }
        buckets[i] = NULL;
    }
    nentries = 0;
    ReleaseSRWLockExclusive(&cache_lock);
}

static bool cache_get(const char *name, addrs_t *out)
{
    bool hit = false;
    uint64_t now = now_ms();
    AcquireSRWLockShared(&cache_lock);
    for (centry_t *e = buckets[hash(name)]; e; e = e->next)
        if (!strcmp(e->name, name) && e->exp > now) {
            *out = e->a;
            hit = true;
            break;
        }
    ReleaseSRWLockShared(&cache_lock);
    return hit;
}

static void cache_put(const char *name, const addrs_t *a, uint32_t ttl)
{
    if (nentries > MAX_ENTRIES)
        dns_flush();
    uint32_t keep = MAX(60, MIN(ttl, 600));
    AcquireSRWLockExclusive(&cache_lock);
    unsigned h = hash(name);
    centry_t *e = buckets[h];
    while (e && strcmp(e->name, name))
        e = e->next;
    if (!e) {
        e = calloc(1, sizeof *e);
        if (!e) {
            ReleaseSRWLockExclusive(&cache_lock);
            return;
        }
        str_copy(e->name, name, sizeof e->name);
        e->next = buckets[h];
        buckets[h] = e;
        nentries++;
    }
    e->a = *a;
    e->exp = now_ms() + keep * 1000ull;
    ReleaseSRWLockExclusive(&cache_lock);
}

/* ---------------------------------------------------------------- wire format */

static inline int U16(const uint8_t *b, size_t i) { return (b[i] << 8) | b[i + 1]; }

size_t dns_build_query(const char *name, int type, uint8_t *out, size_t cap)
{
    size_t nl = strlen(name);
    if (nl == 0 || nl > 253 || cap < nl + 18)
        return 0;
    size_t o = 0;
    uint16_t id;
    rnd_bytes(&id, sizeof id);
    out[o++] = (uint8_t)(id >> 8); out[o++] = (uint8_t)id;
    out[o++] = 1; out[o++] = 0; /* recursion desired */
    out[o++] = 0; out[o++] = 1; /* one question */
    memset(out + o, 0, 6);
    o += 6;
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t l = dot ? (size_t)(dot - p) : strlen(p);
        if (l == 0 || l > 63)
            return 0;
        out[o++] = (uint8_t)l;
        memcpy(out + o, p, l);
        o += l;
        p += l;
        if (*p == '.')
            p++;
    }
    out[o++] = 0;
    out[o++] = (uint8_t)(type >> 8); out[o++] = (uint8_t)type;
    out[o++] = 0; out[o++] = 1;
    return o;
}

static size_t skip_name(const uint8_t *r, size_t n, size_t p)
{
    while (p < n) {
        uint8_t l = r[p];
        if (l == 0)
            return p + 1;
        if ((l & 0xc0) == 0xc0)
            return p + 2;
        p += (size_t)l + 1;
    }
    return n + 1;
}

int dns_parse_answer(const uint8_t *r, size_t n, addrs_t *out, uint32_t *min_ttl)
{
    if (min_ttl)
        *min_ttl = 3600;
    if (n < 12 || (r[3] & 0x0f) != 0) /* rcode != NOERROR */
        return out->n;
    size_t p = 12;
    int qd = U16(r, 4), an = U16(r, 6);
    for (int i = 0; i < qd; i++) {
        p = skip_name(r, n, p) + 4;
        if (p > n)
            return out->n;
    }
    for (int i = 0; i < an; i++) {
        p = skip_name(r, n, p);
        if (p + 10 > n)
            break;
        int type = U16(r, p), len = U16(r, p + 8);
        uint32_t ttl = ((uint32_t)r[p + 4] << 24) | ((uint32_t)r[p + 5] << 16) | ((uint32_t)r[p + 6] << 8) | r[p + 7];
        p += 10;
        if (p + (size_t)len > n)
            break;
        if (out->n < MAX_ADDRS && ((type == 1 && len == 4) || (type == 28 && len == 16))) {
            struct sockaddr_storage *ss = &out->a[out->n];
            memset(ss, 0, sizeof *ss);
            if (type == 1) {
                struct sockaddr_in *a = (struct sockaddr_in *)ss;
                a->sin_family = AF_INET;
                memcpy(&a->sin_addr, r + p, 4);
                out->len[out->n] = sizeof *a;
            } else {
                struct sockaddr_in6 *a = (struct sockaddr_in6 *)ss;
                a->sin6_family = AF_INET6;
                memcpy(&a->sin6_addr, r + p, 16);
                out->len[out->n] = sizeof *a;
            }
            out->n++;
            if (min_ttl && ttl < *min_ttl)
                *min_ttl = ttl;
        }
        p += (size_t)len;
    }
    return out->n;
}

bool ip_literal(const char *s, int port, struct sockaddr_storage *ss, int *len)
{
    memset(ss, 0, sizeof *ss);
    struct sockaddr_in *a4 = (struct sockaddr_in *)ss;
    if (inet_pton(AF_INET, s, &a4->sin_addr) == 1) {
        a4->sin_family = AF_INET;
        a4->sin_port = htons((u_short)port);
        *len = sizeof *a4;
        return true;
    }
    char tmp[64];
    const char *v6 = s;
    size_t l = strlen(s);
    if (l > 2 && s[0] == '[' && s[l - 1] == ']' && l < sizeof tmp) { /* [::1] */
        memcpy(tmp, s + 1, l - 2);
        tmp[l - 2] = 0;
        v6 = tmp;
    }
    struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)ss;
    if (strchr(v6, ':') && inet_pton(AF_INET6, v6, &a6->sin6_addr) == 1) {
        a6->sin6_family = AF_INET6;
        a6->sin6_port = htons((u_short)port);
        *len = sizeof *a6;
        return true;
    }
    return false;
}

void addr_to_str(const struct sockaddr *a, char *out, size_t cap)
{
    out[0] = 0;
    if (a->sa_family == AF_INET)
        inet_ntop(AF_INET, &((const struct sockaddr_in *)a)->sin_addr, out, cap);
    else if (a->sa_family == AF_INET6)
        inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)a)->sin6_addr, out, cap);
}

/* ---------------------------------------------------------------- transports */

void dns_init(void)
{
    if (!session) {
        session = WinHttpOpen(L"Unfilter/" UNF_VERSION_W, WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME,
                              WINHTTP_NO_PROXY_BYPASS, 0);
        if (session)
            WinHttpSetTimeouts(session, 4000, 4000, 4000, 4000);
    }
}

void dns_set_mode(int m)
{
    if (m < 0 || m >= DNS_MODE_COUNT)
        m = DNS_CLOUDFLARE;
    if (InterlockedExchange(&mode, m) != m)
        dns_flush();
}

int dns_get_mode(void) { return mode; }

static HINTERNET conn_for(int m)
{
    HINTERNET c;
    AcquireSRWLockExclusive(&conn_lock);
    if (!conns[m] && session)
        conns[m] = WinHttpConnect(session, MODES[m].host, INTERNET_DEFAULT_HTTPS_PORT, 0);
    c = conns[m];
    ReleaseSRWLockExclusive(&conn_lock);
    return c;
}

static int doh(int m, const uint8_t *q, size_t qn, uint8_t *out, size_t cap)
{
    HINTERNET c = conn_for(m);
    if (!c)
        return -1;
    HINTERNET r = WinHttpOpenRequest(c, L"POST", MODES[m].path, NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                     WINHTTP_FLAG_SECURE);
    if (!r)
        return -1;
    int n = -1;
    static const wchar_t hdr[] = L"Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n";
    if (WinHttpSendRequest(r, hdr, (DWORD)-1L, (LPVOID)q, (DWORD)qn, (DWORD)qn, 0) && WinHttpReceiveResponse(r, NULL)) {
        DWORD status = 0, sz = sizeof status;
        WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                            &status, &sz, WINHTTP_NO_HEADER_INDEX);
        if (status == 200) {
            n = 0;
            DWORD got = 0;
            while ((size_t)n < cap && WinHttpReadData(r, out + n, (DWORD)(cap - (size_t)n), &got) && got > 0)
                n += (int)got;
        }
    }
    WinHttpCloseHandle(r);
    return n;
}

static int udp_query(const char *server, const uint8_t *q, size_t qn, uint8_t *out, size_t cap)
{
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET)
        return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(53);
    inet_pton(AF_INET, server, &a.sin_addr);
    int n = -1;
    if (sendto(s, (const char *)q, (int)qn, 0, (struct sockaddr *)&a, sizeof a) == (int)qn) {
        uint64_t end = now_ms() + 3000;
        for (;;) {
            uint64_t now = now_ms();
            if (now >= end)
                break;
            fd_set r;
            FD_ZERO(&r);
            FD_SET(s, &r);
            long w = (long)(end - now);
            struct timeval tv = {w / 1000, (w % 1000) * 1000};
            if (select(0, &r, NULL, NULL, &tv) <= 0)
                break;
            int k = recv(s, (char *)out, (int)cap, 0);
            if (k >= 12 && out[0] == q[0] && out[1] == q[1]) {
                n = k;
                break;
            }
            if (k < 0)
                break;
        }
    }
    closesocket(s);
    return n;
}

static int system_resolve(const char *name, addrs_t *out)
{
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(name, NULL, &hints, &res) != 0)
        return 0;
    /* IPv4 first: many networks have no working IPv6 */
    for (int pass = 0; pass < 2; pass++)
        for (struct addrinfo *ai = res; ai && out->n < MAX_ADDRS; ai = ai->ai_next)
            if ((pass == 0) == (ai->ai_family == AF_INET) && (size_t)ai->ai_addrlen <= sizeof(struct sockaddr_storage)) {
                memcpy(&out->a[out->n], ai->ai_addr, ai->ai_addrlen);
                out->len[out->n] = (int)ai->ai_addrlen;
                out->n++;
            }
    freeaddrinfo(res);
    return out->n;
}

static void set_port(addrs_t *a, int port)
{
    for (int i = 0; i < a->n; i++) {
        if (a->a[i].ss_family == AF_INET)
            ((struct sockaddr_in *)&a->a[i])->sin_port = htons((u_short)port);
        else
            ((struct sockaddr_in6 *)&a->a[i])->sin6_port = htons((u_short)port);
    }
}

int dns_resolve(const char *name_in, int port, addrs_t *out)
{
    memset(out, 0, sizeof *out);
    if (ip_literal(name_in, port, &out->a[0], &out->len[0])) {
        out->n = 1;
        return 1;
    }
    char name[256];
    str_copy(name, name_in, sizeof name);
    str_lower(name);
    size_t nl = strlen(name);
    while (nl > 0 && name[nl - 1] == '.')
        name[--nl] = 0;
    if (!nl)
        return 0;
    if (cache_get(name, out)) {
        set_port(out, port);
        return out->n;
    }
    int m = mode;
    uint32_t ttl = 300;
    const char *how = "Windows";
    if (m != DNS_SYSTEM) {
        uint8_t q[300], ans[4096];
        for (int t = 0; t < 2 && out->n == 0; t++) {
            int type = t == 0 ? 1 : 28; /* A first, then AAAA */
            size_t qn = dns_build_query(name, type, q, sizeof q);
            if (!qn)
                break;
            int an = -1;
            if (MODES[m].host) {
                an = doh(m, q, qn, ans, sizeof ans);
                how = "DoH";
            }
            if (an < 12) {
                an = udp_query(MODES[m].plain, q, qn, ans, sizeof ans);
                how = "UDP";
            }
            if (an >= 12) {
                uint32_t t2;
                dns_parse_answer(ans, (size_t)an, out, &t2);
                ttl = t2;
            }
        }
    }
    if (out->n == 0) {
        system_resolve(name, out);
        how = "Windows";
    }
    if (out->n > 0) {
        cache_put(name, out, ttl);
        char a[64];
        addr_to_str((struct sockaddr *)&out->a[0], a, sizeof a);
        vlog("dns %s -> %s (%s)", name, a, how);
    } else {
        ulog("dns: %s not found", name);
    }
    set_port(out, port);
    return out->n;
}
