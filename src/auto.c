/*
 * Auto mode (core/Auto.kt). When a connection made with one method gets blocked, the proxy quietly reconnects
 * and replays the app's first packet with the next method. It can, because it holds back the server's first
 * answer until it has looked at it, so the app never sees the failed attempts. Only first packets that are
 * safe to send twice take part: a TLS ClientHello, or a plain-HTTP GET/HEAD.
 */
#include "engine.h"

bool autocheck_of(const uint8_t *first, size_t n, autocheck_t *c)
{
    memset(c, 0, sizeof *c);
    int off, len;
    if (tls_is_client_hello(first, n)) {
        c->tls = true;
        if (tls_find_sni(first, n, &off, &len) && (size_t)len < sizeof c->host) {
            memcpy(c->host, first + off, (size_t)len);
            c->host[len] = 0;
        }
        return true;
    }
    if (http_is_request(first, n) && ((n >= 4 && !memcmp(first, "GET ", 4)) || (n >= 5 && !memcmp(first, "HEAD ", 5)))) {
        c->tls = false;
        if (http_find_host(first, n, &off, &len) && (size_t)len < sizeof c->host) {
            memcpy(c->host, first + off, (size_t)len);
            c->host[len] = 0;
        }
        return true;
    }
    return false;
}

/* "m.youtube.com" -> "youtube.com". Good enough to tell "same site" from "somewhere else". */
void base_domain(const char *h, char *out, size_t cap)
{
    char t[256];
    str_copy(t, h, sizeof t);
    size_t n = strlen(t);
    while (n > 0 && t[n - 1] == '.')
        t[--n] = 0;
    str_lower(t);
    const char *p = t + n;
    int dots = 0;
    while (p > t) {
        if (p[-1] == '.' && ++dots == 2)
            break;
        p--;
    }
    str_copy(out, p, cap);
}

const char *autocheck_problem(const autocheck_t *c, const uint8_t *b, int n, char *why, size_t cap)
{
    if (n <= 0)
        return "closed before answering";
    if (c->tls) {
        if (b[0] == 0x16)
            return NULL; /* ServerHello */
        if (b[0] == 0x15)
            return "TLS alert";
        return "not a TLS answer";
    }
    size_t m = MIN((size_t)n, (size_t)4096);
    char head[4097];
    memcpy(head, b, m);
    head[m] = 0;
    if (strncmp(head, "HTTP/", 5) != 0)
        return "not an HTTP answer";
    const char *sp = strchr(head, ' ');
    if (!sp || !(sp[1] >= '0' && sp[1] <= '9') || !(sp[2] >= '0' && sp[2] <= '9') || !(sp[3] >= '0' && sp[3] <= '9'))
        return NULL;
    int code = (sp[1] - '0') * 100 + (sp[2] - '0') * 10 + (sp[3] - '0');
    if (code < 300 || code > 399)
        return NULL;
    /* Filters redirect blocked sites to a warning page on another domain */
    const char *loc = NULL;
    for (const char *line = head; line && *line;) {
        if (str_iprefix(line, "location:")) {
            loc = line + 9;
            break;
        }
        const char *nl = strchr(line, '\n');
        line = nl ? nl + 1 : NULL;
    }
    if (!loc)
        return NULL;
    while (*loc == ' ' || *loc == '\t')
        loc++;
    const char *scheme = strstr(loc, "://");
    const char *eol = loc + strcspn(loc, "\r\n");
    if (!scheme || scheme > eol)
        return NULL; /* relative redirect: same site */
    const char *h = scheme + 3;
    size_t hl = strcspn(h, "/:\r\n");
    char to[256];
    if (hl == 0 || hl >= sizeof to || !c->host[0])
        return NULL;
    memcpy(to, h, hl);
    to[hl] = 0;
    str_lower(to);
    char b1[256], b2[256];
    base_domain(to, b1, sizeof b1);
    base_domain(c->host, b2, sizeof b2);
    if (!strcmp(b1, b2))
        return NULL;
    snprintf(why, cap, "redirect to %s", to);
    return why;
}

/* ---------------------------------------------------------------- memory of what worked per site */

#define MEM_MAX 2000
#define MEM_BUCKETS 512

typedef struct mentry {
    char site[256];
    strategy_t s;
    struct mentry *next;
} mentry_t;

static mentry_t *mem[MEM_BUCKETS];
static int mem_count;
static SRWLOCK mem_lock = SRWLOCK_INIT;
volatile LONG automem_changes;

static unsigned mhash(const char *s)
{
    unsigned h = 5381;
    for (; *s; s++)
        h = h * 33 + (unsigned char)*s;
    return h % MEM_BUCKETS;
}

void automem_init(void) {}

bool automem_get(const char *site, strategy_t *out)
{
    bool hit = false;
    AcquireSRWLockShared(&mem_lock);
    for (mentry_t *e = mem[mhash(site)]; e; e = e->next)
        if (!strcmp(e->site, site)) {
            *out = e->s;
            hit = true;
            break;
        }
    ReleaseSRWLockShared(&mem_lock);
    return hit;
}

static void remove_locked(const char *site)
{
    mentry_t **pp = &mem[mhash(site)];
    while (*pp) {
        if (!strcmp((*pp)->site, site)) {
            mentry_t *d = *pp;
            *pp = d->next;
            free(d);
            mem_count--;
            return;
        }
        pp = &(*pp)->next;
    }
}

static void put_locked(const char *site, const strategy_t *s)
{
    unsigned h = mhash(site);
    for (mentry_t *e = mem[h]; e; e = e->next)
        if (!strcmp(e->site, site)) {
            e->s = *s;
            return;
        }
    if (mem_count >= MEM_MAX) { /* full: drop any one */
        for (int i = 0; i < MEM_BUCKETS; i++)
            if (mem[i]) {
                mentry_t *d = mem[i];
                mem[i] = d->next;
                free(d);
                mem_count--;
                break;
            }
    }
    mentry_t *e = calloc(1, sizeof *e);
    if (!e)
        return;
    str_copy(e->site, site, sizeof e->site);
    e->s = *s;
    e->next = mem[h];
    mem[h] = e;
    mem_count++;
}

void automem_remember(const char *site, const strategy_t *s)
{
    AcquireSRWLockExclusive(&mem_lock);
    put_locked(site, s);
    ReleaseSRWLockExclusive(&mem_lock);
    InterlockedIncrement(&automem_changes);
}

void automem_forget(const char *site)
{
    AcquireSRWLockExclusive(&mem_lock);
    int before = mem_count;
    remove_locked(site);
    bool changed = mem_count != before;
    ReleaseSRWLockExclusive(&mem_lock);
    if (changed)
        InterlockedIncrement(&automem_changes);
}

void automem_clear(void)
{
    AcquireSRWLockExclusive(&mem_lock);
    for (int i = 0; i < MEM_BUCKETS; i++) {
        while (mem[i]) {
            mentry_t *d = mem[i];
            mem[i] = d->next;
            free(d);
        }
    }
    mem_count = 0;
    ReleaseSRWLockExclusive(&mem_lock);
    InterlockedIncrement(&automem_changes);
}

int automem_count(void) { return mem_count; }

static int cmp_learned(const void *a, const void *b) { return strcmp(((const learned_t *)a)->site, ((const learned_t *)b)->site); }

int automem_list(learned_t *out, int max)
{
    int n = 0;
    AcquireSRWLockShared(&mem_lock);
    for (int i = 0; i < MEM_BUCKETS && n < max; i++)
        for (mentry_t *e = mem[i]; e && n < max; e = e->next) {
            str_copy(out[n].site, e->site, sizeof out[n].site);
            out[n].s = e->s;
            n++;
        }
    ReleaseSRWLockShared(&mem_lock);
    qsort(out, (size_t)n, sizeof *out, cmp_learned);
    return n;
}

/* Methods to try, in order: what worked last time, the user's method, then the fallbacks. */
int automem_order(const char *site, const strategy_t *preferred, strategy_t *out, int max)
{
    strategy_t cand[16];
    int nc = 0;
    if (automem_get(site, &cand[nc]))
        nc++;
    cand[nc++] = *preferred;
    nc += auto_fallbacks(cand + nc, 16 - nc);
    int n = 0;
    for (int i = 0; i < nc && n < max; i++) {
        bool dup = false;
        for (int j = 0; j < n; j++)
            if (strategy_eq(&out[j], &cand[i]))
                dup = true;
        if (!dup)
            out[n++] = cand[i];
    }
    return n;
}

/* One line per site: "name<TAB>encoded method". */
char *automem_dump(size_t *len)
{
    int max = mem_count + 16;
    learned_t *all = malloc(sizeof(learned_t) * (size_t)max);
    if (!all)
        return NULL;
    int n = automem_list(all, max);
    size_t cap = (size_t)n * 600 + 1, o = 0;
    char *out = malloc(cap);
    if (out) {
        for (int i = 0; i < n; i++) {
            char enc[300];
            strategy_encode(&all[i].s, enc, sizeof enc);
            o += (size_t)snprintf(out + o, cap - o, "%s\t%s\n", all[i].site, enc);
        }
        out[o] = 0;
    }
    free(all);
    if (len)
        *len = o;
    return out;
}

void automem_load(const char *text)
{
    if (!text)
        return;
    char *copy = _strdup(text), *save = NULL;
    AcquireSRWLockExclusive(&mem_lock);
    for (char *line = strtok_s(copy, "\r\n", &save); line; line = strtok_s(NULL, "\r\n", &save)) {
        char *tab = strchr(line, '\t');
        if (!tab || tab == line)
            continue;
        *tab = 0;
        strategy_t s;
        if (strategy_decode(tab + 1, &s))
            put_locked(line, &s);
    }
    ReleaseSRWLockExclusive(&mem_lock);
    free(copy);
}
