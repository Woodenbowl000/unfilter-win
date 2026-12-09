/* Strategies and presets; mirrors core/Strategy.kt so settings and rules use the same text format. */
#include "engine.h"
#include <stdarg.h>

static const char *MNAME[] = {"NONE", "SPLIT", "DISORDER", "OOB", "DISOOB", "FAKE"};
static const char *ANAME[] = {"START", "HOST", "HOST_MID", "HOST_END"};

strategy_t strategy_default(void)
{
    strategy_t s;
    memset(&s, 0, sizeof s);
    s.ttl = 1;
    s.fake_ttl = 8;
    return s;
}

static bool pos_eq(pos_t a, pos_t b) { return a.offset == b.offset && a.anchor == b.anchor; }

bool strategy_eq(const strategy_t *a, const strategy_t *b)
{
    if (a->ncuts != b->ncuts || a->nrecs != b->nrecs || a->http != b->http || a->ttl != b->ttl ||
        a->fake_ttl != b->fake_ttl || a->rv13 != b->rv13)
        return false;
    for (int i = 0; i < a->ncuts; i++)
        if (a->cuts[i].method != b->cuts[i].method || !pos_eq(a->cuts[i].pos, b->cuts[i].pos))
            return false;
    for (int i = 0; i < a->nrecs; i++)
        if (!pos_eq(a->recs[i], b->recs[i]))
            return false;
    return true;
}

bool strategy_passthrough(const strategy_t *s)
{
    return s->ncuts == 0 && s->nrecs == 0 && !s->http && !s->rv13;
}

bool strategy_needs_distance(const strategy_t *s)
{
    if (s->fake_ttl != AUTO_TTL)
        return false;
    for (int i = 0; i < s->ncuts; i++)
        if (s->cuts[i].method == M_FAKE)
            return true;
    return false;
}

strategy_t strategy_for_server(const strategy_t *s, int hops)
{
    strategy_t r = *s;
    if (s->fake_ttl != AUTO_TTL)
        return r;
    if (hops < 0) {
        r.fake_ttl = HOPS_FALLBACK_TTL;
        return r;
    }
    int ttl = hops_decoy_ttl(hops);
    if (ttl < 0) { /* too close for a decoy: a plain split instead */
        r.fake_ttl = HOPS_FALLBACK_TTL;
        for (int i = 0; i < r.ncuts; i++)
            if (r.cuts[i].method == M_FAKE)
                r.cuts[i].method = M_SPLIT;
        return r;
    }
    r.fake_ttl = ttl;
    return r;
}

/* ---------------------------------------------------------------- text format */

typedef struct { char *p; size_t cap, n; } sb_t;

static void sb_add(sb_t *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void sb_add(sb_t *b, const char *fmt, ...)
{
    if (b->n >= b->cap)
        return;
    va_list ap;
    va_start(ap, fmt);
    int k = vsnprintf(b->p + b->n, b->cap - b->n, fmt, ap);
    va_end(ap);
    if (k > 0)
        b->n = MIN(b->cap - 1, b->n + (size_t)k);
}

static void pos_encode(sb_t *b, pos_t p) { sb_add(b, "%s%s%d", ANAME[p.anchor], p.offset >= 0 ? "+" : "", p.offset); }

void strategy_encode(const strategy_t *s, char *out, size_t cap)
{
    sb_t b = {out, cap, 0};
    out[0] = 0;
    bool any = false;
    if (s->ncuts) {
        sb_add(&b, "cuts=");
        for (int i = 0; i < s->ncuts; i++) {
            sb_add(&b, "%s%s@", i ? "," : "", MNAME[s->cuts[i].method]);
            pos_encode(&b, s->cuts[i].pos);
        }
        any = true;
    }
    if (s->nrecs) {
        sb_add(&b, "%stlsrec=", any ? ";" : "");
        for (int i = 0; i < s->nrecs; i++) {
            if (i)
                sb_add(&b, ",");
            pos_encode(&b, s->recs[i]);
        }
        any = true;
    }
    if (s->http) { sb_add(&b, "%shttp=1", any ? ";" : ""); any = true; }
    if (s->ttl != 1) { sb_add(&b, "%sttl=%d", any ? ";" : "", s->ttl); any = true; }
    if (s->fake_ttl != 8) { sb_add(&b, "%sfttl=%d", any ? ";" : "", s->fake_ttl); any = true; }
    if (s->rv13) sb_add(&b, "%srv13=1", any ? ";" : "");
}

static bool pos_decode(const char *t, pos_t *p)
{
    const char *sign = strpbrk(t, "+-");
    if (!sign)
        return false;
    size_t al = (size_t)(sign - t);
    for (int a = 0; a < 4; a++)
        if (strlen(ANAME[a]) == al && strncmp(t, ANAME[a], al) == 0) {
            p->anchor = (anchor_t)a;
            p->offset = atoi(sign[0] == '+' ? sign + 1 : sign);
            return true;
        }
    return false;
}

bool strategy_decode(const char *in, strategy_t *out)
{
    strategy_t s = strategy_default();
    char buf[1024];
    str_copy(buf, in, sizeof buf);
    char *save1 = NULL;
    for (char *kv = strtok_s(buf, ";", &save1); kv; kv = strtok_s(NULL, ";", &save1)) {
        char *eq = strchr(kv, '=');
        if (!eq)
            continue;
        *eq = 0;
        char *k = str_trim(kv), *v = str_trim(eq + 1);
        char *save2 = NULL;
        if (!strcmp(k, "cuts")) {
            s.ncuts = 0;
            for (char *c = strtok_s(v, ",", &save2); c && s.ncuts < MAX_CUTS; c = strtok_s(NULL, ",", &save2)) {
                char *at = strchr(c, '@');
                if (!at)
                    return false;
                *at = 0;
                int m = -1;
                for (int i = 1; i < 6; i++)
                    if (!strcmp(c, MNAME[i]))
                        m = i;
                pos_t p;
                if (m < 0 || !pos_decode(at + 1, &p))
                    return false;
                s.cuts[s.ncuts].method = (method_t)m;
                s.cuts[s.ncuts].pos = p;
                s.ncuts++;
            }
        } else if (!strcmp(k, "tlsrec")) {
            s.nrecs = 0;
            for (char *c = strtok_s(v, ",", &save2); c && s.nrecs < MAX_RECS; c = strtok_s(NULL, ",", &save2)) {
                if (!pos_decode(c, &s.recs[s.nrecs]))
                    return false;
                s.nrecs++;
            }
        } else if (!strcmp(k, "http")) {
            s.http = !strcmp(v, "1");
        } else if (!strcmp(k, "ttl")) {
            s.ttl = MAX(1, MIN(64, atoi(v)));
        } else if (!strcmp(k, "fttl")) {
            s.fake_ttl = MAX(AUTO_TTL, MIN(64, atoi(v)));
        } else if (!strcmp(k, "rv13")) {
            s.rv13 = !strcmp(v, "1");
        } /* md5=1 (Android only) and unknown keys are ignored */
    }
    *out = s;
    return true;
}

static void pos_short(sb_t *b, pos_t p)
{
    switch (p.anchor) {
    case A_START: sb_add(b, "%d", p.offset); break;
    case A_HOST: sb_add(b, "host%s%d", p.offset >= 0 ? "+" : "", p.offset); break;
    case A_HOST_MID: sb_add(b, "mid"); if (p.offset) sb_add(b, "%+d", p.offset); break;
    case A_HOST_END: sb_add(b, "end"); if (p.offset) sb_add(b, "%+d", p.offset); break;
    }
}

void strategy_describe(const strategy_t *s, char *out, size_t cap)
{
    static const char *lname[] = {"none", "split", "disorder", "oob", "disoob", "fake"};
    sb_t b = {out, cap, 0};
    out[0] = 0;
    int parts = 0;
#define SEP() do { if (parts++) sb_add(&b, " \xC2\xB7 "); } while (0)
    for (int i = 0; i < s->ncuts; i++) {
        SEP();
        sb_add(&b, "%s@", lname[s->cuts[i].method]);
        pos_short(&b, s->cuts[i].pos);
        if (s->cuts[i].method == M_FAKE) {
            if (s->fake_ttl == AUTO_TTL)
                sb_add(&b, " ttl-auto");
            else
                sb_add(&b, " ttl%d", s->fake_ttl);
        }
    }
    if (s->nrecs) {
        SEP();
        sb_add(&b, "tlsrec@");
        for (int i = 0; i < s->nrecs; i++) {
            if (i)
                sb_add(&b, ",");
            pos_short(&b, s->recs[i]);
        }
    }
    if (s->rv13) { SEP(); sb_add(&b, "rec-ver1.3"); }
    if (s->http) { SEP(); sb_add(&b, "http-case"); }
    if (!parts)
        sb_add(&b, "no changes");
#undef SEP
}

/* ---------------------------------------------------------------- presets */

#define MAX_PRESETS 24
static preset_t PRESETS[MAX_PRESETS];
static int NPRESETS;

typedef struct { int n; cut_t c[MAX_CUTS]; } cuts_t;
typedef struct { int n; pos_t p[MAX_RECS]; } recs_t;

static void add(const char *id, const char *name, const char *blurb, cuts_t cuts, recs_t recs, int fake_ttl, bool rv13)
{
    strategy_t s = strategy_default();
    s.ncuts = cuts.n;
    memcpy(s.cuts, cuts.c, sizeof(cut_t) * cuts.n);
    s.nrecs = recs.n;
    memcpy(s.recs, recs.p, sizeof(pos_t) * recs.n);
    s.http = true;
    s.fake_ttl = fake_ttl;
    s.rv13 = rv13;
    preset_t *p = &PRESETS[NPRESETS++];
    p->id = id;
    p->name = name;
    p->blurb = blurb;
    p->s = s;
}

void presets_init(void)
{
    if (NPRESETS)
        return;
    const pos_t host1 = {1, A_HOST}, mid = {0, A_HOST_MID}, start1 = {1, A_START}, end1 = {1, A_HOST_END}, end0 = {0, A_HOST_END};
#define CUTS(...) ((cuts_t){sizeof((cut_t[]){__VA_ARGS__}) / sizeof(cut_t), {__VA_ARGS__}})
#define RECS(...) ((recs_t){sizeof((pos_t[]){__VA_ARGS__}) / sizeof(pos_t), {__VA_ARGS__}})
#define NOCUTS ((cuts_t){0, {{0}}})
#define NORECS ((recs_t){0, {{0}}})
#define C(m, p) ((cut_t){m, p})
    /* Ordered gentlest first: the finder prefers the earlier one when two work equally well. */
    add("split", "Split", "Sends the site name in two pieces", CUTS(C(M_SPLIT, host1)), NORECS, 8, false);
    add("split-mid", "Split in the middle", "Cuts right through the site name", CUTS(C(M_SPLIT, mid)), NORECS, 8, false);
    add("multisplit", "Split in three", "The site name travels in three separate pieces",
        CUTS(C(M_SPLIT, host1), C(M_SPLIT, mid), C(M_SPLIT, end0)), NORECS, 8, false);
    add("tlsrec", "Record split", "Splits the encrypted-hello record in two", NOCUTS, RECS(host1), 8, false);
    add("tls13", "TLS 1.3 record label", "Labels the hello as TLS 1.3; many filters stop reading", NOCUTS, NORECS, 8, true);
    add("tlsrec-multi", "Record split in three", "The site name is spread over three records", NOCUTS, RECS(host1, mid, end0), 8, false);
    add("tlsrec-tcp", "Record + packet split", "Two records, two packets, TLS 1.3 label: research-backed combo",
        CUTS(C(M_SPLIT, host1)), RECS(host1), 8, true);
    add("disorder", "Disorder", "Sends the first piece late, out of order", CUTS(C(M_DISORDER, start1)), NORECS, 8, false);
    add("disorder-host", "Disorder at name", "Out-of-order cut at the site name", CUTS(C(M_DISORDER, host1)), NORECS, 8, false);
    add("disorder13", "Disorder + TLS 1.3 label", "Late first byte and a TLS 1.3 label; accepted by Microsoft's servers too",
        CUTS(C(M_DISORDER, start1)), NORECS, 8, true);
    add("mixed", "Record split + disorder", "Strong combo that works on most networks", CUTS(C(M_DISORDER, start1)), RECS(host1), 8, false);
    add("oob", "Out-of-band byte", "Adds a junk byte the filter sees but the site ignores", CUTS(C(M_OOB, host1)), NORECS, 8, false);
    add("disoob", "Disorder + out-of-band", "Out-of-order piece carrying a junk byte", CUTS(C(M_DISOOB, host1)), NORECS, 8, false);
    /* Decoys: the right TTL depends on how far the site's server is */
    add("fake", "Fake packet", "Shows the filter a decoy for a harmless site; range measured per server",
        CUTS(C(M_FAKE, end1)), NORECS, AUTO_TTL, false);
    add("fake-far", "Fake packet, fixed range", "Decoy with the classic fixed range (8 hops)", CUTS(C(M_FAKE, end1)), NORECS, 8, false);
    add("fake-near", "Fake packet, short range", "Decoy for sites whose servers are close by", CUTS(C(M_FAKE, end1)), NORECS, 5, false);
    add("fake-nearest", "Fake packet, shortest range", "Decoy that expires almost immediately", CUTS(C(M_FAKE, end1)), NORECS, 3, false);
    add("fake-mixed", "Fake + record split", "Decoy plus a split record, for strict filters",
        CUTS(C(M_FAKE, end1)), RECS(host1), AUTO_TTL, false);
    add("heavy", "Heavy", "Every trick at once, for stubborn filters",
        CUTS(C(M_DISORDER, start1), C(M_SPLIT, mid)), RECS(host1, end0), 8, true);
#undef C
#undef CUTS
#undef RECS
#undef NOCUTS
#undef NORECS
}

int preset_count(void) { return NPRESETS; }
const preset_t *preset_at(int i) { return (i >= 0 && i < NPRESETS) ? &PRESETS[i] : NULL; }

int preset_index(const char *id)
{
    for (int i = 0; i < NPRESETS; i++)
        if (!strcmp(PRESETS[i].id, id))
            return i;
    return -1;
}

const preset_t *preset_by_id(const char *id) { return preset_at(preset_index(id)); }

int auto_fallbacks(strategy_t *out, int max)
{
    /* One of each kind, most likely to work first (record fragmentation and the TLS 1.3 label beat every
     * middlebox in Niere et al. 2025). The default (disorder13) avoids record fragmentation because many
     * Microsoft servers (login.live.com, Office, Teams, Windows Update) silently ignore a fragmented hello;
     * for a site a filter blocks, auto mode still moves on to fragmentation first. */
    static const char *ids[] = {"mixed", "tlsrec-tcp", "fake", "disorder13", "tlsrec-multi", "disorder-host", "fake-mixed", "multisplit", "disoob"};
    int n = 0;
    for (size_t i = 0; i < sizeof ids / sizeof *ids && n < max; i++) {
        const preset_t *p = preset_by_id(ids[i]);
        if (p)
            out[n++] = p->s;
    }
    return n;
}
