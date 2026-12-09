/* Finding the site name and cutting the first packet; a line-by-line port of core/Desync.kt. */
#include "engine.h"

static inline int U16(const uint8_t *b, size_t i) { return (b[i] << 8) | b[i + 1]; }

static uint8_t *dup_bytes(const uint8_t *b, size_t n)
{
    uint8_t *p = malloc(n ? n : 1);
    if (p && n)
        memcpy(p, b, n);
    return p;
}

/* ---------------------------------------------------------------- TLS */

bool tls_is_client_hello(const uint8_t *b, size_t n)
{
    return n >= 6 && b[0] == 0x16 && b[1] == 0x03 && b[5] == 0x01;
}

size_t tls_record_size(const uint8_t *b) { return 5 + (size_t)U16(b, 3); }

bool tls_find_sni(const uint8_t *b, size_t n, int *off, int *len)
{
    if (!tls_is_client_hello(b, n))
        return false;
    size_t p = 5 + 4 + 2 + 32; /* record header, handshake header, version, random */
    if (p + 1 > n) return false;
    p += 1 + b[p]; /* session id */
    if (p + 2 > n) return false;
    p += 2 + (size_t)U16(b, p); /* cipher suites */
    if (p + 1 > n) return false;
    p += 1 + b[p]; /* compression methods */
    if (p + 2 > n) return false;
    size_t end = MIN(n, p + 2 + (size_t)U16(b, p));
    p += 2;
    while (p + 4 <= end) {
        int type = U16(b, p), l = U16(b, p + 2);
        p += 4;
        if (type == 0) { /* server_name: list length(2) name type(1) name length(2) name */
            if (p + 5 > n)
                return false;
            int nl = U16(b, p + 3);
            size_t o = p + 5;
            if (o + (size_t)nl > n)
                return false;
            *off = (int)o;
            *len = nl;
            return true;
        }
        p += (size_t)l;
    }
    return false;
}

static int cmp_int(const void *a, const void *b)
{
    int x = *(const int *)a, y = *(const int *)b;
    return (x > y) - (x < y);
}

/* Sorts, removes duplicates, keeps values in [lo, hi). */
static int clean_positions(int *v, int n, int lo, int hi)
{
    int m = 0;
    for (int i = 0; i < n; i++)
        if (v[i] >= lo && v[i] < hi)
            v[m++] = v[i];
    qsort(v, (size_t)m, sizeof *v, cmp_int);
    int k = 0;
    for (int i = 0; i < m; i++)
        if (k == 0 || v[k - 1] != v[i])
            v[k++] = v[i];
    return k;
}

/*
 * Rebuilds the first record of [b] as several records, cut at [at] (absolute offsets inside that record's
 * body). With [version] >= 0 every record header carries that version. Bytes after the first record stay.
 */
uint8_t *tls_fragment(const uint8_t *b, size_t n, const int *at, int nat, int version, size_t *outn)
{
    size_t end = MIN(tls_record_size(b), n);
    int cuts[MAX_RECS];
    int nc = 0;
    for (int i = 0; i < nat && nc < MAX_RECS; i++)
        cuts[nc++] = at[i];
    nc = clean_positions(cuts, nc, 6, (int)end);
    int bounds[MAX_RECS + 2];
    int nb = 0;
    bounds[nb++] = 5;
    for (int i = 0; i < nc; i++)
        bounds[nb++] = cuts[i];
    bounds[nb++] = (int)end;

    uint8_t *out = malloc(n + 5 * (size_t)(nb - 2));
    size_t o = 0;
    for (int i = 0; i < nb - 1; i++) {
        int len = bounds[i + 1] - bounds[i];
        out[o++] = b[0];
        if (version >= 0) {
            out[o++] = (uint8_t)(version >> 8);
            out[o++] = (uint8_t)version;
        } else {
            out[o++] = b[1];
            out[o++] = b[2];
        }
        out[o++] = (uint8_t)(len >> 8);
        out[o++] = (uint8_t)len;
        memcpy(out + o, b + bounds[i], (size_t)len);
        o += (size_t)len;
    }
    memcpy(out + o, b + end, n - end);
    o += n - end;
    *outn = o;
    return out;
}

size_t tls_build_hello(const char *sni, bool sni_last, uint8_t *out, size_t cap)
{
    uint8_t ext[1024];
    size_t e = 0;
    size_t sl = strlen(sni);
    if (sl == 0 || sl > 253)
        return 0;
#define P8(v) (ext[e++] = (uint8_t)(v))
#define P16(v) do { ext[e++] = (uint8_t)((v) >> 8); ext[e++] = (uint8_t)(v); } while (0)
#define SNI() do { P16(0x0000); P16(sl + 5); P16(sl + 3); P8(0); P16(sl); memcpy(ext + e, sni, sl); e += sl; } while (0)
    if (!sni_last)
        SNI();
    P16(0x0017); P16(0);                         /* extended_master_secret */
    P16(0xff01); P16(1); P8(0);                  /* renegotiation_info */
    P16(0x000a); P16(8); P16(6); P16(0x001d); P16(0x0017); P16(0x0018); /* groups */
    P16(0x000b); P16(2); P8(1); P8(0);           /* ec_point_formats */
    P16(0x0023); P16(0);                         /* session_ticket */
    P16(0x0010); P16(11); P16(9); P8(8); memcpy(ext + e, "http/1.1", 8); e += 8; /* ALPN */
    static const uint16_t sig[] = {0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601};
    P16(0x000d); P16(2 + 2 * 8); P16(2 * 8);
    for (int i = 0; i < 8; i++)
        P16(sig[i]);
    P16(0x0033); P16(2 + 2 + 2 + 32); P16(2 + 2 + 32); P16(0x001d); P16(32); /* key_share x25519 */
    rnd_bytes(ext + e, 32);
    e += 32;
    P16(0x002d); P16(2); P8(1); P8(1);           /* psk_key_exchange_modes */
    P16(0x002b); P16(5); P8(4); P16(0x0304); P16(0x0303); /* supported_versions */
    if (sni_last)
        SNI();
#undef SNI
#undef P8
#undef P16
    static const uint16_t suites[] = {0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9,
                                      0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035};
    const size_t ns = sizeof suites / sizeof *suites;
    size_t body = 2 + 32 + 1 + 32 + 2 + 2 * ns + 2 + 2 + e;
    if (5 + 4 + body > cap)
        return 0;
    size_t o = 0;
    out[o++] = 0x16; out[o++] = 3; out[o++] = 1;
    out[o++] = (uint8_t)((4 + body) >> 8); out[o++] = (uint8_t)(4 + body);
    out[o++] = 1; out[o++] = 0; out[o++] = (uint8_t)(body >> 8); out[o++] = (uint8_t)body;
    out[o++] = 3; out[o++] = 3;
    rnd_bytes(out + o, 32); o += 32;
    out[o++] = 32; rnd_bytes(out + o, 32); o += 32;
    out[o++] = (uint8_t)((2 * ns) >> 8); out[o++] = (uint8_t)(2 * ns);
    for (size_t i = 0; i < ns; i++) {
        out[o++] = (uint8_t)(suites[i] >> 8);
        out[o++] = (uint8_t)suites[i];
    }
    out[o++] = 1; out[o++] = 0;
    out[o++] = (uint8_t)(e >> 8); out[o++] = (uint8_t)e;
    memcpy(out + o, ext, e);
    o += e;
    return o;
}

/* ---------------------------------------------------------------- HTTP */

static const char *HTTP_METHODS[] = {"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "};

bool http_is_request(const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < sizeof HTTP_METHODS / sizeof *HTTP_METHODS; i++) {
        size_t l = strlen(HTTP_METHODS[i]);
        if (n >= l && memcmp(b, HTTP_METHODS[i], l) == 0)
            return true;
    }
    return false;
}

static long host_header(const uint8_t *b, size_t n)
{
    static const char pat[] = "\r\nhost:";
    for (size_t i = 0; i + 7 <= n; i++) {
        size_t j = 0;
        for (; j < 7; j++) {
            uint8_t c = b[i + j];
            if (c >= 'A' && c <= 'Z')
                c += 32;
            if (c != (uint8_t)pat[j])
                break;
        }
        if (j == 7)
            return (long)i + 2;
    }
    return -1;
}

bool http_find_host(const uint8_t *b, size_t n, int *off, int *len)
{
    long h = host_header(b, n);
    if (h < 0)
        return false;
    size_t p = (size_t)h + 5;
    while (p < n && (b[p] == ' ' || b[p] == '\t'))
        p++;
    size_t e = p;
    while (e < n && b[e] != '\r' && b[e] != ':')
        e++;
    if (e <= p)
        return false;
    *off = (int)p;
    *len = (int)(e - p);
    return true;
}

/* "Host: x" -> "hOsT:x". Valid HTTP: header names are case-insensitive, the space is optional. */
uint8_t *http_disguise(const uint8_t *b, size_t n, size_t *outn)
{
    long h = host_header(b, n);
    uint8_t *out = dup_bytes(b, n);
    *outn = n;
    if (h < 0)
        return out;
    memcpy(out + h, "hOsT", 4);
    if ((size_t)h + 5 < n && out[h + 5] == ' ') {
        memmove(out + h + 5, out + h + 6, n - (size_t)h - 6);
        *outn = n - 1;
    }
    return out;
}

/* ---------------------------------------------------------------- decoys */

/* Harmless, widely reachable domains, longest first. */
static const char *BASES[] = {"microsoft.com", "google.com", "apple.com", "iana.org", "who.int", "w3.org"};
#define NBASES (sizeof BASES / sizeof *BASES)
static const char LETTERS[] = "abcdefghijklmnopqrstuvwxyz";

/* A plausible harmless name of exactly [len] characters (out has len+1 bytes); false for very short names. */
bool decoy_name_of_length(int len, char *out)
{
    for (size_t i = 0; i < NBASES; i++)
        if ((int)strlen(BASES[i]) == len) {
            strcpy(out, BASES[i]);
            return true;
        }
    for (size_t i = 0; i < NBASES; i++)
        if ((int)strlen(BASES[i]) + 4 == len) {
            strcpy(out, "www.");
            strcpy(out + 4, BASES[i]);
            return true;
        }
    const char *base = NULL;
    for (size_t i = 0; i < NBASES; i++)
        if (len - (int)strlen(BASES[i]) - 1 >= 1) {
            base = BASES[i];
            break;
        }
    if (!base)
        return false;
    char *p = out;
    int left = len - (int)strlen(base) - 1;
    while (left > 63) { /* DNS labels are at most 63 characters */
        for (int i = 0; i < 50; i++)
            *p++ = LETTERS[rnd_int(26)];
        *p++ = '.';
        left -= 51;
    }
    for (int i = 0; i < left; i++)
        *p++ = LETTERS[rnd_int(26)];
    *p++ = '.';
    strcpy(p, base);
    return true;
}

void decoy_scramble(uint8_t *b, size_t n, int hoff, int hlen)
{
    if (hoff < 0)
        return;
    size_t end = MIN(n, (size_t)hoff + (size_t)MAX(hlen, 0));
    for (size_t i = (size_t)hoff; i < end; i++) {
        uint8_t c = b[i];
        if (c == '.' || c == '-')
            continue;
        b[i] = (c >= '0' && c <= '9') ? (uint8_t)('0' + rnd_int(10)) : (uint8_t)LETTERS[rnd_int(26)];
    }
}

/*
 * The decoy: the real first packet with only the site name swapped for a harmless real domain of exactly the
 * same length, so every length field stays valid and the filter sees a well-formed hello (same fingerprint).
 * For TLS the client random and session id are refreshed too.
 */
uint8_t *decoy_make(const uint8_t *b, size_t n, int hoff, int hlen, bool tls)
{
    uint8_t *out = dup_bytes(b, n);
    if (hoff < 0 || hlen <= 0 || (size_t)hoff + (size_t)hlen > n) {
        decoy_scramble(out, n, hoff, hlen);
        return out;
    }
    char *name = malloc((size_t)hlen + 1);
    if (!name || !decoy_name_of_length(hlen, name)) {
        free(name);
        decoy_scramble(out, n, hoff, hlen);
        return out;
    }
    memcpy(out + hoff, name, (size_t)hlen);
    free(name);
    if (tls && tls_is_client_hello(out, n) && n >= 44) {
        rnd_bytes(out + 11, 32);
        int sid = out[43];
        if (sid >= 1 && sid <= 32 && (size_t)(44 + sid) <= MIN(n, (size_t)hoff))
            rnd_bytes(out + 44, (size_t)sid);
    }
    return out;
}

bool site_name(const uint8_t *b, size_t n, char *out, size_t cap)
{
    int off, len;
    bool ok = tls_is_client_hello(b, n) ? tls_find_sni(b, n, &off, &len)
              : http_is_request(b, n)   ? http_find_host(b, n, &off, &len)
                                        : false;
    if (!ok || len <= 0 || (size_t)len >= cap)
        return false;
    memcpy(out, b + off, (size_t)len);
    out[len] = 0;
    str_lower(out);
    return true;
}

/* ---------------------------------------------------------------- planner */

static bool resolve_pos(const pos_t *p, bool has, int hoff, int hlen, long *out)
{
    switch (p->anchor) {
    case A_START: *out = p->offset; return true;
    case A_HOST: if (!has) return false; *out = (long)hoff + p->offset; return true;
    case A_HOST_MID: if (!has) return false; *out = (long)hoff + hlen / 2 + p->offset; return true;
    case A_HOST_END: if (!has) return false; *out = (long)hoff + hlen + p->offset; return true;
    }
    return false;
}

static void plan_single(const uint8_t *in, size_t n, plan_t *pl)
{
    pl->buf = dup_bytes(in, n);
    pl->n = n;
    pl->count = 1;
    pl->seg[0].off = 0;
    pl->seg[0].len = n;
    pl->seg[0].method = M_NONE;
}

/* Cuts the client's first chunk into segments according to [s]. Unknown protocols pass through. */
void plan_make(const uint8_t *in, size_t n, const strategy_t *s, plan_t *pl)
{
    memset(pl, 0, sizeof *pl);
    bool tls = tls_is_client_hello(in, n);
    bool http = !tls && http_is_request(in, n);
    if (n == 0 || strategy_passthrough(s) || (!tls && !http)) {
        plan_single(in, n, pl);
        return;
    }
    size_t bn;
    uint8_t *buf;
    if (http && s->http) {
        buf = http_disguise(in, n, &bn);
    } else {
        buf = dup_bytes(in, n);
        bn = n;
    }
    int hoff = -1, hlen = 0;
    bool has = tls ? tls_find_sni(buf, bn, &hoff, &hlen) : http_find_host(buf, bn, &hoff, &hlen);
    if (!has) {
        hoff = -1;
        hlen = 0;
    }

    struct { long p; method_t m; } cuts[MAX_CUTS];
    int nc = 0;
    bool want_fake = false;
    for (int i = 0; i < s->ncuts; i++) {
        long p;
        if (s->cuts[i].method == M_FAKE)
            want_fake = true;
        if (resolve_pos(&s->cuts[i].pos, has, hoff, hlen, &p)) {
            cuts[nc].p = p;
            cuts[nc].m = s->cuts[i].method;
            nc++;
        }
    }
    uint8_t *fake = want_fake ? decoy_make(buf, bn, hoff, hlen, tls) : NULL;

    if (tls && (s->nrecs > 0 || s->rv13) && bn >= 5) {
        size_t rec_end = tls_record_size(buf);
        int at[MAX_RECS];
        int na = 0;
        for (int i = 0; i < s->nrecs; i++) {
            long p;
            if (resolve_pos(&s->recs[i], has, hoff, hlen, &p) && p >= 6 && p < (long)rec_end)
                at[na++] = (int)p;
        }
        na = clean_positions(at, na, 6, (int)rec_end);
        if (rec_end <= bn && (na > 0 || s->rv13)) {
            int ver = s->rv13 ? 0x0304 : -1;
            size_t nn;
            uint8_t *nb = tls_fragment(buf, bn, at, na, ver, &nn);
            if (fake) {
                size_t fnn;
                uint8_t *nf = tls_fragment(fake, bn, at, na, ver, &fnn);
                free(fake);
                fake = nf;
            }
            free(buf);
            buf = nb;
            bn = nn;
            /* Each new 5-byte header shifts what follows; a TCP cut exactly at a record split stays before
             * the new header, so that record starts its own packet */
            for (int c = 0; c < nc; c++) {
                int k = 0;
                for (int j = 0; j < na; j++)
                    if (at[j] < cuts[c].p)
                        k++;
                cuts[c].p += 5L * k;
            }
        }
    }

    /* A cut past the end (the name can be last in the hello) moves to the last byte instead of vanishing */
    int m = 0;
    for (int c = 0; c < nc; c++) {
        if (cuts[c].p >= (long)bn)
            cuts[c].p = (long)bn - 1;
        if (cuts[c].p >= 1 && cuts[c].p < (long)bn)
            cuts[m++] = cuts[c];
    }
    for (int i = 1; i < m; i++) { /* stable insertion sort */
        long p = cuts[i].p;
        method_t mm = cuts[i].m;
        int j = i - 1;
        while (j >= 0 && cuts[j].p > p) {
            cuts[j + 1] = cuts[j];
            j--;
        }
        cuts[j + 1].p = p;
        cuts[j + 1].m = mm;
    }
    int k = 0;
    for (int i = 0; i < m; i++)
        if (k == 0 || cuts[k - 1].p != cuts[i].p)
            cuts[k++] = cuts[i];

    pl->buf = buf;
    pl->fake = fake;
    pl->n = bn;
    size_t start = 0;
    for (int i = 0; i < k; i++) {
        pl->seg[pl->count].off = start;
        pl->seg[pl->count].len = (size_t)cuts[i].p - start;
        pl->seg[pl->count].method = cuts[i].m;
        pl->count++;
        start = (size_t)cuts[i].p;
    }
    pl->seg[pl->count].off = start;
    pl->seg[pl->count].len = bn - start;
    pl->seg[pl->count].method = M_NONE;
    pl->count++;
}

void plan_free(plan_t *pl)
{
    free(pl->buf);
    free(pl->fake);
    memset(pl, 0, sizeof *pl);
}
