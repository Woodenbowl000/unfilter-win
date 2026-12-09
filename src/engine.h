/* Unfilter engine: the same design as the Android app (core Kotlin + jni/unfilter C), in C for Windows. */
#pragma once
#include "common.h"

/* ------------------------------------------------------------------ strategy (Strategy.kt) */

/* How one piece of the first packet is sent. */
typedef enum {
    M_NONE = 0,  /* plain send */
    M_SPLIT,     /* its own TCP segment */
    M_DISORDER,  /* sent with TTL 1: dies at the first router, the kernel resends it later, out of order */
    M_OOB,       /* plus one urgent byte the server's TCP stack throws away */
    M_DISOOB,    /* DISORDER and OOB together */
    M_FAKE,      /* a decoy first (low TTL), then the kernel's retransmission carries the real bytes */
} method_t;

typedef enum { A_START = 0, A_HOST, A_HOST_MID, A_HOST_END } anchor_t;
typedef struct { int offset; anchor_t anchor; } pos_t;
typedef struct { method_t method; pos_t pos; } cut_t;

#define MAX_CUTS 8
#define MAX_RECS 8
#define AUTO_TTL 0

typedef struct {
    int ncuts;
    cut_t cuts[MAX_CUTS];
    int nrecs;
    pos_t recs[MAX_RECS]; /* TLS record fragmentation points (Niere et al., IEEE S&P 2025) */
    bool http;            /* HTTP: "Host: x" -> "hOsT:x" */
    int ttl;              /* TTL for DISORDER pieces */
    int fake_ttl;         /* TTL for decoys; AUTO_TTL = measured per server */
    bool rv13;            /* record-layer version 0x0304 */
} strategy_t;

strategy_t strategy_default(void);
bool strategy_eq(const strategy_t *a, const strategy_t *b);
bool strategy_passthrough(const strategy_t *s);
bool strategy_needs_distance(const strategy_t *s);
strategy_t strategy_for_server(const strategy_t *s, int hops);
/* Same text format as the Android app ("cuts=SPLIT@HOST+1;tlsrec=HOST+1;http=1"). */
void strategy_encode(const strategy_t *s, char *out, size_t cap);
bool strategy_decode(const char *in, strategy_t *s);
void strategy_describe(const strategy_t *s, char *out, size_t cap);

typedef struct {
    const char *id, *name, *blurb;
    strategy_t s;
} preset_t;

void presets_init(void);
int preset_count(void);
const preset_t *preset_at(int i);
const preset_t *preset_by_id(const char *id);
int preset_index(const char *id);
/* What auto mode falls back on after the chosen method. */
int auto_fallbacks(strategy_t *out, int max);
#define DEFAULT_PRESET "disorder13"

/* ------------------------------------------------------------------ desync (Desync.kt) */

bool tls_is_client_hello(const uint8_t *b, size_t n);
size_t tls_record_size(const uint8_t *b);
bool tls_find_sni(const uint8_t *b, size_t n, int *off, int *len);
uint8_t *tls_fragment(const uint8_t *b, size_t n, const int *at, int nat, int version, size_t *outn);
/* A complete, ordinary ClientHello (TLS 1.2/1.3) for [sni]; with sni_last the name extension comes last. */
size_t tls_build_hello(const char *sni, bool sni_last, uint8_t *out, size_t cap);

bool http_is_request(const uint8_t *b, size_t n);
bool http_find_host(const uint8_t *b, size_t n, int *off, int *len);
uint8_t *http_disguise(const uint8_t *b, size_t n, size_t *outn);

bool decoy_name_of_length(int len, char *out);
uint8_t *decoy_make(const uint8_t *b, size_t n, int hoff, int hlen, bool tls);
void decoy_scramble(uint8_t *b, size_t n, int hoff, int hlen);

/* The site name the first packet asks for (SNI or Host), lower-case. */
bool site_name(const uint8_t *b, size_t n, char *out, size_t cap);

typedef struct { size_t off, len; method_t method; } segment_t;
typedef struct {
    uint8_t *buf;  /* the bytes to send (possibly re-framed) */
    uint8_t *fake; /* same size as buf, the decoy (or NULL) */
    size_t n;
    int count;
    segment_t seg[MAX_CUTS + 1];
} plan_t;

void plan_make(const uint8_t *in, size_t n, const strategy_t *s, plan_t *pl);
void plan_free(plan_t *pl);

/* ------------------------------------------------------------------ wire (SocketWire + fake.c) */

int wire_send_all(SOCKET s, const void *b, size_t n);
int wire_send_oob(SOCKET s, const uint8_t *b, size_t n);
void wire_set_ttl(SOCKET s, int ttl);
int wire_get_ttl(SOCKET s);
/* Sends [fake] with [ttl], then makes the retransmission of that range carry [real]. -1 = nothing sent. */
int wire_send_fake(SOCKET s, const uint8_t *real, const uint8_t *fake, size_t n, int ttl, int def_ttl);
int wire_send_plan(SOCKET s, const plan_t *pl, const strategy_t *st);

/* ------------------------------------------------------------------ hops (Hops.kt) */

#define HOPS_FALLBACK_TTL 8
int hops_measure(const struct sockaddr *addr, int alen, int timeout_ms);
int hops_distance(const struct sockaddr *addr, int alen); /* cached; -1 = unknown */
int hops_decoy_ttl(int hops);                             /* -1 = too close for a decoy */

/* ------------------------------------------------------------------ dns (Dns.kt) */

typedef enum { DNS_CLOUDFLARE, DNS_GOOGLE, DNS_QUAD9, DNS_ADGUARD, DNS_PLAIN, DNS_SYSTEM, DNS_MODE_COUNT } dns_mode_t;

#define MAX_ADDRS 8
typedef struct {
    struct sockaddr_storage a[MAX_ADDRS];
    int len[MAX_ADDRS];
    int n;
} addrs_t;

const char *dns_mode_name(int m);
const char *dns_mode_blurb(int m);
int dns_mode_by_name(const char *name);
void dns_init(void);
void dns_set_mode(int m);
int dns_get_mode(void);
void dns_flush(void);
int dns_resolve(const char *name, int port, addrs_t *out);
bool ip_literal(const char *s, int port, struct sockaddr_storage *ss, int *len);
size_t dns_build_query(const char *name, int type, uint8_t *out, size_t cap);
int dns_parse_answer(const uint8_t *r, size_t n, addrs_t *out, uint32_t *min_ttl);
void addr_to_str(const struct sockaddr *a, char *out, size_t cap);

/* ------------------------------------------------------------------ auto mode (Auto.kt) */

typedef struct {
    bool tls;
    char host[256];
} autocheck_t;

bool autocheck_of(const uint8_t *first, size_t n, autocheck_t *c);
/* NULL if the answer looks like the real server, else why it counts as blocked. */
const char *autocheck_problem(const autocheck_t *c, const uint8_t *b, int n, char *why, size_t cap);
void base_domain(const char *h, char *out, size_t cap);

typedef struct { char site[256]; strategy_t s; } learned_t;
void automem_init(void);
bool automem_get(const char *site, strategy_t *out);
void automem_remember(const char *site, const strategy_t *s);
void automem_forget(const char *site);
void automem_clear(void);
int automem_count(void);
int automem_list(learned_t *out, int max);
int automem_order(const char *site, const strategy_t *preferred, strategy_t *out, int max);
char *automem_dump(size_t *len);
void automem_load(const char *text);
extern volatile LONG automem_changes;

/* ------------------------------------------------------------------ site rules (SiteRules.kt) */

#define RULE_DIRECT "direct"
typedef struct { char site[256]; char value[300]; } rule_t;
void rules_init(void);
void rules_set(const rule_t *r, int n);
int rules_get(rule_t *out, int max);
int rules_count(void);
bool rules_match(const char *host, strategy_t *out);
void rules_normalize(const char *in, char *out, size_t cap);
bool rules_resolve_value(const char *value, strategy_t *out);
void rules_value_for(const strategy_t *s, char *out, size_t cap);
void rules_describe_value(const char *value, char *out, size_t cap);
void rules_set_custom(const strategy_t *s);
char *rules_dump(size_t *len);
void rules_load(const char *text);

/* ------------------------------------------------------------------ relay (relay.c on Android: epoll+splice; here IOCP) */

typedef struct relay relay_t;
relay_t *relay_create(void);
/* Takes ownership of both sockets (closes them on failure too). */
int relay_add(relay_t *r, SOCKET a, SOCKET b);
void relay_stats(relay_t *r, uint64_t *up, uint64_t *down, long *active);
void relay_destroy(relay_t *r);

/* ------------------------------------------------------------------ proxy (ProxyServer.kt) */

typedef struct {
    int port;               /* 0 = any free port */
    strategy_t strategy;
    bool auto_mode;
    bool use_rules;
    bool native_relay;
    int auto_timeout_ms;
    int auto_ports[4];      /* ports where the app always speaks first; auto mode may retry them */
    int nauto_ports;
} proxy_cfg_t;

typedef struct {
    uint64_t up, down;
    long connecting, relayed;
} proxy_stats_t;

typedef struct proxy proxy_t;
proxy_cfg_t proxy_cfg_default(void);
proxy_t *proxy_start(const proxy_cfg_t *cfg, char *err, size_t cap);
int proxy_port(proxy_t *p);
void proxy_set_strategy(proxy_t *p, const strategy_t *s);
void proxy_set_auto(proxy_t *p, bool on);
void proxy_get_stats(proxy_t *p, proxy_stats_t *st);
void proxy_stop(proxy_t *p);

/* ------------------------------------------------------------------ Windows proxy setting */

bool sysproxy_enable(int port);
bool sysproxy_disable(void);
bool sysproxy_is_ours(int port);
void sysproxy_recover(void);

/* ------------------------------------------------------------------ finder (Finder.kt) */

#define FINDER_MAX_SITES 16
#define FINDER_MAX_ROWS 32

typedef struct {
    int preset; /* index into presets, -1 = without Unfilter */
    bool ok[FINDER_MAX_SITES];
    int score;
} finder_row_t;

typedef struct {
    int nsites;
    char sites[FINDER_MAX_SITES][128];
    bool unreachable[FINDER_MAX_SITES];
    finder_row_t baseline;
    finder_row_t rows[FINDER_MAX_ROWS];
    int nrows;
    int best; /* index into rows, -1 = nothing beats doing nothing */
    int nreachable;
} finder_result_t;

typedef void (*finder_cb)(void *ctx, const finder_row_t *row, int done, int total);
void finder_run(const char *const *sites, int n, finder_result_t *res, finder_cb cb, void *ctx, volatile LONG *cancel);
/* 1 = opens (valid certificate, server answers), 0 = fails, -1 = could not even connect */
int finder_probe(int proxy_port, const char *host, int timeout_ms);
/* Whether the server at [host]'s address answers a TLS hello for an unrelated, harmless name. */
bool finder_answers_other_name(const char *host);
