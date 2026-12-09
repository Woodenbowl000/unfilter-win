/*
 * The user's per-site choices (core/SiteRules.kt): a site and all its subdomains always use one method, or
 * no tricks at all. A pinned site skips auto mode. Stored as lines "site<TAB>value", where the value is
 * "direct", a preset id, "custom", or "s:" + an encoded strategy.
 */
#include "engine.h"

typedef struct {
    rule_t r;
    strategy_t s;
} crule_t;

#define MAX_RULES 1024
static crule_t rules[MAX_RULES];
static int nrules;
static strategy_t custom;
static bool have_custom;
static SRWLOCK lock = SRWLOCK_INIT;

void rules_init(void) {}

void rules_set_custom(const strategy_t *s)
{
    AcquireSRWLockExclusive(&lock);
    custom = *s;
    have_custom = true;
    for (int i = 0; i < nrules; i++)
        if (!strcmp(rules[i].r.value, "custom"))
            rules[i].s = custom;
    ReleaseSRWLockExclusive(&lock);
}

void rules_normalize(const char *in, char *out, size_t cap)
{
    char t[512];
    str_copy(t, in, sizeof t);
    char *s = str_trim(t);
    str_lower(s);
    if (!strncmp(s, "https://", 8))
        s += 8;
    else if (!strncmp(s, "http://", 7))
        s += 7;
    s[strcspn(s, "/:")] = 0;
    size_t n = strlen(s);
    while (n > 0 && s[n - 1] == '.')
        s[--n] = 0;
    if (!strncmp(s, "*.", 2))
        s += 2;
    str_copy(out, s, cap);
}

static bool resolve_locked(const char *value, strategy_t *out)
{
    if (!strcmp(value, RULE_DIRECT)) {
        *out = strategy_default();
        return true;
    }
    if (!strcmp(value, "custom")) {
        if (!have_custom)
            return false;
        *out = custom;
        return true;
    }
    if (!strncmp(value, "s:", 2))
        return strategy_decode(value + 2, out);
    const preset_t *p = preset_by_id(value);
    if (!p)
        return false;
    *out = p->s;
    return true;
}

bool rules_resolve_value(const char *value, strategy_t *out)
{
    AcquireSRWLockShared(&lock);
    bool ok = resolve_locked(value, out);
    ReleaseSRWLockShared(&lock);
    return ok;
}

void rules_value_for(const strategy_t *s, char *out, size_t cap)
{
    if (strategy_passthrough(s)) {
        str_copy(out, RULE_DIRECT, cap);
        return;
    }
    for (int i = 0; i < preset_count(); i++)
        if (strategy_eq(&preset_at(i)->s, s)) {
            str_copy(out, preset_at(i)->id, cap);
            return;
        }
    char enc[300];
    strategy_encode(s, enc, sizeof enc);
    snprintf(out, cap, "s:%s", enc);
}

void rules_describe_value(const char *value, char *out, size_t cap)
{
    if (!strcmp(value, RULE_DIRECT)) {
        str_copy(out, "No tricks", cap);
        return;
    }
    if (!strcmp(value, "custom")) {
        str_copy(out, "Custom method", cap);
        return;
    }
    const preset_t *p = preset_by_id(value);
    if (p) {
        str_copy(out, p->name, cap);
        return;
    }
    strategy_t s;
    if (!strncmp(value, "s:", 2) && strategy_decode(value + 2, &s))
        strategy_describe(&s, out, cap);
    else
        str_copy(out, "?", cap);
}

void rules_set(const rule_t *r, int n)
{
    AcquireSRWLockExclusive(&lock);
    nrules = 0;
    for (int i = 0; i < n && nrules < MAX_RULES; i++) {
        crule_t c;
        rules_normalize(r[i].site, c.r.site, sizeof c.r.site);
        str_copy(c.r.value, r[i].value, sizeof c.r.value);
        if (!c.r.site[0] || !c.r.value[0])
            continue;
        if (!resolve_locked(c.r.value, &c.s))
            continue;
        int j = 0;
        while (j < nrules && strcmp(rules[j].r.site, c.r.site))
            j++;
        rules[j] = c; /* a later rule for the same site replaces the earlier one */
        if (j == nrules)
            nrules++;
    }
    ReleaseSRWLockExclusive(&lock);
}

int rules_get(rule_t *out, int max)
{
    AcquireSRWLockShared(&lock);
    int n = MIN(max, nrules);
    for (int i = 0; i < n; i++)
        out[i] = rules[i].r;
    ReleaseSRWLockShared(&lock);
    return n;
}

int rules_count(void) { return nrules; }

/* The pinned strategy for [host]: the rule for the host itself, else for its closest parent domain. */
bool rules_match(const char *host, strategy_t *out)
{
    if (!host || !host[0] || nrules == 0)
        return false;
    char h[256];
    rules_normalize(host, h, sizeof h);
    bool found = false;
    AcquireSRWLockShared(&lock);
    const char *p = h;
    while (p && *p && !found) {
        for (int i = 0; i < nrules; i++)
            if (!strcmp(rules[i].r.site, p)) {
                *out = rules[i].s;
                found = true;
                break;
            }
        p = strchr(p, '.');
        if (p)
            p++;
    }
    ReleaseSRWLockShared(&lock);
    return found;
}

char *rules_dump(size_t *len)
{
    AcquireSRWLockShared(&lock);
    size_t cap = (size_t)nrules * 600 + 1, o = 0;
    char *out = malloc(cap);
    if (out) {
        for (int i = 0; i < nrules; i++)
            o += (size_t)snprintf(out + o, cap - o, "%s\t%s\n", rules[i].r.site, rules[i].r.value);
        out[o] = 0;
    }
    ReleaseSRWLockShared(&lock);
    if (len)
        *len = o;
    return out;
}

void rules_load(const char *text)
{
    if (!text)
        return;
    rule_t *r = calloc(MAX_RULES, sizeof *r);
    if (!r)
        return;
    int n = 0;
    char *copy = _strdup(text), *save = NULL;
    for (char *line = strtok_s(copy, "\r\n", &save); line && n < MAX_RULES; line = strtok_s(NULL, "\r\n", &save)) {
        char *tab = strchr(line, '\t');
        if (!tab)
            continue;
        *tab = 0;
        str_copy(r[n].site, line, sizeof r[n].site);
        str_copy(r[n].value, tab + 1, sizeof r[n].value);
        n++;
    }
    free(copy);
    rules_set(r, n);
    free(r);
}
