/*
 * The Windows proxy setting (Settings > Network > Proxy), which Edge, Chrome, Firefox (by default) and many
 * other apps follow. Turning Unfilter on points it at 127.0.0.1:port; the previous setting is saved in
 * settings.ini and restored on turn-off, and also at the next start if Unfilter was killed while on.
 */
#include "engine.h"
#include "config.h"
#include <wininet.h>

static const wchar_t BYPASS[] =
    L"localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;"
    L"172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;169.254.*;<local>";

typedef struct {
    DWORD flags;
    wchar_t server[1024], bypass[2048], pac[2048];
} state_t;

static void copy_free(wchar_t *dst, size_t cap, LPWSTR src)
{
    dst[0] = 0;
    if (src) {
        wcsncpy(dst, src, cap - 1);
        dst[cap - 1] = 0;
        GlobalFree(src);
    }
}

static bool get_state(state_t *st)
{
    INTERNET_PER_CONN_OPTIONW o[4];
    memset(o, 0, sizeof o);
    o[0].dwOption = INTERNET_PER_CONN_FLAGS;
    o[1].dwOption = INTERNET_PER_CONN_PROXY_SERVER;
    o[2].dwOption = INTERNET_PER_CONN_PROXY_BYPASS;
    o[3].dwOption = INTERNET_PER_CONN_AUTOCONFIG_URL;
    INTERNET_PER_CONN_OPTION_LISTW l;
    memset(&l, 0, sizeof l);
    l.dwSize = sizeof l;
    l.dwOptionCount = 4;
    l.pOptions = o;
    DWORD sz = sizeof l;
    if (!InternetQueryOptionW(NULL, INTERNET_OPTION_PER_CONNECTION_OPTION, &l, &sz))
        return false;
    st->flags = o[0].Value.dwValue;
    copy_free(st->server, 1024, o[1].Value.pszValue);
    copy_free(st->bypass, 2048, o[2].Value.pszValue);
    copy_free(st->pac, 2048, o[3].Value.pszValue);
    return true;
}

static bool set_state(const state_t *st)
{
    INTERNET_PER_CONN_OPTIONW o[4];
    memset(o, 0, sizeof o);
    o[0].dwOption = INTERNET_PER_CONN_FLAGS;
    o[0].Value.dwValue = st->flags;
    o[1].dwOption = INTERNET_PER_CONN_PROXY_SERVER;
    o[1].Value.pszValue = (LPWSTR)st->server;
    o[2].dwOption = INTERNET_PER_CONN_PROXY_BYPASS;
    o[2].Value.pszValue = (LPWSTR)st->bypass;
    o[3].dwOption = INTERNET_PER_CONN_AUTOCONFIG_URL;
    o[3].Value.pszValue = (LPWSTR)st->pac;
    INTERNET_PER_CONN_OPTION_LISTW l;
    memset(&l, 0, sizeof l);
    l.dwSize = sizeof l;
    l.dwOptionCount = 4;
    l.pOptions = o;
    BOOL ok = InternetSetOptionW(NULL, INTERNET_OPTION_PER_CONNECTION_OPTION, &l, sizeof l);
    /* tell running browsers */
    InternetSetOptionW(NULL, INTERNET_OPTION_SETTINGS_CHANGED, NULL, 0);
    InternetSetOptionW(NULL, INTERNET_OPTION_REFRESH, NULL, 0);
    return ok != FALSE;
}

static void ours(int port, wchar_t *out, size_t cap) { _snwprintf(out, cap, L"127.0.0.1:%d", port); }

bool sysproxy_is_ours(int port)
{
    state_t st;
    wchar_t me[64];
    ours(port, me, 64);
    return get_state(&st) && (st.flags & PROXY_TYPE_PROXY) && !wcscmp(st.server, me);
}

static bool looks_like_ours(const state_t *st)
{
    return (st->flags & PROXY_TYPE_PROXY) && !wcsncmp(st->server, L"127.0.0.1:", 10) && config_get_int(L"backup", L"saved", 0);
}

bool sysproxy_enable(int port)
{
    state_t cur;
    if (!get_state(&cur))
        return false;
    wchar_t me[64];
    ours(port, me, 64);
    bool already = (cur.flags & PROXY_TYPE_PROXY) && !wcscmp(cur.server, me);
    if (!already && !looks_like_ours(&cur)) { /* remember what the user had */
        config_set_int(L"backup", L"flags", (int)cur.flags);
        config_set_str(L"backup", L"server", cur.server);
        config_set_str(L"backup", L"bypass", cur.bypass);
        config_set_str(L"backup", L"pac", cur.pac);
        config_set_int(L"backup", L"saved", 1);
    }
    state_t st;
    memset(&st, 0, sizeof st);
    st.flags = PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY; /* a manual proxy wins only without auto-config */
    wcscpy(st.server, me);
    wcscpy(st.bypass, BYPASS);
    bool ok = set_state(&st);
    ulog("Windows proxy %s: %ls", ok ? "set" : "could not be set", me);
    return ok;
}

bool sysproxy_disable(void)
{
    state_t st;
    memset(&st, 0, sizeof st);
    if (config_get_int(L"backup", L"saved", 0)) {
        st.flags = (DWORD)config_get_int(L"backup", L"flags", PROXY_TYPE_DIRECT);
        config_get_str(L"backup", L"server", st.server, 1024);
        config_get_str(L"backup", L"bypass", st.bypass, 2048);
        config_get_str(L"backup", L"pac", st.pac, 2048);
    } else {
        st.flags = PROXY_TYPE_DIRECT;
    }
    if (!(st.flags & (PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY | PROXY_TYPE_AUTO_PROXY_URL | PROXY_TYPE_AUTO_DETECT)))
        st.flags = PROXY_TYPE_DIRECT;
    bool ok = set_state(&st);
    if (ok)
        config_set_int(L"backup", L"saved", 0);
    ulog("Windows proxy %s", ok ? "restored" : "could not be restored");
    return ok;
}

/* At start: if our address is still set from a run that didn't end cleanly, put the user's setting back. */
void sysproxy_recover(void)
{
    state_t cur;
    if (get_state(&cur) && looks_like_ours(&cur)) {
        ulog("Windows proxy still pointed at Unfilter from last time: restoring");
        sysproxy_disable();
    }
}
