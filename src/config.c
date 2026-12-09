#include "config.h"
#include <shlobj.h>

void config_path(const wchar_t *file, wchar_t *out, size_t cap)
{
    wchar_t dir[MAX_PATH];
    const wchar_t *override = _wgetenv(L"UNFILTER_HOME"); /* tests use their own folder */
    if (override && override[0]) {
        wcsncpy(dir, override, MAX_PATH - 1);
        dir[MAX_PATH - 1] = 0;
    } else {
        PWSTR appdata = NULL;
        if (SHGetKnownFolderPath(&FOLDERID_RoamingAppData, 0, NULL, &appdata) == S_OK) {
            _snwprintf(dir, MAX_PATH, L"%ls\\Unfilter", appdata);
            CoTaskMemFree(appdata);
        } else {
            wcscpy(dir, L".");
        }
    }
    dir[MAX_PATH - 1] = 0;
    CreateDirectoryW(dir, NULL);
    _snwprintf(out, cap, L"%ls\\%ls", dir, file);
    out[cap - 1] = 0;
}

static void ini(wchar_t *out) { config_path(L"settings.ini", out, MAX_PATH); }

int config_get_int(const wchar_t *sec, const wchar_t *key, int def)
{
    wchar_t p[MAX_PATH];
    ini(p);
    return (int)GetPrivateProfileIntW(sec, key, def, p);
}

void config_set_int(const wchar_t *sec, const wchar_t *key, int v)
{
    wchar_t p[MAX_PATH], b[32];
    ini(p);
    _snwprintf(b, 32, L"%d", v);
    WritePrivateProfileStringW(sec, key, b, p);
}

void config_get_str(const wchar_t *sec, const wchar_t *key, wchar_t *out, size_t cap)
{
    wchar_t p[MAX_PATH];
    ini(p);
    GetPrivateProfileStringW(sec, key, L"", out, (DWORD)cap, p);
}

void config_set_str(const wchar_t *sec, const wchar_t *key, const wchar_t *v)
{
    wchar_t p[MAX_PATH];
    ini(p);
    /* INI values lose surrounding spaces and quotes; ours never have them */
    WritePrivateProfileStringW(sec, key, v, p);
}

static void get_a(const wchar_t *key, char *out, size_t cap, const char *def)
{
    wchar_t w[1024];
    config_get_str(L"unfilter", key, w, 1024);
    if (w[0])
        wide_to_utf8(w, out, (int)cap);
    else
        str_copy(out, def, cap);
}

static void set_a(const wchar_t *key, const char *v)
{
    wchar_t w[1024];
    utf8_to_wide(v, w, 1024);
    config_set_str(L"unfilter", key, w);
}

void settings_load(settings_t *s)
{
    memset(s, 0, sizeof s[0]);
    get_a(L"preset", s->preset, sizeof s->preset, DEFAULT_PRESET);
    get_a(L"custom", s->custom, sizeof s->custom, "");
    get_a(L"sites", s->sites, sizeof s->sites, DEFAULT_SITES);
    s->auto_mode = config_get_int(L"unfilter", L"auto", 1) != 0;
    s->dns = config_get_int(L"unfilter", L"dns", DNS_CLOUDFLARE);
    if (s->dns < 0 || s->dns >= DNS_MODE_COUNT)
        s->dns = DNS_CLOUDFLARE;
    s->port = config_get_int(L"unfilter", L"port", 1080);
    if (s->port <= 0 || s->port > 65535)
        s->port = 1080;
    s->sysproxy = config_get_int(L"unfilter", L"sysproxy", 1) != 0;
    s->on_at_start = config_get_int(L"unfilter", L"on_at_start", 0) != 0;
    s->verbose = config_get_int(L"unfilter", L"verbose", 0) != 0;
    if (strcmp(s->preset, "custom") != 0 && !preset_by_id(s->preset))
        str_copy(s->preset, DEFAULT_PRESET, sizeof s->preset);
    strategy_t c;
    if (s->custom[0] && strategy_decode(s->custom, &c))
        rules_set_custom(&c);
}

void settings_save(const settings_t *s)
{
    set_a(L"preset", s->preset);
    set_a(L"custom", s->custom);
    set_a(L"sites", s->sites);
    config_set_int(L"unfilter", L"auto", s->auto_mode);
    config_set_int(L"unfilter", L"dns", s->dns);
    config_set_int(L"unfilter", L"port", s->port);
    config_set_int(L"unfilter", L"sysproxy", s->sysproxy);
    config_set_int(L"unfilter", L"on_at_start", s->on_at_start);
    config_set_int(L"unfilter", L"verbose", s->verbose);
}

strategy_t settings_strategy(const settings_t *s)
{
    strategy_t c;
    if (!strcmp(s->preset, "custom") && s->custom[0] && strategy_decode(s->custom, &c))
        return c;
    const preset_t *p = preset_by_id(s->preset);
    return p ? p->s : preset_by_id(DEFAULT_PRESET)->s;
}

void state_load(void)
{
    wchar_t p[MAX_PATH];
    config_path(L"rules.txt", p, MAX_PATH);
    char *t = file_read_all(p, NULL);
    if (t) {
        rules_load(t);
        free(t);
    }
    config_path(L"learned.txt", p, MAX_PATH);
    t = file_read_all(p, NULL);
    if (t) {
        automem_load(t);
        free(t);
    }
}

void rules_save_file(void)
{
    wchar_t p[MAX_PATH];
    config_path(L"rules.txt", p, MAX_PATH);
    size_t n;
    char *t = rules_dump(&n);
    if (t) {
        file_write_all(p, t, n);
        free(t);
    }
}

void learned_save_file(void)
{
    wchar_t p[MAX_PATH];
    config_path(L"learned.txt", p, MAX_PATH);
    size_t n;
    char *t = automem_dump(&n);
    if (t) {
        file_write_all(p, t, n);
        free(t);
    }
}

static const wchar_t RUN_KEY[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";

bool autostart_get(void)
{
    wchar_t v[MAX_PATH * 2];
    DWORD sz = sizeof v;
    return RegGetValueW(HKEY_CURRENT_USER, RUN_KEY, L"Unfilter", RRF_RT_REG_SZ, NULL, v, &sz) == ERROR_SUCCESS;
}

bool autostart_set(bool on)
{
    HKEY k;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, RUN_KEY, 0, KEY_SET_VALUE, &k) != ERROR_SUCCESS)
        return false;
    LSTATUS r;
    if (on) {
        wchar_t exe[MAX_PATH], cmd[MAX_PATH + 32];
        GetModuleFileNameW(NULL, exe, MAX_PATH);
        _snwprintf(cmd, MAX_PATH + 32, L"\"%ls\" --tray", exe);
        cmd[MAX_PATH + 31] = 0;
        r = RegSetValueExW(k, L"Unfilter", 0, REG_SZ, (const BYTE *)cmd, (DWORD)((wcslen(cmd) + 1) * sizeof(wchar_t)));
    } else {
        r = RegDeleteValueW(k, L"Unfilter");
        if (r == ERROR_FILE_NOT_FOUND)
            r = ERROR_SUCCESS;
    }
    RegCloseKey(k);
    return r == ERROR_SUCCESS;
}
