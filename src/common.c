#include "common.h"
#include <stdarg.h>
#include <bcrypt.h>

#define LOG_CAP (256 * 1024)

static CRITICAL_SECTION log_cs;
static char log_ring[LOG_CAP];
static size_t log_len;
static volatile LONG log_seq;
static bool log_console;
volatile LONG g_log_level = 1;

void log_init(void) { InitializeCriticalSection(&log_cs); }
void log_set_console(bool on) { log_console = on; }
LONG log_version(void) { return log_seq; }

void ulog(const char *fmt, ...)
{
    if (g_log_level <= 0)
        return;
    char line[1200];
    SYSTEMTIME t;
    GetLocalTime(&t);
    int k = snprintf(line, sizeof line, "%02d:%02d:%02d.%03d  ", t.wHour, t.wMinute, t.wSecond, t.wMilliseconds);
    va_list ap;
    va_start(ap, fmt);
    int m = vsnprintf(line + k, sizeof line - k - 2, fmt, ap);
    va_end(ap);
    if (m < 0)
        m = 0;
    size_t len = (size_t)k + (size_t)m;
    if (len > sizeof line - 3)
        len = sizeof line - 3;
    line[len++] = '\r';
    line[len++] = '\n';
    line[len] = 0;

    EnterCriticalSection(&log_cs);
    if (log_len + len > LOG_CAP) {
        /* drop the older half, at a line boundary */
        size_t cut = log_len - LOG_CAP / 2;
        while (cut < log_len && log_ring[cut - 1] != '\n')
            cut++;
        memmove(log_ring, log_ring + cut, log_len - cut);
        log_len -= cut;
    }
    memcpy(log_ring + log_len, line, len);
    log_len += len;
    log_seq++;
    LeaveCriticalSection(&log_cs);
    if (log_console) {
        line[len - 2] = '\n';
        line[len - 1] = 0;
        fputs(line, stdout);
        fflush(stdout);
    }
}

size_t log_snapshot(char *out, size_t cap)
{
    if (cap == 0)
        return 0;
    EnterCriticalSection(&log_cs);
    size_t n = log_len < cap - 1 ? log_len : cap - 1;
    size_t from = log_len - n;
    while (from > 0 && from < log_len && log_ring[from - 1] != '\n') {
        from++;
        n--;
    }
    memcpy(out, log_ring + from, n);
    LeaveCriticalSection(&log_cs);
    out[n] = 0;
    return n;
}

uint64_t now_ms(void) { return GetTickCount64(); }

void rnd_bytes(void *p, size_t n)
{
    if (BCryptGenRandom(NULL, p, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        /* never expected; still produce something */
        for (size_t i = 0; i < n; i++)
            ((uint8_t *)p)[i] = (uint8_t)(rand() ^ (GetTickCount() >> (i & 7)));
    }
}

int rnd_int(int n)
{
    if (n <= 1)
        return 0;
    uint32_t v;
    rnd_bytes(&v, sizeof v);
    return (int)(v % (uint32_t)n);
}

void str_lower(char *s)
{
    for (; *s; s++)
        if (*s >= 'A' && *s <= 'Z')
            *s += 32;
}

size_t str_copy(char *dst, const char *src, size_t cap)
{
    if (cap == 0)
        return 0;
    size_t n = strlen(src);
    if (n >= cap)
        n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = 0;
    return n;
}

char *str_trim(char *s)
{
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')
        s++;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' || s[n - 1] == '\n'))
        s[--n] = 0;
    return s;
}

static int lc(int c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }

bool str_iprefix(const char *s, const char *prefix)
{
    for (; *prefix; s++, prefix++)
        if (lc((unsigned char)*s) != lc((unsigned char)*prefix))
            return false;
    return true;
}

const char *str_istr(const char *hay, const char *needle)
{
    for (; *hay; hay++)
        if (str_iprefix(hay, needle))
            return hay;
    return NULL;
}

int utf8_to_wide(const char *s, wchar_t *out, int cap)
{
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, out, cap);
    if (n <= 0 && cap > 0)
        out[0] = 0;
    return n;
}

int wide_to_utf8(const wchar_t *s, char *out, int cap)
{
    int n = WideCharToMultiByte(CP_UTF8, 0, s, -1, out, cap, NULL, NULL);
    if (n <= 0 && cap > 0)
        out[0] = 0;
    return n;
}

char *file_read_all(const wchar_t *path, size_t *len)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return NULL;
    LARGE_INTEGER size;
    if (!GetFileSizeEx(h, &size) || size.QuadPart > 64 * 1024 * 1024) {
        CloseHandle(h);
        return NULL;
    }
    char *buf = malloc((size_t)size.QuadPart + 1);
    DWORD got = 0;
    if (!buf || !ReadFile(h, buf, (DWORD)size.QuadPart, &got, NULL)) {
        free(buf);
        CloseHandle(h);
        return NULL;
    }
    CloseHandle(h);
    buf[got] = 0;
    if (len)
        *len = got;
    return buf;
}

bool file_write_all(const wchar_t *path, const char *data, size_t len)
{
    wchar_t tmp[MAX_PATH + 8];
    _snwprintf(tmp, MAX_PATH + 8, L"%ls.tmp", path);
    tmp[MAX_PATH + 7] = 0;
    HANDLE h = CreateFileW(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return false;
    DWORD w = 0;
    BOOL ok = WriteFile(h, data, (DWORD)len, &w, NULL) && w == len;
    CloseHandle(h);
    if (!ok || !MoveFileExW(tmp, path, MOVEFILE_REPLACE_EXISTING)) {
        DeleteFileW(tmp);
        return false;
    }
    return true;
}
