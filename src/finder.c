/*
 * "Find what works" (core/Finder.kt): opens each test site through a private copy of the proxy, once with no
 * tricks (to see what's blocked) and once per preset, and ranks the presets by how many sites open. A site
 * counts as open when the TLS handshake succeeds with a valid certificate for that name and the server
 * answers an HTTP request (WinHTTP checks both).
 *
 * A site whose server can't be reached at all, or doesn't even answer a hello for an unrelated harmless name,
 * is blocked by IP address: no packet trick can help, so it is reported separately and not retried.
 */
#include "engine.h"
#include <wincrypt.h>
#include <winhttp.h>

#define PARALLEL_PRESETS 3
#define DECOY_NAME "www.example.com"

int finder_probe(int proxy_port, const char *host, int timeout_ms)
{
    wchar_t proxy[64], whost[256];
    _snwprintf(proxy, 64, L"127.0.0.1:%d", proxy_port);
    utf8_to_wide(host, whost, 256);
    int result = 0;
    HINTERNET s = WinHttpOpen(L"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Unfilter", WINHTTP_ACCESS_TYPE_NAMED_PROXY,
                              proxy, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!s)
        return 0;
    WinHttpSetTimeouts(s, timeout_ms, timeout_ms, timeout_ms, timeout_ms);
    HINTERNET c = WinHttpConnect(s, whost, INTERNET_DEFAULT_HTTPS_PORT, 0);
    HINTERNET r = c ? WinHttpOpenRequest(c, L"HEAD", L"/", NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                         WINHTTP_FLAG_SECURE)
                    : NULL;
    if (r && WinHttpSendRequest(r, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(r, NULL)) {
        DWORD status = 0, sz = sizeof status;
        WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                            &status, &sz, WINHTTP_NO_HEADER_INDEX);
        /* A certificate means the TLS handshake with the real site completed */
        PCCERT_CONTEXT cert = NULL;
        DWORD cl = sizeof cert;
        bool tls = WinHttpQueryOption(r, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &cert, &cl) && cert;
        if (cert)
            CertFreeCertificateContext(cert);
        if (tls && status >= 100)
            result = 1;
        else if (!tls && status == 502) /* our proxy's answer: it could not connect */
            result = -1;
    } else if (r) {
        DWORD e = GetLastError();
        if (e == ERROR_WINHTTP_CANNOT_CONNECT)
            result = -1;
    }
    if (r) WinHttpCloseHandle(r);
    if (c) WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
    return result;
}

bool finder_answers_other_name(const char *host)
{
    addrs_t ta;
    if (dns_resolve(host, 443, &ta) == 0)
        return false;
    const struct sockaddr *a = (const struct sockaddr *)&ta.a[0];
    SOCKET s = socket(a->sa_family, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET)
        return false;
    DWORD to = 6000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&to, sizeof to);
    bool answered = false;
    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);
    connect(s, a, ta.len[0]);
    fd_set w;
    FD_ZERO(&w);
    FD_SET(s, &w);
    struct timeval tv = {5, 0};
    if (select(0, NULL, &w, NULL, &tv) == 1) {
        nb = 0;
        ioctlsocket(s, FIONBIO, &nb);
        uint8_t hello[1024];
        size_t n = tls_build_hello(DECOY_NAME, false, hello, sizeof hello);
        uint8_t b[8];
        /* Any TLS record back (a ServerHello, or an alert about the unknown name) means the server answered */
        if (n && wire_send_all(s, hello, n) == 0 && recv(s, (char *)b, sizeof b, 0) > 0)
            answered = b[0] == 0x16 || b[0] == 0x15;
    }
    closesocket(s);
    return answered;
}

/* ---------------------------------------------------------------- running probes in parallel */

typedef struct {
    int port;
    const char *site;
    int result;
    bool other_name; /* run the "other name" check instead */
} task_t;

static DWORD WINAPI task_main(LPVOID p)
{
    task_t *t = p;
    t->result = t->other_name ? finder_answers_other_name(t->site) : finder_probe(t->port, t->site, 7000);
    return 0;
}

static void run_all(task_t *t, int n)
{
    HANDLE h[64];
    for (int i = 0; i < n; i += 64) {
        int k = MIN(64, n - i);
        int started = 0;
        for (int j = 0; j < k; j++) {
            h[started] = CreateThread(NULL, 256 * 1024, task_main, &t[i + j], STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
            if (h[started])
                started++;
            else
                task_main(&t[i + j]);
        }
        WaitForMultipleObjects((DWORD)started, h, TRUE, INFINITE);
        for (int j = 0; j < started; j++)
            CloseHandle(h[j]);
    }
}

static proxy_t *private_proxy(const strategy_t *s)
{
    proxy_cfg_t c = proxy_cfg_default();
    c.port = 0;
    c.strategy = *s;
    c.auto_mode = false;
    c.use_rules = false;
    return proxy_start(&c, NULL, 0);
}

void finder_run(const char *const *sites, int n, finder_result_t *res, finder_cb cb, void *ctx, volatile LONG *cancel)
{
    memset(res, 0, sizeof *res);
    res->best = -1;
    n = MIN(n, FINDER_MAX_SITES);
    res->nsites = n;
    for (int i = 0; i < n; i++)
        str_copy(res->sites[i], sites[i], sizeof res->sites[i]);
    int npresets = MIN(preset_count(), FINDER_MAX_ROWS);
    int total = npresets + 1;

    /* Without Unfilter */
    strategy_t none = strategy_default();
    proxy_t *px = private_proxy(&none);
    if (!px)
        return;
    task_t t[FINDER_MAX_SITES * PARALLEL_PRESETS];
    for (int i = 0; i < n; i++)
        t[i] = (task_t){proxy_port(px), res->sites[i], 0, false};
    run_all(t, n);
    proxy_stop(px);
    res->baseline.preset = -1;
    for (int i = 0; i < n; i++) {
        res->baseline.ok[i] = t[i].result == 1;
        res->baseline.score += res->baseline.ok[i];
    }
    /* A site that fails even when its name is hidden is blocked by IP */
    int nfail = 0;
    task_t other[FINDER_MAX_SITES];
    int idx[FINDER_MAX_SITES];
    for (int i = 0; i < n; i++) {
        if (t[i].result == -1)
            res->unreachable[i] = true;
        else if (t[i].result == 0) {
            other[nfail] = (task_t){0, res->sites[i], 0, true};
            idx[nfail++] = i;
        }
    }
    run_all(other, nfail);
    for (int k = 0; k < nfail; k++)
        if (!other[k].result)
            res->unreachable[idx[k]] = true;
    for (int i = 0; i < n; i++)
        res->nreachable += !res->unreachable[i];
    if (cb)
        cb(ctx, &res->baseline, 1, total);

    int done = 1;
    for (int p0 = 0; p0 < npresets; p0 += PARALLEL_PRESETS) {
        if (cancel && *cancel)
            break;
        int k = MIN(PARALLEL_PRESETS, npresets - p0);
        proxy_t *pxs[PARALLEL_PRESETS] = {0};
        int nt = 0;
        for (int j = 0; j < k; j++) {
            pxs[j] = private_proxy(&preset_at(p0 + j)->s);
            for (int i = 0; i < n; i++)
                if (pxs[j] && !res->unreachable[i])
                    t[nt++] = (task_t){proxy_port(pxs[j]), res->sites[i], j * FINDER_MAX_SITES + i, false};
        }
        /* the slot tells which preset/site each task was; keep it aside since result overwrites */
        int slot[FINDER_MAX_SITES * PARALLEL_PRESETS];
        for (int i = 0; i < nt; i++)
            slot[i] = t[i].result;
        run_all(t, nt);
        for (int j = 0; j < k; j++) {
            finder_row_t *row = &res->rows[res->nrows + j];
            memset(row, 0, sizeof *row);
            row->preset = p0 + j;
        }
        for (int i = 0; i < nt; i++) {
            int j = slot[i] / FINDER_MAX_SITES, s = slot[i] % FINDER_MAX_SITES;
            if (t[i].result == 1) {
                res->rows[res->nrows + j].ok[s] = true;
                res->rows[res->nrows + j].score++;
            }
        }
        for (int j = 0; j < k; j++) {
            if (pxs[j])
                proxy_stop(pxs[j]);
            if (cb)
                cb(ctx, &res->rows[res->nrows + j], ++done, total);
        }
        res->nrows += k;
    }
    /* Best preset; ties go to the gentler (earlier) one; none if nothing beats doing nothing */
    int top = -1;
    for (int i = 0; i < res->nrows; i++)
        if (res->rows[i].score > res->baseline.score && (top < 0 || res->rows[i].score > res->rows[top].score))
            top = i;
    res->best = top;
}
