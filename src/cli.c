/* unfilter-cli: the engine without the window, plus diagnostics. */
#include "engine.h"
#include "config.h"

static volatile LONG stop_flag;

static BOOL WINAPI on_ctrl(DWORD type)
{
    InterlockedExchange(&stop_flag, 1);
    return TRUE;
}

static void usage(void)
{
    puts("Unfilter " UNF_VERSION " for Windows (command line)\n"
         "\n"
         "  unfilter-cli [run] [options]   run the proxy (SOCKS5 + HTTP on 127.0.0.1)\n"
         "      --port N                  port (default 1080)\n"
         "      --method ID               preset (see 'presets'); default from settings, else mixed\n"
         "      --strategy TEXT           custom method, e.g. \"cuts=SPLIT@HOST+1;tlsrec=HOST+1\"\n"
         "      --no-auto                 don't retry blocked sites with other methods\n"
         "      --no-rules                ignore site rules\n"
         "      --dns NAME                Cloudflare, Google, Quad9, AdGuard, plain, system\n"
         "      --sysproxy                point the Windows proxy setting here while running\n"
         "      --java-relay              relay on the connection threads instead of the IOCP thread\n"
         "      -v                        log every connection\n"
         "  unfilter-cli presets           list the methods\n"
         "  unfilter-cli find [sites]      try every method on the sites (comma separated)\n"
         "  unfilter-cli probe SITE [--method ID]   open https://SITE through a private proxy\n"
         "  unfilter-cli hops HOST         measure how many hops away HOST is\n"
         "  unfilter-cli resolve NAME      look a name up the way the proxy does\n"
         "  unfilter-cli fake-test [HOST]  prove the fake packet is sent and then replaced (needs HOST:80)\n");
}

static bool pick_method(const char *id, const char *enc, strategy_t *s)
{
    if (enc) {
        if (!strategy_decode(enc, s)) {
            fprintf(stderr, "bad --strategy\n");
            return false;
        }
        return true;
    }
    if (id) {
        const preset_t *p = preset_by_id(id);
        if (!p) {
            fprintf(stderr, "unknown method '%s' (see 'presets')\n", id);
            return false;
        }
        *s = p->s;
    }
    return true;
}

static int cmd_presets(void)
{
    for (int i = 0; i < preset_count(); i++) {
        const preset_t *p = preset_at(i);
        char d[200], e[300];
        strategy_describe(&p->s, d, sizeof d);
        strategy_encode(&p->s, e, sizeof e);
        printf("%-14s %-28s %s\n%14s %s\n", p->id, p->name, d, "", e);
    }
    return 0;
}

static int cmd_run(int argc, char **argv)
{
    settings_t set;
    settings_load(&set);
    proxy_cfg_t c = proxy_cfg_default();
    c.port = set.port;
    c.strategy = settings_strategy(&set);
    c.auto_mode = set.auto_mode;
    dns_set_mode(set.dns);
    const char *id = NULL, *enc = NULL;
    bool sys = false;
    for (int i = 0; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--port") && i + 1 < argc) c.port = atoi(argv[++i]);
        else if (!strcmp(a, "--method") && i + 1 < argc) id = argv[++i];
        else if (!strcmp(a, "--strategy") && i + 1 < argc) enc = argv[++i];
        else if (!strcmp(a, "--no-auto")) c.auto_mode = false;
        else if (!strcmp(a, "--no-rules")) c.use_rules = false;
        else if (!strcmp(a, "--java-relay")) c.native_relay = false;
        else if (!strcmp(a, "--sysproxy")) sys = true;
        else if (!strcmp(a, "-v")) g_log_level = 2;
        else if (!strcmp(a, "--dns") && i + 1 < argc) {
            int m = dns_mode_by_name(argv[++i]);
            if (m < 0) { fprintf(stderr, "unknown DNS '%s'\n", argv[i]); return 2; }
            dns_set_mode(m);
        } else if (strcmp(a, "run")) { usage(); return 2; }
    }
    if (!pick_method(id, enc, &c.strategy))
        return 2;
    char err[200];
    proxy_t *px = proxy_start(&c, err, sizeof err);
    if (!px) {
        fprintf(stderr, "%s\n", err);
        return 1;
    }
    char d[200];
    strategy_describe(&c.strategy, d, sizeof d);
    ulog("Unfilter %s on 127.0.0.1:%d (SOCKS5 + HTTP) | method: %s | auto mode %s | DNS %s", UNF_VERSION, proxy_port(px), d,
         c.auto_mode ? "on" : "off", dns_mode_name(dns_get_mode()));
    if (sys)
        sysproxy_enable(proxy_port(px));
    SetConsoleCtrlHandler(on_ctrl, TRUE);
    LONG seen = automem_changes;
    while (!stop_flag) {
        Sleep(200);
        if (automem_changes != seen) {
            seen = automem_changes;
            learned_save_file();
        }
    }
    if (sys)
        sysproxy_disable();
    proxy_stats_t st;
    proxy_get_stats(px, &st);
    proxy_stop(px);
    ulog("stopped: %.1f MB up, %.1f MB down", st.up / 1e6, st.down / 1e6);
    return 0;
}

static void find_cb(void *ctx, const finder_row_t *row, int done, int total)
{
    const finder_result_t *r = ctx;
    const char *name = row->preset < 0 ? "Without Unfilter" : preset_at(row->preset)->name;
    printf("[%2d/%2d] %-30s %d/%d  ", done, total, name, row->score, r->nsites);
    for (int i = 0; i < r->nsites; i++)
        printf("%s%s ", row->ok[i] ? "+" : (r->unreachable[i] ? "x" : "-"), r->sites[i]);
    printf("\n");
    fflush(stdout);
}

static int cmd_find(int argc, char **argv)
{
    settings_t set;
    settings_load(&set);
    dns_set_mode(set.dns);
    char list[1024];
    str_copy(list, argc > 0 ? argv[0] : set.sites, sizeof list);
    const char *sites[FINDER_MAX_SITES];
    int n = 0;
    char *save = NULL;
    for (char *s = strtok_s(list, ", ", &save); s && n < FINDER_MAX_SITES; s = strtok_s(NULL, ", ", &save))
        sites[n++] = s;
    static finder_result_t r;
    /* the callback needs the site list before the run fills it */
    r.nsites = n;
    for (int i = 0; i < n; i++)
        str_copy(r.sites[i], sites[i], sizeof r.sites[i]);
    g_log_level = 0;
    finder_run(sites, n, &r, find_cb, &r, NULL);
    printf("\n");
    for (int i = 0; i < r.nsites; i++)
        if (r.unreachable[i])
            printf("blocked by IP address (no trick helps): %s\n", r.sites[i]);
    if (r.baseline.score == r.nreachable)
        printf("Nothing is blocked by name on this network right now.\n");
    if (r.best >= 0)
        printf("Best: %s (%s), %d of %d reachable sites open\n", preset_at(r.rows[r.best].preset)->name,
               preset_at(r.rows[r.best].preset)->id, r.rows[r.best].score, r.nreachable);
    else
        printf("No method opens more sites than going without Unfilter.\n");
    return 0;
}

static int cmd_probe(int argc, char **argv)
{
    if (argc < 1) { usage(); return 2; }
    strategy_t s = strategy_default();
    for (int i = 1; i < argc; i++)
        if ((!strcmp(argv[i], "--method") || !strcmp(argv[i], "--strategy")) && i + 1 < argc &&
            !pick_method(!strcmp(argv[i], "--method") ? argv[i + 1] : NULL, !strcmp(argv[i], "--strategy") ? argv[i + 1] : NULL, &s))
            return 2;
        else if (!strcmp(argv[i], "--method") || !strcmp(argv[i], "--strategy"))
            i++;
    proxy_cfg_t c = proxy_cfg_default();
    c.port = 0;
    c.strategy = s;
    c.auto_mode = false;
    c.use_rules = false;
    g_log_level = 2;
    proxy_t *px = proxy_start(&c, NULL, 0);
    if (!px) return 1;
    uint64_t t = now_ms();
    int r = finder_probe(proxy_port(px), argv[0], 8000);
    printf("%s: %s in %llu ms\n", argv[0], r == 1 ? "OPENS" : r < 0 ? "UNREACHABLE" : "FAILS", (unsigned long long)(now_ms() - t));
    proxy_stop(px);
    return r == 1 ? 0 : 1;
}

static int cmd_hops(int argc, char **argv)
{
    if (argc < 1) { usage(); return 2; }
    addrs_t ta;
    if (!dns_resolve(argv[0], 443, &ta)) { printf("can't resolve %s\n", argv[0]); return 1; }
    char a[64];
    addr_to_str((struct sockaddr *)&ta.a[0], a, sizeof a);
    uint64_t t = now_ms();
    int h = hops_measure((struct sockaddr *)&ta.a[0], ta.len[0], 2500);
    printf("%s (%s): %d hops in %llu ms -> decoy TTL %d\n", argv[0], a, h, (unsigned long long)(now_ms() - t), h > 0 ? hops_decoy_ttl(h) : -1);
    return h > 0 ? 0 : 1;
}

static int cmd_resolve(int argc, char **argv)
{
    if (argc < 1) { usage(); return 2; }
    settings_t set;
    settings_load(&set);
    dns_set_mode(set.dns);
    for (int i = 1; i < argc; i++)
        if (!strcmp(argv[i], "--dns") && i + 1 < argc)
            dns_set_mode(dns_mode_by_name(argv[++i]));
    g_log_level = 2;
    addrs_t ta;
    uint64_t t = now_ms();
    int n = dns_resolve(argv[0], 0, &ta);
    printf("%s via %s (%llu ms):", argv[0], dns_mode_name(dns_get_mode()), (unsigned long long)(now_ms() - t));
    for (int i = 0; i < n; i++) {
        char a[64];
        addr_to_str((struct sockaddr *)&ta.a[i], a, sizeof a);
        printf(" %s", a);
    }
    printf("\n");
    return n ? 0 : 1;
}

/* Sends "GET" with a decoy "XYZ" in front of it at [ttl]; returns the server's status line. */
static void fake_request(const char *host, int ttl, char *line, size_t cap)
{
    line[0] = 0;
    addrs_t ta;
    if (!dns_resolve(host, 80, &ta)) {
        str_copy(line, "(dns failed)", cap);
        return;
    }
    SOCKET s = socket(ta.a[0].ss_family, SOCK_STREAM, IPPROTO_TCP);
    BOOL one = TRUE;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
    DWORD to = 10000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&to, sizeof to);
    if (connect(s, (struct sockaddr *)&ta.a[0], ta.len[0]) != 0) {
        str_copy(line, "(connect failed)", cap);
        closesocket(s);
        return;
    }
    char rest[300];
    int rl = snprintf(rest, sizeof rest, "/ HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host);
    int def = wire_get_ttl(s);
    if (wire_send_fake(s, (const uint8_t *)"GET ", (const uint8_t *)"XYZ ", 4, ttl, def) < 0)
        str_copy(line, "(fake not sent) ", cap);
    wire_send_all(s, rest, (size_t)rl);
    char buf[512];
    int n = recv(s, buf, sizeof buf - 1, 0);
    closesocket(s);
    if (n <= 0) {
        snprintf(line + strlen(line), cap - strlen(line), "(no answer, %d)", WSAGetLastError());
        return;
    }
    buf[n] = 0;
    buf[strcspn(buf, "\r\n")] = 0;
    snprintf(line + strlen(line), cap - strlen(line), "%s", buf);
}

static int cmd_fake_test(int argc, char **argv)
{
    const char *host = argc > 0 && argv[0][0] != '-' ? argv[0] : "example.com";
    char far_line[300], near_line[300];
    fake_request(host, 64, far_line, sizeof far_line); /* decoy reaches the server: it sees "XYZ /" and rejects it */
    fake_request(host, 2, near_line, sizeof near_line); /* decoy dies on the way: the retransmission carries "GET" */
    printf("decoy with TTL 64 (reaches %s): %s\n", host, far_line);
    printf("decoy with TTL 2  (dies on the way): %s\n", near_line);
    bool sent = !strstr(far_line, " 200 ");
    bool replaced = strstr(near_line, " 200 ") != NULL;
    printf("%s\n", sent && replaced ? "PASS: the decoy goes out, and the server gets the real bytes after it"
                   : !sent ? "FAIL: the decoy never reached the server"
                           : "FAIL: the real bytes did not replace the decoy");
    return sent && replaced ? 0 : 1;
}

int main(int argc, char **argv)
{
    SetConsoleOutputCP(CP_UTF8);
    WSADATA w;
    WSAStartup(MAKEWORD(2, 2), &w);
    log_init();
    log_set_console(true);
    presets_init();
    dns_init();
    state_load();
    const char *cmd = argc > 1 ? argv[1] : "run";
    int rest = argc > 2 ? argc - 2 : 0;
    char **rv = argv + 2;
    if (!strcmp(cmd, "presets")) return cmd_presets();
    if (!strcmp(cmd, "find")) return cmd_find(rest, rv);
    if (!strcmp(cmd, "probe")) return cmd_probe(rest, rv);
    if (!strcmp(cmd, "hops")) return cmd_hops(rest, rv);
    if (!strcmp(cmd, "resolve")) return cmd_resolve(rest, rv);
    if (!strcmp(cmd, "fake-test")) return cmd_fake_test(rest, rv);
    if (!strcmp(cmd, "help") || !strcmp(cmd, "--help") || !strcmp(cmd, "-h")) { usage(); return 0; }
    return cmd_run(argc - 1, argv + 1);
}
