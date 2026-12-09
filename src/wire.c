/*
 * Socket operations the tricks need: per-send TTL, urgent (OOB) bytes, and the fake packet.
 *
 * Fake packet on Windows. Linux has vmsplice/splice (fake.c on Android). The Windows counterpart is a
 * zero-copy send: with SO_SNDBUF set to 0, an overlapped WSASend makes TCP send straight from our buffer and
 * keep using it, for retransmissions too, until the server acknowledges the data. So the decoy is sent from a
 * buffer of our own with a low TTL: the filter sees the decoy, which expires before the server. Once it is on
 * the wire (checked with SIO_TCP_INFO, the Windows TCP_INFO), the buffer is overwritten with the real bytes and
 * the TTL restored. The server never acknowledged that range, so TCP retransmits it from the same buffer, now
 * holding the real data.
 *
 * Measured against example.com:80 (decoy "XYZ " in front of "GET "): TTL 64 -> 405 (the server got the
 * decoy), TTL 2 -> 200 (it got "GET"), one retransmission. A plain send() copies (the retransmission repeats
 * the decoy), and TransmitFile, which ByeDPI's Windows build uses, didn't put the decoy on the wire at all.
 */
#include "engine.h"

/* TCP_INFO_v0 (mstcpip.h, Windows 10 1703+), declared here so older headers work too. */
typedef struct {
    int State;
    ULONG Mss;
    ULONG64 ConnectionTimeMs;
    BOOLEAN TimestampsEnabled;
    ULONG RttUs;
    ULONG MinRttUs;
    ULONG BytesInFlight;
    ULONG Cwnd;
    ULONG SndWnd;
    ULONG RcvWnd;
    ULONG RcvBuf;
    ULONG64 BytesOut;
    ULONG64 BytesIn;
    ULONG BytesReordered;
    ULONG BytesRetrans;
    ULONG FastRetrans;
    ULONG DupAcksIn;
    ULONG TimeoutEpisodes;
    UCHAR SynRetrans;
} unf_tcp_info_v0;

#define UNF_SIO_TCP_INFO _WSAIORW(IOC_VENDOR, 39)

static int tcp_info(SOCKET s, unf_tcp_info_v0 *info)
{
    DWORD ver = 0, ret = 0;
    memset(info, 0, sizeof *info);
    return WSAIoctl(s, UNF_SIO_TCP_INFO, &ver, sizeof ver, info, sizeof *info, &ret, NULL, NULL) == 0 ? 0 : -1;
}

static bool bytes_out(SOCKET s, uint64_t *out)
{
    unf_tcp_info_v0 i;
    if (tcp_info(s, &i) < 0)
        return false;
    *out = i.BytesOut;
    return true;
}

/* Waits until [n] more bytes than [base] have been put on the wire (up to [max_ms]). */
static bool wait_sent(SOCKET s, bool have, uint64_t base, size_t n, int max_ms)
{
    if (!have) {
        Sleep(5); /* no SIO_TCP_INFO (Windows older than 1703): give it a moment */
        return true;
    }
    uint64_t start = now_ms();
    for (int i = 0;; i++) {
        uint64_t out;
        if (!bytes_out(s, &out)) {
            Sleep(5);
            return true;
        }
        if (out >= base + n)
            return true;
        if (now_ms() - start > (uint64_t)max_ms) {
            vlog("wire: %zu bytes still queued after %d ms", (size_t)(base + n - out), max_ms);
            return false;
        }
        if (i < 64)
            SwitchToThread();
        else
            Sleep(1);
    }
}

int wire_send_all(SOCKET s, const void *b, size_t n)
{
    const char *p = b;
    while (n > 0) {
        int r = send(s, p, (int)MIN(n, (size_t)1 << 30), 0);
        if (r == SOCKET_ERROR)
            return -1;
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

/* Sends b plus one urgent byte; the server's TCP stack drops it from the stream. */
int wire_send_oob(SOCKET s, const uint8_t *b, size_t n)
{
    uint8_t *t = malloc(n + 1);
    if (!t)
        return -1;
    memcpy(t, b, n);
    t[n] = 'a';
    int r = send(s, (const char *)t, (int)(n + 1), MSG_OOB);
    int rc = 0;
    if (r == SOCKET_ERROR)
        rc = -1;
    else if ((size_t)r < n + 1)
        rc = wire_send_all(s, t + r, n + 1 - (size_t)r);
    free(t);
    return rc;
}

void wire_set_ttl(SOCKET s, int ttl)
{
    /* One of the two applies, depending on the socket's family. Windows honours it on a connected socket. */
    setsockopt(s, IPPROTO_IP, IP_TTL, (const char *)&ttl, sizeof ttl);
    setsockopt(s, IPPROTO_IPV6, IPV6_UNICAST_HOPS, (const char *)&ttl, sizeof ttl);
}

int wire_get_ttl(SOCKET s)
{
    struct sockaddr_storage ss;
    int sl = sizeof ss, ttl = 0, len = sizeof ttl;
    if (getsockname(s, (struct sockaddr *)&ss, &sl) == 0 && ss.ss_family == AF_INET6) {
        if (getsockopt(s, IPPROTO_IPV6, IPV6_UNICAST_HOPS, (char *)&ttl, &len) == 0 && ttl > 0 && ttl < 256)
            return ttl;
    } else if (getsockopt(s, IPPROTO_IP, IP_TTL, (char *)&ttl, &len) == 0 && ttl > 0 && ttl < 256) {
        return ttl;
    }
    return 128; /* Windows default */
}

/* ---------------------------------------------------------------- fake packet */

/* After the decoy, sends are buffered again with room for a fast upload (an explicit size turns off
 * Windows' send-buffer auto-tuning, so it has to be generous). */
#define SNDBUF_AFTER (1024 * 1024)

typedef struct {
    OVERLAPPED ov;
    HANDLE event;
    HANDLE timer;
    uint8_t *buf;
    int tries;
} fake_op_t;

static void fake_free(fake_op_t *op)
{
    VirtualFree(op->buf, 0, MEM_RELEASE);
    CloseHandle(op->event);
    free(op);
}

static VOID CALLBACK fake_cleanup(PVOID p, BOOLEAN fired);

static void fake_release_later(fake_op_t *op, DWORD ms)
{
    if (!CreateTimerQueueTimer(&op->timer, NULL, fake_cleanup, op, ms, 0, WT_EXECUTEONLYONCE) &&
        HasOverlappedIoCompleted(&op->ov))
        fake_free(op); /* else leaked: never seen in practice */
}

/*
 * TCP owns the buffer until the server acknowledges the data, and the pending send writes its result into
 * the OVERLAPPED, so both are freed only once the send has completed (checked every 30 s, given up after 10
 * minutes, when the connection is long gone).
 */
static VOID CALLBACK fake_cleanup(PVOID p, BOOLEAN fired)
{
    fake_op_t *op = p;
    DeleteTimerQueueTimer(NULL, op->timer, NULL);
    if (HasOverlappedIoCompleted(&op->ov))
        fake_free(op);
    else if (++op->tries < 20)
        fake_release_later(op, 30000);
}

/* Sends the decoy and swaps in the real bytes; the returned operation is still pending (NULL = not sent). */
static fake_op_t *send_fake_op(SOCKET s, const uint8_t *real, const uint8_t *fake, size_t n, int ttl, int def_ttl)
{
    if (n == 0 || n > 65536)
        return NULL;
    fake_op_t *op = calloc(1, sizeof *op);
    if (!op)
        return NULL;
    op->buf = VirtualAlloc(NULL, n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    op->event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!op->buf || !op->event) {
        if (op->buf) VirtualFree(op->buf, 0, MEM_RELEASE);
        if (op->event) CloseHandle(op->event);
        free(op);
        return NULL;
    }
    memcpy(op->buf, fake, n);

    int zero = 0, after = SNDBUF_AFTER;
    if (setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&zero, sizeof zero) != 0) {
        fake_free(op);
        return NULL;
    }
    uint64_t base = 0;
    bool have = bytes_out(s, &base);
    wire_set_ttl(s, ttl);
    /* The low bit keeps the completion off any I/O completion port */
    op->ov.hEvent = (HANDLE)((ULONG_PTR)op->event | 1);
    WSABUF wb = {(ULONG)n, (char *)op->buf};
    DWORD sent = 0;
    int r = WSASend(s, &wb, 1, &sent, 0, &op->ov, NULL);
    int err = r == 0 ? 0 : WSAGetLastError();
    bool ok = r == 0 || err == WSA_IO_PENDING;
    if (ok) {
        bool left = wait_sent(s, have, base, n, 200);
        /* The decoy has left: the same buffer now holds the real bytes for the retransmission */
        memcpy(op->buf, real, n);
        if (!left)
            ulog("fake: the decoy was still queued after 200 ms; it goes out with the real bytes");
    } else {
        ulog("fake: send failed (%d), sending plainly", err);
    }
    wire_set_ttl(s, def_ttl);
    setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&after, sizeof after);
    if (!ok) {
        if (HasOverlappedIoCompleted(&op->ov))
            fake_free(op);
        else
            fake_release_later(op, 30000);
        return NULL;
    }
    return op;
}

/*
 * Waits (up to [ms]) until the server has acknowledged the real bytes, which ends the zero-copy send. That
 * has to happen before the socket joins the relay's completion port: Windows aborts the connection when an
 * overlapped receive is posted while that send is still pending. The rest of the packet is already out, so
 * the server's SACKs bring the retransmission within about one round trip.
 */
static void fake_finish(fake_op_t *op, DWORD ms)
{
    if (WaitForSingleObject(op->event, ms) == WAIT_OBJECT_0 && HasOverlappedIoCompleted(&op->ov))
        fake_free(op);
    else
        fake_release_later(op, 30000);
}

int wire_send_fake(SOCKET s, const uint8_t *real, const uint8_t *fake, size_t n, int ttl, int def_ttl)
{
    fake_op_t *op = send_fake_op(s, real, fake, n, ttl, def_ttl);
    if (!op)
        return -1;
    fake_release_later(op, 30000);
    return (int)n;
}

/* ---------------------------------------------------------------- sending a plan */

int wire_send_plan(SOCKET s, const plan_t *pl, const strategy_t *st)
{
    int def = -1, rc = 0;
    fake_op_t *ops[MAX_CUTS];
    int nops = 0;
    for (int i = 0; i < pl->count; i++) {
        const segment_t *g = &pl->seg[i];
        const uint8_t *d = pl->buf + g->off;
        bool last = i == pl->count - 1;
        switch (g->method) {
        case M_NONE:
        case M_SPLIT: {
            uint64_t base = 0;
            bool have = !last && bytes_out(s, &base);
            if (wire_send_all(s, d, g->len)) {
                rc = -1;
                break;
            }
            /* Make sure this piece leaves as its own segment before the next one is queued */
            if (!last && have)
                wait_sent(s, true, base, g->len, 20);
            break;
        }
        case M_OOB:
            if (wire_send_oob(s, d, g->len))
                rc = -1;
            break;
        case M_FAKE: {
            if (def < 0)
                def = wire_get_ttl(s);
            int ttl = st->fake_ttl == AUTO_TTL ? HOPS_FALLBACK_TTL : st->fake_ttl;
            const uint8_t *f = pl->fake ? pl->fake + g->off : d;
            fake_op_t *op = send_fake_op(s, d, f, g->len, ttl, def);
            if (op) {
                ops[nops++] = op;
            } else {
                wire_set_ttl(s, def);
                if (wire_send_all(s, d, g->len))
                    rc = -1;
            }
            break;
        }
        case M_DISORDER:
        case M_DISOOB: {
            if (def < 0)
                def = wire_get_ttl(s);
            uint64_t base = 0;
            bool have = bytes_out(s, &base);
            wire_set_ttl(s, st->ttl);
            int r = g->method == M_DISORDER ? wire_send_all(s, d, g->len) : wire_send_oob(s, d, g->len);
            /* The TTL must stay low until this piece is on the wire */
            wait_sent(s, have, base, g->len + (g->method == M_DISOOB), 50);
            wire_set_ttl(s, def);
            if (r)
                rc = -1;
            break;
        }
        }
        if (rc)
            break;
    }
    for (int i = 0; i < nops; i++)
        fake_finish(ops[i], rc ? 0 : 3000);
    return rc;
}
