/*
 * How many router hops away a server is, without admin rights: one TCP connection per TTL (1..32) at the
 * same time. A SYN whose TTL is too small dies on the way, so only TTL >= distance gets an answer; the
 * smallest TTL that connects is the distance. Port of core/Hops.kt.
 */
#include "engine.h"

#define HOPS_MAX 32
#define CACHE_MS (30 * 60 * 1000)
#define CACHE_N 256
#define MAX_DECOY_TTL 12

typedef struct {
    char key[64];
    int hops;
    uint64_t at;
    HANDLE busy; /* set while measuring; others wait on it */
} hop_entry_t;

static hop_entry_t cache[CACHE_N];
static SRWLOCK lock = SRWLOCK_INIT;

int hops_decoy_ttl(int hops)
{
    /* Filters sit near the user; near the server the route length varies and load balancers sit. */
    int t = MIN(hops - 2, MAX_DECOY_TTL);
    return t >= 2 ? t : -1;
}

int hops_measure(const struct sockaddr *addr, int alen, int timeout_ms)
{
    SOCKET fds[HOPS_MAX];
    bool done[HOPS_MAX] = {0};
    int fam = addr->sa_family, best = HOPS_MAX + 1;
    for (int i = 0; i < HOPS_MAX; i++)
        fds[i] = INVALID_SOCKET;
    for (int i = 0; i < HOPS_MAX; i++) {
        SOCKET s = socket(fam, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET)
            goto out;
        fds[i] = s;
        int ttl = i + 1;
        if (fam == AF_INET)
            setsockopt(s, IPPROTO_IP, IP_TTL, (const char *)&ttl, sizeof ttl);
        else
            setsockopt(s, IPPROTO_IPV6, IPV6_UNICAST_HOPS, (const char *)&ttl, sizeof ttl);
        u_long nb = 1;
        ioctlsocket(s, FIONBIO, &nb);
        if (connect(s, addr, alen) == SOCKET_ERROR && WSAGetLastError() != WSAEWOULDBLOCK)
            goto out;
    }
    /* Every TTL >= distance answers after about one round trip; wait a little past the first answer */
    uint64_t start = now_ms(), first = 0;
    for (;;) {
        uint64_t now = now_ms();
        uint64_t deadline = first ? first + MAX(80, (first - start) / 2) : start + (uint64_t)timeout_ms;
        if (now >= deadline)
            break;
        fd_set w, e;
        FD_ZERO(&w);
        FD_ZERO(&e);
        int cnt = 0;
        for (int i = 0; i < HOPS_MAX; i++)
            if (!done[i]) {
                FD_SET(fds[i], &w);
                FD_SET(fds[i], &e);
                cnt++;
            }
        if (!cnt)
            break;
        long wait = (long)(deadline - now);
        struct timeval tv = {wait / 1000, (wait % 1000) * 1000};
        int r = select(0, NULL, &w, &e, &tv);
        if (r < 0)
            break;
        if (r == 0)
            continue;
        for (int i = 0; i < HOPS_MAX; i++) {
            if (done[i])
                continue;
            if (FD_ISSET(fds[i], &w)) {
                done[i] = true;
                if (i + 1 < best)
                    best = i + 1;
                if (!first)
                    first = now_ms();
            } else if (FD_ISSET(fds[i], &e)) {
                done[i] = true;
            }
        }
    }
out:
    for (int i = 0; i < HOPS_MAX; i++)
        if (fds[i] != INVALID_SOCKET)
            closesocket(fds[i]);
    return best <= HOPS_MAX ? best : -1;
}

int hops_distance(const struct sockaddr *addr, int alen)
{
    char key[64];
    addr_to_str(addr, key, sizeof key); /* address only: the port doesn't matter */
    uint64_t now = now_ms();

    AcquireSRWLockExclusive(&lock);
    hop_entry_t *e = NULL, *oldest = &cache[0];
    for (int i = 0; i < CACHE_N; i++) {
        if (!strcmp(cache[i].key, key)) {
            e = &cache[i];
            break;
        }
        if (!cache[i].busy && cache[i].at < oldest->at)
            oldest = &cache[i];
    }
    if (e && e->busy) { /* someone is measuring it: share the result */
        HANDLE ev = e->busy;
        HANDLE dup = NULL;
        DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS);
        ReleaseSRWLockExclusive(&lock);
        if (dup) {
            WaitForSingleObject(dup, 4000);
            CloseHandle(dup);
        }
        AcquireSRWLockShared(&lock);
        int h = (!strcmp(e->key, key) && !e->busy && e->hops > 0) ? e->hops : -1;
        ReleaseSRWLockShared(&lock);
        return h;
    }
    if (e && e->hops > 0 && now - e->at < CACHE_MS) {
        int h = e->hops;
        ReleaseSRWLockExclusive(&lock);
        return h;
    }
    if (!e) {
        e = oldest;
        str_copy(e->key, key, sizeof e->key);
    }
    e->hops = -1;
    e->busy = CreateEventW(NULL, TRUE, FALSE, NULL);
    ReleaseSRWLockExclusive(&lock);

    int h = hops_measure(addr, alen, 2500);

    AcquireSRWLockExclusive(&lock);
    e->hops = h;
    e->at = now_ms();
    HANDLE ev = e->busy;
    e->busy = NULL;
    ReleaseSRWLockExclusive(&lock);
    if (ev) {
        SetEvent(ev);
        CloseHandle(ev);
    }
    return h;
}
