/*
 * After the first packet, both sockets of a connection go to one I/O completion port thread (the Windows
 * counterpart of the Android relay.c epoll + splice thread). Each direction has one buffer: an overlapped
 * receive fills it, an overlapped send empties it into the other socket, and only then is the next receive
 * posted, so backpressure is natural. Half-close is passed on with shutdown(SD_SEND). Idle connections cost
 * no thread, only their two buffers.
 */
#include "engine.h"

#define RBUF (32 * 1024)

enum { KEY_IO = 1, KEY_ADD = 2, KEY_QUIT = 3 };

typedef struct pair pair_t;

typedef struct {
    OVERLAPPED ov;
    pair_t *pair;
    int idx; /* 0: app -> server, 1: server -> app */
    SOCKET from, to;
    bool sending, eof;
    DWORD len, off;
    char buf[RBUF];
} dir_t;

struct pair {
    dir_t d[2];
    SOCKET s[2];
    int pending;
    bool closing;
    pair_t *prev, *next;
};

struct relay {
    HANDLE iocp, thread;
    pair_t *head;
    volatile LONG64 bytes[2];
    volatile LONG active;
};

static void pair_close(pair_t *p)
{
    if (p->closing)
        return;
    p->closing = true;
    closesocket(p->s[0]);
    closesocket(p->s[1]);
}

static void maybe_free(relay_t *R, pair_t *p)
{
    if (!p->closing || p->pending > 0)
        return;
    if (p->prev)
        p->prev->next = p->next;
    else
        R->head = p->next;
    if (p->next)
        p->next->prev = p->prev;
    free(p);
    InterlockedDecrement(&R->active);
}

static void post_recv(dir_t *d)
{
    pair_t *p = d->pair;
    memset(&d->ov, 0, sizeof d->ov);
    d->sending = false;
    WSABUF wb = {RBUF, d->buf};
    DWORD flags = 0;
    p->pending++;
    if (WSARecv(d->from, &wb, 1, NULL, &flags, &d->ov, NULL) == SOCKET_ERROR && WSAGetLastError() != WSA_IO_PENDING) {
        p->pending--;
        pair_close(p);
    }
}

static void post_send(dir_t *d)
{
    pair_t *p = d->pair;
    memset(&d->ov, 0, sizeof d->ov);
    d->sending = true;
    WSABUF wb = {d->len - d->off, d->buf + d->off};
    p->pending++;
    if (WSASend(d->to, &wb, 1, NULL, 0, &d->ov, NULL) == SOCKET_ERROR && WSAGetLastError() != WSA_IO_PENDING) {
        p->pending--;
        pair_close(p);
    }
}

static void on_complete(relay_t *R, dir_t *d, bool ok, DWORD n)
{
    pair_t *p = d->pair;
    p->pending--;
    if (p->closing || !ok) {
        if (!p->closing)
            vlog("relay: %s %s failed (status 0x%08lx)", d->idx ? "server->app" : "app->server",
                 d->sending ? "send" : "receive", (unsigned long)d->ov.Internal);
        pair_close(p);
        return;
    }
    if (!d->sending) {
        if (n == 0) { /* this side finished sending: pass it on, keep the other direction going */
            d->eof = true;
            shutdown(d->to, SD_SEND);
            if (p->d[0].eof && p->d[1].eof)
                pair_close(p);
            return;
        }
        d->len = n;
        d->off = 0;
        post_send(d);
    } else {
        d->off += n;
        InterlockedAdd64(&R->bytes[d->idx], n);
        if (d->off < d->len)
            post_send(d);
        else
            post_recv(d);
    }
}

static DWORD WINAPI relay_main(LPVOID arg)
{
    relay_t *R = arg;
    OVERLAPPED_ENTRY ev[64];
    bool quit = false;
    uint64_t quit_at = 0;
    for (;;) {
        ULONG got = 0;
        BOOL ok = GetQueuedCompletionStatusEx(R->iocp, ev, 64, &got, quit ? 100 : INFINITE, FALSE);
        if (!ok)
            got = 0;
        for (ULONG i = 0; i < got; i++) {
            ULONG_PTR key = ev[i].lpCompletionKey;
            if (key == KEY_QUIT) {
                quit = true;
                quit_at = now_ms();
                for (pair_t *p = R->head; p; p = p->next)
                    pair_close(p);
                continue;
            }
            if (key == KEY_ADD) {
                pair_t *p = (pair_t *)ev[i].lpOverlapped;
                p->next = R->head;
                if (R->head)
                    R->head->prev = p;
                R->head = p;
                if (quit) {
                    pair_close(p);
                } else {
                    post_recv(&p->d[0]);
                    if (!p->closing)
                        post_recv(&p->d[1]);
                }
                maybe_free(R, p);
                continue;
            }
            dir_t *d = CONTAINING_RECORD(ev[i].lpOverlapped, dir_t, ov);
            pair_t *p = d->pair;
            on_complete(R, d, ev[i].lpOverlapped->Internal == 0, ev[i].dwNumberOfBytesTransferred);
            maybe_free(R, p);
        }
        if (quit && (!R->head || now_ms() - quit_at > 3000))
            break;
    }
    return 0;
}

relay_t *relay_create(void)
{
    relay_t *R = calloc(1, sizeof *R);
    if (!R)
        return NULL;
    R->iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    if (!R->iocp) {
        free(R);
        return NULL;
    }
    R->thread = CreateThread(NULL, 256 * 1024, relay_main, R, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (!R->thread) {
        CloseHandle(R->iocp);
        free(R);
        return NULL;
    }
    return R;
}

int relay_add(relay_t *R, SOCKET a, SOCKET b)
{
    pair_t *p = calloc(1, sizeof *p);
    if (!p ||
        !CreateIoCompletionPort((HANDLE)a, R->iocp, KEY_IO, 0) ||
        !CreateIoCompletionPort((HANDLE)b, R->iocp, KEY_IO, 0)) {
        ulog("relay: could not take a connection (%lu)", GetLastError());
        free(p);
        closesocket(a);
        closesocket(b);
        return -1;
    }
    p->s[0] = a;
    p->s[1] = b;
    for (int i = 0; i < 2; i++) {
        p->d[i].pair = p;
        p->d[i].idx = i;
        p->d[i].from = p->s[i];
        p->d[i].to = p->s[1 - i];
    }
    InterlockedIncrement(&R->active);
    if (!PostQueuedCompletionStatus(R->iocp, 0, KEY_ADD, (LPOVERLAPPED)p)) {
        InterlockedDecrement(&R->active);
        closesocket(a);
        closesocket(b);
        free(p);
        return -1;
    }
    return 0;
}

void relay_stats(relay_t *R, uint64_t *up, uint64_t *down, long *active)
{
    *up = (uint64_t)R->bytes[0];
    *down = (uint64_t)R->bytes[1];
    *active = R->active;
}

void relay_destroy(relay_t *R)
{
    if (!R)
        return;
    PostQueuedCompletionStatus(R->iocp, 0, KEY_QUIT, NULL);
    WaitForSingleObject(R->thread, 5000);
    CloseHandle(R->thread);
    /* pairs whose completions never came back (shouldn't happen) are leaked rather than freed under the kernel */
    CloseHandle(R->iocp);
    free(R);
}
