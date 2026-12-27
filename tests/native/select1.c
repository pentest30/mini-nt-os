/* M9, select and the events of Winsock (docs/compat/m9-reseau.md, step 4): a
   Win32 program (subsystem WINDOWS), compiled with MinGW and linked to
   ReactOS's ws2_32, which the scenario `select` puts on the boot disk in the
   place of winlogon.exe:

   - select of what is there now, for reading and for writing;
   - its time: it ends then, neither before nor long after, on a network where
     nothing else happens;
   - several sockets, one of which gets a datagram from another thread while
     select waits;
   - a socket that another thread closes while select waits for it;
   - WSAEventSelect: FD_READ comes once, then again once the program has
     received, and WSAEnumNetworkEvents says what came;
   - WORKERS threads, each with a server's loop on its own SOCKETS sockets, all
     at once: every datagram is found by select;
   - by the card, the answer of the TFTP server that QEMU plays at 10.0.2.2.

   Every wait has an end: a thread stops the test after LIMIT seconds. Each
   result goes to the debug port (DbgPrint): "[select] PASS" or
   "[select] FAIL". */
#define FD_SETSIZE 64
#include <winsock2.h>
#include "app_probe.h"

#define TAG "[select] "
#define LIMIT 90
#define WORKERS 4
#define SOCKETS 8
#define ROUNDS 200
#define THIS_MACHINE 0x7F000001
#define GATEWAY 0x0A000202
#define TFTP 69

#define FAIL(format, ...)                                                                                              \
    do {                                                                                                               \
        DbgPrint(TAG "FAIL: line %d: " format "\n", __LINE__, ##__VA_ARGS__);                                          \
        ExitProcess(1);                                                                                                \
    } while (0)
#define NEED(condition, what)                                                                                          \
    do {                                                                                                               \
        if (!(condition)) FAIL("%s (error %d)", what, WSAGetLastError());                                              \
    } while (0)

static struct sockaddr_in end_of(unsigned long address, unsigned port)
{
    struct sockaddr_in end = {0};
    end.sin_family = AF_INET;
    end.sin_port = (unsigned short)(port << 8 | (port >> 8 & 0xFF));
    end.sin_addr.s_addr = __builtin_bswap32(address);
    return end;
}

/* A UDP socket bound to `port` of `address`. */
static SOCKET bound(unsigned long address, unsigned port)
{
    struct sockaddr_in end = end_of(address, port);
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    NEED(s != INVALID_SOCKET, "socket");
    NEED(bind(s, (struct sockaddr *)&end, sizeof(end)) == 0, "bind");
    return s;
}

static void send_to(SOCKET s, unsigned long address, unsigned port, const void *data, int length)
{
    struct sockaddr_in end = end_of(address, port);
    NEED(sendto(s, data, length, 0, (struct sockaddr *)&end, sizeof(end)) == length, "sendto");
}

static int is_in(SOCKET s, const fd_set *set)
{
    unsigned i;
    for (i = 0; i < set->fd_count; i++)
        if (set->fd_array[i] == s) return 1;
    return 0;
}

/* Waits `ms` for something to read in `s`, or for ever (-1): select's result. */
static int readable(SOCKET s, int ms)
{
    struct timeval time = {ms / 1000, ms % 1000 * 1000};
    fd_set reads;
    int count;
    FD_ZERO(&reads);
    FD_SET(s, &reads);
    count = select(0, &reads, 0, 0, ms < 0 ? 0 : &time);
    if (count >= 0 && count != is_in(s, &reads)) FAIL("select says %d, and its set %d", count, is_in(s, &reads));
    return count;
}

static void what_is_there(void)
{
    SOCKET a = bound(THIS_MACHINE, 7000), b = bound(THIS_MACHINE, 7001);
    struct timeval none = {0, 0};
    fd_set reads, writes, excepts;
    char data[8];
    int before = readable(b, 0), count;

    NEED(before == 0, "nothing to read");
    send_to(a, THIS_MACHINE, 7001, "one", 3);
    NEED(readable(b, 0) == 1 && readable(b, -1) == 1, "a datagram to read");
    FD_ZERO(&reads);
    FD_ZERO(&writes);
    FD_ZERO(&excepts);
    FD_SET(a, &reads);
    FD_SET(b, &reads);
    FD_SET(a, &writes);
    FD_SET(b, &excepts);
    count = select(0, &reads, &writes, &excepts, &none);
    DbgPrint(TAG "now: %d ready: read %d %d, write %d, except %d\n", count, is_in(a, &reads), is_in(b, &reads),
             is_in(a, &writes), is_in(b, &excepts));
    NEED(recv(b, data, sizeof(data), 0) == 3 && readable(b, 0) == 0, "nothing more to read");
    FD_ZERO(&reads);
    NEED(select(0, &reads, 0, 0, &none) == SOCKET_ERROR, "select of no socket");
    DbgPrint(TAG "now: of no socket, error %d\n", WSAGetLastError());
    closesocket(a);
    closesocket(b);
}

/* The network does nothing meanwhile: only the end of the select can wake its
   thread. */
static void its_time(void)
{
    static const int times[] = {30, 250, 1000};
    SOCKET s = bound(THIS_MACHINE, 7000);
    unsigned i;
    for (i = 0; i < 3; i++) {
        DWORD start = GetTickCount(), took;
        NEED(readable(s, times[i]) == 0, "a select that nothing ends");
        took = GetTickCount() - start;
        /* GetTickCount moves by 10 ms. */
        if (took + 11 < (DWORD)times[i] || took > (DWORD)times[i] + 2000) FAIL("%d ms took %lu", times[i], took);
    }
    DbgPrint(TAG "time: 30, 250 and 1000 ms, each kept\n");
    closesocket(s);
}

static volatile LONG waiting;
static SOCKET watched[3];

/* Waits for ever for one of `watched`: 100, and the one that is ready; or
   Winsock's error. */
static DWORD WINAPI waits(void *nothing)
{
    fd_set reads;
    int i, count;
    (void)nothing;
    FD_ZERO(&reads);
    for (i = 0; i < 3; i++) FD_SET(watched[i], &reads);
    waiting = 1;
    count = select(0, &reads, 0, 0, 0);
    if (count == SOCKET_ERROR) return WSAGetLastError();
    for (i = 0; i < 3; i++)
        if (count == 1 && is_in(watched[i], &reads)) return 100 + i;
    return 0;
}

/* A thread in `waits`. */
static HANDLE a_thread_that_waits(void)
{
    HANDLE thread;
    waiting = 0;
    thread = CreateThread(0, 0, waits, 0, 0, 0);
    NEED(thread != 0, "CreateThread");
    while (!waiting) Sleep(1);
    Sleep(50);
    NEED(WaitForSingleObject(thread, 0) == WAIT_TIMEOUT, "a select that does not wait");
    return thread;
}

static DWORD end_of_thread(HANDLE thread)
{
    DWORD code = 0;
    NEED(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0, "the thread in select");
    GetExitCodeThread(thread, &code);
    CloseHandle(thread);
    return code;
}

static void another_thread(void)
{
    SOCKET other = bound(THIS_MACHINE, 7100);
    HANDLE thread;
    DWORD code;
    int i;
    for (i = 0; i < 3; i++) watched[i] = bound(THIS_MACHINE, 7000 + i);
    thread = a_thread_that_waits();
    send_to(other, THIS_MACHINE, 7001, "wake", 4);
    code = end_of_thread(thread);
    DbgPrint(TAG "waits: ended by the datagram of socket %ld\n", (long)code - 100);
    recv(watched[1], (char *)&code, sizeof(code), 0);
    thread = a_thread_that_waits();
    NEED(closesocket(watched[2]) == 0, "closesocket");
    DbgPrint(TAG "waits: a socket closed by another thread, error %lu\n", end_of_thread(thread));
    closesocket(watched[0]);
    closesocket(watched[1]);
    closesocket(other);
}

/* What WSAEnumNetworkEvents says of `s`. */
static long came(SOCKET s, HANDLE event)
{
    WSANETWORKEVENTS events;
    memset(&events, 0xEE, sizeof(events));
    NEED(WSAEnumNetworkEvents(s, event, &events) == 0, "WSAEnumNetworkEvents");
    if (events.lNetworkEvents & FD_READ) NEED(events.iErrorCode[FD_READ_BIT] == 0, "the error of FD_READ");
    if (events.lNetworkEvents & FD_WRITE) NEED(events.iErrorCode[FD_WRITE_BIT] == 0, "the error of FD_WRITE");
    return events.lNetworkEvents;
}

static int is_set(HANDLE event, int ms) { return WaitForSingleObject(event, ms) == WAIT_OBJECT_0; }

static void events(void)
{
    SOCKET a = bound(THIS_MACHINE, 7000), b = bound(THIS_MACHINE, 7001);
    HANDLE event = CreateEventW(0, TRUE, FALSE, 0);
    char data[8];
    long first, second;

    NEED(WSAEventSelect(a, event, FD_READ | FD_WRITE) == 0, "WSAEventSelect");
    NEED(is_set(event, 0), "FD_WRITE at once");
    first = came(a, event);
    second = came(a, 0);
    DbgPrint(TAG "events: %ld at once, then %ld; the event %s\n", first, second, is_set(event, 0) ? "set" : "reset");
    send_to(b, THIS_MACHINE, 7000, "one", 3);
    send_to(b, THIS_MACHINE, 7000, "two", 3);
    NEED(is_set(event, 5000), "the event of a datagram");
    first = came(a, event);
    NEED(!is_set(event, 50) && came(a, 0) == 0, "FD_READ twice for no receive");
    NEED(recv(a, data, sizeof(data), 0) == 3 && is_set(event, 5000), "FD_READ for what is left");
    second = came(a, event);
    NEED(recv(a, data, sizeof(data), 0) == 3 && !is_set(event, 50), "FD_READ for nothing");
    DbgPrint(TAG "events: %ld for a datagram, %ld again after a receive\n", first, second);
    /* The socket does not wait since, and may again once nothing is selected. */
    NEED(recv(a, data, sizeof(data), 0) == SOCKET_ERROR, "a receive of nothing");
    first = WSAGetLastError();
    NEED(WSAEventSelect(a, 0, 0) == 0, "WSAEventSelect of nothing");
    send_to(b, THIS_MACHINE, 7000, "three", 5);
    NEED(!is_set(event, 50) && readable(a, -1) == 1, "no event any more");
    DbgPrint(TAG "events: the socket does not wait, error %ld; none once cancelled\n", first);
    closesocket(a);
    closesocket(b);
    CloseHandle(event);
}

/* A server's loop: select on all its sockets, then receive from those that are
   ready. Each datagram says which it is; each round gives one to every
   socket. */
static DWORD WINAPI works(void *worker)
{
    unsigned port = 8000 + 100 * (unsigned)worker, round, i;
    SOCKET sockets[SOCKETS], client = bound(THIS_MACHINE, port + SOCKETS);
    struct timeval time = {20, 0};

    for (i = 0; i < SOCKETS; i++) sockets[i] = bound(THIS_MACHINE, port + i);
    for (round = 0; round < ROUNDS; round++) {
        unsigned left = SOCKETS;
        for (i = 0; i < SOCKETS; i++) {
            unsigned what[2] = {round, i};
            send_to(client, THIS_MACHINE, port + i, what, sizeof(what));
        }
        while (left) {
            fd_set reads;
            int count;
            FD_ZERO(&reads);
            for (i = 0; i < SOCKETS; i++) FD_SET(sockets[i], &reads);
            count = select(0, &reads, 0, 0, &time);
            if (count <= 0) FAIL("worker %u, round %u: select %d (error %d)", (unsigned)worker, round, count, WSAGetLastError());
            for (i = 0; i < SOCKETS; i++) {
                unsigned what[2] = {~0u, ~0u};
                if (!is_in(sockets[i], &reads)) continue;
                NEED(recv(sockets[i], (char *)what, sizeof(what), 0) == sizeof(what), "recv of what select found");
                if (what[0] != round || what[1] != i) FAIL("worker %u: round %u, socket %u", (unsigned)worker, what[0], what[1]);
                left--;
                count--;
            }
            NEED(count == 0, "the count of select");
        }
    }
    for (i = 0; i < SOCKETS; i++) closesocket(sockets[i]);
    closesocket(client);
    return 0;
}

static void servers(void)
{
    HANDLE threads[WORKERS];
    DWORD start = GetTickCount();
    int i;
    for (i = 0; i < WORKERS; i++) threads[i] = CreateThread(0, 0, works, (void *)i, 0, 0);
    NEED(WaitForMultipleObjects(WORKERS, threads, TRUE, INFINITE) == WAIT_OBJECT_0, "the workers");
    DbgPrint(TAG "%d threads: %d rounds of %d sockets each, every datagram found\n", WORKERS, ROUNDS, SOCKETS);
    DbgPrint(TAG "in %lu ms\n", GetTickCount() - start);
    for (i = 0; i < WORKERS; i++) CloseHandle(threads[i]);
}

/* The TFTP server of QEMU's user network answers with an error packet (5). */
static void by_the_card(void)
{
    static const char request[] = "\0\1nothing\0octet";
    SOCKET s = bound(INADDR_ANY, 7100);
    char data[64];
    int length;
    send_to(s, GATEWAY, TFTP, request, sizeof(request));
    NEED(readable(s, 10000) == 1, "select of an answer by the card");
    length = recv(s, data, sizeof(data), 0);
    NEED(length > 4 && data[0] == 0 && data[1] == 5, "the answer of TFTP");
    DbgPrint(TAG "TFTP: select sees the answer of 10.0.2.2\n");
    closesocket(s);
}

static DWORD WINAPI limits(void *nothing)
{
    (void)nothing;
    Sleep(LIMIT * 1000);
    FAIL("not over after %d s", LIMIT);
}

DWORD WINAPI GuiStartup(void)
{
    static WSADATA data;

    DbgPrint(TAG "started\n");
    CloseHandle(CreateThread(0, 0, limits, 0, 0, 0));
    if (WSAStartup(0x0202, &data)) FAIL("WSAStartup");
    what_is_there();
    its_time();
    another_thread();
    events();
    servers();
    by_the_card();
    NEED(WSACleanup() == 0, "WSACleanup");
    DbgPrint(TAG "PASS\n");
    ExitProcess(0);
    return 0;
}
