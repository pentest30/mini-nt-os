/* M9, UDP by Winsock (docs/compat/m9-reseau.md, step 4): a Win32 program
   (subsystem WINDOWS), compiled with MinGW and linked to ReactOS's ws2_32,
   which the scenario `udp` puts on the boot disk in the place of
   winlogon.exe. Its sockets are AFD's (kernel/afd), under msafd:

   - the addresses: bind, getsockname, a port that the kernel chooses, and what
     Winsock says of an address that is taken or is not this machine's;
   - a socket that has a peer: connect, send, recv, getpeername, shutdown;
   - the calls that do not wait, that wait, that are overlapped, and what ends
     one that waits: closesocket in another thread;
   - datagrams that do not fit, looked at (MSG_PEEK), too long;
   - PAIRS pairs of threads, each a client and a server that answers it, all at
     once: every byte is checked;
   - by the card, a request to the TFTP server that QEMU plays at 10.0.2.2,
     which refuses it. The program waits for the answer without ever sleeping,
     so that the card interrupts it.

   Every wait has an end: a thread stops the test after LIMIT seconds. Each
   result goes to the debug port (DbgPrint): "[udp] PASS" or "[udp] FAIL". */
#include <winsock2.h>
#include "app_probe.h"

#define TAG "[udp] "
#define LIMIT 90
#define PAIRS 4
#define EXCHANGES 400
#define LONGEST 1472
#define REQUESTS 100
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

static unsigned short swap16(unsigned value) { return (unsigned short)(value << 8 | (value >> 8 & 0xFF)); }
static unsigned long swap32(unsigned long value) { return __builtin_bswap32(value); }

static struct sockaddr_in end_of(unsigned long address, unsigned port)
{
    struct sockaddr_in end = {0};
    end.sin_family = AF_INET;
    end.sin_port = swap16(port);
    end.sin_addr.s_addr = swap32(address);
    return end;
}

static unsigned port_of(const struct sockaddr_in *end) { return swap16(end->sin_port); }

static int is(const struct sockaddr_in *end, unsigned long address, unsigned port)
{
    return end->sin_family == AF_INET && end->sin_addr.s_addr == swap32(address) && port_of(end) == port;
}

/* 0, or Winsock's error. */
static int error_of(int result) { return result == SOCKET_ERROR ? WSAGetLastError() : 0; }

static int bind_to(SOCKET s, unsigned long address, unsigned port)
{
    struct sockaddr_in end = end_of(address, port);
    return error_of(bind(s, (struct sockaddr *)&end, sizeof(end)));
}

static SOCKET new_socket(void)
{
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    NEED(s != INVALID_SOCKET, "socket");
    return s;
}

/* A socket bound to `port` of 127.0.0.1. */
static SOCKET bound(unsigned port)
{
    SOCKET s = new_socket();
    int error = bind_to(s, THIS_MACHINE, port);
    if (error) FAIL("bind to port %u: error %d", port, error);
    return s;
}

static int send_to(SOCKET s, unsigned long address, unsigned port, const void *data, int length)
{
    struct sockaddr_in end = end_of(address, port);
    return sendto(s, data, length, 0, (struct sockaddr *)&end, sizeof(end));
}

static struct sockaddr_in from;

static int receive(SOCKET s, void *data, int length, int flags)
{
    int size = sizeof(from);
    return recvfrom(s, data, length, flags, (struct sockaddr *)&from, &size);
}

static void set_waiting(SOCKET s, int waits)
{
    unsigned long on = !waits;
    NEED(ioctlsocket(s, FIONBIO, &on) == 0, "FIONBIO");
}

static struct sockaddr_in name_of(SOCKET s)
{
    struct sockaddr_in end = {0};
    int size = sizeof(end);
    NEED(getsockname(s, (struct sockaddr *)&end, &size) == 0 && size == sizeof(end), "getsockname");
    return end;
}

static BOOL same(const void *a, const void *b, int length)
{
    const char *x = a, *y = b;
    while (length--)
        if (*x++ != *y++) return FALSE;
    return TRUE;
}

static void addresses(void)
{
    SOCKET a = bound(7000), b = new_socket(), c = new_socket();
    struct sockaddr_in end = name_of(a);
    int one = 1, taken, foreign, twice;

    NEED(is(&end, THIS_MACHINE, 7000), "the name of a bound socket");
    taken = bind_to(b, INADDR_ANY, 7000);
    foreign = bind_to(b, 0x0A090909, 7000);
    twice = bind_to(a, THIS_MACHINE, 7001);
    DbgPrint(TAG "bind: an address taken %d, not this machine's %d, a second one %d\n", taken, foreign, twice);
    if (bind_to(b, INADDR_ANY, 0)) FAIL("bind to any port: error %d", WSAGetLastError());
    end = name_of(b);
    NEED(port_of(&end) >= 49152, "a port chosen by the kernel");
    DbgPrint(TAG "bind: any port gives one of the kernel's\n");
    closesocket(b);
    b = new_socket();
    NEED(setsockopt(b, SOL_SOCKET, SO_REUSEADDR, (char *)&one, sizeof(one)) == 0, "SO_REUSEADDR");
    NEED(setsockopt(c, SOL_SOCKET, SO_REUSEADDR, (char *)&one, sizeof(one)) == 0, "SO_REUSEADDR");
    NEED(!bind_to(b, INADDR_ANY, 7002) && !bind_to(c, INADDR_ANY, 7002), "an address shared by both");
    NEED(closesocket(a) == 0 && closesocket(b) == 0 && closesocket(c) == 0, "closesocket");
    a = bound(7000);
    closesocket(a);
    DbgPrint(TAG "bind: shared when both say so, free once closed\n");
}

static void one_peer(void)
{
    SOCKET a = bound(7000), b = bound(7001), other = bound(7002);
    struct sockaddr_in end = end_of(THIS_MACHINE, 7001);
    char data[16];
    int size = sizeof(end);

    NEED(connect(a, (struct sockaddr *)&end, sizeof(end)) == 0, "connect");
    memset(&end, 0, sizeof(end));
    NEED(getpeername(a, (struct sockaddr *)&end, &size) == 0 && is(&end, THIS_MACHINE, 7001), "getpeername");
    NEED(send(a, "ping", 4, 0) == 4, "send");
    NEED(receive(b, data, sizeof(data), 0) == 4 && same(data, "ping", 4) && is(&from, THIS_MACHINE, 7000), "recvfrom");
    NEED(send_to(other, THIS_MACHINE, 7000, "no", 2) == 2, "sendto from another");
    NEED(send_to(b, THIS_MACHINE, 7000, "pong", 4) == 4, "sendto from the peer");
    NEED(recv(a, data, sizeof(data), 0) == 4 && same(data, "pong", 4), "recv");
    NEED(shutdown(a, SD_SEND) == 0, "shutdown");
    DbgPrint(TAG "connect: one peer, heard alone; after shutdown, send: error %d\n", error_of(send(a, "x", 1, 0)));
    NEED(closesocket(a) == 0 && closesocket(b) == 0 && closesocket(other) == 0, "closesocket");
}

static void lengths(void)
{
    static char data[LONGEST + 1], back[LONGEST + 1];
    SOCKET a = bound(7000), b = bound(7001);
    unsigned long waiting = 0;
    int i, empty, cut, too_long;

    for (i = 0; i < LONGEST; i++) data[i] = (char)(i * 7);
    set_waiting(b, FALSE);
    empty = error_of(receive(b, back, sizeof(back), 0));
    set_waiting(b, TRUE);
    NEED(send_to(a, THIS_MACHINE, 7001, data, LONGEST) == LONGEST, "the longest datagram");
    too_long = error_of(send_to(a, THIS_MACHINE, 7001, data, LONGEST + 1));
    NEED(receive(b, back, sizeof(back), MSG_PEEK) == LONGEST && same(data, back, LONGEST), "MSG_PEEK");
    NEED(ioctlsocket(b, FIONREAD, &waiting) == 0 && waiting == LONGEST, "FIONREAD");
    memset(back, 0, sizeof(back));
    NEED(receive(b, back, sizeof(back), 0) == LONGEST && same(data, back, LONGEST), "the datagram looked at");
    NEED(send_to(a, THIS_MACHINE, 7001, data, 0) == 0, "an empty datagram");
    from.sin_port = 0;
    NEED(receive(b, back, sizeof(back), 0) == 0 && is(&from, THIS_MACHINE, 7000), "an empty datagram received");
    NEED(send_to(a, THIS_MACHINE, 7001, data, 100) == 100, "sendto");
    cut = error_of(receive(b, back, 10, 0));
    NEED(same(data, back, 10), "the start of a datagram cut");
    DbgPrint(TAG "lengths: 0 to %d; nothing there %d, too long to send %d, to receive %d\n", LONGEST, empty, too_long,
             cut);
    closesocket(a);
    closesocket(b);
}

static void overlapped(void)
{
    static char first[8], second[8];
    SOCKET a = bound(7000), b = bound(7001);
    WSABUF buffers[2] = {{3, first}, {8, second}};
    WSAOVERLAPPED call = {0};
    struct sockaddr_in end = {0};
    DWORD bytes = 0, flags = 0;
    int size = sizeof(end), error;

    call.hEvent = CreateEventW(0, TRUE, FALSE, 0);
    error = error_of(WSARecvFrom(b, buffers, 2, &bytes, &flags, (struct sockaddr *)&end, &size, &call, 0));
    if (error != WSA_IO_PENDING) FAIL("an overlapped receive: error %d", error);
    NEED(WaitForSingleObject(call.hEvent, 0) == WAIT_TIMEOUT, "an event signalled too soon");
    NEED(send_to(a, THIS_MACHINE, 7001, "scatter", 7) == 7, "sendto");
    NEED(WaitForSingleObject(call.hEvent, 5000) == WAIT_OBJECT_0, "the event of a receive");
    NEED(WSAGetOverlappedResult(b, &call, &bytes, FALSE, &flags) && bytes == 7, "WSAGetOverlappedResult");
    NEED(same(first, "sca", 3) && same(second, "tter", 4) && is(&end, THIS_MACHINE, 7000), "what it received");
    DbgPrint(TAG "overlapped: %lu bytes in two buffers, once there\n", bytes);
    CloseHandle(call.hEvent);
    closesocket(a);
    closesocket(b);
}

static volatile LONG receiving;

static DWORD WINAPI waits_for_ever(void *socket)
{
    char data[8];
    receiving = 1;
    return error_of(receive((SOCKET)socket, data, sizeof(data), 0));
}

static void closed_under_a_thread(void)
{
    SOCKET s = bound(7000);
    HANDLE thread = CreateThread(0, 0, waits_for_ever, (void *)s, 0, 0);
    DWORD code = 0;

    NEED(thread != 0, "CreateThread");
    while (!receiving) Sleep(1);
    Sleep(50);
    NEED(WaitForSingleObject(thread, 0) == WAIT_TIMEOUT, "a receive that does not wait");
    NEED(closesocket(s) == 0, "closesocket");
    NEED(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0, "the thread of a closed socket");
    GetExitCodeThread(thread, &code);
    DbgPrint(TAG "closesocket: ends the receive of another thread, error %lu\n", code);
    CloseHandle(thread);
}

/* A server gives back what it receives, each byte changed; an empty datagram
   ends it. */
static DWORD WINAPI serves(void *pair)
{
    char data[LONGEST];
    struct sockaddr_in end;
    SOCKET s = bound(8000 + (int)pair);
    int length, size, i;

    for (;;) {
        size = sizeof(end);
        length = recvfrom(s, data, sizeof(data), 0, (struct sockaddr *)&end, &size);
        NEED(length >= 0, "recvfrom of a server");
        if (length == 0) break;
        for (i = 0; i < length; i++) data[i] ^= 0x5A;
        NEED(sendto(s, data, length, 0, (struct sockaddr *)&end, size) == length, "sendto of a server");
    }
    closesocket(s);
    return 0;
}

static DWORD WINAPI asks(void *pair)
{
    char data[LONGEST];
    SOCKET s = new_socket();
    unsigned port = 8000 + (int)pair, turn;
    struct sockaddr_in end = end_of(THIS_MACHINE, port);
    int length, i;

    NEED(connect(s, (struct sockaddr *)&end, sizeof(end)) == 0, "connect of a client");
    for (turn = 0; turn < EXCHANGES; turn++) {
        length = 1 + (turn * 499 + port) % LONGEST;
        for (i = 0; i < length; i++) data[i] = (char)(i + turn + port);
        NEED(send(s, data, length, 0) == length, "send of a client");
        memset(data, 0, sizeof(data));
        i = recv(s, data, sizeof(data), 0);
        if (i != length) FAIL("pair %d, turn %u: %d bytes for %d (error %d)", (int)pair, turn, i, length, WSAGetLastError());
        for (i = 0; i < length; i++)
            if (data[i] != (char)((i + turn + port) ^ 0x5A)) FAIL("pair %d, turn %u: byte %d", (int)pair, turn, i);
    }
    NEED(send(s, data, 0, 0) == 0, "the end of a server");
    closesocket(s);
    return 0;
}

static void pairs(void)
{
    HANDLE threads[2 * PAIRS];
    DWORD start;
    int i;

    /* The servers first: a datagram to nobody is lost. */
    for (i = 0; i < PAIRS; i++) threads[i] = CreateThread(0, 0, serves, (void *)i, 0, 0);
    Sleep(200);
    start = GetTickCount();
    for (i = 0; i < PAIRS; i++) threads[PAIRS + i] = CreateThread(0, 0, asks, (void *)i, 0, 0);
    NEED(WaitForMultipleObjects(2 * PAIRS, threads, TRUE, INFINITE) == WAIT_OBJECT_0, "the pairs");
    DbgPrint(TAG "%d pairs: %d exchanges each, every byte right\n", PAIRS, EXCHANGES);
    DbgPrint(TAG "in %lu ms\n", GetTickCount() - start);
    for (i = 0; i < 2 * PAIRS; i++) CloseHandle(threads[i]);
}

/* The TFTP server of QEMU's user network has no file to give: it answers that,
   an error packet (5). */
static void by_the_card(void)
{
    static const char request[] = "\0\1nothing\0octet";
    char data[64];
    SOCKET s = new_socket();
    DWORD start = GetTickCount(), took = 0;
    int length, answers = 0, i;

    /* The port that the scenario looks for in the capture of the card. */
    if (bind_to(s, INADDR_ANY, 7100)) FAIL("bind: error %d", WSAGetLastError());
    set_waiting(s, FALSE);
    for (i = 0; i < REQUESTS; i++)
        NEED(send_to(s, GATEWAY, TFTP, request, sizeof(request)) == sizeof(request), "sendto the gateway");
    while (answers < REQUESTS && GetTickCount() - start < 10000) {
        length = receive(s, data, sizeof(data), 0);
        if (length == SOCKET_ERROR) {
            if (WSAGetLastError() != WSAEWOULDBLOCK) FAIL("an answer: error %d", WSAGetLastError());
            continue;
        }
        NEED(is(&from, GATEWAY, TFTP) && length > 4 && data[0] == 0 && data[1] == 5, "the answer of TFTP");
        answers++;
        took = GetTickCount() - start;
    }
    if (answers == 0) FAIL("no answer from TFTP");
    DbgPrint(TAG "TFTP: 10.0.2.2 answers\n");
    DbgPrint(TAG "TFTP: %d answers to %d requests in %lu ms\n", answers, REQUESTS, took);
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
    addresses();
    one_peer();
    lengths();
    overlapped();
    closed_under_a_thread();
    pairs();
    by_the_card();
    NEED(WSACleanup() == 0, "WSACleanup");
    DbgPrint(TAG "PASS\n");
    ExitProcess(0);
    return 0;
}
