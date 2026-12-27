/* M9, ConnectEx (docs/compat/m9-reseau.md, step 4): a Win32 program (subsystem
   WINDOWS), compiled with MinGW and linked to ReactOS's ws2_32, which the scenario
   `connect-ex` puts on the boot disk in the place of winlogon.exe.

   ConnectEx calls and sends its first bytes in one overlapped operation, which a
   completion port or an event hears of. Winsock gives its address by WSAIoctl:

   - what it refuses: a socket without an address, one that is connected, more
     bytes than Mino copies;
   - its end by a port, then by an event: how many bytes left; the socket is a
     connected one for the other calls after SO_UPDATE_CONNECT_CONTEXT; nobody
     there; as many bytes as Mino copies;
   - CALLERS connections at once, ROUNDS each, by one port and one thread;
   - by the card: a machine that sends back all it gets (xtask, behind QEMU's
     network), one that does not answer, a call to it that is cancelled or whose
     thread ends.

   Every wait has an end: a thread stops the test after LIMIT seconds. Each
   result goes to the debug port (DbgPrint): "[connex] PASS" or "[connex] FAIL". */
#include <winsock2.h>
#include <mswsock.h>
#include "app_probe.h"

#define TAG "[connex] "
#define LIMIT 90
#define KEY 0x1234
#define LARGEST 65536
#define CALLERS 32
#define ROUNDS 8
#define SERVERS 4
#define FIRST 3000
#define THIS_MACHINE 0x7F000001
#define ECHO 0x0A000264
#define NOBODY 0x0A000263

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

/* 0, or Winsock's error. */
static int error_of(int result) { return result == SOCKET_ERROR ? WSAGetLastError() : 0; }

static SOCKET bound(unsigned long address, unsigned port)
{
    struct sockaddr_in end = end_of(address, port);
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    NEED(s != INVALID_SOCKET, "socket");
    NEED(bind(s, (struct sockaddr *)&end, sizeof(end)) == 0, "bind");
    return s;
}

static SOCKET listening(unsigned port)
{
    SOCKET s = bound(THIS_MACHINE, port);
    NEED(listen(s, SOMAXCONN) == 0, "listen");
    return s;
}

static HANDLE run(LPTHREAD_START_ROUTINE routine, void *parameter)
{
    HANDLE thread = CreateThread(0, 0, routine, parameter, 0, 0);
    NEED(thread != 0, "CreateThread");
    return thread;
}

/* What a port gives. */
typedef struct {
    int error;
    DWORD bytes;
    ULONG_PTR key;
    OVERLAPPED *of;
} PACKET;

static PACKET next(HANDLE port, int ms)
{
    PACKET packet = {0, 0xEEEE, 0xEEEE, 0};
    BOOL good = GetQueuedCompletionStatus(port, &packet.bytes, &packet.key, &packet.of, ms);
    packet.error = good ? 0 : (int)GetLastError();
    return packet;
}

static LPFN_CONNECTEX connect_ex;

/* 0, 997 (it waits), or Winsock's error. */
static int call(SOCKET s, unsigned long address, unsigned port, const char *data, int length, OVERLAPPED *overlapped)
{
    struct sockaddr_in end = end_of(address, port);
    DWORD sent;
    BOOL over = connect_ex(s, (struct sockaddr *)&end, sizeof(end), (void *)data, length, &sent, overlapped);
    return over ? 0 : WSAGetLastError();
}

static int peer_known(SOCKET s)
{
    struct sockaddr_in end;
    int length = sizeof(end);
    return error_of(getpeername(s, (struct sockaddr *)&end, &length));
}

static void update(SOCKET s)
{
    NEED(setsockopt(s, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, 0, 0) == 0, "SO_UPDATE_CONNECT_CONTEXT");
}

/* `length` bytes of `s`, no less. */
static void receive(SOCKET s, char *data, int length)
{
    int have = 0;
    while (have < length) {
        int got = recv(s, data + have, length - have, 0);
        NEED(got > 0, "recv");
        have += got;
    }
}

static char pattern(unsigned caller, unsigned at) { return (char)(at * 7 + (at >> 8) + caller * 31); }

static void one_call(void)
{
    static const char words[] = "GET /";
    static OVERLAPPED overlapped;
    static char big[LARGEST + 1], back[LARGEST];
    SOCKET listener = listening(7000), s = socket(AF_INET, SOCK_STREAM, 0), other;
    HANDLE port;
    PACKET packet;
    DWORD bytes = 0, flags;
    int first, second, third, i;

    first = call(s, THIS_MACHINE, 7000, words, 5, &overlapped);
    closesocket(s);
    s = bound(INADDR_ANY, 0);
    port = CreateIoCompletionPort((HANDLE)s, 0, KEY, 0);
    NEED(port != 0, "a port for a socket");
    second = call(s, THIS_MACHINE, 7000, big, LARGEST + 1, &overlapped);
    third = next(port, 100).error;
    DbgPrint(TAG "refused: without an address %d, too long %d; no packet, %d\n", first, second, third);

    /* Its bytes are where no one writes. */
    first = call(s, THIS_MACHINE, 7000, words, 5, &overlapped);
    packet = next(port, 5000);
    NEED(packet.of == &overlapped && packet.key == KEY, "the packet of a call");
    DbgPrint(TAG "port: a call, %d; its packet %d, %lu bytes\n", first, packet.error, packet.bytes);
    first = peer_known(s);
    update(s);
    second = peer_known(s);
    third = call(s, THIS_MACHINE, 7000, words, 5, &overlapped);
    DbgPrint(TAG "port: getpeername %d, then %d once updated; a second call %d\n", first, second, third);
    other = accept(listener, 0, 0);
    NEED(other != INVALID_SOCKET, "accept");
    receive(other, back, 5);
    for (i = 0; i < 5; i++)
        if (back[i] != words[i]) FAIL("byte %d of the first ones: %x", i, back[i]);
    NEED(send(s, " HTTP", 5, 0) == 5, "send");
    receive(other, back, 5);
    NEED(back[1] == 'H' && shutdown(s, SD_SEND) == 0, "what follows");
    first = recv(other, back, 5, 0);
    NEED(send(other, "200", 3, 0) == 3, "send");
    receive(s, back, 3);
    DbgPrint(TAG "port: what follows comes next, then the end, %d; and the answer\n", first);
    closesocket(other);
    closesocket(s);

    s = bound(INADDR_ANY, 0);
    NEED(CreateIoCompletionPort((HANDLE)s, port, KEY, 0) == port, "the port of another socket");
    first = call(s, THIS_MACHINE, 7999, words, 5, &overlapped);
    packet = next(port, 5000);
    NEED(packet.of == &overlapped, "the packet of a call to nobody");
    second = WSAGetOverlappedResult(s, &overlapped, &bytes, FALSE, &flags) ? 0 : WSAGetLastError();
    DbgPrint(TAG "refused: nobody there, %d; its packet %d, WSAGetOverlappedResult %d\n", first, packet.error, second);
    /* The same socket calls again. */
    for (i = 0; i < LARGEST; i++) big[i] = pattern(1, i);
    first = call(s, THIS_MACHINE, 7000, big, LARGEST, &overlapped);
    other = accept(listener, 0, 0);
    NEED(other != INVALID_SOCKET, "accept");
    receive(other, back, LARGEST);
    for (i = 0; i < LARGEST; i++)
        if (back[i] != big[i]) FAIL("byte %d of the longest: %x", i, back[i]);
    packet = next(port, 5000);
    DbgPrint(TAG "port: then somebody, %d; its packet %d, %lu bytes, every one right\n", first, packet.error,
             packet.bytes);
    closesocket(other);
    closesocket(s);

    s = bound(INADDR_ANY, 0);
    overlapped.hEvent = CreateEventW(0, TRUE, FALSE, 0);
    first = call(s, THIS_MACHINE, 7000, 0, 0, &overlapped);
    NEED(WaitForSingleObject(overlapped.hEvent, 5000) == WAIT_OBJECT_0, "the event of a call");
    second = WSAGetOverlappedResult(s, &overlapped, &bytes, FALSE, &flags) ? 0 : WSAGetLastError();
    update(s);
    DbgPrint(TAG "event: a call without data, %d; then %d, %lu bytes; getpeername %d\n", first, second, bytes,
             peer_known(s));
    CloseHandle(overlapped.hEvent);
    closesocket(s);
    closesocket(listener);
    CloseHandle(port);
}

/* Sends back what comes on each connection, till nobody listens. */
static DWORD WINAPI serves(void *listener)
{
    char data[1024];
    for (;;) {
        SOCKET s = accept((SOCKET)listener, 0, 0);
        int got;
        if (s == INVALID_SOCKET) return 0;
        while ((got = recv(s, data, sizeof(data), 0)) > 0) NEED(send(s, data, got, 0) == got, "send");
        NEED(got == 0, "the end of a connection");
        closesocket(s);
    }
}

typedef struct {
    OVERLAPPED overlapped;
    SOCKET s;
    unsigned have, round;
    int connected;
    char out[FIRST], in[FIRST];
} CALLER;

static CALLER callers[CALLERS];

static void calls(CALLER *caller, HANDLE port)
{
    unsigned number = (unsigned)(caller - callers), i;
    int error;
    caller->s = bound(INADDR_ANY, 0);
    caller->have = 0;
    caller->connected = 0;
    for (i = 0; i < FIRST; i++) caller->out[i] = pattern(number + caller->round, i);
    NEED(CreateIoCompletionPort((HANDLE)caller->s, port, (ULONG_PTR)caller, 0) == port, "the port of a caller");
    error = call(caller->s, THIS_MACHINE, 7000, caller->out, FIRST, &caller->overlapped);
    if (error && error != WSA_IO_PENDING) FAIL("caller %u: error %d", number, error);
}

static void a_crowd(void)
{
    SOCKET listener = listening(7000);
    HANDLE servers[SERVERS], port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 0);
    DWORD start = GetTickCount();
    unsigned i, left = CALLERS;

    NEED(port != 0, "a port");
    for (i = 0; i < SERVERS; i++) servers[i] = run(serves, (void *)listener);
    for (i = 0; i < CALLERS; i++) calls(&callers[i], port);
    while (left > 0) {
        PACKET packet = next(port, 20000);
        CALLER *caller = (CALLER *)packet.key;
        if (packet.error || packet.of != &caller->overlapped) FAIL("a caller's packet: error %d", packet.error);
        if (!caller->connected) {
            if (packet.bytes != FIRST) FAIL("%lu bytes left with a call", packet.bytes);
            caller->connected = 1;
            update(caller->s);
        } else {
            NEED(packet.bytes > 0, "an end before the answer");
            caller->have += packet.bytes;
        }
        if (caller->have < FIRST) {
            WSABUF buffer = {FIRST - caller->have, caller->in + caller->have};
            DWORD bytes, flags = 0;
            int error = error_of(WSARecv(caller->s, &buffer, 1, &bytes, &flags, &caller->overlapped, 0));
            if (error && error != WSA_IO_PENDING) FAIL("a caller's receive: error %d", error);
            continue;
        }
        for (i = 0; i < FIRST; i++)
            if (caller->in[i] != caller->out[i]) FAIL("byte %u of an answer: %x", i, caller->in[i]);
        closesocket(caller->s);
        if (++caller->round == ROUNDS)
            left--;
        else
            calls(caller, port);
    }
    closesocket(listener);
    NEED(WaitForMultipleObjects(SERVERS, servers, TRUE, 20000) == WAIT_OBJECT_0, "the end of the servers");
    for (i = 0; i < SERVERS; i++) CloseHandle(servers[i]);
    CloseHandle(port);
    DbgPrint(TAG "crowd: %d connections, %d at once, every byte right\n", CALLERS * ROUNDS, CALLERS);
    DbgPrint(TAG "in %lu ms\n", GetTickCount() - start);
}

/* The call that nobody answers starts first, and ends last. */
static OVERLAPPED silent;
static SOCKET silent_socket;
static HANDLE silent_port;
static DWORD silent_start;

static void calls_nobody(void)
{
    int error;
    silent_socket = bound(INADDR_ANY, 7100);
    silent_port = CreateIoCompletionPort((HANDLE)silent_socket, 0, KEY, 0);
    NEED(silent_port != 0, "a port for a socket");
    silent_start = GetTickCount();
    error = call(silent_socket, NOBODY, 80, "lost", 4, &silent);
    if (error != WSA_IO_PENDING) FAIL("a call that nobody answers: error %d", error);
}

static DWORD WINAPI calls_and_ends(void *s)
{
    static OVERLAPPED overlapped;
    NEED(call((SOCKET)s, NOBODY, 81, "lost", 4, &overlapped) == WSA_IO_PENDING, "a call that waits");
    return 0;
}

static void by_the_card(void)
{
    static OVERLAPPED overlapped;
    HANDLE thread;
    char data[8];
    SOCKET s = bound(INADDR_ANY, 7101);
    HANDLE port = CreateIoCompletionPort((HANDLE)s, 0, KEY, 0);
    PACKET packet;
    int first, second;

    first = call(s, ECHO, 7, "by card", 7, &overlapped);
    NEED(first == WSA_IO_PENDING, "a call by the card");
    packet = next(port, 5000);
    NEED(packet.of == &overlapped, "the packet of a call by the card");
    update(s);
    receive(s, data, 7);
    NEED(data[0] == 'b' && data[6] == 'd', "what comes back");
    DbgPrint(TAG "card: 10.0.2.100, %d, %d; %lu bytes there and back\n", first, packet.error, packet.bytes);
    closesocket(s);

    s = bound(INADDR_ANY, 7102);
    NEED(CreateIoCompletionPort((HANDLE)s, port, KEY, 0) == port, "the port of another socket");
    first = call(s, NOBODY, 81, "lost", 4, &overlapped);
    NEED(next(port, 200).error == WAIT_TIMEOUT, "it waits");
    NEED(CancelIo((HANDLE)s), "CancelIo");
    packet = next(port, 5000);
    NEED(packet.of == &overlapped, "the packet of CancelIo");
    second = packet.error;
    /* It is given up: the socket calls again. */
    thread = run(calls_and_ends, (void *)s);
    NEED(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0, "the end of a thread");
    CloseHandle(thread);
    packet = next(port, 5000);
    NEED(packet.of && packet.of != &overlapped, "the packet of a thread that ended");
    DbgPrint(TAG "card: nobody, %d; cancelled, %d; its thread ended, %d\n", first, second, packet.error);
    closesocket(s);
    CloseHandle(port);

    packet = next(silent_port, 40000);
    NEED(packet.of == &silent, "the packet of a call that nobody answers");
    first = (int)(GetTickCount() - silent_start);
    DbgPrint(TAG "card: nobody, for its whole time; then %d\n", packet.error);
    DbgPrint(TAG "in %d ms\n", first);
    if (first < 20500) FAIL("a call had %d ms", first);
    closesocket(silent_socket);
    CloseHandle(silent_port);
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
    static GUID name = WSAID_CONNECTEX;
    SOCKET s;
    DWORD bytes = 0;

    DbgPrint(TAG "started\n");
    CloseHandle(run(limits, 0));
    if (WSAStartup(0x0202, &data)) FAIL("WSAStartup");
    s = socket(AF_INET, SOCK_STREAM, 0);
    NEED(WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &name, sizeof(name), &connect_ex, sizeof(connect_ex), &bytes, 0,
                  0) == 0,
         "the address of ConnectEx");
    closesocket(s);
    calls_nobody();
    one_call();
    a_crowd();
    by_the_card();
    NEED(WSACleanup() == 0, "WSACleanup");
    DbgPrint(TAG "PASS\n");
    ExitProcess(0);
    return 0;
}
