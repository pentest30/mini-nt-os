/* M9, TCP by Winsock (docs/compat/m9-reseau.md, step 4): a Win32 program
   (subsystem WINDOWS), compiled with MinGW and linked to ReactOS's ws2_32,
   which the scenario `tcp` puts on the boot disk in the place of
   winlogon.exe. Its sockets are AFD's (kernel/afd), under msafd, on the stack
   of the kernel (kernel/net). It is its own server:

   - listen, connect, accept, and the names of both ends; what Winsock says of a
     call that nobody takes, of a socket that is not connected;
   - LONG bytes each way at once, each byte checked;
   - the ends of a connection: shutdown, closesocket, SO_LINGER of 0;
   - what ends a wait: closesocket in another thread;
   - overlapped receives and sends;
   - WSAAccept and its condition: refused, put off;
   - the calls that do not wait, with select, then with WSAEventSelect;
   - CLIENTS threads that call SERVERS others, CALLS times each, all at once;
   - by the card: a machine that refuses, and one that sends back all it gets
     (xtask, behind QEMU's network).

   Every wait has an end: a thread stops the test after LIMIT seconds. Each
   result goes to the debug port (DbgPrint): "[tcp] PASS" or "[tcp] FAIL". */
#include <winsock2.h>
#include "app_probe.h"

#define TAG "[tcp] "
#define LIMIT 120
#define LONG_BYTES (4 << 20)
#define ECHO_BYTES (1 << 20)
#define CLIENTS 6
#define SERVERS 3
#define CALLS 60
#define THIS_MACHINE 0x7F000001
#define GATEWAY 0x0A000202
#define ECHO 0x0A000264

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

static struct sockaddr_in end_of(unsigned long address, unsigned port)
{
    struct sockaddr_in end = {0};
    end.sin_family = AF_INET;
    end.sin_port = swap16(port);
    end.sin_addr.s_addr = __builtin_bswap32(address);
    return end;
}

static int is(const struct sockaddr_in *end, unsigned long address, unsigned port)
{
    return end->sin_family == AF_INET && end->sin_addr.s_addr == __builtin_bswap32(address) &&
           end->sin_port == swap16(port);
}

/* 0, or Winsock's error. */
static int error_of(int result) { return result == SOCKET_ERROR ? WSAGetLastError() : 0; }

static SOCKET new_socket(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    NEED(s != INVALID_SOCKET, "socket");
    return s;
}

static int bind_to(SOCKET s, unsigned long address, unsigned port)
{
    struct sockaddr_in end = end_of(address, port);
    return error_of(bind(s, (struct sockaddr *)&end, sizeof(end)));
}

static int call(SOCKET s, unsigned long address, unsigned port)
{
    struct sockaddr_in end = end_of(address, port);
    return error_of(connect(s, (struct sockaddr *)&end, sizeof(end)));
}

static SOCKET listening(unsigned port)
{
    SOCKET s = new_socket();
    int error = bind_to(s, INADDR_ANY, port);
    if (error) FAIL("bind to port %u: error %d", port, error);
    NEED(listen(s, SOMAXCONN) == 0, "listen");
    return s;
}

static SOCKET connected_to(unsigned port)
{
    SOCKET s = new_socket();
    int error = call(s, THIS_MACHINE, port);
    if (error) FAIL("connect to port %u: error %d", port, error);
    return s;
}

static SOCKET accepted(SOCKET listener)
{
    SOCKET s = accept(listener, 0, 0);
    NEED(s != INVALID_SOCKET, "accept");
    return s;
}

/* The two ends of a connection to `listener`, on `port`. */
static void pair(SOCKET listener, unsigned port, SOCKET ends[2])
{
    ends[0] = connected_to(port);
    ends[1] = accepted(listener);
}

static void close_pair(SOCKET ends[2])
{
    NEED(closesocket(ends[0]) == 0 && closesocket(ends[1]) == 0, "closesocket");
}

static void set_waiting(SOCKET s, int waits)
{
    unsigned long on = !waits;
    NEED(ioctlsocket(s, FIONBIO, &on) == 0, "FIONBIO");
}

static int is_set(HANDLE event, int ms) { return WaitForSingleObject(event, ms) == WAIT_OBJECT_0; }

static HANDLE run(LPTHREAD_START_ROUTINE routine, void *parameter)
{
    HANDLE thread = CreateThread(0, 0, routine, parameter, 0, 0);
    NEED(thread != 0, "CreateThread");
    return thread;
}

static DWORD end_of_thread(HANDLE thread)
{
    DWORD code = 0;
    NEED(is_set(thread, 60000), "the end of a thread");
    GetExitCodeThread(thread, &code);
    CloseHandle(thread);
    return code;
}

/* Which of `s` select finds within `ms`: 1 to read, 2 to write, 4 its
   failure. */
static int ready(SOCKET s, int ms)
{
    struct timeval time = {ms / 1000, ms % 1000 * 1000};
    fd_set sets[3];
    int i, count, what = 0;
    for (i = 0; i < 3; i++) {
        FD_ZERO(&sets[i]);
        FD_SET(s, &sets[i]);
    }
    count = select(0, &sets[0], &sets[1], &sets[2], &time);
    NEED(count >= 0, "select");
    for (i = 0; i < 3; i++)
        if (sets[i].fd_count) what |= 1 << i, count--;
    NEED(count == 0, "the count of select");
    return what;
}

/* Waits until select says `what` of `s`. */
static void until(SOCKET s, int what)
{
    DWORD start = GetTickCount();
    int now;
    while ((now = ready(s, 1000)) != what) {
        if (GetTickCount() - start > 20000) FAIL("select says %d, not %d", now, what);
        Sleep(1);
    }
}

static char byte_at(unsigned at, unsigned salt) { return (char)((at * 31 + salt) ^ at >> 8 ^ at >> 16); }

/* Sends, or receives and checks, `length` bytes in pieces of varied lengths. */
static void stream_out(SOCKET s, unsigned length, unsigned salt)
{
    static const unsigned pieces[] = {1, 100, 1460, 5000, 16384, 40000, 65536};
    unsigned done = 0, round = 0, i;
    char *data = HeapAlloc(GetProcessHeap(), 0, 65536);
    NEED(data != 0, "HeapAlloc");
    while (done < length) {
        unsigned piece = pieces[round++ % 7];
        if (piece > length - done) piece = length - done;
        for (i = 0; i < piece; i++) data[i] = byte_at(done + i, salt);
        /* A socket that waits sends all of it. */
        NEED(send(s, data, piece, 0) == (int)piece, "send");
        done += piece;
    }
    HeapFree(GetProcessHeap(), 0, data);
}

static void stream_in(SOCKET s, unsigned length, unsigned salt)
{
    static const unsigned pieces[] = {65536, 3, 1000, 20000};
    unsigned done = 0, round = 0;
    int got, i;
    char *data = HeapAlloc(GetProcessHeap(), 0, 65536);
    NEED(data != 0, "HeapAlloc");
    while (done < length) {
        got = recv(s, data, pieces[round++ % 4], 0);
        if (got <= 0) FAIL("recv after %u bytes: %d (error %d)", done, got, WSAGetLastError());
        for (i = 0; i < got; i++)
            if (data[i] != byte_at(done + i, salt)) FAIL("byte %u is wrong", done + i);
        done += got;
    }
    if (done != length) FAIL("%u bytes, not %u", done, length);
    HeapFree(GetProcessHeap(), 0, data);
}

static void conversation(void)
{
    SOCKET listener = listening(7000), client = new_socket(), server;
    struct sockaddr_in from = {0}, end = {0};
    int size = sizeof(from), name = sizeof(end), one = 1;
    unsigned long there = 0;
    char data[32];

    NEED(bind_to(client, INADDR_ANY, 7001) == 0 && call(client, THIS_MACHINE, 7000) == 0, "connect");
    server = accept(listener, (struct sockaddr *)&from, &size);
    NEED(server != INVALID_SOCKET && size == sizeof(from) && is(&from, THIS_MACHINE, 7001), "who called");
    NEED(getsockname(server, (struct sockaddr *)&end, &name) == 0 && is(&end, THIS_MACHINE, 7000), "getsockname");
    NEED(getpeername(client, (struct sockaddr *)&end, &name) == 0 && is(&end, THIS_MACHINE, 7000), "getpeername");
    NEED(setsockopt(client, IPPROTO_TCP, TCP_NODELAY, (char *)&one, sizeof(one)) == 0, "TCP_NODELAY");
    NEED(send(client, "a question", 10, 0) == 10, "send");
    NEED(recv(server, data, 2, MSG_PEEK) == 2 && recv(server, data, 2, 0) == 2 && data[1] == ' ', "recv");
    NEED(ioctlsocket(server, FIONREAD, &there) == 0 && there == 8, "FIONREAD");
    NEED(recv(server, data, sizeof(data), 0) == 8 && data[7] == 'n', "the rest");
    NEED(send(server, "an answer", 9, 0) == 9 && recv(client, data, sizeof(data), 0) == 9 && data[3] == 'a', "answer");
    DbgPrint(TAG "talk: a question and its answer, each end knows the other\n");
    closesocket(client);
    closesocket(server);
    closesocket(listener);
}

static void refusals(void)
{
    SOCKET s = new_socket(), listener = listening(7000), ends[2];
    char byte = 0;
    int nobody, again, sends, receives, taken, unbound, twice;

    unbound = error_of(listen(s, 5));
    sends = error_of(send(s, &byte, 1, 0));
    receives = error_of(recv(s, &byte, 1, 0));
    nobody = call(s, THIS_MACHINE, 7999);
    DbgPrint(TAG "refused: nobody there %d; not connected, send %d, recv %d, listen %d\n", nobody, sends, receives,
             unbound);
    again = call(s, THIS_MACHINE, 7000);
    twice = call(s, THIS_MACHINE, 7000);
    closesocket(accepted(listener));
    closesocket(s);
    s = new_socket();
    taken = bind_to(s, THIS_MACHINE, 7000);
    DbgPrint(TAG "refused: then somebody %d, twice %d; an address taken %d\n", again, twice, taken);
    closesocket(s);
    pair(listener, 7000, ends);
    closesocket(listener);
    NEED(send(ends[0], "x", 1, 0) == 1 && recv(ends[1], &byte, 1, 0) == 1, "a connection without its listener");
    s = listening(7000);
    DbgPrint(TAG "refused: a port listens again while its connections live\n");
    closesocket(s);
    close_pair(ends);
}

typedef struct {
    SOCKET s;
    unsigned length, salt;
} STREAM;

static DWORD WINAPI sends_stream(void *parameter)
{
    STREAM *stream = parameter;
    stream_out(stream->s, stream->length, stream->salt);
    return 0;
}

static DWORD WINAPI takes_stream(void *parameter)
{
    STREAM *stream = parameter;
    stream_in(stream->s, stream->length, stream->salt);
    return 0;
}

static void both_ways(SOCKET a, SOCKET b, unsigned length)
{
    STREAM streams[2] = {{a, length, 1}, {b, length, 2}};
    STREAM coming = {a, length, 2};
    HANDLE threads[3] = {run(sends_stream, &streams[0]), run(sends_stream, &streams[1]), run(takes_stream, &coming)};
    stream_in(b, length, 1);
    end_of_thread(threads[2]);
    end_of_thread(threads[0]);
    end_of_thread(threads[1]);
}

static void long_streams(void)
{
    SOCKET listener = listening(7000), ends[2];
    DWORD start = GetTickCount(), took;
    char byte;
    pair(listener, 7000, ends);
    both_ways(ends[0], ends[1], LONG_BYTES);
    took = GetTickCount() - start;
    NEED(shutdown(ends[0], SD_SEND) == 0 && recv(ends[1], &byte, 1, 0) == 0, "the end of the stream");
    DbgPrint(TAG "stream: 4 MiB each way, every byte right\n");
    DbgPrint(TAG "in %lu ms\n", took);
    close_pair(ends);
    closesocket(listener);
}

static void ends_of_connections(void)
{
    SOCKET listener = listening(7000), ends[2];
    struct linger now = {1, 0};
    char data[16];
    int after, half, cut, sent, unread;
    DWORD start;

    pair(listener, 7000, ends);
    NEED(send(ends[0], "last", 4, 0) == 4 && shutdown(ends[0], SD_SEND) == 0, "shutdown");
    after = error_of(send(ends[0], "x", 1, 0));
    NEED(recv(ends[1], data, sizeof(data), 0) == 4 && recv(ends[1], data, sizeof(data), 0) == 0, "the end");
    NEED(send(ends[1], "still", 5, 0) == 5, "the other half");
    half = recv(ends[0], data, sizeof(data), 0);
    closesocket(ends[1]);
    NEED(recv(ends[0], data, sizeof(data), 0) == 0, "the other end");
    closesocket(ends[0]);
    DbgPrint(TAG "end: after shutdown, send %d, and %d bytes still come; then 0\n", after, half);

    pair(listener, 7000, ends);
    NEED(setsockopt(ends[0], SOL_SOCKET, SO_LINGER, (char *)&now, sizeof(now)) == 0, "SO_LINGER");
    closesocket(ends[0]);
    cut = error_of(recv(ends[1], data, sizeof(data), 0));
    sent = error_of(send(ends[1], "x", 1, 0));
    closesocket(ends[1]);
    pair(listener, 7000, ends);
    NEED(send(ends[1], "never read", 10, 0) == 10 && ready(ends[0], 5000) == 3, "something to read");
    closesocket(ends[0]);
    /* closesocket ends the sends, then closes the handle: the other end may see
     * the end, a recv of 0 bytes, before it is cut. */
    start = GetTickCount();
    while ((unread = error_of(recv(ends[1], data, sizeof(data), 0))) == 0 && GetTickCount() - start < 5000) Sleep(1);
    closesocket(ends[1]);
    DbgPrint(TAG "end: cut, recv %d, send %d; closed with bytes unread, recv %d\n", cut, sent, unread);
    closesocket(listener);
}

static volatile LONG waiting;

static DWORD WINAPI waits_for_call(void *s)
{
    waiting = 1;
    return accept((SOCKET)s, 0, 0) == INVALID_SOCKET ? WSAGetLastError() : 0;
}

static DWORD WINAPI waits_for_bytes(void *s)
{
    char data[8];
    waiting = 1;
    return error_of(recv((SOCKET)s, data, sizeof(data), 0));
}

static DWORD closed_under(LPTHREAD_START_ROUTINE waits, SOCKET s)
{
    HANDLE thread;
    waiting = 0;
    thread = run(waits, (void *)s);
    while (!waiting) Sleep(1);
    Sleep(50);
    NEED(!is_set(thread, 0), "a thread that waits");
    NEED(closesocket(s) == 0, "closesocket");
    return end_of_thread(thread);
}

static void closed_by_another(void)
{
    SOCKET listener = listening(7000), ends[2];
    DWORD bytes, calls;
    pair(listener, 7000, ends);
    bytes = closed_under(waits_for_bytes, ends[1]);
    closesocket(ends[0]);
    calls = closed_under(waits_for_call, listener);
    DbgPrint(TAG "closesocket: ends the recv of another thread, error %lu, its accept, error %lu\n", bytes, calls);
}

static void overlapped(void)
{
    SOCKET listener = listening(7000), ends[2];
    WSAOVERLAPPED in = {0}, out = {0};
    char first[4], second[16], *data = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 1 << 20);
    WSABUF buffers[2] = {{sizeof(first), first}, {sizeof(second), second}}, big = {1 << 20, data};
    DWORD length = 0, flags = 0, total = 0;
    int got;

    in.hEvent = CreateEventW(0, TRUE, FALSE, 0);
    out.hEvent = CreateEventW(0, TRUE, FALSE, 0);
    pair(listener, 7000, ends);
    NEED(WSARecv(ends[1], buffers, 2, 0, &flags, &in, 0) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING,
         "an overlapped receive");
    NEED(!is_set(in.hEvent, 30) && send(ends[0], "seven b", 7, 0) == 7 && is_set(in.hEvent, 5000), "its event");
    NEED(WSAGetOverlappedResult(ends[1], &in, &length, FALSE, &flags) && first[3] == 'e' && second[2] == 'b', "bytes");
    /* More than the stack keeps: it waits until the other end reads. */
    NEED(WSASend(ends[0], &big, 1, 0, 0, &out, 0) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING,
         "an overlapped send");
    NEED(!is_set(out.hEvent, 100), "a send that nobody reads");
    while (total < 1 << 20) {
        got = recv(ends[1], data, 1 << 20, 0);
        NEED(got > 0, "recv");
        total += got;
    }
    NEED(is_set(out.hEvent, 5000), "the end of the send");
    total = 0;
    NEED(WSAGetOverlappedResult(ends[0], &out, &total, FALSE, &flags), "its result");
    DbgPrint(TAG "overlapped: %lu bytes in two buffers; %lu sent as they are read\n", length, total);
    CloseHandle(in.hEvent);
    CloseHandle(out.hEvent);
    HeapFree(GetProcessHeap(), 0, data);
    close_pair(ends);
    closesocket(listener);
}

static int CALLBACK decides(LPWSABUF caller, LPWSABUF data, LPQOS qos, LPQOS group, LPWSABUF callee,
                            LPWSABUF callee_data, GROUP *g, DWORD_PTR answer)
{
    const struct sockaddr_in *from = (const struct sockaddr_in *)caller->buf;
    (void)data, (void)qos, (void)group, (void)callee, (void)callee_data, (void)g;
    if (!is(from, THIS_MACHINE, 7001)) FAIL("a call from port %u", swap16(from->sin_port));
    return (int)answer;
}

static void conditions(void)
{
    SOCKET listener = listening(7000), client = new_socket(), server;
    int deferred, rejected, cut;
    char byte;

    NEED(bind_to(client, THIS_MACHINE, 7001) == 0 && call(client, THIS_MACHINE, 7000) == 0, "connect");
    server = WSAAccept(listener, 0, 0, decides, CF_DEFER);
    deferred = server == INVALID_SOCKET ? WSAGetLastError() : 0;
    server = WSAAccept(listener, 0, 0, decides, CF_ACCEPT);
    NEED(server != INVALID_SOCKET && send(client, "x", 1, 0) == 1 && recv(server, &byte, 1, 0) == 1, "accepted then");
    closesocket(client);
    closesocket(server);
    /* From the same port: the connection that ends there is in nobody's way. */
    client = new_socket();
    NEED(bind_to(client, THIS_MACHINE, 7001) == 0 && call(client, THIS_MACHINE, 7000) == 0, "connect again");
    server = WSAAccept(listener, 0, 0, decides, CF_REJECT);
    rejected = server == INVALID_SOCKET ? WSAGetLastError() : 0;
    cut = error_of(recv(client, &byte, 1, 0));
    DbgPrint(TAG "condition: put off %d, then accepted; rejected %d, its caller %d\n", deferred, rejected, cut);
    closesocket(client);
    closesocket(listener);
}

static void without_waiting(void)
{
    SOCKET listener = listening(7000), client = new_socket(), server;
    static char data[65536];
    int called, nobody, no_call, nothing, full, sent = 0, got = 0, now;

    set_waiting(listener, 0);
    no_call = accept(listener, 0, 0) == INVALID_SOCKET ? WSAGetLastError() : 0;
    set_waiting(client, 0);
    NEED(ready(client, 0) == 0, "select of a new socket");
    nobody = call(client, THIS_MACHINE, 7999);
    until(client, 4);
    called = call(client, THIS_MACHINE, 7000);
    until(client, 2);
    until(listener, 1);
    server = accepted(listener);
    nothing = error_of(recv(client, data, sizeof(data), 0));
    DbgPrint(TAG "select: connect %d, refused, then %d, connected; accept %d, recv %d\n", nobody, called, no_call,
             nothing);
    for (;;) {
        now = send(client, data, sizeof(data), 0);
        if (now == SOCKET_ERROR) break;
        sent += now;
        Sleep(1);
    }
    full = WSAGetLastError();
    NEED(ready(client, 0) == 0 && ready(server, 1000) == 3, "a full connection");
    set_waiting(server, 1);
    while (got < sent) {
        now = recv(server, data, sizeof(data), 0);
        NEED(now > 0, "recv");
        got += now;
    }
    until(client, 2);
    DbgPrint(TAG "select: send until %d, and again once the other end has read\n", full);
    closesocket(server);
    until(client, 3);
    NEED(recv(client, data, 1, 0) == 0, "the end");
    closesocket(client);
    closesocket(listener);
}

/* What came to `s` since the last time, once its event is set; `error`: that of
   the event of bit `bit`. */
static long came(SOCKET s, HANDLE event, int bit, int *error)
{
    WSANETWORKEVENTS events;
    if (event) NEED(is_set(event, 5000), "an event");
    NEED(WSAEnumNetworkEvents(s, event, &events) == 0, "WSAEnumNetworkEvents");
    if (error) *error = events.lNetworkEvents & 1 << bit ? events.iErrorCode[bit] : -1;
    return events.lNetworkEvents;
}

static void events(void)
{
    SOCKET listener = new_socket(), client = new_socket(), server;
    HANDLE calls = CreateEventW(0, TRUE, FALSE, 0), event = CreateEventW(0, TRUE, FALSE, 0);
    struct linger now = {1, 0};
    long refused, connected, calling, reads, left;
    int nobody, reached, whole, cut;
    char data[8];

    NEED(WSAEventSelect(client, event, FD_CONNECT | FD_READ | FD_WRITE | FD_CLOSE) == 0, "WSAEventSelect");
    NEED(call(client, THIS_MACHINE, 7000) == WSAEWOULDBLOCK, "a call that does not wait");
    refused = came(client, event, FD_CONNECT_BIT, &nobody);
    NEED(bind_to(listener, INADDR_ANY, 7000) == 0 && listen(listener, 5) == 0, "listen");
    NEED(WSAEventSelect(listener, calls, FD_ACCEPT | FD_CLOSE | FD_READ) == 0, "WSAEventSelect");
    NEED(call(client, THIS_MACHINE, 7000) == WSAEWOULDBLOCK, "a second call");
    connected = came(client, event, FD_CONNECT_BIT, &reached);
    if (connected == FD_CONNECT) connected |= came(client, event, 0, 0);
    calling = came(listener, calls, FD_ACCEPT_BIT, 0);
    DbgPrint(TAG "events: %ld with error %d; then %ld with %d, and %ld to the listener\n", refused, nobody, connected,
             reached, calling);
    server = accepted(listener);
    /* It has the event of its listener. */
    NEED(!is_set(calls, 50) && send(client, "abc", 3, 0) == 3, "send");
    reads = came(server, calls, FD_READ_BIT, 0);
    NEED(recv(server, data, sizeof(data), 0) == 3, "recv");
    closesocket(client);
    left = came(server, calls, FD_CLOSE_BIT, &whole);
    closesocket(server);

    client = connected_to(7000);
    NEED(came(listener, calls, 0, 0) == FD_ACCEPT, "another call");
    server = accepted(listener);
    NEED(setsockopt(client, SOL_SOCKET, SO_LINGER, (char *)&now, sizeof(now)) == 0, "SO_LINGER");
    closesocket(client);
    NEED(came(server, calls, FD_CLOSE_BIT, &cut) == FD_CLOSE, "FD_CLOSE of a connection cut");
    DbgPrint(TAG "events: the accepted socket has %ld, then %ld with error %d; cut, with %d\n", reads, left, whole, cut);
    closesocket(server);
    closesocket(listener);
    CloseHandle(calls);
    CloseHandle(event);
}

static SOCKET shop;
static volatile LONG served;

/* Accepts, answers each byte by its double, until the caller's end. */
static DWORD WINAPI serves(void *nothing)
{
    SOCKET s;
    (void)nothing;
    while ((s = accept(shop, 0, 0)) != INVALID_SOCKET) {
        unsigned char data[700];
        int got, i;
        while ((got = recv(s, (char *)data, sizeof(data), 0)) > 0) {
            for (i = 0; i < got; i++) data[i] *= 2;
            NEED(send(s, (char *)data, got, 0) == got, "a server's send");
        }
        NEED(got == 0, "a server's recv");
        closesocket(s);
        InterlockedIncrement(&served);
    }
    return WSAGetLastError();
}

static DWORD WINAPI calls_often(void *client)
{
    unsigned round;
    for (round = 0; round < CALLS; round++) {
        unsigned char data[900];
        int length = 1 + (round * 97 + (unsigned)client * 13) % 900, got = 0, now, i;
        SOCKET s = connected_to(7000);
        for (i = 0; i < length; i++) data[i] = (unsigned char)(i + round);
        NEED(send(s, (char *)data, length, 0) == length, "a client's send");
        /* Half of them say first that they have no more. */
        if (round & 1) NEED(shutdown(s, SD_SEND) == 0, "shutdown");
        while (got < length) {
            now = recv(s, (char *)data + got, length - got, 0);
            if (now <= 0) FAIL("client %u, round %u: %d after %d bytes (error %d)", (unsigned)client, round, now, got,
                               WSAGetLastError());
            got += now;
        }
        for (i = 0; i < length; i++)
            if (data[i] != (unsigned char)(2 * (i + round))) FAIL("client %u: a wrong byte", (unsigned)client);
        closesocket(s);
    }
    return 0;
}

static void crowd(void)
{
    HANDLE clients[CLIENTS], servers[SERVERS];
    DWORD start = GetTickCount(), took;
    int i;
    shop = listening(7000);
    for (i = 0; i < SERVERS; i++) servers[i] = run(serves, 0);
    for (i = 0; i < CLIENTS; i++) clients[i] = run(calls_often, (void *)i);
    for (i = 0; i < CLIENTS; i++) end_of_thread(clients[i]);
    took = GetTickCount() - start;
    closesocket(shop);
    for (i = 0; i < SERVERS; i++) end_of_thread(servers[i]);
    NEED(served == CLIENTS * CALLS, "the calls served");
    DbgPrint(TAG "crowd: %d clients, %d servers, %ld connections, every byte right\n", CLIENTS, SERVERS, served);
    DbgPrint(TAG "in %lu ms\n", took);
}

/* By the card: QEMU's gateway refuses, and what is sent to `ECHO` comes back. */
static void by_the_card(void)
{
    SOCKET s = new_socket();
    STREAM stream = {0, ECHO_BYTES, 3};
    DWORD start, took;
    HANDLE thread;
    int error;

    NEED(bind_to(s, INADDR_ANY, 7100) == 0, "bind");
    error = call(s, GATEWAY, 80);
    DbgPrint(TAG "card: 10.0.2.2 refuses, error %d\n", error);
    closesocket(s);
    s = new_socket();
    NEED(bind_to(s, INADDR_ANY, 7101) == 0, "bind");
    error = call(s, ECHO, 7);
    if (error) FAIL("connect to the echo server: error %d", error);
    start = GetTickCount();
    stream.s = s;
    thread = run(sends_stream, &stream);
    stream_in(s, ECHO_BYTES, 3);
    end_of_thread(thread);
    took = GetTickCount() - start;
    NEED(shutdown(s, SD_SEND) == 0, "shutdown");
    DbgPrint(TAG "card: 1 MiB to 10.0.2.100 and back, every byte right\n");
    DbgPrint(TAG "in %lu ms\n", took);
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
    CloseHandle(run(limits, 0));
    if (WSAStartup(0x0202, &data)) FAIL("WSAStartup");
    conversation();
    refusals();
    long_streams();
    ends_of_connections();
    closed_by_another();
    overlapped();
    conditions();
    without_waiting();
    events();
    crowd();
    by_the_card();
    NEED(WSACleanup() == 0, "WSACleanup");
    DbgPrint(TAG "PASS\n");
    ExitProcess(0);
    return 0;
}
