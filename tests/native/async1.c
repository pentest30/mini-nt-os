/* M9, WSAAsyncSelect and the completion ports of files (docs/compat/m9-reseau.md,
   step 4): a Win32 program (subsystem WINDOWS), compiled with MinGW and linked to
   ReactOS's ws2_32, which the scenario `async-select` puts on the boot disk in
   the place of winlogon.exe.

   msafd makes WSAAsyncSelect of a select on a file of its own, whose end goes to
   a completion port, where a thread of msafd posts the messages. So the ports
   come first:

   - a receive that ends at once, later, cancelled, with its thread; one with an
     event, which the port does not hear of; what is refused;
   - a named pipe, and a routine that ntdll's pool of threads calls;
   - WORKERS threads that serve PEERS connections by one port;

   then WSAAsyncSelect:

   - what comes to the window for a connection: FD_CONNECT, FD_ACCEPT, FD_WRITE,
     FD_READ once for each receive, FD_CLOSE; a call that nobody takes; nothing
     once it is over;
   - a program of one thread that reads by LOADS connections at once, as a
     browser of the time, ROUNDS pages by each.

   What it does not do: a socket that closes while msafd watches it, followed at
   once by another. The thread of msafd still reads what closesocket has freed
   (docs/compat/m9-reseau.md), so the test gives it the time to (CLOSING).

   Every wait has an end: a thread stops the test after LIMIT seconds. Each
   result goes to the debug port (DbgPrint): "[async] PASS" or "[async] FAIL". */
#include <winsock2.h>
#include "app_probe.h"

#define TAG "[async] "
#define LIMIT 90
#define KEY 0x1234
#define WORKERS 4
#define PEERS 8
#define ECHOES 64
#define PIECE 4096
#define LOADS 16
#define ROUNDS 8
#define PAGE_BYTES 40000
#define CLOSING 200
#define THIS_MACHINE 0x7F000001
#define WM_SOCKET (WM_APP + 1)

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

static SOCKET bound(int type, unsigned port)
{
    struct sockaddr_in end = end_of(THIS_MACHINE, port);
    SOCKET s = socket(AF_INET, type, 0);
    NEED(s != INVALID_SOCKET, "socket");
    NEED(bind(s, (struct sockaddr *)&end, sizeof(end)) == 0, "bind");
    return s;
}

static SOCKET listening(unsigned port)
{
    SOCKET s = bound(SOCK_STREAM, port);
    NEED(listen(s, SOMAXCONN) == 0, "listen");
    return s;
}

static int call(SOCKET s, unsigned port)
{
    struct sockaddr_in end = end_of(THIS_MACHINE, port);
    return error_of(connect(s, (struct sockaddr *)&end, sizeof(end)));
}

static SOCKET connected_to(unsigned port)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    int error;
    NEED(s != INVALID_SOCKET, "socket");
    error = call(s, port);
    if (error) FAIL("connect to port %u: error %d", port, error);
    return s;
}

static void send_to(SOCKET s, unsigned port, const char *data, int length)
{
    struct sockaddr_in end = end_of(THIS_MACHINE, port);
    NEED(sendto(s, data, length, 0, (struct sockaddr *)&end, sizeof(end)) == length, "sendto");
}

static HANDLE run(LPTHREAD_START_ROUTINE routine, void *parameter)
{
    HANDLE thread = CreateThread(0, 0, routine, parameter, 0, 0);
    NEED(thread != 0, "CreateThread");
    return thread;
}

static void wait_for(HANDLE *threads, int count)
{
    int i;
    for (i = 0; i < count; i++) {
        NEED(WaitForSingleObject(threads[i], 60000) == WAIT_OBJECT_0, "the end of a thread");
        CloseHandle(threads[i]);
    }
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

/* An overlapped receive: 0, 997 (it waits), or Winsock's error. */
static int receive(SOCKET s, char *data, int length, OVERLAPPED *overlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE routine)
{
    WSABUF buffer = {length, data};
    DWORD bytes = 0, flags = 0;
    return error_of(WSARecv(s, &buffer, 1, &bytes, &flags, overlapped, routine));
}

static void CALLBACK never(DWORD error, DWORD bytes, LPWSAOVERLAPPED overlapped, DWORD flags)
{
    FAIL("a routine called with %lu, %lu, %p, %lu", error, bytes, overlapped, flags);
}

static DWORD WINAPI receives_and_ends(void *s)
{
    static OVERLAPPED overlapped;
    static char data[16];
    NEED(receive((SOCKET)s, data, sizeof(data), &overlapped, 0) == WSA_IO_PENDING, "a receive that waits");
    return 0;
}

static void a_port(void)
{
    static OVERLAPPED overlapped;
    static char data[16];
    SOCKET a = bound(SOCK_DGRAM, 7000), b = bound(SOCK_DGRAM, 7001);
    HANDLE port = CreateIoCompletionPort((HANDLE)b, 0, KEY, 0), event = CreateEventW(0, TRUE, FALSE, 0), file, thread;
    DWORD before, after;
    PACKET packet;
    int first, second, third;

    NEED(port != 0, "a port for a socket");
    send_to(a, 7001, "one", 3);
    first = receive(b, data, sizeof(data), &overlapped, 0);
    packet = next(port, 5000);
    NEED(packet.of == &overlapped && packet.key == KEY && data[0] == 'o', "the packet of a receive over at once");
    DbgPrint(TAG "port: a receive over at once, %d; its packet %d, %lu bytes\n", first, packet.error, packet.bytes);

    first = receive(b, data, sizeof(data), &overlapped, 0);
    second = next(port, 0).error;
    send_to(a, 7001, "three", 5);
    packet = next(port, 5000);
    NEED(packet.of == &overlapped && packet.key == KEY && data[0] == 't', "the packet of a receive that waited");
    DbgPrint(TAG "port: one that waits, %d, no packet yet, %d; then %d, %lu bytes\n", first, second, packet.error,
             packet.bytes);

    overlapped.hEvent = event;
    first = receive(b, data, sizeof(data), &overlapped, 0);
    send_to(a, 7001, "four", 4);
    NEED(WaitForSingleObject(event, 5000) == WAIT_OBJECT_0, "the event of a receive");
    second = next(port, 100).error;
    DbgPrint(TAG "port: one with an event, %d, sets it; no packet, %d\n", first, second);
    overlapped.hEvent = 0;

    first = CreateIoCompletionPort((HANDLE)b, port, KEY, 0) ? 0 : (int)GetLastError();
    second = receive(b, data, sizeof(data), &overlapped, never);
    DbgPrint(TAG "port: refused, a second port %d, a routine %d\n", first, second);

    first = receive(b, data, sizeof(data), &overlapped, 0);
    NEED(CancelIo((HANDLE)b), "CancelIo");
    packet = next(port, 5000);
    NEED(first == WSA_IO_PENDING && packet.of == &overlapped && packet.key == KEY, "the packet of CancelIo");
    third = packet.error;
    thread = run(receives_and_ends, (void *)b);
    wait_for(&thread, 1);
    packet = next(port, 5000);
    NEED(packet.of && packet.of != &overlapped && packet.key == KEY, "the packet of a thread that ended");
    second = packet.error;
    first = receive(b, data, sizeof(data), &overlapped, 0);
    closesocket(b);
    packet = next(port, 5000);
    NEED(first == WSA_IO_PENDING && packet.of == &overlapped && packet.key == KEY, "the packet of closesocket");
    DbgPrint(TAG "port: CancelIo %d, the end of a thread %d, closesocket %d\n", third, second, packet.error);

    file = CreateFileW(L"C:\\ASYNC.TMP", GENERIC_READ | GENERIC_WRITE, 0, 0, CREATE_ALWAYS,
                       FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, 0);
    NEED(file != INVALID_HANDLE_VALUE, "CreateFileW");
    overlapped.Offset = 0;
    NEED(WriteFile(file, "bytes", 5, &before, &overlapped), "WriteFile");
    before = GetFileSize(file, 0);
    first = CreateIoCompletionPort(file, port, 0, 0) ? 0 : (int)GetLastError();
    after = GetFileSize(file, 0);
    DbgPrint(TAG "port: a file of a disk, error %d; it has %lu bytes, then %lu\n", first, before, after);
    CloseHandle(file);
    closesocket(a);
    CloseHandle(event);
    CloseHandle(port);
}

static const WCHAR PIPE[] = L"\\\\.\\pipe\\mino\\async";

static void a_pipe(void)
{
    static OVERLAPPED overlapped;
    static char data[16];
    HANDLE server = CreateNamedPipeW(PIPE, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, 1, 512, 512, 0, 0);
    HANDLE port = CreateIoCompletionPort(server, 0, KEY, 0), client;
    PACKET listened, read;
    DWORD bytes;
    int first, last;

    NEED(server != INVALID_HANDLE_VALUE && port != 0, "a port for a pipe");
    NEED(!ConnectNamedPipe(server, &overlapped) && GetLastError() == ERROR_IO_PENDING, "ConnectNamedPipe");
    client = CreateFileW(PIPE, GENERIC_READ | GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
    NEED(client != INVALID_HANDLE_VALUE, "the other end of the pipe");
    listened = next(port, 5000);
    first = CreateIoCompletionPort(client, port, 0, 0) ? 0 : (int)GetLastError();
    NEED(WriteFile(client, "seven b", 7, &bytes, 0), "WriteFile");
    NEED(ReadFile(server, data, sizeof(data), &bytes, &overlapped), "ReadFile");
    read = next(port, 5000);
    NEED(listened.of == &overlapped && read.of == &overlapped && data[6] == 'b', "the packets of a pipe");
    NEED(!ReadFile(server, data, sizeof(data), &bytes, &overlapped) && GetLastError() == ERROR_IO_PENDING, "ReadFile");
    CloseHandle(client);
    last = next(port, 5000).error;
    DbgPrint(TAG "pipe: connected %d, %lu bytes read, its end %d; not opened for that, %d\n", listened.error, read.bytes,
             last, first);
    CloseHandle(server);
    CloseHandle(port);
}

static volatile LONG called_with[2];
static HANDLE called;

static void CALLBACK routine(DWORD error, DWORD bytes, LPOVERLAPPED overlapped)
{
    NEED(overlapped && overlapped->Offset == 77, "the overlapped of a routine");
    called_with[0] = (LONG)error;
    called_with[1] = (LONG)bytes;
    SetEvent(called);
}

static DWORD WINAPI nothing_to_do(void *nothing)
{
    (void)nothing;
    return 0;
}

/* The pool of ReactOS's ntdll has no thread on its port till somebody gives it
   something to do, and tells its routines of no error. */
static void a_pool(void)
{
    static OVERLAPPED overlapped;
    static char data[16];
    SOCKET a = bound(SOCK_DGRAM, 7000), b = bound(SOCK_DGRAM, 7001);
    int alone;

    called = CreateEventW(0, FALSE, FALSE, 0);
    NEED(BindIoCompletionCallback((HANDLE)b, routine, 0), "BindIoCompletionCallback");
    overlapped.Offset = 77;
    NEED(receive(b, data, sizeof(data), &overlapped, 0) == WSA_IO_PENDING, "a receive that waits");
    send_to(a, 7001, "nine byte", 9);
    alone = WaitForSingleObject(called, 200);
    NEED(QueueUserWorkItem(nothing_to_do, 0, 0), "QueueUserWorkItem");
    NEED(WaitForSingleObject(called, 5000) == WAIT_OBJECT_0, "the routine of the pool");
    DbgPrint(TAG "pool: nobody calls its routine, %d, before a work item; then error %ld, %ld bytes\n", alone,
             called_with[0], called_with[1]);
    closesocket(a);
    NEED(receive(b, data, sizeof(data), &overlapped, 0) == WSA_IO_PENDING, "a receive that waits");
    closesocket(b);
    NEED(WaitForSingleObject(called, 5000) == WAIT_OBJECT_0, "the routine of a closed socket");
    DbgPrint(TAG "pool: called for a closed socket, error %ld, %ld bytes\n", called_with[0], called_with[1]);
    CloseHandle(called);
}

static unsigned char pattern(unsigned peer, unsigned at) { return (unsigned char)(at * 7 + (at >> 8) + peer * 31); }

/* A connection that a server gives back all it gets on. */
typedef struct {
    OVERLAPPED overlapped;
    SOCKET s;
    int sending;
    DWORD left, sent;
    char data[PIECE];
} PEER;

static PEER peers[PEERS];
static HANDLE shared;
static volatile LONG open_peers, packets, asked;

static void goes_on(PEER *peer)
{
    WSABUF buffer;
    DWORD bytes, flags = 0;
    int error;
    InterlockedIncrement(&asked);
    if (peer->sending) {
        buffer.buf = peer->data + peer->sent;
        buffer.len = peer->left;
        error = error_of(WSASend(peer->s, &buffer, 1, &bytes, 0, &peer->overlapped, 0));
    } else {
        buffer.buf = peer->data;
        buffer.len = PIECE;
        error = error_of(WSARecv(peer->s, &buffer, 1, &bytes, &flags, &peer->overlapped, 0));
    }
    if (error && error != WSA_IO_PENDING) FAIL("a peer's call: error %d", error);
}

/* Whoever gets the end of a peer's call makes its next one. */
static DWORD WINAPI serves(void *nothing)
{
    (void)nothing;
    for (;;) {
        PACKET packet = next(shared, INFINITE);
        PEER *peer = (PEER *)packet.key;
        if (!peer) return 0;
        InterlockedIncrement(&packets);
        if (packet.error || packet.of != &peer->overlapped) FAIL("a peer's packet: error %d", packet.error);
        if (peer->sending) {
            peer->sent += packet.bytes;
            peer->left -= packet.bytes;
            peer->sending = peer->left != 0;
        } else if (packet.bytes == 0) {
            closesocket(peer->s);
            if (InterlockedDecrement(&open_peers) == 0) {
                int i;
                for (i = 0; i < WORKERS; i++) NEED(PostQueuedCompletionStatus(shared, 0, 0, 0), "a last packet");
            }
            continue;
        } else {
            peer->sending = 1;
            peer->sent = 0;
            peer->left = packet.bytes;
        }
        goes_on(peer);
    }
}

static DWORD WINAPI asks(void *number)
{
    static unsigned char sent[PEERS][PIECE], received[PEERS][PIECE];
    unsigned peer = (unsigned)number, round, i;
    unsigned char *out = sent[peer], *in = received[peer];
    SOCKET s = connected_to(7000);
    for (round = 0; round < ECHOES; round++) {
        int have = 0;
        for (i = 0; i < PIECE; i++) out[i] = pattern(peer, round * PIECE + i);
        NEED(send(s, (char *)out, PIECE, 0) == PIECE, "send");
        while (have < PIECE) {
            int got = recv(s, (char *)in + have, PIECE - have, 0);
            NEED(got > 0, "recv");
            have += got;
        }
        for (i = 0; i < PIECE; i++)
            if (in[i] != out[i]) FAIL("peer %u, round %u, byte %u: %x", peer, round, i, in[i]);
    }
    closesocket(s);
    return 0;
}

static void a_server(void)
{
    SOCKET listener = listening(7000);
    HANDLE threads[WORKERS + PEERS];
    int i;

    shared = CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 0);
    NEED(shared != 0, "a port");
    open_peers = PEERS;
    for (i = 0; i < WORKERS; i++) threads[i] = run(serves, 0);
    for (i = 0; i < PEERS; i++) threads[WORKERS + i] = run(asks, (void *)i);
    for (i = 0; i < PEERS; i++) {
        peers[i].s = accept(listener, 0, 0);
        NEED(peers[i].s != INVALID_SOCKET, "accept");
        NEED(CreateIoCompletionPort((HANDLE)peers[i].s, shared, (ULONG_PTR)&peers[i], 0) == shared, "a peer's port");
        goes_on(&peers[i]);
    }
    wait_for(threads, WORKERS + PEERS);
    if (packets != asked || next(shared, 0).error != WAIT_TIMEOUT) FAIL("%ld packets of %ld calls", packets, asked);
    DbgPrint(TAG "server: %d threads, %d connections, every byte right, a packet for each call\n", WORKERS, PEERS);
    closesocket(listener);
    CloseHandle(shared);
}

static HWND window;

/* The next message of Winsock: the event it says, its error in the high half; 0:
   none in `ms`. */
static DWORD message(int ms, SOCKET *of)
{
    DWORD start = GetTickCount();
    for (;;) {
        MSG msg;
        DWORD waited;
        while (PeekMessageW(&msg, 0, 0, 0, PM_REMOVE)) {
            if (msg.message != WM_SOCKET) {
                DispatchMessageW(&msg);
                continue;
            }
            if (msg.hwnd != window) FAIL("a message for %p", msg.hwnd);
            *of = (SOCKET)msg.wParam;
            return (DWORD)msg.lParam;
        }
        waited = GetTickCount() - start;
        if (waited >= (DWORD)ms) return 0;
        MsgWaitForMultipleObjects(0, 0, FALSE, ms - waited, QS_ALLINPUT);
    }
}

/* What comes for `s` and for `other` till nothing does for a while: their events,
   each no more than once. */
static void messages(SOCKET s, SOCKET other, DWORD came[2])
{
    SOCKET of;
    DWORD event;
    came[0] = came[1] = 0;
    while ((event = message(300, &of)) != 0) {
        int which = of == s ? 0 : 1;
        if (of != s && of != other) FAIL("a message of the socket %lx", (unsigned long)of);
        if (came[which] & event) FAIL("the event %lx twice", event);
        came[which] |= event;
    }
}

static DWORD messages_of(SOCKET s)
{
    DWORD came[2];
    messages(s, INVALID_SOCKET, came);
    return came[0];
}

static void watch(SOCKET s, long events) { NEED(WSAAsyncSelect(s, window, WM_SOCKET, events) == 0, "WSAAsyncSelect"); }

/* Closes a socket that msafd watches. */
static void close_watched(SOCKET s)
{
    NEED(closesocket(s) == 0, "closesocket");
    Sleep(CLOSING);
}

static int peer_known(SOCKET s)
{
    struct sockaddr_in end;
    int length = sizeof(end);
    return error_of(getpeername(s, (struct sockaddr *)&end, &length));
}

static void a_window(void)
{
    SOCKET listener = listening(7000), s = socket(AF_INET, SOCK_STREAM, 0), other;
    DWORD came[2], first, second;
    char data[8];
    int error, before;

    watch(listener, FD_ACCEPT);
    watch(s, FD_CONNECT | FD_READ | FD_WRITE | FD_CLOSE);
    NEED(messages_of(s) == 0, "a message before anything came");
    error = call(s, 7000);
    messages(s, listener, came);
    DbgPrint(TAG "window: connect %d; %lx for the caller, %lx for the listener\n", error, came[0], came[1]);
    before = peer_known(s);
    SleepEx(0, TRUE);
    DbgPrint(TAG "window: getpeername %d, and after an alertable wait %d\n", before, peer_known(s));
    messages(s, listener, came);
    DbgPrint(TAG "window: that wait brings %lx again\n", came[0]);
    other = accept(listener, 0, 0);
    NEED(other != INVALID_SOCKET, "accept");
    watch(listener, 0);
    watch(other, 0);

    NEED(send(other, "one", 3, 0) == 3, "send");
    first = messages_of(s);
    NEED(send(other, "two", 3, 0) == 3, "send");
    second = messages_of(s);
    DbgPrint(TAG "window: %lx for some bytes, %lx for more unread\n", first, second);
    NEED(recv(s, data, 3, 0) == 3, "recv");
    first = messages_of(s);
    NEED(recv(s, data, 8, 0) == 3, "recv");
    second = messages_of(s);
    error = error_of(recv(s, data, 8, 0));
    DbgPrint(TAG "window: %lx after a receive that leaves some, %lx after the last; recv %d\n", first, second, error);
    NEED(send(s, "three", 5, 0) == 5, "send");
    first = messages_of(s);
    closesocket(other);
    second = messages_of(s);
    DbgPrint(TAG "window: %lx after a send, %lx at the end\n", first, second);
    close_watched(s);

    s = socket(AF_INET, SOCK_STREAM, 0);
    watch(s, FD_CONNECT | FD_WRITE | FD_CLOSE);
    error = call(s, 7999);
    DbgPrint(TAG "window: nobody there, connect %d, then %lx\n", error, messages_of(s));
    close_watched(s);

    s = connected_to(7000);
    other = accept(listener, 0, 0);
    watch(s, FD_READ);
    watch(s, 0);
    NEED(send(other, "x", 1, 0) == 1, "send");
    NEED(messages_of(s) == 0, "a message for no event");
    close_watched(s);
    close_watched(other);
    close_watched(listener);
}

/* Gives a page for each number, of 4 bytes, that comes on its connection. */
static DWORD WINAPI gives_pages(void *connection)
{
    static char pages[LOADS][PAGE_BYTES];
    SOCKET s = (SOCKET)connection;
    unsigned page, i;
    for (;;) {
        int have = 0;
        while (have < 4) {
            int got = recv(s, (char *)&page + have, 4 - have, 0);
            NEED(got >= 0, "the number of a page");
            if (got == 0) {
                closesocket(s);
                return 0;
            }
            have += got;
        }
        if (page >= LOADS) FAIL("page %u", page);
        for (i = 0; i < PAGE_BYTES; i++) pages[page][i] = (char)pattern(page, i);
        NEED(send(s, pages[page], PAGE_BYTES, 0) == PAGE_BYTES, "send");
    }
}

static void a_browser(void)
{
    static struct {
        SOCKET s;
        unsigned have, round;
    } loads[LOADS];
    SOCKET listener = listening(7000), of;
    HANDLE servers[LOADS];
    DWORD start = GetTickCount();
    unsigned i, at, left = LOADS;

    for (i = 0; i < LOADS; i++) {
        loads[i].s = socket(AF_INET, SOCK_STREAM, 0);
        watch(loads[i].s, FD_CONNECT | FD_READ);
        NEED(call(loads[i].s, 7000) == WSAEWOULDBLOCK, "connect");
        servers[i] = run(gives_pages, (void *)accept(listener, 0, 0));
    }
    while (left > 0) {
        DWORD event = message(20000, &of);
        char data[1500];
        int got;
        if (event == 0) FAIL("%u connections wait for a page", left);
        for (i = 0; i < LOADS && loads[i].s != of; i++) {}
        if (i == LOADS) FAIL("a message of the socket %lx", (unsigned long)of);
        if (event == FD_CONNECT) {
            /* msafd says it twice (a_window). */
            if (loads[i].round != 0) continue;
        } else {
            got = recv(of, data, sizeof(data), 0);
            if (got < 0 && WSAGetLastError() == WSAEWOULDBLOCK) continue;
            NEED(got > 0, "recv");
            for (at = 0; at < (unsigned)got; at++, loads[i].have++)
                if ((unsigned char)data[at] != pattern(i, loads[i].have)) FAIL("page %u, byte %u", i, loads[i].have);
            if (loads[i].have < PAGE_BYTES) continue;
            loads[i].have = 0;
            if (loads[i].round == ROUNDS) {
                left--;
                continue;
            }
        }
        loads[i].round++;
        NEED(send(of, (char *)&i, 4, 0) == 4, "send");
    }
    for (i = 0; i < LOADS; i++) closesocket(loads[i].s);
    Sleep(CLOSING);
    wait_for(servers, LOADS);
    closesocket(listener);
    DbgPrint(TAG "browser: %d pages, %d at once, every byte right\n", LOADS * ROUNDS, LOADS);
    DbgPrint(TAG "in %lu ms\n", GetTickCount() - start);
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
    static const WCHAR name[] = L"MinoAsync";
    WNDCLASSW class = {0};

    DbgPrint(TAG "started\n");
    CloseHandle(run(limits, 0));
    if (WSAStartup(0x0202, &data)) FAIL("WSAStartup");
    a_port();
    a_pipe();
    a_pool();
    a_server();
    app_desktop();
    class.lpfnWndProc = DefWindowProcW;
    class.lpszClassName = name;
    NEED(RegisterClassW(&class), "RegisterClassW");
    window = CreateWindowExW(0, name, name, 0, 0, 0, 0, 0, HWND_MESSAGE, 0, 0, 0);
    NEED(window != 0, "CreateWindowExW");
    a_window();
    a_browser();
    NEED(WSACleanup() == 0, "WSACleanup");
    DbgPrint(TAG "PASS\n");
    ExitProcess(0);
    return 0;
}
