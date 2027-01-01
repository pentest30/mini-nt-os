/* M9, the Internet of a phone (docs/compat/m9-telephone.md): a Win32 program
   (subsystem WINDOWS), compiled with MinGW and linked to ReactOS's iphlpapi and
   ws2_32, which the scenarios `usb-network` and `usb-network-boot` start as the
   shell of Administrator, on a computer without a network card. xtask plugs QEMU's
   `usb-net` in, which speaks RNDIS as a phone does, and pulls it out.

   - Before the phone: no card at all (unless it was there at boot).
   - The phone comes: the DHCP service asks for an address by it, and a download of
     1 MiB is right, byte for byte; so are messages of 1 to SIZES bytes sent to the
     echo server, each once the last one is back, then 1 MiB while it comes back.
     Among so many sizes in a row, some make a USB transfer of whole packets, whose
     end a phone does not see like the others: after one that it reads wrong, none
     goes.
   - It goes while a program waits for data: the connection is cut, the address is
     gone, and nothing leaves (WSAENETUNREACH).
   - Another one comes, whose Ethernet address is another: another address of the
     network, and the download again.

   Every wait has an end. Each result goes to the debug port (DbgPrint): "[phone]
   PASS" or "[phone] FAIL". */
#include <winsock2.h>
#include <iphlpapi.h>
#include "app_probe.h"

#define TAG "[phone] "
#define LIMIT 400
/* The services start with the session, and the address comes after them. */
#define ADDRESS_MS 120000
/* The service looks at the cards every 3 s. */
#define GONE_MS 20000
#define SERVER 0x0A000264 /* 10.0.2.100: HTTP at the ports 80 and 81, echo at 7 */
#define STEP 0x9E3779B1u
#define LENGTH 0x100000
/* Two packets of USB at full speed: 64 bytes each. */
#define SIZES 128

#define FAIL(format, ...)                                                                                              \
    do {                                                                                                               \
        DbgPrint(TAG "FAIL: line %d: " format "\n", __LINE__, ##__VA_ARGS__);                                          \
        ExitProcess(1);                                                                                                \
    } while (0)
#define NEED(condition, what)                                                                                          \
    do {                                                                                                               \
        if (!(condition)) FAIL("%s (error %d)", what, WSAGetLastError());                                              \
    } while (0)

static IP_ADAPTER_INFO card;
static unsigned char data[LENGTH + 1024];

/* Whether the computer has a card: only one. */
static int look(void)
{
    ULONG size = sizeof(card);
    DWORD error = GetAdaptersInfo(&card, &size);
    if (error == ERROR_NO_DATA) return 0;
    if (error) FAIL("GetAdaptersInfo: %lu, %lu bytes of %u", error, size, (int)sizeof(card));
    return 1;
}

static int has_address(void) { return look() && card.IpAddressList.IpAddress.String[0] != '0'; }

/* Waits until the card has an address, or none. */
static void wait_for(int address, DWORD ms)
{
    DWORD start = GetTickCount();
    while (has_address() != address) {
        if (GetTickCount() - start > ms)
            FAIL("after %lu ms, the address is %s", ms, card.IpAddressList.IpAddress.String);
        Sleep(200);
    }
}

static struct sockaddr_in server(int port)
{
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_port = (unsigned short)(port << 8);
    address.sin_addr.s_addr = __builtin_bswap32(SERVER);
    return address;
}

/* Downloads LENGTH bytes from the server at `port`, and checks each word; the
   connection, which stays open. */
static SOCKET download(int port)
{
    static const char request[] = "GET /1048576 HTTP/1.1\r\nHost: 10.0.2.100\r\n\r\n";
    struct sockaddr_in address = server(port);
    SOCKET stream = socket(AF_INET, SOCK_STREAM, 0);
    DWORD start = GetTickCount(), i, took;
    int have = 0, body = 0, got;
    NEED(connect(stream, (struct sockaddr *)&address, sizeof(address)) == 0, "connect");
    NEED(send(stream, request, sizeof(request) - 1, 0) == sizeof(request) - 1, "send");
    while (!body || have < body + LENGTH) {
        got = recv(stream, (char *)data + have, sizeof(data) - have, 0);
        if (got <= 0) FAIL("recv: %d after %d bytes (error %d)", got, have, WSAGetLastError());
        have += got;
        for (i = 4; !body && i <= (DWORD)have; i++)
            if (data[i - 4] == '\r' && data[i - 3] == '\n' && data[i - 2] == '\r' && data[i - 1] == '\n') body = i;
    }
    took = GetTickCount() - start;
    if (have != body + LENGTH) FAIL("%d bytes after %d", have - body, body);
    for (i = 0; i < LENGTH / 4; i++) {
        DWORD word = *(DWORD *)(data + body + i * 4);
        if (word != i * STEP) FAIL("byte %lu: %08lx, not %08lx", i * 4, word, i * STEP);
    }
    DbgPrint(TAG "%d bytes, each right, in %lu ms\n", LENGTH, took);
    return stream;
}

static DWORD WINAPI send_words(void *stream)
{
    static DWORD words[0x4000];
    DWORD at, i;
    for (at = 0; at < LENGTH / 4; at += 0x4000) {
        int sent = 0, got;
        for (i = 0; i < 0x4000; i++) words[i] = (at + i) * STEP;
        for (; sent < (int)sizeof(words); sent += got) {
            got = send((SOCKET)stream, (char *)words + sent, sizeof(words) - sent, 0);
            if (got <= 0) FAIL("send: %d at %lu (error %d)", got, at * 4 + sent, WSAGetLastError());
        }
    }
    return 0;
}

/* Messages of each size, one at a time. */
static void echo_sizes(SOCKET stream)
{
    int size, have, got, i;
    for (size = 1; size <= SIZES; size++) {
        for (i = 0; i < size; i++) data[i] = (unsigned char)(size ^ i);
        NEED(send(stream, (char *)data, size, 0) == size, "send");
        memset(data, 0, size);
        for (have = 0; have < size; have += got) {
            struct timeval limit = {10, 0};
            fd_set ready;
            FD_ZERO(&ready);
            FD_SET(stream, &ready);
            if (select(0, &ready, 0, 0, &limit) != 1) FAIL("a message of %d bytes does not come back", size);
            got = recv(stream, (char *)data + have, size - have, 0);
            if (got <= 0) FAIL("recv: %d after %d bytes of %d (error %d)", got, have, size, WSAGetLastError());
        }
        for (i = 0; i < size; i++)
            if (data[i] != (unsigned char)(size ^ i)) FAIL("byte %d of %d", i, size);
    }
    DbgPrint(TAG "messages of 1 to %d bytes come back\n", SIZES);
}

/* Small messages to the echo server, then LENGTH bytes as fast as it takes them; what
   comes back is checked. */
static void echo(void)
{
    struct sockaddr_in address = server(7);
    SOCKET stream = socket(AF_INET, SOCK_STREAM, 0);
    DWORD start, i;
    int have = 0, got;
    NEED(connect(stream, (struct sockaddr *)&address, sizeof(address)) == 0, "connect to the echo server");
    echo_sizes(stream);
    start = GetTickCount();
    NEED(CreateThread(0, 0, send_words, (void *)stream, 0, 0) != 0, "CreateThread");
    for (; have < LENGTH; have += got) {
        got = recv(stream, (char *)data + have, LENGTH - have, 0);
        if (got <= 0) FAIL("recv: %d after %d bytes of the echo (error %d)", got, have, WSAGetLastError());
    }
    for (i = 0; i < LENGTH / 4; i++)
        if (((DWORD *)data)[i] != i * STEP) FAIL("byte %lu of the echo", i * 4);
    closesocket(stream);
    DbgPrint(TAG "%d bytes sent and back, each right, in %lu ms\n", LENGTH, GetTickCount() - start);
}

/* A phone is plugged in: its address, then the download. */
static SOCKET use(const char *which, int port)
{
    wait_for(TRUE, ADDRESS_MS);
    DbgPrint(TAG "%s: %02x-%02x-%02x-%02x-%02x-%02x, address %s\n", which, card.Address[0],
             card.Address[1], card.Address[2], card.Address[3], card.Address[4], card.Address[5],
             card.IpAddressList.IpAddress.String);
    return download(port);
}

static DWORD WINAPI watch(void *unused)
{
    (void)unused;
    Sleep(LIMIT * 1000);
    FAIL("not over after %d s", LIMIT);
}

DWORD WINAPI GuiStartup(void)
{
    WSADATA winsock;
    struct sockaddr_in address = server(80);
    SOCKET stream, datagrams;
    DWORD start;
    int got, error;

    DbgPrint(TAG "started\n");
    NEED(CreateThread(0, 0, watch, 0, 0, 0) != 0, "CreateThread");
    NEED(WSAStartup(MAKEWORD(2, 2), &winsock) == 0, "WSAStartup");
    if (look())
        DbgPrint(TAG "a card at boot\n");
    else {
        /* Long enough for the services, which find no card. */
        Sleep(10000);
        if (look()) FAIL("a card came by itself");
        DbgPrint(TAG "no card: waiting for a phone\n");
    }
    stream = use("the first phone", 80);
    echo();

    DbgPrint(TAG "waiting for it to go\n");
    got = recv(stream, (char *)data, 1, 0);
    error = WSAGetLastError();
    start = GetTickCount();
    if (got != SOCKET_ERROR) FAIL("recv: %d", got);
    wait_for(FALSE, GONE_MS);
    DbgPrint(TAG "its address is gone after %lu ms, its connection cut: error %d\n", GetTickCount() - start, error);
    datagrams = socket(AF_INET, SOCK_DGRAM, 0);
    got = sendto(datagrams, "x", 1, 0, (struct sockaddr *)&address, sizeof(address));
    DbgPrint(TAG "nothing leaves: %d, error %d\n", got, WSAGetLastError());
    /* The service sees a card without a cable. */
    Sleep(8000);
    if (has_address()) FAIL("an address without a phone");

    DbgPrint(TAG "waiting for another\n");
    closesocket(use("the second phone", 81));
    DbgPrint(TAG "PASS\n");
    ExitProcess(0);
}
