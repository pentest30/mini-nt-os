/* M9, the DNS client (docs/compat/m9-reseau.md, step 5): a Win32 program
   (subsystem WINDOWS), compiled with MinGW and linked to ReactOS's ws2_32, which
   the scenario `dns` starts as the shell of Administrator.

   gethostbyname asks the DNS client service of ReactOS (Dnscache: dnsrslvr.dll in
   `svchost -k NetworkService`) by RPC, which looks in its cache, where it put the
   hosts file, then asks the name server of the card by UDP. The program:

   - finds `localhost`, from the hosts file, and the machine's own name, whose
     address the DHCP service got;
   - gives the card a fixed name server, 127.0.0.1, as a person does in its
     settings: a thread of this program, which knows two names and counts the
     questions;
   - finds a name, once more without a question (the cache), an alias, then asks for
     a name that nobody has;
   - speaks with the echo server of xtask, called by its name;
   - empties the cache (`ipconfig /flushdns`): the name is asked for again.

   Every wait has an end: a thread stops the test after LIMIT seconds. Each
   result goes to the debug port (DbgPrint): "[dns] PASS" or "[dns] FAIL". */
#include <winsock2.h>
#include <ws2tcpip.h>
#include "app_probe.h"

#define TAG "[dns] "
#define LIMIT 240
/* The services start with the session, and the address comes after them. */
#define FIRST_MS 120000
#define CARD L"{4D494E4F-0000-0000-0000-000000000002}"

#define FAIL(format, ...)                                                                                              \
    do {                                                                                                               \
        DbgPrint(TAG "FAIL: line %d: " format "\n", __LINE__, ##__VA_ARGS__);                                          \
        ExitProcess(1);                                                                                                \
    } while (0)
#define NEED(condition, what)                                                                                          \
    do {                                                                                                               \
        if (!(condition)) FAIL("%s (error %d)", what, WSAGetLastError());                                              \
    } while (0)

/* What the name server knows, as DNS writes it: `mino.test`, and
   `www.mino.test`, which is another name for it. */
static const char NAME[] = "\4mino\4test";
static const char ALIAS[] = "\3www\4mino\4test";
static const unsigned char ADDRESS[4] = {10, 0, 2, 100};

static SOCKET server;
static volatile LONG questions;

static int put(char *to, int at, const void *from, int length)
{
    int i;
    for (i = 0; i < length; i++) to[at + i] = ((const char *)from)[i];
    return at + length;
}

static int same(const char *left, const char *right, int length)
{
    while (length--)
        if (*left++ != *right++) return 0;
    return 1;
}

/* The name server (RFC 1035): one question, its answer in the same datagram. */
static DWORD WINAPI serve(void *unused)
{
    static char message[512];
    /* Of the name asked for (a pointer to it), then of the one it stands for:
       type, class IN, 60 s, length. */
    static const char alias[] = {'\xC0', 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, '\xC0', 16};
    static const char address[] = {0, 1, 0, 1, 0, 0, 0, 60, 0, 4};
    (void)unused;
    for (;;) {
        struct sockaddr_in from;
        int size = sizeof(from), end = 12, is_alias;
        int length = recvfrom(server, message, sizeof(message) - 64, 0, (struct sockaddr *)&from, &size);
        if (length < 17) FAIL("a question of %d bytes (error %d)", length, WSAGetLastError());
        while (end < length && message[end]) end += message[end] + 1;
        end += 5;
        if (end > length) FAIL("a question that is cut");
        InterlockedIncrement(&questions);
        is_alias = same(message + 12, ALIAS, sizeof(ALIAS));
        /* An answer, by a server that asks others when it has to. */
        message[2] = '\x81';
        message[3] = '\x80';
        message[6] = message[7] = message[8] = message[9] = message[10] = message[11] = 0;
        if (is_alias || same(message + 12, NAME, sizeof(NAME))) {
            message[7] = is_alias ? 2 : 1;
            if (is_alias) end = put(message, end, alias, sizeof(alias));
            end = put(message, end, is_alias ? "\xC0\x10" : "\xC0\x0C", 2);
            end = put(message, end, address, sizeof(address));
            end = put(message, end, ADDRESS, sizeof(ADDRESS));
        } else {
            message[3] = '\x83'; /* no such name */
        }
        NEED(sendto(server, message, end, 0, (struct sockaddr *)&from, size) == end, "the answer");
    }
}

/* The address of `name`, 0 without one. */
static u_long find(const char *name)
{
    struct hostent *host = gethostbyname(name);
    return host ? __builtin_bswap32(*(u_long *)host->h_addr_list[0]) : 0;
}

/* Waits until `name` has an address other than 0.0.0.0. */
static u_long wait_for(const char *name)
{
    DWORD start = GetTickCount();
    for (;;) {
        u_long address = find(name);
        if (address) return address;
        if (GetTickCount() - start > FIRST_MS) FAIL("%s has no address (error %d)", name, WSAGetLastError());
        Sleep(250);
    }
}

/* Looks for `name`, which must have the address `wanted` (0: nobody has the name),
   and must cost the name server a question, or none if the service still knows it. */
static void look(const char *name, u_long wanted, int known)
{
    LONG before = questions, asked;
    u_long address = find(name);
    int error = address ? 0 : WSAGetLastError();
    asked = questions - before;
    DbgPrint(TAG "%s: %08lx, error %d, %s\n", name, address, error, asked ? "from the name server" : "from the cache");
    if (address != wanted || error != (wanted ? 0 : WSAHOST_NOT_FOUND)) FAIL("%s: not what the server says", name);
    if (known ? asked != 0 : asked < 1) FAIL("%s: %ld questions", name, asked);
}

/* The card's own name server, instead of the one of its lease. */
static void set_name_server(void)
{
    typedef LONG(WINAPI * OpenFn)(HKEY, const WCHAR *, DWORD, REGSAM, HKEY *);
    typedef LONG(WINAPI * SetFn)(HKEY, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
    static const WCHAR here[] = L"127.0.0.1";
    HMODULE advapi32 = LoadLibraryW(L"advapi32.dll");
    OpenFn open = (OpenFn)(void *)GetProcAddress(advapi32, "RegOpenKeyExW");
    SetFn set = (SetFn)(void *)GetProcAddress(advapi32, "RegSetValueExW");
    HKEY key;
    LONG error = open(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\" CARD,
                      0, KEY_SET_VALUE, &key);
    if (!error) error = set(key, L"NameServer", 0, REG_SZ, (const BYTE *)here, sizeof(here));
    if (error) FAIL("the settings of the card: %ld", error);
}

static DWORD WINAPI watch(void *unused)
{
    (void)unused;
    Sleep(LIMIT * 1000);
    FAIL("not over after %d s", LIMIT);
}

DWORD WINAPI GuiStartup(void)
{
    static WCHAR flush[] = L"ipconfig /flushdns";
    WSADATA data;
    struct sockaddr_in here = {0};
    struct addrinfo wanted = {0}, *found = 0;
    STARTUPINFOW startup = {0};
    PROCESS_INFORMATION process;
    char own[64], back[8];
    u_long known_address = __builtin_bswap32(*(const u_long *)ADDRESS);
    int have = 0, error;
    DWORD code;
    SOCKET stream;

    DbgPrint(TAG "started\n");
    NEED(CreateThread(0, 0, watch, 0, 0, 0) != 0, "CreateThread");
    NEED(WSAStartup(MAKEWORD(2, 2), &data) == 0, "WSAStartup");
    DbgPrint(TAG "localhost: %08lx\n", wait_for("localhost"));
    NEED(gethostname(own, sizeof(own)) == 0, "gethostname");
    DbgPrint(TAG "%s: %08lx\n", own, wait_for(own));

    server = socket(AF_INET, SOCK_DGRAM, 0);
    here.sin_family = AF_INET;
    here.sin_port = 53 << 8;
    here.sin_addr.s_addr = __builtin_bswap32(INADDR_LOOPBACK);
    NEED(bind(server, (struct sockaddr *)&here, sizeof(here)) == 0, "bind the name server");
    NEED(CreateThread(0, 0, serve, 0, 0, 0) != 0, "CreateThread");
    set_name_server();
    look("mino.test", known_address, 0);
    look("mino.test", known_address, 1);
    look("www.mino.test", known_address, 0);
    look("nobody.test", 0, 0);

    wanted.ai_family = AF_INET;
    wanted.ai_socktype = SOCK_STREAM;
    error = getaddrinfo("www.mino.test", "7", &wanted, &found);
    if (error) FAIL("getaddrinfo: %d", error);
    stream = socket(AF_INET, SOCK_STREAM, 0);
    NEED(connect(stream, found->ai_addr, found->ai_addrlen) == 0, "connect by the name");
    NEED(send(stream, "by name", 7, 0) == 7, "send");
    while (have < 7) {
        int got = recv(stream, back + have, 7 - have, 0);
        NEED(got > 0, "recv");
        have += got;
    }
    if (!same(back, "by name", 7)) FAIL("another echo");
    DbgPrint(TAG "www.mino.test answers\n");

    startup.cb = sizeof(startup);
    NEED(CreateProcessW(0, flush, 0, 0, FALSE, CREATE_NO_WINDOW, 0, 0, &startup, &process), "ipconfig");
    if (WaitForSingleObject(process.hProcess, 60000)) FAIL("ipconfig does not end");
    GetExitCodeProcess(process.hProcess, &code);
    DbgPrint(TAG "ipconfig /flushdns: %lu\n", code);
    look("mino.test", known_address, 0);
    DbgPrint(TAG "mino.test asked for again\n");
    DbgPrint(TAG "PASS\n");
    ExitProcess(0);
}
