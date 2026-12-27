/* M9, the DHCP service (docs/compat/m9-reseau.md, step 5): a Win32 program
   (subsystem WINDOWS), compiled with MinGW and linked to ReactOS's iphlpapi and
   ws2_32, which the scenario `dhcp` starts as the shell of Administrator.

   At boot, services.exe starts ReactOS's DHCP client (dhcpcsvc, in `svchost -k
   netsvcs`), which asks for the address of the card. The program:

   - waits for the address, then shows what `ipconfig /all` says;
   - speaks with the echo server of xtask, and checks that the service does not ask
     again while its lease is good: it looks at the card every 3 s;
   - renews the lease (`ipconfig /renew`) while that connection is open, which goes
     on;
   - gives the address back (`ipconfig /release`), then gets one again.

   Every wait has an end: a thread stops the test after LIMIT seconds. Each
   result goes to the debug port (DbgPrint): "[dhcp] PASS" or "[dhcp] FAIL". */
#include <winsock2.h>
#include <iphlpapi.h>
#include "app_probe.h"

#define TAG "[dhcp] "
#define LIMIT 240
/* The first address comes once services.exe has started the service. */
#define FIRST_MS 120000
#define NEXT_MS 30000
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

static IP_ADAPTER_INFO card;

static void look(void)
{
    ULONG size = sizeof(card);
    DWORD error = GetAdaptersInfo(&card, &size);
    if (error) FAIL("GetAdaptersInfo: %lu, %lu bytes of %u", error, size, (int)sizeof(card));
}

static int has_address(void) { return card.IpAddressList.IpAddress.String[0] != '0'; }

/* Waits until the card has an address, or none; the last lease, if there is one,
   was obtained after `since`. */
static void wait_for(int address, time_t since, DWORD ms)
{
    DWORD start = GetTickCount();
    for (;;) {
        look();
        if (has_address() == address && (!address || card.LeaseObtained > since)) return;
        if (GetTickCount() - start > ms)
            FAIL("after %lu ms, the address is %s", ms, card.IpAddressList.IpAddress.String);
        Sleep(200);
    }
}

static void show(const char *when)
{
    DbgPrint(TAG "%s: address %s, mask %s, gateway %s, server %s, for %lu s\n", when,
             card.IpAddressList.IpAddress.String, card.IpAddressList.IpMask.String,
             card.GatewayList.IpAddress.String, card.DhcpServer.IpAddress.String,
             (unsigned long)(card.LeaseExpires - card.LeaseObtained));
}

/* Runs `command`; what it writes goes to the debug port, a line at a time. */
static void run(WCHAR *command)
{
    static char output[8192];
    SECURITY_ATTRIBUTES inherit = {sizeof(inherit), 0, TRUE};
    STARTUPINFOW startup = {0};
    PROCESS_INFORMATION process;
    DWORD length = 0, code, i, line = 0;
    HANDLE file = CreateFileW(L"C:\\DHCP1.TXT", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              &inherit, CREATE_ALWAYS, 0, 0);
    NEED(file != INVALID_HANDLE_VALUE, "a file for the output");
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = startup.hStdOutput = startup.hStdError = file;
    NEED(CreateProcessW(0, command, 0, 0, TRUE, CREATE_NO_WINDOW, 0, 0, &startup, &process), "ipconfig");
    if (WaitForSingleObject(process.hProcess, 60000)) FAIL("ipconfig does not end");
    GetExitCodeProcess(process.hProcess, &code);
    SetFilePointer(file, 0, 0, FILE_BEGIN);
    NEED(ReadFile(file, output, sizeof(output) - 1, &length, 0), "the output");
    CloseHandle(file);
    DbgPrint(TAG "%S: %lu\n", command, code);
    for (i = 0; i <= length; i++) {
        if (i < length && output[i] != '\r' && output[i] != '\n') continue;
        output[i] = 0;
        if (i > line) DbgPrint(TAG "|%s\n", output + line);
        line = i + 1;
    }
}

/* `text` goes to the echo server and comes back. */
static void echo(SOCKET s, const char *text, int length)
{
    char back[32];
    int have = 0, i;
    NEED(send(s, text, length, 0) == length, "send");
    while (have < length) {
        int got = recv(s, back + have, length - have, 0);
        NEED(got > 0, "recv");
        have += got;
    }
    for (i = 0; i < length; i++)
        if (back[i] != text[i]) FAIL("byte %d of the echo", i);
}

static DWORD WINAPI watch(void *unused)
{
    (void)unused;
    Sleep(LIMIT * 1000);
    FAIL("not over after %d s", LIMIT);
}

DWORD WINAPI GuiStartup(void)
{
    static WCHAR all[] = L"ipconfig /all", renew[] = L"ipconfig /renew", release[] = L"ipconfig /release";
    WSADATA data;
    struct sockaddr_in server = {0};
    SOCKET stream, datagrams;
    time_t obtained;
    int unreachable;

    DbgPrint(TAG "started\n");
    NEED(CreateThread(0, 0, watch, 0, 0, 0) != 0, "CreateThread");
    NEED(WSAStartup(MAKEWORD(2, 2), &data) == 0, "WSAStartup");
    wait_for(TRUE, 0, FIRST_MS);
    show("the first lease");
    run(all);

    server.sin_family = AF_INET;
    server.sin_port = 7 << 8;
    server.sin_addr.s_addr = __builtin_bswap32(ECHO);
    stream = socket(AF_INET, SOCK_STREAM, 0);
    NEED(connect(stream, (struct sockaddr *)&server, sizeof(server)) == 0, "connect to the echo server");
    echo(stream, "first", 5);
    obtained = card.LeaseObtained;
    Sleep(8000);
    look();
    if (!has_address() || card.LeaseObtained != obtained) FAIL("the lease was asked for again");

    run(renew);
    wait_for(TRUE, obtained, NEXT_MS);
    show("renewed");
    echo(stream, "still there", 11);
    closesocket(stream);

    run(release);
    wait_for(FALSE, 0, NEXT_MS);
    datagrams = socket(AF_INET, SOCK_DGRAM, 0);
    unreachable = sendto(datagrams, "x", 1, 0, (struct sockaddr *)&server, sizeof(server)) == SOCKET_ERROR;
    DbgPrint(TAG "released: address %s, unreachable %d, error %d\n", card.IpAddressList.IpAddress.String, unreachable,
             WSAGetLastError());
    run(renew);
    wait_for(TRUE, 0, NEXT_MS);
    show("again");
    DbgPrint(TAG "PASS\n");
    ExitProcess(0);
}
