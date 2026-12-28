/* M9, a big file by HTTP (docs/compat/m9-reseau.md, step 6): a Win32 program
   (subsystem WINDOWS), compiled with MinGW and linked to ReactOS's ws2_32, which
   the scenario `http` starts as the shell of Administrator.

   The HTTP server of xtask (`http = 10.0.2.100:80`, xtask/src/http.rs) gives as
   many bytes as the path asks for: the word at each place is its number times
   STEP. The program:

   - waits for the address that the DHCP service gets;
   - on one connection, asks for 1 MiB, then for 100 MiB, which it writes to C: as
     they come, 64 KiB at a time;
   - reads each file back from the disk, looks at every word, and works out its
     SHA-256 (sha256.h), which the scenario compares with the server's;
   - has ReactOS's own downloader (`dwnl`, by urlmon and wininet, which writes the
     file in its cache, then copies it) get the 100 MiB too.

   Every wait has an end: a thread stops the test after LIMIT seconds. Each
   result goes to the debug port (DbgPrint): "[http] PASS" or "[http] FAIL". */
#include <winsock2.h>
#include "app_probe.h"
#include "sha256.h"

#define TAG "[http] "
#define LIMIT 900
/* The services start with the session, and the address comes after them. */
#define FIRST_MS 120000
#define SERVER 0x0A000264 /* 10.0.2.100 */
#define STEP 0x9E3779B1u
#define MIB 0x100000u

#define FAIL(format, ...)                                                                                              \
    do {                                                                                                               \
        DbgPrint(TAG "FAIL: line %d: " format "\n", __LINE__, ##__VA_ARGS__);                                          \
        ExitProcess(1);                                                                                                \
    } while (0)
#define NEED(condition, what)                                                                                          \
    do {                                                                                                               \
        if (!(condition)) FAIL("%s (error %lu)", what, GetLastError());                                                \
    } while (0)

static unsigned char data[0x10000];

static DWORD WINAPI watch(void *unused)
{
    (void)unused;
    Sleep(LIMIT * 1000);
    FAIL("not over after %d s", LIMIT);
}

/* Waits until the machine has an address of the network. */
static void wait_for_address(void)
{
    char own[64];
    DWORD start = GetTickCount();
    NEED(gethostname(own, sizeof(own)) == 0, "gethostname");
    for (;;) {
        struct hostent *host = gethostbyname(own);
        DWORD address = host ? __builtin_bswap32(*(DWORD *)host->h_addr_list[0]) : 0;
        if (address >> 24 == 10) {
            DbgPrint(TAG "address: %08lx\n", address);
            return;
        }
        if (GetTickCount() - start > FIRST_MS) FAIL("no address (error %d)", WSAGetLastError());
        Sleep(250);
    }
}

static int put(char *to, int at, const char *text)
{
    while (*text) to[at++] = *text++;
    return at;
}

/* Where `text` ends in the first `length` bytes of `data`, or 0. */
static int after(const char *text, int length)
{
    int at, i;
    for (at = 0; at < length; at++) {
        for (i = 0; text[i] && at + i < length && data[at + i] == (unsigned char)text[i]; i++);
        if (!text[i]) return at + i;
    }
    return 0;
}

/* Milliseconds of `count`, a difference of the performance counter: without a
   64-bit division, which is a function of the compiler's library. */
static DWORD ms(ULONGLONG count)
{
    static LARGE_INTEGER rate;
    if (!rate.QuadPart) QueryPerformanceFrequency(&rate);
    return (DWORD)(count >> 10) / ((DWORD)(rate.QuadPart >> 10) / 1000);
}

/* Asks for `length` bytes on `stream`, and writes them to `path`. */
static void download(SOCKET stream, DWORD length, const WCHAR *path)
{
    char request[128], digits[12];
    DWORD left = length, start = GetTickCount(), took, reads = 0;
    ULONGLONG writing = 0;
    int at = sizeof(digits) - 1, size = 0, body, given = 0, i;
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    NEED(file != INVALID_HANDLE_VALUE, "create the file");
    digits[at] = 0;
    for (took = length; took; took /= 10) digits[--at] = (char)('0' + took % 10);
    size = put(request, put(request, put(request, 0, "GET /"), digits + at), " HTTP/1.1\r\nHost: 10.0.2.100\r\n\r\n");
    NEED(send(stream, request, size, 0) == size, "send");

    for (size = 0; !(body = after("\r\n\r\n", size)); size += i) {
        i = recv(stream, (char *)data + size, 1024 - size, 0);
        NEED(i > 0, "recv the headers");
    }
    if (after("HTTP/1.1 200 OK\r\n", size) != 17) FAIL("the server refuses");
    for (i = after("Content-Length: ", body); i && data[i] >= '0' && data[i] <= '9'; i++) given = given * 10 + data[i] - '0';
    if ((DWORD)given != length) FAIL("%d bytes to come", given);

    for (i = 0; i < size - body; i++) data[i] = data[body + i];
    size -= body;
    while (left) {
        LARGE_INTEGER before, end;
        DWORD written;
        /* As many bytes as a write takes, unless it is the end. */
        while ((DWORD)size < sizeof(data) && (DWORD)size < left) {
            DWORD room = min(sizeof(data), left) - size;
            i = recv(stream, (char *)data + size, room, 0);
            if (i <= 0) FAIL("recv: %d with %lu bytes to come (error %d)", i, left - size, WSAGetLastError());
            size += i;
            reads++;
        }
        QueryPerformanceCounter(&before);
        NEED(WriteFile(file, data, size, &written, 0) && written == (DWORD)size, "write");
        QueryPerformanceCounter(&end);
        writing += end.QuadPart - before.QuadPart;
        left -= size;
        size = 0;
    }
    NEED(CloseHandle(file), "close the file");
    took = max(GetTickCount() - start, 1);
    DbgPrint(TAG "%lu bytes received and written in %lu ms, %lu KiB/s: %lu ms of writes, %lu receives\n", length, took,
             length / took * 1000 / 1024, ms(writing), reads);
}

/* Reads `path` back and checks it: the file that `by` wrote. */
static void check(const char *by, const WCHAR *path, DWORD length)
{
    DWORD at = 0, start = GetTickCount(), size, i;
    struct sha256 hash;
    char text[65];
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    NEED(file != INVALID_HANDLE_VALUE, "open the file");
    sha256_start(&hash);
    for (;;) {
        NEED(ReadFile(file, data, sizeof(data), &size, 0), "read");
        if (!size) break;
        if (size % 4) FAIL("%lu bytes at %lu", size, at);
        for (i = 0; i < size / 4; i++) {
            DWORD word = ((DWORD *)data)[i], wanted = (at / 4 + i) * STEP;
            if (word != wanted) FAIL("byte %lu: %08lx, not %08lx", at + i * 4, word, wanted);
        }
        sha256_add(&hash, data, size);
        at += size;
    }
    CloseHandle(file);
    if (at != length) FAIL("a file of %lu bytes", at);
    sha256_end(&hash, text);
    DbgPrint(TAG "read back in %lu ms\n", GetTickCount() - start);
    DbgPrint(TAG "%s: %lu bytes, SHA-256 %s\n", by, length, text);
}

/* ReactOS's downloader, and what it says. */
static void run_dwnl(void)
{
    static WCHAR command[] = L"dwnl http://10.0.2.100/104857600 C:\\DWNL.BIN";
    SECURITY_ATTRIBUTES inherited = {sizeof(inherited), 0, TRUE};
    STARTUPINFOW startup = {0};
    PROCESS_INFORMATION process;
    DWORD start = GetTickCount(), code = 0, length = 0, line = 0, i;
    HANDLE file = CreateFileW(L"C:\\DWNL.TXT", GENERIC_READ | GENERIC_WRITE, 7, &inherited, CREATE_ALWAYS, 0, 0);
    NEED(file != INVALID_HANDLE_VALUE, "a file for the output");
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = startup.hStdOutput = startup.hStdError = file;
    NEED(CreateProcessW(0, command, 0, 0, TRUE, CREATE_NO_WINDOW, 0, 0, &startup, &process), "dwnl");
    WaitForSingleObject(process.hProcess, INFINITE);
    GetExitCodeProcess(process.hProcess, &code);
    DbgPrint(TAG "dwnl: %ld in %lu ms\n", code, GetTickCount() - start);
    SetFilePointer(file, 0, 0, FILE_BEGIN);
    ReadFile(file, data, 1024, &length, 0);
    CloseHandle(file);
    for (i = 0; i <= length; i++) {
        if (i < length && data[i] != '\r' && data[i] != '\n') continue;
        data[i] = 0;
        if (i > line) DbgPrint(TAG "|%s\n", data + line);
        line = i + 1;
    }
}

DWORD WINAPI GuiStartup(void)
{
    WSADATA winsock;
    struct sockaddr_in there = {0};
    SOCKET stream;

    DbgPrint(TAG "started\n");
    NEED(CreateThread(0, 0, watch, 0, 0, 0) != 0, "CreateThread");
    NEED(sha256_works(), "SHA-256");
    NEED(WSAStartup(MAKEWORD(2, 2), &winsock) == 0, "WSAStartup");
    wait_for_address();

    stream = socket(AF_INET, SOCK_STREAM, 0);
    there.sin_family = AF_INET;
    there.sin_port = 80 << 8;
    there.sin_addr.s_addr = __builtin_bswap32(SERVER);
    NEED(connect(stream, (struct sockaddr *)&there, sizeof(there)) == 0, "connect");
    download(stream, MIB, L"C:\\ONE.BIN");
    check("socket", L"C:\\ONE.BIN", MIB);
    download(stream, 100 * MIB, L"C:\\HUNDRED.BIN");
    check("socket", L"C:\\HUNDRED.BIN", 100 * MIB);
    closesocket(stream);

    NEED(DeleteFileW(L"C:\\HUNDRED.BIN"), "delete the file");
    run_dwnl();
    check("dwnl", L"C:\\DWNL.BIN", 100 * MIB);
    DbgPrint(TAG "PASS\n");
    ExitProcess(0);
}
