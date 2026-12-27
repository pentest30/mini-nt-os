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
     SHA-256 (FIPS 180-4), which the scenario compares with the server's;
   - has ReactOS's own downloader (`dwnl`, by urlmon and wininet, which writes the
     file in its cache, then copies it) get the 100 MiB too.

   Every wait has an end: a thread stops the test after LIMIT seconds. Each
   result goes to the debug port (DbgPrint): "[http] PASS" or "[http] FAIL". */
#include <winsock2.h>
#include "app_probe.h"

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

/* SHA-256 (FIPS 180-4), by whole blocks: every file here has some. */
static const DWORD K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be,
    0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa,
    0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85,
    0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
    0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
static const DWORD FIRST[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

static inline DWORD turn(DWORD word, int by)
{
    return word >> by | word << (32 - by);
}

static void hash_block(DWORD state[8], const unsigned char *block)
{
    DWORD w[64], s[8], first, second;
    int i;
    for (i = 0; i < 16; i++) w[i] = __builtin_bswap32(((const DWORD *)block)[i]);
    for (; i < 64; i++)
        w[i] = w[i - 16] + (turn(w[i - 15], 7) ^ turn(w[i - 15], 18) ^ w[i - 15] >> 3) + w[i - 7] +
               (turn(w[i - 2], 17) ^ turn(w[i - 2], 19) ^ w[i - 2] >> 10);
    for (i = 0; i < 8; i++) s[i] = state[i];
    for (i = 0; i < 64; i++) {
        first = s[7] + (turn(s[4], 6) ^ turn(s[4], 11) ^ turn(s[4], 25)) + ((s[4] & s[5]) ^ (~s[4] & s[6])) + K[i] + w[i];
        second = (turn(s[0], 2) ^ turn(s[0], 13) ^ turn(s[0], 22)) + ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));
        s[7] = s[6], s[6] = s[5], s[5] = s[4], s[4] = s[3] + first;
        s[3] = s[2], s[2] = s[1], s[1] = s[0], s[0] = first + second;
    }
    for (i = 0; i < 8; i++) state[i] += s[i];
}

/* The last block of `length` bytes, a multiple of 64. */
static void hash_end(DWORD state[8], DWORD length)
{
    static unsigned char last[64];
    last[0] = 0x80;
    ((DWORD *)last)[14] = __builtin_bswap32(length >> 29);
    ((DWORD *)last)[15] = __builtin_bswap32(length << 3);
    hash_block(state, last);
}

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
    DWORD state[8], at = 0, start = GetTickCount(), size, i;
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    NEED(file != INVALID_HANDLE_VALUE, "open the file");
    for (i = 0; i < 8; i++) state[i] = FIRST[i];
    for (;;) {
        NEED(ReadFile(file, data, sizeof(data), &size, 0), "read");
        if (!size) break;
        if (size % 64) FAIL("%lu bytes at %lu", size, at);
        for (i = 0; i < size / 4; i++) {
            DWORD word = ((DWORD *)data)[i], wanted = (at / 4 + i) * STEP;
            if (word != wanted) FAIL("byte %lu: %08lx, not %08lx", at + i * 4, word, wanted);
        }
        for (i = 0; i < size; i += 64) hash_block(state, data + i);
        at += size;
    }
    CloseHandle(file);
    if (at != length) FAIL("a file of %lu bytes", at);
    hash_end(state, length);
    DbgPrint(TAG "read back in %lu ms\n", GetTickCount() - start);
    DbgPrint(TAG "%s: %lu bytes, SHA-256 %08lx%08lx%08lx%08lx%08lx%08lx%08lx%08lx\n", by, length, state[0], state[1],
             state[2], state[3], state[4], state[5], state[6], state[7]);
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
    static const DWORD abc[8] = {0xba7816bf, 0x8f01cfea, 0x414140de, 0x5dae2223, 0xb00361a3, 0x96177a9c, 0xb410ff61, 0xf20015ad};
    static const unsigned char block[64] = {'a', 'b', 'c', 0x80, [63] = 24};
    DWORD state[8], i;
    WSADATA winsock;
    struct sockaddr_in there = {0};
    SOCKET stream;

    DbgPrint(TAG "started\n");
    NEED(CreateThread(0, 0, watch, 0, 0, 0) != 0, "CreateThread");
    for (i = 0; i < 8; i++) state[i] = FIRST[i];
    hash_block(state, block);
    for (i = 0; i < 8; i++)
        if (state[i] != abc[i]) FAIL("SHA-256 of \"abc\"");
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
