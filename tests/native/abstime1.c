/*
 * Waits until a time of day: a Win32 program (subsystem WINDOWS), compiled
 * with MinGW and linked to ReactOS's kernel32, which the scenario
 * `absolute-timeout` puts on the boot disk in the place of winlogon.exe.
 * The timeout of a system service is negative for a delay from now, positive
 * for a system time (100 ns since 1601, what NtQuerySystemTime gives). The
 * kernel took such a time for one counted from its start: a wait until the
 * next second would have lasted four centuries.
 *
 * Each service that waits is called twice, each time in a thread of its own,
 * which may never come back:
 * - until a time AHEAD from now: it must end once the system time is there,
 *   LATE after it at most (a busy host is late), with the status of a timeout;
 * - until an hour ago, before the system started: it must end at once.
 * They all wait together: the probe of the scenario ends csrss 10 s after the
 * start. A thread still waiting after PATIENCE is left there, and counted as a
 * failure. Each result goes to the debug port (DbgPrint), where the scenario
 * looks for it.
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
 * -nostdlib, entry point GuiStartup.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#define TAG "[abs-time] "
#define MILLISECOND 10000 /* in 100 ns */
#define AHEAD (200 * MILLISECOND)
#define LATE (1000 * MILLISECOND)
#define HOUR 36000000000LL
#define PATIENCE 3000 /* in ms */

#define TIMED_OUT ((LONG)0x00000102)       /* STATUS_TIMEOUT */
#define PIPE_TIMED_OUT ((LONG)0xC00000B5)  /* STATUS_IO_TIMEOUT */
#define FSCTL_PIPE_WAIT 0x110018
#ifndef FILE_SYNCHRONOUS_IO_NONALERT
#define FILE_SYNCHRONOUS_IO_NONALERT 0x20
#endif
#define PIPE L"\\\\.\\pipe\\mino\\abstime"
#define WAIT_ANY 1

typedef struct { USHORT Length, MaximumLength; const WCHAR *Buffer; } NAME;
typedef struct { ULONG Length; HANDLE Root; const NAME *Name; ULONG Attributes; void *Security, *Qos; } ATTRIBUTES;
typedef struct { LONG Status; ULONG Information; } IO_STATUS;
typedef struct {
    USHORT DataLength, TotalLength, Type, DataInfoOffset;
    HANDLE Process, Thread;
    ULONG MessageId, ViewSize;
    BYTE Data[232];
} MESSAGE;

__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *, ...);
__declspec(dllimport) LONG NTAPI NtDelayExecution(BOOLEAN, PLARGE_INTEGER);
__declspec(dllimport) LONG NTAPI NtQuerySystemTime(PLARGE_INTEGER);
__declspec(dllimport) LONG NTAPI NtWaitForSingleObject(HANDLE, BOOLEAN, PLARGE_INTEGER);
__declspec(dllimport) LONG NTAPI NtWaitForMultipleObjects(ULONG, HANDLE *, ULONG, BOOLEAN, PLARGE_INTEGER);
__declspec(dllimport) LONG NTAPI NtCreateIoCompletion(PHANDLE, ACCESS_MASK, const ATTRIBUTES *, ULONG);
__declspec(dllimport) LONG NTAPI NtRemoveIoCompletion(HANDLE, PVOID *, PVOID *, IO_STATUS *, PLARGE_INTEGER);
__declspec(dllimport) LONG NTAPI NtCreateKeyedEvent(PHANDLE, ACCESS_MASK, const ATTRIBUTES *, ULONG);
__declspec(dllimport) LONG NTAPI NtWaitForKeyedEvent(HANDLE, PVOID, BOOLEAN, PLARGE_INTEGER);
__declspec(dllimport) LONG NTAPI NtCreatePort(PHANDLE, const ATTRIBUTES *, ULONG, ULONG, ULONG);
__declspec(dllimport) LONG NTAPI NtReplyWaitReceivePortEx(HANDLE, PVOID *, MESSAGE *, MESSAGE *, PLARGE_INTEGER);
__declspec(dllimport) LONG NTAPI NtOpenFile(PHANDLE, ACCESS_MASK, const ATTRIBUTES *, IO_STATUS *, ULONG, ULONG);
__declspec(dllimport) LONG NTAPI NtFsControlFile(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS *, ULONG, PVOID, ULONG, PVOID,
                                                 ULONG);

/* Nothing ever signals or reaches these. */
static HANDLE never[2], completion, keyed_event, port, pipe_server, pipe_client;

static void need(BOOL ok, const char *what)
{
    if (ok) return;
    DbgPrint(TAG "FAIL %s (error %lu)\n", what, GetLastError());
    ExitProcess(1);
}

static LONG delay(LARGE_INTEGER *due) { return NtDelayExecution(FALSE, due); }

static LONG wait_for_one(LARGE_INTEGER *due) { return NtWaitForSingleObject(never[0], FALSE, due); }

static LONG wait_for_two(LARGE_INTEGER *due) { return NtWaitForMultipleObjects(2, never, WAIT_ANY, FALSE, due); }

static LONG remove_completion(LARGE_INTEGER *due)
{
    PVOID key, context;
    IO_STATUS block;
    return NtRemoveIoCompletion(completion, &key, &context, &block, due);
}

static LONG wait_for_key(LARGE_INTEGER *due) { return NtWaitForKeyedEvent(keyed_event, &keyed_event, FALSE, due); }

static LONG receive(LARGE_INTEGER *due)
{
    MESSAGE message;
    return NtReplyWaitReceivePortEx(port, 0, 0, &message, due);
}

/* What WaitNamedPipeW asks of NPFS, but until a time of day. */
static LONG wait_for_pipe(LARGE_INTEGER *due)
{
    static const WCHAR root[] = L"\\Device\\NamedPipe\\";
    NAME name = {sizeof(root) - sizeof(WCHAR), sizeof(root), root};
    ATTRIBUTES attributes = {sizeof(attributes), 0, &name, 0x40, 0, 0};
    HANDLE npfs;
    struct {
        LONGLONG Timeout;
        ULONG NameLength;
        BOOLEAN TimeoutSpecified;
        WCHAR Name[13];
    } wait = {due->QuadPart, 12 * sizeof(WCHAR), TRUE, L"mino\\abstime"};
    IO_STATUS block;
    need(NtOpenFile(&npfs, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &attributes, &block, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    FILE_SYNCHRONOUS_IO_NONALERT) >= 0,
         "NtOpenFile of NPFS");
    return NtFsControlFile(npfs, 0, 0, 0, &block, FSCTL_PIPE_WAIT, &wait, sizeof(wait), 0, 0);
}

static const struct service {
    const char *name;
    LONG (*wait)(LARGE_INTEGER *due);
    LONG timed_out;
} services[] = {
    {"NtDelayExecution", delay, 0},
    {"NtWaitForSingleObject", wait_for_one, TIMED_OUT},
    {"NtWaitForMultipleObjects", wait_for_two, TIMED_OUT},
    {"NtRemoveIoCompletion", remove_completion, TIMED_OUT},
    {"NtWaitForKeyedEvent", wait_for_key, TIMED_OUT},
    {"NtReplyWaitReceivePortEx", receive, TIMED_OUT},
    {"FSCTL_PIPE_WAIT", wait_for_pipe, PIPE_TIMED_OUT},
};
#define SERVICES (sizeof(services) / sizeof(services[0]))

/* One wait: until `offset` from its start (100 ns). */
static struct wait {
    const struct service *service;
    const char *when;
    LONGLONG offset;
    HANDLE thread;
    LARGE_INTEGER start, end;
    LONG status;
} waits[2 * SERVICES];
#define WAITS (2 * SERVICES)

static DWORD WINAPI waiter(LPVOID parameter)
{
    struct wait *wait = parameter;
    LARGE_INTEGER due;
    NtQuerySystemTime(&wait->start);
    due.QuadPart = wait->start.QuadPart + wait->offset;
    wait->status = wait->service->wait(&due);
    NtQuerySystemTime(&wait->end);
    return 0;
}

static void start(struct wait *wait, const struct service *service, const char *when, LONGLONG offset)
{
    wait->service = service;
    wait->when = when;
    wait->offset = offset;
    wait->thread = CreateThread(0, 0, waiter, wait, 0, 0);
    need(wait->thread != 0, "CreateThread");
}

/* Whether the wait ended when it had to; `patience` ms are left to it. */
static BOOL ended_on_time(const struct wait *wait, DWORD patience)
{
    LONGLONG late;
    BOOL good;
    if (WaitForSingleObject(wait->thread, patience) != WAIT_OBJECT_0) {
        DbgPrint(TAG "%s until %s: still waiting after %d ms\n", wait->service->name, wait->when, PATIENCE);
        return FALSE;
    }
    /* A time already past ends the wait where it starts. */
    late = wait->end.QuadPart - wait->start.QuadPart - (wait->offset > 0 ? wait->offset : 0);
    good = wait->status == wait->service->timed_out && late >= 0 && late <= LATE;
    /* A span of a few seconds: 32 bits hold it (no 64-bit division without a
     * C runtime). */
    DbgPrint(TAG "%s until %s: %s (status %lx, %ld ms after it)\n", wait->service->name, wait->when,
             good ? "on time" : "wrong", (ULONG)wait->status, (LONG)late / MILLISECOND);
    return good;
}

static void make_objects(void)
{
    never[0] = CreateEventW(0, TRUE, FALSE, 0);
    never[1] = CreateEventW(0, TRUE, FALSE, 0);
    need(never[0] && never[1], "CreateEventW");
    need(NtCreateIoCompletion(&completion, MAXIMUM_ALLOWED, 0, 0) >= 0, "NtCreateIoCompletion");
    need(NtCreateKeyedEvent(&keyed_event, MAXIMUM_ALLOWED, 0, 0) >= 0, "NtCreateKeyedEvent");
    need(NtCreatePort(&port, 0, 0, sizeof(MESSAGE), 0) >= 0, "NtCreatePort");
    /* A pipe whose only instance is taken: a client has to wait for one. */
    pipe_server = CreateNamedPipeW(PIPE, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 64, 64, 0, 0);
    need(pipe_server != INVALID_HANDLE_VALUE, "CreateNamedPipeW");
    pipe_client = CreateFileW(PIPE, GENERIC_READ | GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
    need(pipe_client != INVALID_HANDLE_VALUE, "CreateFileW of the pipe");
}

DWORD WINAPI GuiStartup(void)
{
    unsigned int i;
    int failures = 0;
    DWORD started;

    make_objects();
    DbgPrint(TAG "started\n");
    for (i = 0; i < SERVICES; i++) {
        start(&waits[2 * i], &services[i], "a time to come", AHEAD);
        start(&waits[2 * i + 1], &services[i], "an hour ago", -HOUR);
    }
    started = GetTickCount();
    for (i = 0; i < WAITS; i++) {
        DWORD elapsed = GetTickCount() - started;
        failures += !ended_on_time(&waits[i], elapsed < PATIENCE ? PATIENCE - elapsed : 0);
    }
    if (failures)
        DbgPrint(TAG "FAIL %d waits of %d\n", failures, (int)WAITS);
    else
        DbgPrint(TAG "done\n");
    ExitProcess(failures != 0);
    return 0;
}
