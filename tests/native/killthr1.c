/* What a killed thread leaves in the kernel (ADR-034): a Win32 program
   (subsystem WINDOWS), compiled with MinGW and linked to ReactOS's kernel32
   and user32, which the scenario `thread-kill` puts on the boot disk in the
   place of winlogon.exe. It ends threads (TerminateThread) and processes
   (TerminateProcess, ExitProcess) in the services where threads wait, and
   reads the kernel's pools before and after
   (NtQuerySystemInformation, SystemPoolTagInformation): a service cut short
   whose kernel stack is not unwound never gives back what the stack holds.

   Every case ends WARM threads first, for the caches; then each ends KILLS
   more, one after the other, each blocked in the service (it says it is
   about to call it, then has DELAY ms to get there). The objects of a case
   (event, pipe, port, menu...) are made anew for each thread by this one,
   and given back after its end, so that a reference left behind keeps its
   object too, and that what TerminateThread leaves on XP too, a handle or a
   menu the thread never closed, does not count. Each thread must be
   signalled within 5 s of its end being asked, with its exit code: the end
   of a thread waits for the service it is in. Its user stack, which XP
   leaves reserved after TerminateThread, is given back here.

   Two controls, a thread that returns and one killed while it computes in
   user mode, say that the end itself leaves nothing.

   For each case the program prints what the pools grew by over KILLS ends;
   more than LEAK_LIMIT bytes is a leak ("[kill] LEAK"). What a living process
   keeps is not lost, and does not count. While csrss cleans up after the
   dead, it does two things for the first time, whenever that is:
   - two of its threads meet at one of its critical sections, which gets an
     event: csrss has a handle to it (SystemHandleInformation);
   - one of its threads calls win32k and becomes a GUI thread, with its USER
     state and the event of its queue: its TEB says so (Win32ThreadInfo).
   The program first weighs an event and a GUI thread of its own, then counts
   those of the living processes each time it reads the pools. An event without
   a handle, which a killed thread's wait left behind, still counts, and so
   does what comes once for each end. The last lines give the free pages
   (SystemPerformanceInformation, AvailablePages) and the verdict:
   "[kill] PASS" or "[kill] FAIL".

   With `/child WHAT` on its command line, the program is a child process:
   it blocks one thread in each kind of wait, says it is ready, then is
   killed by its parent, or ends itself. */
#include "app_probe.h"

#define TAG "[kill] "
#define WARM 4
#define KILLS 12
#define BUSY_KILLS 40
#define PROCESS_WARM 2
#define PROCESS_KILLS 4
#define DELAY 40
/* What the pools may grow by over the measured ends: less than a pointer (8
   bytes) left by each thread. They count the bytes asked for, not the blocks:
   without a leak the growth is 0. */
#define LEAK_LIMIT 90
/* Pages: what the pools and the process may hold more at the end. */
#define PAGE_LIMIT 64
#define KILLED 0x51
#define CHILD_KILLED 0x52
#define CHILD_ENDED 0x53
#define WM_ASK (WM_APP + 1)
/* Where the TCP sockets listen. */
#define PORT 7000

#define FAIL(format, ...)                                                                                              \
    do {                                                                                                               \
        DbgPrint(TAG "FAIL: " format "\n", ##__VA_ARGS__);                                                             \
        ExitProcess(1);                                                                                                \
    } while (0)

/* What the headers of the DDK would give. */
typedef struct { USHORT Length, MaximumLength; const WCHAR *Buffer; } NAME;
typedef struct { ULONG Length; HANDLE Root; const NAME *Name; ULONG Attributes; void *Security, *Qos; } ATTRIBUTES;
typedef struct { LONG Status; ULONG Information; } IO_STATUS;
typedef struct { ULONG Length; ULONG Level; BYTE Tracking, EffectiveOnly; } QOS;
typedef struct {
    USHORT DataLength, TotalLength, Type, DataInfoOffset;
    HANDLE Process, Thread;
    ULONG MessageId, ViewSize;
    BYTE Data[232];
} MESSAGE;
typedef struct { LONG ExitStatus; BYTE *Teb; HANDLE Process, Thread; ULONG Affinity; LONG Priority, Base; } THREAD_BASIC;

__declspec(dllimport) LONG NTAPI NtQuerySystemInformation(ULONG, PVOID, ULONG, PULONG);
__declspec(dllimport) LONG NTAPI NtQueryInformationThread(HANDLE, ULONG, PVOID, ULONG, PULONG);
__declspec(dllimport) LONG NTAPI NtQueryAttributesFile(const ATTRIBUTES *, PVOID);
__declspec(dllimport) LONG NTAPI NtOpenFile(PHANDLE, ACCESS_MASK, const ATTRIBUTES *, IO_STATUS *, ULONG, ULONG);
__declspec(dllimport) LONG NTAPI NtFsControlFile(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS *, ULONG, PVOID, ULONG, PVOID,
                                                 ULONG);
__declspec(dllimport) LONG NTAPI NtCreateFile(PHANDLE, ACCESS_MASK, const ATTRIBUTES *, IO_STATUS *, PLARGE_INTEGER,
                                              ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
__declspec(dllimport) LONG NTAPI NtDeviceIoControlFile(HANDLE, HANDLE, PVOID, PVOID, IO_STATUS *, ULONG, PVOID, ULONG,
                                                       PVOID, ULONG);
__declspec(dllimport) LONG NTAPI NtSuspendThread(HANDLE, PULONG);
__declspec(dllimport) LONG NTAPI NtCreatePort(PHANDLE, const ATTRIBUTES *, ULONG, ULONG, ULONG);
__declspec(dllimport) LONG NTAPI NtConnectPort(PHANDLE, const NAME *, QOS *, PVOID, PVOID, PULONG, PVOID, PULONG);
__declspec(dllimport) LONG NTAPI NtReplyWaitReceivePort(HANDLE, PVOID *, MESSAGE *, MESSAGE *);
__declspec(dllimport) LONG NTAPI NtAcceptConnectPort(PHANDLE, PVOID, MESSAGE *, BOOLEAN, PVOID, PVOID);
__declspec(dllimport) LONG NTAPI NtCompleteConnectPort(HANDLE);
__declspec(dllimport) LONG NTAPI NtRequestWaitReplyPort(HANDLE, MESSAGE *, MESSAGE *);
__declspec(dllimport) LONG NTAPI NtReplyPort(HANDLE, MESSAGE *);
__declspec(dllimport) LONG NTAPI NtCreateKeyedEvent(PHANDLE, ACCESS_MASK, const ATTRIBUTES *, ULONG);
__declspec(dllimport) LONG NTAPI NtWaitForKeyedEvent(HANDLE, PVOID, BOOLEAN, PLARGE_INTEGER);
__declspec(dllimport) LONG NTAPI NtCreateIoCompletion(PHANDLE, ACCESS_MASK, const ATTRIBUTES *, ULONG);
__declspec(dllimport) LONG NTAPI NtRemoveIoCompletion(HANDLE, PVOID *, PVOID *, IO_STATUS *, PLARGE_INTEGER);

/* TEB.DeallocationStack, and TEB.Win32ThreadInfo, not 0 in a GUI thread. */
#define TEB_DEALLOCATION_STACK 0xE0C
#define TEB_WIN32_THREAD_INFO 0x40
#define THREAD_BASIC_INFORMATION_CLASS 0
#define FSCTL_PIPE_WAIT 0x110018
#define IOCTL_AFD_BIND 0x12003
#define IOCTL_AFD_CONNECT 0x12007
#define IOCTL_AFD_START_LISTEN 0x1200B
#define IOCTL_AFD_WAIT_FOR_LISTEN 0x1200C
#define IOCTL_AFD_ACCEPT 0x12010
#define IOCTL_AFD_RECV 0x12017
#define IOCTL_AFD_SEND 0x1201F
#define IOCTL_AFD_SELECT 0x12024
#define IOCTL_AFD_DISCONNECT 0x1202B
#ifndef FILE_SYNCHRONOUS_IO_NONALERT
#define FILE_SYNCHRONOUS_IO_NONALERT 0x20
#endif

/* --- The pools and the free pages ------------------------------------- */

#define SYSTEM_PERFORMANCE_INFORMATION_CLASS 2
#define SYSTEM_PERFORMANCE_LENGTH 312
#define AVAILABLE_PAGES 0x2C
#define SYSTEM_POOL_TAG_INFORMATION 22
#define MAX_TAGS 160

typedef struct {
    DWORD tag;
    DWORD paged_allocs, paged_frees, paged_used;
    DWORD non_paged_allocs, non_paged_frees, non_paged_used;
} POOL_TAG;

typedef struct {
    DWORD count;
    POOL_TAG tags[MAX_TAGS];
} POOL;

static POOL pool;

#define SYSTEM_HANDLE_INFORMATION_CLASS 16
#define MAX_HANDLES 4096

typedef struct {
    USHORT process, back_trace;
    BYTE type, attributes;
    USHORT handle;
    DWORD object, access;
} OPEN_HANDLE;

typedef struct {
    DWORD count;
    OPEN_HANDLE entries[MAX_HANDLES];
} HANDLES;

static HANDLES handles;
static BYTE event_type; /* the number of the events' type */

/* SystemProcessInformation on i386: each process, then its threads. */
#define SYSTEM_PROCESS_INFORMATION_CLASS 5
#define PROCESS_ENTRY_SIZE 0xB8
#define PROCESS_ENTRY_THREADS 0x04
#define PROCESS_ENTRY_ID 0x44
#define THREAD_ENTRY_SIZE 0x40
#define THREAD_ENTRY_ID 0x24
#define SYSTEM_PROCESS_ID 4
static BYTE listing[0x10000];

/* What the pools hold, how many events the living processes have handles to,
   and how many GUI threads they have. */
typedef struct {
    LONG bytes, events, gui;
} HELD;

static HELD weight; /* what the pools hold for one event, and for one GUI
                       thread besides the event of its queue */

static LONG pool_bytes(void)
{
    ULONG size = 0;
    LONG status = NtQuerySystemInformation(SYSTEM_POOL_TAG_INFORMATION, &pool, sizeof(pool), &size), bytes = 0;
    if (status < 0) FAIL("SystemPoolTagInformation: %08lx (%lu bytes)", status, size);
    for (DWORD i = 0; i < pool.count && i < MAX_TAGS; ++i) bytes += pool.tags[i].paged_used + pool.tags[i].non_paged_used;
    return bytes;
}

static void read_handles(void)
{
    ULONG size = 0;
    LONG status = NtQuerySystemInformation(SYSTEM_HANDLE_INFORMATION_CLASS, &handles, sizeof(handles), &size);
    if (status < 0) FAIL("SystemHandleInformation: %08lx (%lu bytes)", status, size);
}

/* The events in `handles`, one that has several handles counted once. */
static LONG events_held(void)
{
    LONG events = 0;
    for (DWORD i = 0; i < handles.count; ++i) {
        DWORD first = 0;
        if (handles.entries[i].type != event_type) continue;
        while (handles.entries[first].type != event_type || handles.entries[first].object != handles.entries[i].object)
            ++first;
        events += first == i;
    }
    return events;
}

static ULONG field(const BYTE *entry, ULONG at)
{
    return *(const ULONG *)(entry + at);
}

/* The GUI threads of the living processes: a thread that ends meanwhile
   cannot be opened, or has no TEB any more. */
static LONG gui_threads(void)
{
    ULONG size = 0;
    LONG gui = 0;
    LONG status = NtQuerySystemInformation(SYSTEM_PROCESS_INFORMATION_CLASS, listing, sizeof(listing), &size);
    if (status < 0) FAIL("SystemProcessInformation: %08lx (%lu bytes)", status, size);
    for (const BYTE *entry = listing;; entry += field(entry, 0)) {
        ULONG id = field(entry, PROCESS_ENTRY_ID);
        HANDLE process = id == SYSTEM_PROCESS_ID ? 0 : OpenProcess(PROCESS_VM_READ, FALSE, id);
        for (ULONG i = 0; process && i < field(entry, PROCESS_ENTRY_THREADS); ++i) {
            const BYTE *at = entry + PROCESS_ENTRY_SIZE + i * THREAD_ENTRY_SIZE;
            HANDLE thread = OpenThread(THREAD_QUERY_INFORMATION, FALSE, field(at, THREAD_ENTRY_ID));
            THREAD_BASIC basic;
            DWORD info = 0;
            if (!thread) continue;
            if (NtQueryInformationThread(thread, THREAD_BASIC_INFORMATION_CLASS, &basic, sizeof(basic), 0) >= 0 &&
                ReadProcessMemory(process, basic.Teb + TEB_WIN32_THREAD_INFO, &info, sizeof(info), 0))
                gui += info != 0;
            CloseHandle(thread);
        }
        if (process) CloseHandle(process);
        if (!field(entry, 0)) return gui;
    }
}

/* The pools, the events and the GUI threads once they hold still: three
   readings 300 ms apart that agree, 20 s at most (what is finished after a
   thread's end: the reaper's stacks, csrss's clean-up of a dead client). */
static HELD settled(void)
{
    HELD last = {-1, -1, -1};
    int same = 0;
    for (int tries = 0; tries < 66; ++tries) {
        HELD now;
        Sleep(300);
        now.bytes = pool_bytes();
        read_handles();
        now.events = events_held();
        now.gui = gui_threads();
        same = now.bytes == last.bytes && now.events == last.events && now.gui == last.gui ? same + 1 : 0;
        last = now;
        if (same == 2) return now;
    }
    DbgPrint(TAG "the pools did not hold still in 20 s\n");
    return last;
}

/* Weighs an event: what the pools hold for WEIGHED more of them, which this
   process has handles to. The first time, its handle table may grow too: a
   weight counts once it is a whole number of bytes for each, twice the same. */
#define WEIGHED 8
static void weigh_an_event(void)
{
    for (int round = 0; round < 6; ++round) {
        HANDLE made[WEIGHED];
        LONG last = weight.events;
        for (int i = 0; i < WEIGHED; ++i)
            if (!(made[i] = CreateEventW(0, TRUE, FALSE, 0))) FAIL("CreateEventW (error %lu)", GetLastError());
        read_handles();
        for (DWORD i = 0; i < handles.count; ++i)
            if (handles.entries[i].process == (USHORT)GetCurrentProcessId() &&
                handles.entries[i].handle == (USHORT)(ULONG_PTR)made[0])
                event_type = handles.entries[i].type;
        HELD with = settled();
        for (int i = 0; i < WEIGHED; ++i) CloseHandle(made[i]);
        HELD without = settled();
        LONG events = with.events - without.events, bytes = with.bytes - without.bytes;
        weight.events = events >= WEIGHED && bytes > 0 && bytes % events == 0 ? bytes / events : 0;
        if (weight.events && weight.events == last) {
            DbgPrint(TAG "an event is %ld bytes, its type number %u; %ld held\n", weight.events, event_type,
                     without.events);
            return;
        }
    }
    FAIL("the weight of an event is not steady");
}

static HANDLE turns[3]; /* to become a GUI thread; it is one; to end */
static DWORD WINAPI becomes_gui(void *unused)
{
    (void)unused;
    WaitForSingleObject(turns[0], INFINITE);
    /* Not QS_ALLINPUT: some MinGW headers put flags in it that XP does not
       know, and user32 then refuses the call without a word to the kernel. */
    GetQueueStatus(QS_POSTMESSAGE);
    SetEvent(turns[1]);
    WaitForSingleObject(turns[2], INFINITE);
    return 0;
}

/* Weighs a GUI thread: what the pools hold more once a living thread of this
   process has become one, besides the event of its queue; twice the same. */
static void weigh_a_gui_thread(void)
{
    for (int i = 0; i < 3; ++i)
        if (!(turns[i] = CreateEventW(0, FALSE, FALSE, 0))) FAIL("CreateEventW (error %lu)", GetLastError());
    HELD before = {0, 0, 0}, after = {0, 0, 0};
    for (int round = 0; round < 6; ++round) {
        LONG last = weight.gui;
        HANDLE thread = CreateThread(0, 0, becomes_gui, 0, 0, 0);
        if (!thread) FAIL("CreateThread (error %lu)", GetLastError());
        before = settled();
        SetEvent(turns[0]);
        WaitForSingleObject(turns[1], INFINITE);
        after = settled();
        SetEvent(turns[2]);
        WaitForSingleObject(thread, INFINITE);
        CloseHandle(thread);
        weight.gui = after.gui == before.gui + 1
                         ? after.bytes - before.bytes - (after.events - before.events) * weight.events
                         : 0;
        if (weight.gui > 0 && weight.gui == last) {
            DbgPrint(TAG "a GUI thread is %ld bytes; %ld live\n", weight.gui, before.gui);
            for (int i = 0; i < 3; ++i) CloseHandle(turns[i]);
            return;
        }
    }
    FAIL("the weight of a GUI thread is not steady: %ld bytes, %ld events, %ld GUI threads, then %ld, %ld, %ld",
         before.bytes, before.events, before.gui, after.bytes, after.events, after.gui);
}

/* 0 where the kernel does not count them. */
static LONG free_pages(void)
{
    static ULONG counters[SYSTEM_PERFORMANCE_LENGTH / 4];
    ULONG size = 0;
    LONG status = NtQuerySystemInformation(SYSTEM_PERFORMANCE_INFORMATION_CLASS, counters, sizeof(counters), &size);
    if (status < 0) FAIL("SystemPerformanceInformation: %08lx (%lu bytes)", status, size);
    return (LONG)counters[AVAILABLE_PAGES / 4];
}

/* --- What the threads do ---------------------------------------------- */

static volatile LONG entered;
static HINSTANCE instance;
static HANDLE object, other, third; /* those of the case, for one thread */
static HMENU menu;                 /* its menu */
static HANDLE server, connection;  /* the LPC port, and a client's to it */
static HWND deaf;                  /* a window whose thread never answers */
static MESSAGE received;
static volatile int window_does;   /* what WM_CREATE does (WINDOW_*) */

enum { WINDOW_NOTHING, WINDOW_SLEEPS, WINDOW_NESTS, WINDOW_ENDS_THREAD, WINDOW_ENDS_PROCESS, WINDOW_KILLS_PROCESS };

static const WCHAR CLASS[] = L"MinoKill";
static const WCHAR PIPE[] = L"\\\\.\\pipe\\mino\\kill";
static const WCHAR PORT_NAME[] = L"\\MinoKillPort";
static const WCHAR FILE_NAME[] = L"\\??\\C:\\WINDOWS\\SYSTEM32\\NTDLL.DLL";

static NAME name_of(const WCHAR *text)
{
    USHORT length = 0;
    while (text[length]) ++length;
    NAME name = {(USHORT)(2 * length), (USHORT)(2 * length + 2), text};
    return name;
}

static HWND new_window(void)
{
    return CreateWindowExW(0, CLASS, L"kill", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40, 40, 200, 120, 0, 0, instance, 0);
}

static LRESULT CALLBACK procedure(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    if (message == WM_CREATE) {
        int what = window_does;
        switch (what) {
        case WINDOW_SLEEPS:
            entered = 1;
            Sleep(INFINITE);
            break;
        case WINDOW_NESTS:
            window_does = WINDOW_SLEEPS;
            new_window();
            break;
        case WINDOW_ENDS_THREAD:
            entered = 1;
            ExitThread(KILLED);
        case WINDOW_ENDS_PROCESS:
            ExitProcess(CHILD_ENDED);
        case WINDOW_KILLS_PROCESS:
            TerminateProcess(GetCurrentProcess(), CHILD_ENDED);
        }
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

static DWORD WINAPI returns(LPVOID parameter)
{
    (void)parameter;
    entered = 1;
    return KILLED;
}

static DWORD WINAPI computes(LPVOID parameter)
{
    (void)parameter;
    entered = 1;
    for (;;) __asm__ volatile("pause");
    return 0;
}

static DWORD WINAPI sleeps(LPVOID parameter)
{
    (void)parameter;
    entered = 1;
    Sleep(INFINITE);
    return 0;
}

static DWORD WINAPI waits_for_one(LPVOID parameter)
{
    (void)parameter;
    entered = 1;
    return WaitForSingleObject(object, INFINITE);
}

static DWORD WINAPI waits_for_two(LPVOID parameter)
{
    (void)parameter;
    HANDLE both[2] = {object, other};
    entered = 1;
    return WaitForMultipleObjects(2, both, TRUE, INFINITE);
}

static DWORD WINAPI reads_pipe(LPVOID parameter)
{
    char bytes[64];
    DWORD done;
    (void)parameter;
    entered = 1;
    return ReadFile(object, bytes, sizeof(bytes), &done, 0);
}

static DWORD WINAPI writes_pipe(LPVOID parameter)
{
    static const char bytes[512];
    DWORD done;
    (void)parameter;
    entered = 1;
    return WriteFile(other, bytes, sizeof(bytes), &done, 0);
}

static DWORD WINAPI reads_pipe_overlapped(LPVOID parameter)
{
    static char bytes[64];
    static OVERLAPPED overlapped;
    DWORD done;
    (void)parameter;
    memset(&overlapped, 0, sizeof(overlapped));
    ReadFile(object, bytes, sizeof(bytes), &done, &overlapped);
    entered = 1;
    Sleep(INFINITE);
    return 0;
}

static DWORD WINAPI listens(LPVOID parameter)
{
    (void)parameter;
    entered = 1;
    return ConnectNamedPipe(object, 0);
}

/* What recv() and send() ask of AFD, which signals `other`: msafd's own event
   would stay open after the thread. */
static DWORD waits_for_bytes(ULONG code, ULONG length)
{
    static char bytes[256 * 1024];
    static struct { ULONG Length; char *Buffer; } buffer = {0, bytes};
    static IO_STATUS block;
    ULONG info[4] = {(ULONG)&buffer, 1, 0, code == IOCTL_AFD_RECV ? 0x20 : 0};
    buffer.Length = length;
    LONG status = NtDeviceIoControlFile(object, other, 0, 0, &block, code, info, sizeof(info), 0, 0);
    if (status != STATUS_PENDING) FAIL("the bytes of a socket: %08lx", status);
    entered = 1;
    return WaitForSingleObject(other, INFINITE);
}

static DWORD WINAPI receives_bytes(LPVOID parameter)
{
    (void)parameter;
    return waits_for_bytes(IOCTL_AFD_RECV, 64);
}

/* More than the stack keeps for a connection: the other end never reads. */
static DWORD WINAPI sends_bytes(LPVOID parameter)
{
    (void)parameter;
    return waits_for_bytes(IOCTL_AFD_SEND, 256 * 1024);
}

/* The first half of accept(): nobody calls. */
static DWORD WINAPI accepts(LPVOID parameter)
{
    static IO_STATUS block;
    static BYTE caller[26];
    (void)parameter;
    LONG status = NtDeviceIoControlFile(object, other, 0, 0, &block, IOCTL_AFD_WAIT_FOR_LISTEN, 0, 0, caller,
                                        sizeof(caller));
    if (status != STATUS_PENDING) FAIL("the accept of a socket: %08lx", status);
    entered = 1;
    return WaitForSingleObject(other, INFINITE);
}

/* What select() asks of AFD without a time: something to read in `object`. */
static DWORD WINAPI selects(LPVOID parameter)
{
    static struct { LONGLONG Timeout; ULONG Count, Exclusive; HANDLE Socket; ULONG Events; LONG Status; ULONG Pad; } info;
    static IO_STATUS block;
    (void)parameter;
    info.Timeout = MAXLONGLONG;
    info.Count = 1;
    info.Socket = object;
    info.Events = 1;
    LONG status = NtDeviceIoControlFile(object, other, 0, 0, &block, IOCTL_AFD_SELECT, &info, sizeof(info), &info,
                                        sizeof(info));
    if (status != STATUS_PENDING) FAIL("the select of a socket: %08lx", status);
    entered = 1;
    return WaitForSingleObject(other, INFINITE);
}

/* What WaitNamedPipeW(PIPE, NMPWAIT_WAIT_FOREVER) asks of NPFS, whose
   handle, `third`, is its caller's here. */
static DWORD WINAPI waits_for_pipe(LPVOID parameter)
{
    static struct {
        LONGLONG Timeout;
        ULONG NameLength;
        BOOLEAN TimeoutSpecified;
        WCHAR Name[10];
    } wait = {MINLONGLONG, 9 * sizeof(WCHAR), TRUE, L"mino\\kill"};
    IO_STATUS block;
    (void)parameter;
    entered = 1;
    LONG status = NtFsControlFile(third, 0, 0, 0, &block, FSCTL_PIPE_WAIT, &wait, sizeof(wait), 0, 0);
    FAIL("the wait for an instance of the pipe ended: %08lx", status);
    return 0;
}

static LONG connect(HANDLE *port)
{
    NAME name = name_of(PORT_NAME);
    QOS qos = {sizeof(qos), 2, 0, 1};
    return NtConnectPort(port, &name, &qos, 0, 0, 0, 0, 0);
}

static DWORD WINAPI connects(LPVOID parameter)
{
    (void)parameter;
    HANDLE port;
    entered = 1;
    return connect(&port);
}

static DWORD WINAPI makes_connection(LPVOID parameter)
{
    (void)parameter;
    return connect(&connection);
}

static DWORD WINAPI requests(LPVOID parameter)
{
    MESSAGE message;
    (void)parameter;
    memset(&message, 0, sizeof(message));
    message.DataLength = 200;
    message.TotalLength = 24 + 200;
    entered = 1;
    return NtRequestWaitReplyPort(connection, &message, &message);
}

static DWORD WINAPI receives(LPVOID parameter)
{
    MESSAGE message;
    (void)parameter;
    entered = 1;
    return NtReplyWaitReceivePort(object, 0, 0, &message);
}

static DWORD WINAPI waits_for_key(LPVOID parameter)
{
    (void)parameter;
    entered = 1;
    return NtWaitForKeyedEvent(object, (PVOID)0x1000, FALSE, 0);
}

static DWORD WINAPI waits_for_completion(LPVOID parameter)
{
    PVOID key, context;
    IO_STATUS block;
    (void)parameter;
    entered = 1;
    return NtRemoveIoCompletion(object, &key, &context, &block, 0);
}

static DWORD WINAPI gets_messages(LPVOID parameter)
{
    MSG message;
    (void)parameter;
    new_window();
    entered = 1;
    while (GetMessageW(&message, 0, 0, 0) > 0) DispatchMessageW(&message);
    return 0;
}

static DWORD WINAPI makes_window(LPVOID parameter)
{
    window_does = (int)(ULONG_PTR)parameter;
    new_window();
    return 0;
}

static DWORD WINAPI sends(LPVOID parameter)
{
    (void)parameter;
    new_window();
    entered = 1;
    return SendMessageW(deaf, WM_SETTEXT, 0, (LPARAM)L"a text for a thread that never answers");
}

static DWORD WINAPI tracks_menu(LPVOID parameter)
{
    (void)parameter;
    HWND window = new_window();
    entered = 1;
    TrackPopupMenu(menu, 0, 80, 80, 0, window, 0);
    return 0;
}

static DWORD WINAPI sizes_window(LPVOID parameter)
{
    (void)parameter;
    HWND window = new_window();
    entered = 1;
    DefWindowProcW(window, WM_SYSCOMMAND, SC_SIZE, 0);
    return 0;
}

static DWORD WINAPI queries_files(LPVOID parameter)
{
    BYTE information[40];
    NAME name = name_of(FILE_NAME);
    ATTRIBUTES attributes = {sizeof(attributes), 0, &name, 0x40, 0, 0};
    (void)parameter;
    for (;;) {
        LONG status = NtQueryAttributesFile(&attributes, information);
        if (status < 0) FAIL("NtQueryAttributesFile: %08lx", status);
        entered = 1;
    }
    return 0;
}

static DWORD WINAPI queries_pools(LPVOID parameter)
{
    static POOL own;
    ULONG size;
    (void)parameter;
    for (;;) {
        NtQuerySystemInformation(SYSTEM_POOL_TAG_INFORMATION, &own, sizeof(own), &size);
        entered = 1;
    }
    return 0;
}

static DWORD WINAPI paints(LPVOID parameter)
{
    (void)parameter;
    HWND window = new_window();
    for (;;) {
        InvalidateRect(window, 0, TRUE);
        UpdateWindow(window);
        entered = 1;
    }
    return 0;
}

/* --- What surrounds one thread ---------------------------------------- */

static void need(BOOL ok, const char *what)
{
    if (!ok) FAIL("%s (error %lu)", what, GetLastError());
}

static void need_nt(LONG status, const char *what)
{
    if (status < 0) FAIL("%s: %08lx", what, status);
}

static void close_objects(void)
{
    if (object) CloseHandle(object);
    if (other) CloseHandle(other);
    if (third) CloseHandle(third);
    object = other = third = 0;
}

static void new_events(void)
{
    object = CreateEventW(0, TRUE, FALSE, 0);
    other = CreateEventW(0, TRUE, FALSE, 0);
    need(object && other, "CreateEventW");
}

static void new_mutex(void) { need((object = CreateMutexW(0, TRUE, 0)) != 0, "CreateMutexW"); }

static void close_mutex(void)
{
    need(ReleaseMutex(object), "ReleaseMutex");
    close_objects();
}

static void new_menu(void)
{
    menu = CreatePopupMenu();
    need(menu && AppendMenuW(menu, MF_STRING, 1, L"One") && AppendMenuW(menu, MF_STRING, 2, L"Two"), "a menu");
}

static void destroy_menu(void) { need(DestroyMenu(menu), "DestroyMenu"); }

static void new_anonymous_pipe(void) { need(CreatePipe(&object, &other, 0, 16), "CreatePipe"); }

static void new_pipe(DWORD flags)
{
    object = CreateNamedPipeW(PIPE, PIPE_ACCESS_DUPLEX | flags, PIPE_TYPE_BYTE, 1, 64, 64, 0, 0);
    need(object != INVALID_HANDLE_VALUE, "CreateNamedPipeW");
}

static void new_listening_pipe(void) { new_pipe(0); }

static void new_connected_pipe(DWORD flags)
{
    new_pipe(flags);
    other = CreateFileW(PIPE, GENERIC_READ | GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
    need(other != INVALID_HANDLE_VALUE, "CreateFileW of the pipe");
}

static void new_busy_pipe(void)
{
    NAME name = name_of(L"\\Device\\NamedPipe\\");
    ATTRIBUTES attributes = {sizeof(attributes), 0, &name, 0x40, 0, 0};
    IO_STATUS block;
    new_connected_pipe(0);
    need_nt(NtOpenFile(&third, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &attributes, &block,
                       FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_SYNCHRONOUS_IO_NONALERT),
            "NtOpenFile of NPFS");
}

static void new_overlapped_pipe(void) { new_connected_pipe(FILE_FLAG_OVERLAPPED); }

/* A UDP or TCP socket, as msafd opens it: an extended attribute says what it
   is. */
static HANDLE socket_of(BOOL tcp)
{
    static struct {
        ULONG Next;
        BYTE Flags, NameLength;
        USHORT ValueLength;
        char Name[16];
        ULONG EndpointFlags, Group, TransportLength;
        WCHAR Transport[12];
    } udp_socket = {0, 0, 15, 36, "AfdOpenPacketXX", 0x11, 0, 22, L"\\Device\\Udp"},
      tcp_socket = {0, 0, 15, 36, "AfdOpenPacketXX", 0, 0, 22, L"\\Device\\Tcp"};
    NAME name = name_of(L"\\Device\\Afd\\Endpoint");
    ATTRIBUTES attributes = {sizeof(attributes), 0, &name, 0x40, 0, 0};
    IO_STATUS block;
    HANDLE socket;
    need_nt(NtCreateFile(&socket, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &attributes, &block, 0, 0,
                         FILE_SHARE_READ | FILE_SHARE_WRITE, 3, 0, tcp ? &tcp_socket : &udp_socket,
                         sizeof(udp_socket)),
            "NtCreateFile of a socket");
    return socket;
}

/* What AFD does at once, or finishes soon: `other` says when. */
static void afd(HANDLE socket, ULONG code, void *in, ULONG in_length, void *out, ULONG out_length, const char *what)
{
    IO_STATUS block;
    LONG status = NtDeviceIoControlFile(socket, other, 0, 0, &block, code, in, in_length, out, out_length);
    if (status == STATUS_PENDING) {
        need(WaitForSingleObject(other, 5000) == WAIT_OBJECT_0, what);
        status = block.Status;
    }
    need_nt(status, what);
    ResetEvent(other);
}

/* AFD_BIND_DATA: `port` of any address, or any port. */
static void bind_socket(HANDLE socket, USHORT port)
{
    USHORT data[13] = {2, 0, 1, 0, 14, 2, (USHORT)(port << 8 | port >> 8)};
    afd(socket, IOCTL_AFD_BIND, data, sizeof(data), 0, 0, "AFD_BIND");
}

/* `object`, a UDP socket on a port that AFD chooses. */
static void new_socket(void)
{
    other = CreateEventW(0, FALSE, FALSE, 0);
    need(other != 0, "CreateEventW");
    object = socket_of(FALSE);
    bind_socket(object, 0);
}

/* `object`, a TCP socket that listens on PORT. */
static void new_listening_socket(void)
{
    ULONG listen[3] = {0, 5, 0};
    other = CreateEventW(0, FALSE, FALSE, 0);
    need(other != 0, "CreateEventW");
    object = socket_of(TRUE);
    bind_socket(object, PORT);
    afd(object, IOCTL_AFD_START_LISTEN, listen, sizeof(listen), 0, 0, "AFD_START_LISTEN");
}

/* `object` and `third`, the two ends of a connection. */
static void new_connection(void)
{
    /* AFD_CONNECT_INFO: PORT of 127.0.0.1. */
    USHORT to[17] = {0, 0, 0, 0, 0, 0, 1, 0, 14, 2, (USHORT)(PORT << 8 | PORT >> 8), 127, 1 << 8};
    ULONG caller[7], accept[3] = {0};
    HANDLE listener;
    new_listening_socket();
    listener = object;
    object = socket_of(TRUE);
    bind_socket(object, 0);
    afd(object, IOCTL_AFD_CONNECT, to, sizeof(to), 0, 0, "AFD_CONNECT");
    afd(listener, IOCTL_AFD_WAIT_FOR_LISTEN, 0, 0, caller, 26, "AFD_WAIT_FOR_LISTEN");
    third = socket_of(TRUE);
    accept[1] = caller[0];
    accept[2] = (ULONG)third;
    afd(listener, IOCTL_AFD_ACCEPT, accept, sizeof(accept), 0, 0, "AFD_ACCEPT");
    CloseHandle(listener);
}

/* An end that shuts down is known for a while: this one cuts. */
static void cut_connection(void)
{
    ULONG abort[4] = {4};
    ResetEvent(other);
    afd(object, IOCTL_AFD_DISCONNECT, abort, sizeof(abort), 0, 0, "AFD_DISCONNECT");
    close_objects();
}

static void new_port(void)
{
    ATTRIBUTES attributes = {sizeof(attributes), 0, 0, 0, 0, 0};
    need_nt(NtCreatePort(&object, &attributes, 0, sizeof(MESSAGE), 0), "NtCreatePort");
}

static void new_keyed_event(void)
{
    need_nt(NtCreateKeyedEvent(&object, 0x3, 0, 0), "NtCreateKeyedEvent");
}

/* A pipe whose operations end in a completion port, `third`. */
static void new_pipe_of_a_port(void)
{
    new_overlapped_pipe();
    need((third = CreateIoCompletionPort(object, 0, 1, 0)) != 0, "CreateIoCompletionPort");
}

/* The end of the thread cancelled its read, and the port says so. */
static void take_the_packet(void)
{
    static LARGE_INTEGER now;
    PVOID key, context;
    IO_STATUS block;
    need_nt(NtRemoveIoCompletion(third, &key, &context, &block, &now), "NtRemoveIoCompletion");
    if (!context || block.Status != (LONG)0xC0000120) FAIL("a packet of %p with %08lx", context, block.Status);
    close_objects();
}

static void new_completion_port(void)
{
    need_nt(NtCreateIoCompletion(&object, 0x1F0003, 0, 0), "NtCreateIoCompletion");
}

/* The message of the thread arrives: it is in the call, about to wait. */
static void receive(void) { need_nt(NtReplyWaitReceivePort(server, 0, 0, &received), "NtReplyWaitReceivePort"); }

/* Its server answers a client that is gone. */
static void refuse_late(void)
{
    HANDLE port = 0;
    LONG status = NtAcceptConnectPort(&port, 0, &received, FALSE, 0, 0);
    if (status >= 0) FAIL("a dead client's connection was refused: %08lx", status);
}

static void receive_and_accept(void)
{
    receive();
    need_nt(NtAcceptConnectPort(&object, 0, &received, TRUE, 0, 0), "NtAcceptConnectPort");
}

static void complete_late(void)
{
    NtCompleteConnectPort(object);
    close_objects();
}

static void reply_late(void)
{
    LONG status = NtReplyPort(server, &received);
    if (status >= 0) FAIL("a dead client got its reply: %08lx", status);
}

/* --- The cases --------------------------------------------------------- */

enum { KILL, SUSPENDED_AT_BIRTH, SUSPENDED_IN_WAIT, ENDS_ITSELF, BUSY };

typedef struct {
    const char *name;
    int how;
    LPTHREAD_START_ROUTINE start;
    ULONG_PTR parameter;
    void (*before)(void); /* makes the thread's objects */
    void (*blocked)(void); /* once it says it enters the service */
    void (*after)(void); /* once it has ended */
} CASE;

static const CASE cases[] = {
    /* The controls. */
    {"a thread that returns", ENDS_ITSELF, returns, 0, 0, 0, 0},
    {"computing in user mode", KILL, computes, 0, 0, 0, 0},
    /* Ke's waits. */
    {"Sleep", KILL, sleeps, 0, 0, 0, 0},
    {"a wait for an event", KILL, waits_for_one, 0, new_events, 0, close_objects},
    {"a wait for two events", KILL, waits_for_two, 0, new_events, 0, close_objects},
    {"a wait for a mutex", KILL, waits_for_one, 0, new_mutex, 0, close_mutex},
    {"a keyed event", KILL, waits_for_key, 0, new_keyed_event, 0, close_objects},
    {"suspended in Sleep", SUSPENDED_IN_WAIT, sleeps, 0, 0, 0, 0},
    {"created suspended", SUSPENDED_AT_BIRTH, sleeps, 0, 0, 0, 0},
    /* Io. */
    {"a pipe's read", KILL, reads_pipe, 0, new_anonymous_pipe, 0, close_objects},
    {"a pipe's write", KILL, writes_pipe, 0, new_anonymous_pipe, 0, close_objects},
    {"a pipe's overlapped read", KILL, reads_pipe_overlapped, 0, new_overlapped_pipe, 0, close_objects},
    {"a pipe's overlapped read, for a port", KILL, reads_pipe_overlapped, 0, new_pipe_of_a_port, 0, take_the_packet},
    {"a pipe's listen", KILL, listens, 0, new_listening_pipe, 0, close_objects},
    {"a wait for a pipe's instance", KILL, waits_for_pipe, 0, new_busy_pipe, 0, close_objects},
    {"a socket's receive", KILL, receives_bytes, 0, new_socket, 0, close_objects},
    {"a socket's accept", KILL, accepts, 0, new_listening_socket, 0, close_objects},
    {"a connection's receive", KILL, receives_bytes, 0, new_connection, 0, cut_connection},
    {"a connection's send", KILL, sends_bytes, 0, new_connection, 0, cut_connection},
    {"select", KILL, selects, 0, new_socket, 0, close_objects},
    {"a completion port", KILL, waits_for_completion, 0, new_completion_port, 0, close_objects},
    /* Lpc. */
    {"NtConnectPort", KILL, connects, 0, 0, receive, refuse_late},
    {"NtConnectPort, accepted", KILL, connects, 0, 0, receive_and_accept, complete_late},
    {"NtRequestWaitReplyPort", KILL, requests, 0, 0, receive, reply_late},
    {"NtReplyWaitReceivePort", KILL, receives, 0, new_port, 0, close_objects},
    /* win32k: its waits, its loops, its calls to user mode. */
    {"GetMessage", KILL, gets_messages, 0, 0, 0, 0},
    {"SendMessage", KILL, sends, 0, 0, 0, 0},
    {"TrackPopupMenu", KILL, tracks_menu, 0, new_menu, 0, destroy_menu},
    {"SC_SIZE", KILL, sizes_window, 0, 0, 0, 0},
    {"Sleep in a window procedure", KILL, makes_window, WINDOW_SLEEPS, 0, 0, 0},
    {"Sleep in two window procedures", KILL, makes_window, WINDOW_NESTS, 0, 0, 0},
    {"ExitThread in a window procedure", ENDS_ITSELF, makes_window, WINDOW_ENDS_THREAD, 0, 0, 0},
    /* Anywhere in a service. */
    {"NtQueryAttributesFile, anywhere", BUSY, queries_files, 0, 0, 0, 0},
    {"NtQuerySystemInformation, anywhere", BUSY, queries_pools, 0, 0, 0, 0},
    {"a window repainted, anywhere", BUSY, paints, 0, 0, 0, 0},
};

static void wait_entered(const char *name)
{
    for (int tries = 0; !entered; ++tries) {
        if (tries == 1000) FAIL("%s: the thread did not start in 10 s", name);
        Sleep(10);
    }
}

/* One thread of `c`, from its start to its end; `n` is its number. */
static void one_thread(const CASE *c, int n)
{
    THREAD_BASIC basic;
    DWORD id, code = 0;
    entered = 0;
    window_does = WINDOW_NOTHING;
    if (c->before) c->before();
    /* Suspended until its stack is known: it may end at any time after. */
    HANDLE thread = CreateThread(0, 0, c->start, (LPVOID)c->parameter, CREATE_SUSPENDED, &id);
    need(thread != 0, "CreateThread");
    need_nt(NtQueryInformationThread(thread, THREAD_BASIC_INFORMATION_CLASS, &basic, sizeof(basic), 0),
            "NtQueryInformationThread");
    void *stack = *(void **)(basic.Teb + TEB_DEALLOCATION_STACK);
    if (c->how != SUSPENDED_AT_BIRTH) {
        ResumeThread(thread);
        wait_entered(c->name);
    }
    if (c->blocked) c->blocked();
    if (c->how == BUSY) Sleep(1 + 7 * n % 31);
    else if (c->how != ENDS_ITSELF) Sleep(DELAY);
    if (c->how == SUSPENDED_IN_WAIT) need_nt(NtSuspendThread(thread, 0), "NtSuspendThread");
    if (c->how != ENDS_ITSELF) need(TerminateThread(thread, KILLED), "TerminateThread");
    if (WaitForSingleObject(thread, 5000) != WAIT_OBJECT_0) FAIL("%s: the thread did not end in 5 s", c->name);
    GetExitCodeThread(thread, &code);
    if (code != KILLED) FAIL("%s: the thread ended with %lx", c->name, code);
    CloseHandle(thread);
    /* One that ended itself gave its stack back. */
    if (c->how != ENDS_ITSELF) need(VirtualFree(stack, 0, MEM_RELEASE), "VirtualFree of the stack");
    if (c->after) c->after();
}

/* The ends of a case, `ends` of them. */
static void end_threads(const CASE *c, int ends)
{
    for (int i = 0; i < ends; ++i) one_thread(c, i);
}

/* What `ends` more ends of `what` left since the last call; counts it if it
   is a leak. */
static int leaks;
static HELD held;
static void judge(const char *what, int ends)
{
    HELD before = held;
    held = settled();
    LONG events = held.events - before.events, gui = held.gui - before.gui;
    LONG growth = held.bytes - before.bytes - events * weight.events - gui * weight.gui;
    if (events || gui)
        DbgPrint(TAG "%s: living processes hold %ld events and %ld GUI threads, %ld and %ld before\n", what, held.events,
                 held.gui, before.events, before.gui);
    if (events >= ends || gui >= ends) {
        ++leaks;
        DbgPrint(TAG "LEAK %s: %ld events and %ld GUI threads more after %d ends, in living processes\n", what, events,
                 gui, ends);
    }
    if (growth > LEAK_LIMIT) {
        ++leaks;
        DbgPrint(TAG "LEAK %s: %ld bytes after %d ends, %ld for each\n", what, growth, ends, growth / ends);
    } else {
        DbgPrint(TAG "ok %s: %ld bytes after %d ends\n", what, growth, ends);
    }
}

/* --- Processes --------------------------------------------------------- */

static const WCHAR READY[] = L"MinoKillReady";

/* The threads of a child, one in each kind of wait; the pipe and the port
   are its own. */
static const LPTHREAD_START_ROUTINE child_threads[] = {
    sleeps, waits_for_one, waits_for_two, reads_pipe, receives, gets_messages, tracks_menu, computes,
};

typedef struct {
    const char *name;
    WCHAR what; /* the letter after `/child ` */
    DWORD code;
} CHILD;

static const CHILD children[] = {
    {"TerminateProcess", L'k', CHILD_KILLED},
    {"ExitProcess", L'e', CHILD_ENDED},
    {"ExitProcess in a window procedure", L'w', CHILD_ENDED},
    {"TerminateProcess of itself in a window procedure", L'c', CHILD_ENDED},
};

/* The letter after `/child ` on the command line, 0 without it. */
static WCHAR child_letter(void)
{
    const WCHAR *line = GetCommandLineW(), *option = L"/child ";
    for (; *line; ++line) {
        int i = 0;
        while (option[i] && line[i] == option[i]) ++i;
        if (!option[i]) return line[i];
    }
    return 0;
}

static void register_class(void)
{
    WNDCLASSW class = {0};
    class.lpfnWndProc = procedure;
    class.hInstance = instance;
    class.lpszClassName = CLASS;
    class.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    need(RegisterClassW(&class) != 0, "RegisterClassW");
}

static void child(WCHAR what)
{
    register_class();
    HANDLE read, write, port;
    need(CreatePipe(&read, &write, 0, 16), "CreatePipe");
    new_port();
    port = object;
    for (unsigned i = 0; i < sizeof(child_threads) / sizeof(child_threads[0]); ++i) {
        LPTHREAD_START_ROUTINE start = child_threads[i];
        new_events();
        if (start == reads_pipe) object = read;
        if (start == receives) object = port;
        if (start == tracks_menu) new_menu();
        entered = 0;
        need(CreateThread(0, 0, start, 0, 0, 0) != 0, "CreateThread");
        wait_entered("a child's thread");
        Sleep(DELAY);
    }
    if (what == L'k') {
        HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, READY);
        need(ready && SetEvent(ready), "the parent's event");
        Sleep(INFINITE);
    }
    if (what == L'w') makes_window((LPVOID)WINDOW_ENDS_PROCESS);
    if (what == L'c') makes_window((LPVOID)WINDOW_KILLS_PROCESS);
    ExitProcess(CHILD_ENDED);
}

static void one_process(const CHILD *c, HANDLE ready)
{
    WCHAR command[] = L"C:\\KILLTHR1.EXE /child x";
    STARTUPINFOW startup = {0};
    PROCESS_INFORMATION process = {0};
    DWORD code = 0;
    command[sizeof(command) / sizeof(command[0]) - 2] = c->what;
    startup.cb = sizeof(startup);
    startup.lpDesktop = L"WinSta0\\Default";
    need(CreateProcessW(L"C:\\KILLTHR1.EXE", command, 0, 0, FALSE, 0, 0, L"C:\\", &startup, &process), "CreateProcessW");
    if (c->code == CHILD_KILLED) {
        HANDLE both[2] = {ready, process.hProcess};
        DWORD waited = WaitForMultipleObjects(2, both, FALSE, 30000);
        if (waited != WAIT_OBJECT_0) FAIL("%s: the child was not ready (%lu)", c->name, waited);
        need(TerminateProcess(process.hProcess, CHILD_KILLED), "TerminateProcess");
    }
    if (WaitForSingleObject(process.hProcess, 30000) != WAIT_OBJECT_0) FAIL("%s: the child did not end", c->name);
    GetExitCodeProcess(process.hProcess, &code);
    if (code != c->code) FAIL("%s: the child ended with %lx", c->name, code);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
}

static void end_processes(const CHILD *c, int ends, HANDLE ready)
{
    for (int i = 0; i < ends; ++i) one_process(c, ready);
}

/* --------------------------------------------------------------------- */

static DWORD WINAPI never_answers(LPVOID parameter)
{
    (void)parameter;
    /* Hidden: each window of a case would make it active, then inactive, and
       this thread never takes these events out of its queue. */
    deaf = CreateWindowExW(0, CLASS, L"deaf", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, 0, 0, instance, 0);
    entered = 1;
    Sleep(INFINITE);
    return 0;
}

/* The port of this program, and a client's connection to it, which any of
   its threads may use. */
static void make_connection(void)
{
    NAME name = name_of(PORT_NAME);
    ATTRIBUTES attributes = {sizeof(attributes), 0, &name, 0x40, 0, 0};
    need_nt(NtCreatePort(&server, &attributes, 0, sizeof(MESSAGE), 0), "NtCreatePort");
    HANDLE thread = CreateThread(0, 0, makes_connection, 0, 0, 0), port;
    receive();
    need_nt(NtAcceptConnectPort(&port, 0, &received, TRUE, 0, 0), "NtAcceptConnectPort");
    need_nt(NtCompleteConnectPort(port), "NtCompleteConnectPort");
    WaitForSingleObject(thread, INFINITE);
    CloseHandle(thread);
    need(connection != 0, "NtConnectPort");
}

DWORD WINAPI GuiStartup(void)
{
    instance = GetModuleHandleW(0);
    WCHAR what = child_letter();
    if (what) child(what);
    app_desktop();
    register_class();
    make_connection();
    entered = 0;
    CloseHandle(CreateThread(0, 0, never_answers, 0, 0, 0));
    wait_entered("the thread that never answers");
    HANDLE ready = CreateEventW(0, FALSE, FALSE, READY);
    need(ready != 0, "CreateEventW");
    DbgPrint(TAG "ready: %u kinds of threads, %u of processes\n", (unsigned)(sizeof(cases) / sizeof(cases[0])),
             (unsigned)(sizeof(children) / sizeof(children[0])));

    const unsigned threads = sizeof(cases) / sizeof(cases[0]), processes = sizeof(children) / sizeof(children[0]);
    for (unsigned i = 0; i < threads; ++i) end_threads(&cases[i], WARM);
    for (unsigned i = 0; i < processes; ++i) end_processes(&children[i], PROCESS_WARM, ready);
    weigh_an_event();
    weigh_a_gui_thread();
    HELD first = held = settled();
    LONG first_pages = free_pages();
    for (unsigned i = 0; i < threads; ++i) {
        int kills = cases[i].how == BUSY ? BUSY_KILLS : KILLS;
        end_threads(&cases[i], kills);
        judge(cases[i].name, kills);
    }
    for (unsigned i = 0; i < processes; ++i) {
        end_processes(&children[i], PROCESS_KILLS, ready);
        judge(children[i].name, PROCESS_KILLS);
    }
    LONG pages = first_pages - free_pages();
    DbgPrint(TAG "in all: the pools hold %ld bytes more, for %ld events and %ld GUI threads more; free pages: %ld, "
                 "then %ld less\n",
             held.bytes - first.bytes, held.events - first.events, held.gui - first.gui, first_pages, pages);
    if (first_pages && pages > PAGE_LIMIT) {
        ++leaks;
        DbgPrint(TAG "LEAK pages: %ld fewer free pages (at most %d)\n", pages, PAGE_LIMIT);
    }
    if (leaks) DbgPrint(TAG "FAIL: %d leaks above\n", leaks);
    else DbgPrint(TAG "PASS: no end leaves memory in the kernel\n");
    ExitProcess(leaks != 0);
    return 0;
}
