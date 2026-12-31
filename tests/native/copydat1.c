/* WM_COPYDATA from one process to another: a Win32 program (subsystem
   WINDOWS), compiled with MinGW and linked to ReactOS's kernel32 and user32,
   which the scenario `copy-data` puts on the boot disk in the place of
   winlogon.exe. win32k refused every message that carries a pointer to
   another process: SendMessage gave 0, and Shell_NotifyIcon, which gives the
   taskbar its icon that way, FALSE.

   The program starts itself again as « receiver », another process, whose
   windows answer with a sum of the bytes they are given: the sender knows
   what it must be. It sends:
   1. a few bytes; the receiver writes over them, and the sender's stay;
   2. nothing (cbData 0, lpData NULL);
   3. 300,000 bytes, then 4 MiB: more than the receiver's stack has room for;
   4. by PostMessage and SendNotifyMessage, which refuse it: the sender could
      free its data before they are read; then more than win32k takes;
   5. to a receiver that takes longer than SendMessageTimeout waits: the
      data must still be whole when it reads them, though the sender has
      written over its own; then to another thread of the sender itself;
   6. 64 times 256 KiB, then 8 sends that time out, then 4 to a thread of the
      receiver that ends in its procedure, the process going on: the
      receiver's memory comes back;
   7. to a window that is destroyed: in its procedure, then while the message
      waits in the queue of the window's thread, which looks for it there
      before it destroys the window;
   8. to a receiver that ends in its procedure, then to one that is killed in
      it: the send is over at once, its result 0;
   9. then the system's free pages must be what they were before step 6: one
      copy left behind, of any of these sends, is more than PAGE_LIMIT.
   What each send must give is what Windows 11 gave the same program, on
   2026-12-31 (built with ON_WINDOWS: without its first line, for a desktop,
   nor the bound of step 4, which is Mino's own, nor step 9, nor what the
   threads that end leave in step 6: Windows 11 loses the 4 MiB of each).
   Each step goes to the debug port (DbgPrint), where the scenario looks for
   it. The program ends with 0.

   Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
   -nostdlib, entry point GuiStartup. */
#include "app_probe.h"

#define TAG "[copydata] "

/* What dwData asks the receiver to do before it answers. */
#define SUM 0x5A17
#define SLOW 0x5A18         /* sleeps first, then keeps the sum for ASK_LATE */
#define DESTROY 0x5A19      /* destroys the window that got the message */
#define DESTROY_THIRD 0x5A1A /* signals ENTERED_EVENT, waits for another message, destroys the third window */
#define END 0x5A1B          /* ends the process */
#define END_THREAD 0x5A1D   /* ends the thread, not the process */
#define STUCK 0x5A1C        /* signals ENTERED_EVENT, then sleeps until it is killed */

/* Messages without a pointer. */
#define ASK_COUNT (WM_APP + 1) /* how many WM_COPYDATA came */
#define ASK_LATE (WM_APP + 2)  /* the sum SLOW made after its sleep */
#define ASK_MEMORY (WM_APP + 3) /* the process's committed private pages */
#define ASK_THREAD (WM_APP + 4) /* a window in a new thread of the process */

#define NAP 700 /* ms: SLOW's sleep */
#define ENTERED_EVENT L"copydat1 entered"
#define LARGE 300000
#define HUGE (4 << 20)
#define ROUND (256 << 10)
/* win32k::copydata::MAX_COPY_DATA. */
#define BOUND (64 << 20)
/* Pages: what may stay in use after steps 6 to 8 (the pools, page tables,
   another receiver). One copy left behind is 1024, the 8 sends that time out
   512, the 64 others 4096. */
#define PAGE_LIMIT 256

__declspec(dllimport) LONG NTAPI NtQuerySystemInformation(ULONG, PVOID, ULONG, PULONG);

static const WCHAR sender_class[] = L"CopyDataSender", receiver_class[] = L"CopyDataReceiver";
static HWND third;
static volatile LONG count;
static volatile DWORD late;
static BYTE small[] = "Mino: a few bytes";
static BYTE *data;
static int failures;

static DWORD sum(const BYTE *bytes, DWORD length)
{
    DWORD hash = 2166136261u ^ length;
    while (length--) hash = (hash ^ *bytes++) * 16777619u;
    return hash | 1;
}

static void fill(BYTE *bytes, DWORD length, BYTE seed)
{
    for (DWORD i = 0; i < length; ++i) bytes[i] = (BYTE)(seed + i + (i >> 8) * 7);
}

static void expect(DWORD got, DWORD wanted, const char *what)
{
    if (got == wanted) return;
    ++failures;
    DbgPrint(TAG "FAIL %s: %08lx (%08lx expected), error %lu\n", what, got, wanted, GetLastError());
}

/* The committed private pages of this process. */
static DWORD private_pages(void)
{
    MEMORY_BASIC_INFORMATION region;
    DWORD pages = 0;
    BYTE *at = 0;
    while (VirtualQuery(at, &region, sizeof(region)) == sizeof(region)) {
        if (region.State == MEM_COMMIT && region.Type == MEM_PRIVATE) pages += region.RegionSize / 4096;
        at = (BYTE *)region.BaseAddress + region.RegionSize;
        if ((ULONG_PTR)at >= 0x7FFE0000 || at < (BYTE *)region.BaseAddress) break;
    }
    return pages;
}

static HWND window_of_a_thread(void);

/* The sender goes on: this process is in its procedure. */
static void say_entered(void)
{
    HANDLE entered = OpenEventW(EVENT_MODIFY_STATE, FALSE, ENTERED_EVENT);
    app_check(entered != 0, "OpenEventW");
    SetEvent(entered);
    CloseHandle(entered);
}

/* The third window goes while a message sent to it waits: this thread, in a
   procedure, has not taken it. FALSE if none came. */
static BOOL destroy_third_awaited(void)
{
    DWORD start = GetTickCount();
    say_entered();
    while (!(HIWORD(GetQueueStatus(QS_SENDMESSAGE)) & QS_SENDMESSAGE)) {
        if (GetTickCount() - start > 5000) return FALSE;
        Sleep(10);
    }
    return DestroyWindow(third);
}

static LRESULT CALLBACK receiver(HWND window, UINT message, WPARAM w, LPARAM l)
{
    switch (message) {
    case ASK_COUNT: return count;
    case ASK_LATE: return late;
    case ASK_MEMORY: return private_pages();
    case ASK_THREAD: return (LRESULT)window_of_a_thread();
    case WM_COPYDATA: break;
    default: return DefWindowProcW(window, message, w, l);
    }

    COPYDATASTRUCT *copy = (COPYDATASTRUCT *)l;
    ++count;
    /* The sender's window, as it is. */
    if ((HWND)w != FindWindowW(sender_class, 0)) return 1;
    if (copy->dwData == SLOW) Sleep(NAP);
    if (copy->dwData == STUCK) {
        say_entered();
        Sleep(60000);
    }
    DWORD result = copy->cbData ? sum(copy->lpData, copy->cbData) : 0x700;
    /* The copy is the receiver's own: what it writes stays here. */
    for (DWORD i = 0; i < copy->cbData; ++i) ((BYTE *)copy->lpData)[i] = 0xCC;
    switch (copy->dwData) {
    case SUM: break;
    case SLOW: late = result; break;
    case DESTROY: DestroyWindow(window); break;
    case DESTROY_THIRD: return destroy_third_awaited() ? result : 3;
    case END: ExitProcess(3);
    case END_THREAD: ExitThread(5);
    default: return 2;
    }
    return result;
}

static HWND add_window(const WCHAR *class, const WCHAR *title)
{
    HWND window = CreateWindowExW(0, class, title, WS_OVERLAPPED, 10, 20, 200, 100, 0, 0, GetModuleHandleW(0), 0);
    app_check(window != 0, "CreateWindowExW");
    return window;
}

static void add_class(const WCHAR *name, WNDPROC procedure)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = procedure;
    wc.hInstance = GetModuleHandleW(0);
    wc.lpszClassName = name;
    app_check(RegisterClassW(&wc) != 0, "RegisterClassW");
}

static DWORD receive(void)
{
    MSG message;
    add_class(receiver_class, receiver);
    third = add_window(receiver_class, L"Third");
    add_window(receiver_class, L"Second");
    add_window(receiver_class, L"First");
    while (GetMessageW(&message, 0, 0, 0) > 0) DispatchMessageW(&message);
    return 0;
}

static HWND sender_window;

static DWORD send(HWND to, DWORD what, const void *bytes, DWORD length)
{
    COPYDATASTRUCT copy = {what, length, (void *)bytes};
    SetLastError(0);
    return SendMessageW(to, WM_COPYDATA, (WPARAM)sender_window, (LPARAM)&copy);
}

/* SendMessageTimeout: what it gives, the procedure's value in `*result`. */
static DWORD send_for(HWND to, DWORD what, const void *bytes, DWORD length, DWORD ms, DWORD *result)
{
    COPYDATASTRUCT copy = {what, length, (void *)bytes};
    DWORD_PTR value = 0xBAD;
    SetLastError(0);
    DWORD answered = SendMessageTimeoutW(to, WM_COPYDATA, (WPARAM)sender_window, (LPARAM)&copy, SMTO_NORMAL, ms, &value);
    if (result) *result = value;
    return answered;
}

static PROCESS_INFORMATION start_receiver(HWND windows[3])
{
    static const WCHAR *const titles[3] = {L"First", L"Second", L"Third"};
    WCHAR command[] = L"copydat1 receiver";
#ifdef ON_WINDOWS
    WCHAR path[MAX_PATH];
    app_check(GetModuleFileNameW(0, path, MAX_PATH) != 0, "GetModuleFileNameW");
#else
    /* smss starts the program by an NT path, which CreateProcess refuses. */
    static const WCHAR path[] = L"C:\\COPYDAT1.EXE";
#endif
    PROCESS_INFORMATION process = app_start(path, command);
    for (int i = 0; i < 3; ++i) windows[i] = app_wait_window(&process, titles[i]);
    return process;
}

/* 0 where the system does not say. */
static LONG free_pages(void)
{
    static ULONG counters[312 / 4];
    ULONG size = 0;
    if (NtQuerySystemInformation(2, counters, sizeof(counters), &size) < 0) return 0;
    return (LONG)counters[0x2C / 4];
}

/* A window of this process, in another thread. */
static HANDLE ready;
static HWND own;
static DWORD WINAPI own_thread(void *unused)
{
    MSG message;
    (void)unused;
    own = add_window(receiver_class, L"Own");
    SetEvent(ready);
    while (GetMessageW(&message, 0, 0, 0) > 0) DispatchMessageW(&message);
    return 0;
}

static void in_a_thread(LPTHREAD_START_ROUTINE start, void *argument)
{
    HANDLE thread = CreateThread(0, 0, start, argument, 0, 0);
    app_check(thread != 0, "CreateThread");
    CloseHandle(thread);
}

static HWND window_of_a_thread(void)
{
    if (!ready) ready = CreateEventW(0, FALSE, FALSE, 0);
    in_a_thread(own_thread, 0);
    app_check(WaitForSingleObject(ready, 20000) == WAIT_OBJECT_0, "the window of a thread");
    return own;
}

static DWORD WINAPI destroy_third(void *first)
{
    return send((HWND)first, DESTROY_THIRD, small, sizeof(small));
}

/* Once the receiver is in its procedure: a message still in its queue would
   be given back instead, as if its window were gone. */
static HANDLE entered;
static DWORD WINAPI kill_stuck(void *process)
{
    app_check(WaitForSingleObject(entered, 20000) == WAIT_OBJECT_0, "the receiver in its procedure");
    TerminateProcess(process, 4);
    return 0;
}

DWORD WINAPI GuiStartup(void)
{
    const WCHAR *line = GetCommandLineW();
    if (line[lstrlenW(line) - 1] == L'r') ExitProcess(receive());

    HWND to[3];
    DWORD result, start, pages;
    app_desktop();
    add_class(sender_class, DefWindowProcW);
    add_class(receiver_class, receiver);
    sender_window = add_window(sender_class, L"Sender");
    data = VirtualAlloc(0, HUGE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    app_check(data != 0, "VirtualAlloc");
    PROCESS_INFORMATION process = start_receiver(to);
    DbgPrint(TAG "the receiver is another process\n");

    DWORD of_small = sum(small, sizeof(small));
    expect(send(to[0], SUM, small, sizeof(small)), of_small, "a few bytes");
    expect(sum(small, sizeof(small)), of_small, "the sender's own bytes");
    expect(send_for(to[0], SUM, small, sizeof(small), 5000, &result), 1, "SendMessageTimeout");
    expect(result, of_small, "SendMessageTimeout's result");
    DbgPrint(TAG "step 1: a few bytes\n");

    expect(send(to[0], SUM, 0, 0), 0x700, "nothing");
    DbgPrint(TAG "step 2: nothing\n");

    fill(data, HUGE, 3);
    expect(send(to[0], SUM, data, LARGE), sum(data, LARGE), "300,000 bytes");
    expect(send(to[0], SUM, data + 1, HUGE - 1), sum(data + 1, HUGE - 1), "4 MiB");
    DbgPrint(TAG "step 3: large ones\n");

    COPYDATASTRUCT copy = {SUM, sizeof(small), small};
    LRESULT before = SendMessageW(to[0], ASK_COUNT, 0, 0);
    SetLastError(0);
    expect(PostMessageW(to[0], WM_COPYDATA, (WPARAM)sender_window, (LPARAM)&copy), 0, "PostMessage");
    expect(GetLastError(), ERROR_MESSAGE_SYNC_ONLY, "PostMessage's error");
    SetLastError(0);
    expect(SendNotifyMessageW(to[0], WM_COPYDATA, (WPARAM)sender_window, (LPARAM)&copy), 0, "SendNotifyMessage");
    expect(GetLastError(), ERROR_MESSAGE_SYNC_ONLY, "SendNotifyMessage's error");
#ifndef ON_WINDOWS
    BYTE *too_much = VirtualAlloc(0, BOUND + 1, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    app_check(too_much != 0, "VirtualAlloc");
    expect(send(to[0], SUM, too_much, BOUND + 1), 0, "more than win32k takes");
    expect(GetLastError(), ERROR_NOT_ENOUGH_MEMORY, "its error");
    VirtualFree(too_much, 0, MEM_RELEASE);
#endif
    expect(SendMessageW(to[0], ASK_COUNT, 0, 0), before, "what the receiver got from them");
    expect(send(to[0], SUM, small, sizeof(small)), of_small, "after them");
    DbgPrint(TAG "step 4: PostMessage and SendNotifyMessage refused\n");

    DWORD of_large = sum(data, LARGE);
    expect(send_for(to[0], SLOW, data, LARGE, 100, 0), 0, "a send that times out");
    expect(GetLastError(), ERROR_TIMEOUT, "its error");
    fill(data, LARGE, 99);
    expect(SendMessageW(to[0], ASK_LATE, 0, 0), of_large, "what a slow receiver read");
    window_of_a_thread();
    DWORD of_round = sum(data, ROUND);
    expect(send_for(own, SLOW, data, ROUND, 100, 0), 0, "a send that times out, in one process");
    /* What user32 freed when the send gave up is written over. */
    for (int i = 0; i < 8; ++i) {
        BYTE *block = HeapAlloc(GetProcessHeap(), 0, ROUND + sizeof(copy));
        app_check(block != 0, "HeapAlloc");
        fill(block, ROUND + sizeof(copy), 0xEE);
    }
    expect(SendMessageW(own, ASK_LATE, 0, 0), of_round, "what a slow thread of the same process read");
    DbgPrint(TAG "step 5: longer than SendMessageTimeout waits\n");

    /* The first ones, for what stays allocated afterwards. */
    of_round = sum(data, ROUND);
    for (int i = 0; i < 4; ++i) expect(send(to[0], SUM, data, ROUND), of_round, "a first round");
    pages = SendMessageW(to[0], ASK_MEMORY, 0, 0);
    LONG free_before = free_pages();
    for (int i = 0; i < 64; ++i) expect(send(to[0], SUM, data, ROUND), of_round, "a round");
    for (int i = 0; i < 8; ++i) {
        expect(send_for(to[0], SLOW, data, ROUND, 50, 0), 0, "a round that times out");
        expect(SendMessageW(to[0], ASK_LATE, 0, 0), of_round, "what it read");
    }
    expect(SendMessageW(to[0], ASK_MEMORY, 0, 0), pages, "the receiver's private pages");
    for (int i = 0; i < 4; ++i) {
        HWND ending = (HWND)SendMessageW(to[0], ASK_THREAD, 0, 0);
        expect(send(ending, END_THREAD, data, HUGE), 0, "to a thread that ends");
    }
#ifndef ON_WINDOWS
    /* What a thread leaves for a while (its stack) is far less than a copy. */
    expect((DWORD)SendMessageW(to[0], ASK_MEMORY, 0, 0) <= pages + PAGE_LIMIT, 1, "the pages after threads that ended");
#endif
    DbgPrint(TAG "step 6: the receiver's memory comes back\n");

    expect(send(to[1], DESTROY, small, sizeof(small)), of_small, "to a window that destroys itself");
    expect(send(to[1], SUM, small, sizeof(small)), 0, "to a window destroyed");
    expect(GetLastError(), ERROR_INVALID_WINDOW_HANDLE, "its error");
    entered = CreateEventW(0, FALSE, FALSE, ENTERED_EVENT);
    app_check(entered != 0, "CreateEventW");
    HANDLE destroyer = CreateThread(0, 0, destroy_third, to[0], 0, 0);
    app_check(destroyer != 0, "CreateThread");
    app_check(WaitForSingleObject(entered, 20000) == WAIT_OBJECT_0, "the receiver in its procedure");
    start = GetTickCount();
    expect(send(to[2], SUM, data, HUGE), 0, "to a window destroyed while the message waits");
    expect(GetTickCount() - start < 3000, 1, "the wait for it");
    app_check(WaitForSingleObject(destroyer, 10000) == WAIT_OBJECT_0, "the end of the procedure that destroyed it");
    GetExitCodeThread(destroyer, &result);
    CloseHandle(destroyer);
    expect(result, of_small, "the message was there when the window went");
    expect(send(to[0], SUM, small, sizeof(small)), of_small, "after it");
    DbgPrint(TAG "step 7: to a window that is destroyed\n");

    start = GetTickCount();
    expect(send_for(to[0], END, data, HUGE, 20000, &result), 1, "to a receiver that ends");
    expect(result, 0, "its result");
    expect(GetTickCount() - start < 3000, 1, "the wait for it");
    app_check(WaitForSingleObject(process.hProcess, 5000) == WAIT_OBJECT_0, "the end of the receiver");
    process = start_receiver(to);
    in_a_thread(kill_stuck, process.hProcess);
    start = GetTickCount();
    expect(send_for(to[0], STUCK, data, HUGE, 20000, &result), 1, "to a receiver that is killed");
    expect(result, 0, "its result");
    expect(GetTickCount() - start < 10000, 1, "the wait for it");
    process = start_receiver(to);
    expect(send(to[0], SUM, small, sizeof(small)), of_small, "to a new receiver");
    DbgPrint(TAG "step 8: to a receiver that ends\n");

    LONG gone = free_before - free_pages();
    DbgPrint(TAG "%ld free pages, then %ld fewer\n", free_before, gone);
#ifndef ON_WINDOWS
    expect(free_before != 0 && gone <= PAGE_LIMIT, 1, "the free pages");
#endif
    DbgPrint(TAG "step 9: nothing left behind\n");
    TerminateProcess(process.hProcess, 0);

    if (!failures) DbgPrint(TAG "done\n");
    ExitProcess(failures != 0);
    return 0;
}
