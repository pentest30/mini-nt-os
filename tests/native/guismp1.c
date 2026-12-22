/*
 * GUI threads on several processors (M8, ADR-031). A Win32 program (subsystem
 * WINDOWS), compiled with MinGW and linked to ReactOS's kernel32 and user32,
 * which the scenario `gui-smp` puts on the boot disk in the place of
 * winlogon.exe, on four processors. A thread that has called win32k (a GUI
 * thread) runs on every processor, like any other; threads in win32k take
 * turns under its USER lock. On WinSta0\Default:
 * 1. Like the ICD of Mesa (stw_tls_data_create), each of THREADS threads sets
 *    a WH_CALLWNDPROC hook on itself, which makes it a GUI thread, then
 *    computes. Released together, they must compute at once: a speedup of
 *    SPEEDUP hundredths at least, ROUNDS rounds at most (as `smp-threads`).
 * 2. A GUI thread held on processor PINNED stays there: after each of CALLS
 *    calls to win32k, and in the window procedure that win32k calls back (a
 *    message sent to its own window goes through the kernel, since the
 *    thread has a WH_CALLWNDPROC hook).
 * 3. HAMMERS threads each make a window, then, SENDS times, change its text
 *    and read it back, and send a message to the next thread's window, whose
 *    procedure answers with its wParam plus one (a thread waiting for its
 *    answer runs the messages sent to it). Meanwhile COMPUTERS GUI threads
 *    compute. Every text and answer must be right, and the senders must
 *    have run on two processors at least.
 * Each result goes to the debug port (DbgPrint), where the scenario looks
 * for it.
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
 * -nostdlib, entry point GuiStartup.
 */
#include "app_probe.h"

#define TAG "[guismp] "
#define THREADS 4
#define ROUNDS 3
#define MINIMUM_MS 400
#define SPEEDUP 150
#define PINNED 2
#define CALLS 100
#define HAMMERS 4
#define SENDS 200
#define COMPUTERS 2
#define WM_NEXT (WM_APP + 1)
#define WM_PROBE (WM_APP + 2)

#define FAIL(format, ...)                                                                                              \
    do {                                                                                                               \
        DbgPrint(TAG "FAIL: " format "\n", ##__VA_ARGS__);                                                             \
        ExitProcess(1);                                                                                                \
    } while (0)

static HINSTANCE instance;
static HANDLE go;
static DWORD work;
static volatile LONG waiting;
static volatile DWORD results[THREADS];

/* The initial APIC ID of the processor that runs the caller (CPUID leaf 1,
 * EBX bits 31 to 24). */
static DWORD apic_id(void)
{
    DWORD a = 1, b, c = 0, d;
    __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d));
    return b >> 24;
}

/* `n` iterations of arithmetic in registers, which the compiler keeps. */
static DWORD compute(DWORD n)
{
    DWORD x = 1, i;
    for (i = 0; i < n; i++) {
        x = x * 1103515245u + 12345u;
        __asm__ volatile("" : "+r"(x));
    }
    return x;
}

/* The WM_PROBE messages that the hook saw: sent through win32k (user32
 * calls the procedure of its own thread's window itself, unless a
 * WH_CALLWNDPROC hook is set). */
static volatile LONG hook_probes;

static LRESULT CALLBACK pass_on(int code, WPARAM wparam, LPARAM lparam)
{
    if (code == HC_ACTION && ((CWPSTRUCT *)lparam)->message == WM_PROBE) __sync_fetch_and_add(&hook_probes, 1);
    return CallNextHookEx(0, code, wparam, lparam);
}

/* What the ICD's DllMain does in each new thread: a WH_CALLWNDPROC hook on
 * the thread, its first call to win32k. */
static HHOOK become_gui(void)
{
    HHOOK hook = SetWindowsHookExW(WH_CALLWNDPROC, pass_on, 0, GetCurrentThreadId());
    if (!hook) FAIL("SetWindowsHookEx in thread %lu (error %lu)", GetCurrentThreadId(), GetLastError());
    return hook;
}

/* Part 1: one GUI thread of the round. */
static DWORD WINAPI worker(void *parameter)
{
    long index = (long)parameter;
    HHOOK hook = become_gui();
    __sync_fetch_and_add(&waiting, 1);
    if (WaitForSingleObject(go, INFINITE) != WAIT_OBJECT_0) return 1;
    results[index] = compute(work);
    UnhookWindowsHookEx(hook);
    return 0;
}

/* The milliseconds the (GUI) main thread takes for `work` iterations. */
static DWORD alone(void)
{
    DWORD start = GetTickCount();
    results[0] = compute(work);
    return GetTickCount() - start;
}

/* The milliseconds THREADS GUI threads take for `work` iterations each, from
 * their release. */
static DWORD together(void)
{
    HANDLE threads[THREADS];
    DWORD start, elapsed;
    long i;

    waiting = 0;
    ResetEvent(go);
    for (i = 0; i < THREADS; i++) {
        threads[i] = CreateThread(0, 0, worker, (void *)i, 0, 0);
        if (!threads[i]) FAIL("thread %ld not created (error %lu)", i, GetLastError());
    }
    while (waiting < THREADS)
        Sleep(1);
    start = GetTickCount();
    SetEvent(go);
    WaitForMultipleObjects(THREADS, threads, TRUE, INFINITE);
    elapsed = GetTickCount() - start;
    for (i = 0; i < THREADS; i++)
        CloseHandle(threads[i]);
    return elapsed;
}

static void parallel_gui_threads(void)
{
    DWORD one, after, many, a, b, speedup = 0;
    int round;

    work = 1 << 20;
    while ((one = alone()) < MINIMUM_MS && work < (1u << 30))
        work <<= 1;
    DbgPrint(TAG "%lu iterations: %lu ms on one thread\n", work, one);
    for (round = 1; round <= ROUNDS && speedup < SPEEDUP; round++) {
        one = alone();
        many = together();
        after = alone();
        if (after < one) one = after;
        if (!many || !one) break;
        /* THREADS * 100 * one / many, in 32 bits. */
        for (a = one, b = many; a > 0xFFFFF || b > 0xFFFFF; a >>= 1, b >>= 1)
            ;
        speedup = b ? THREADS * 100 * a / b : 0;
        DbgPrint(TAG "round %d: %lu ms on one thread, %lu ms on %d GUI threads, speedup %lu.%02lu\n", round, one,
                 many, THREADS, speedup / 100, speedup % 100);
    }
    if (speedup < SPEEDUP)
        FAIL("not parallel: %d GUI threads, speedup %lu.%02lu, %lu.%02lu needed", THREADS, speedup / 100,
             speedup % 100, (DWORD)SPEEDUP / 100, (DWORD)SPEEDUP % 100);
    DbgPrint(TAG "parallel: %d GUI threads computed at once (speedup %lu.%02lu)\n", THREADS, speedup / 100,
             speedup % 100);
}

/* Part 2: the processor of the held thread, and where its window procedure
 * ran. */
static DWORD held_on;
static volatile LONG procedure_calls, procedure_elsewhere;
static volatile DWORD procedure_seen;

static LRESULT CALLBACK procedure(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    if (message == WM_PROBE) {
        DWORD here = apic_id();
        __sync_fetch_and_add(&procedure_calls, 1);
        if (here != held_on) {
            procedure_seen = here;
            __sync_fetch_and_add(&procedure_elsewhere, 1);
        }
        return wparam + 1;
    }
    if (message == WM_NEXT) return wparam + 1;
    return DefWindowProcW(window, message, wparam, lparam);
}

static DWORD WINAPI held(void *parameter)
{
    HWND window;
    HHOOK hook;
    MSG msg;
    int i;
    (void)parameter;

    if (!SetThreadAffinityMask(GetCurrentThread(), 1ul << PINNED))
        FAIL("SetThreadAffinityMask(%lx) (error %lu)", 1ul << PINNED, GetLastError());
    held_on = apic_id();
    hook = become_gui();
    if (apic_id() != held_on) FAIL("the thread held on processor %d left it for APIC ID %lu when it became a GUI thread",
                                   PINNED, apic_id());
    window = CreateWindowExW(0, L"MinoGuiSmp", L"Held", 0, 0, 0, 0, 0, HWND_MESSAGE, 0, instance, 0);
    if (!window) FAIL("CreateWindowEx in the held thread (error %lu)", GetLastError());
    for (i = 0; i < CALLS; i++) {
        PeekMessageW(&msg, 0, 0, 0, PM_REMOVE);
        if (apic_id() != held_on)
            FAIL("the thread held on processor %d (APIC ID %lu) is on APIC ID %lu after PeekMessage %d", PINNED,
                 held_on, apic_id(), i);
        if (SendMessageW(window, WM_PROBE, (WPARAM)i, 0) != (LRESULT)i + 1)
            FAIL("SendMessage %d to its own window answered wrong", i);
        if (apic_id() != held_on)
            FAIL("the thread held on processor %d (APIC ID %lu) is on APIC ID %lu after SendMessage %d", PINNED,
                 held_on, apic_id(), i);
    }
    if (procedure_calls != CALLS) FAIL("the window procedure ran %ld times, not %d", procedure_calls, CALLS);
    if (hook_probes != CALLS) FAIL("the WH_CALLWNDPROC hook saw %ld of the %d messages", hook_probes, CALLS);
    if (procedure_elsewhere)
        FAIL("the window procedure, called back by win32k, ran %ld times off processor %d (APIC ID %lu)",
             procedure_elsewhere, PINNED, procedure_seen);
    DestroyWindow(window);
    UnhookWindowsHookEx(hook);
    DbgPrint(TAG "affinity: a GUI thread held on processor %d stayed there through %d calls to win32k and %d "
                 "callbacks\n",
             PINNED, 2 * CALLS, CALLS);
    return 0;
}

static void held_gui_thread(void)
{
    HANDLE thread = CreateThread(0, 0, held, 0, 0, 0);
    if (!thread) FAIL("held thread not created (error %lu)", GetLastError());
    WaitForSingleObject(thread, INFINITE);
    CloseHandle(thread);
}

/* Part 3: the windows of the senders, and what they saw. */
static HWND windows[HAMMERS];
static volatile LONG ready, finished, computing;
static volatile DWORD processors_seen;

/* Its messages: the sends of the others, waiting for an answer. */
static void pump(void)
{
    MSG msg;
    while (PeekMessageW(&msg, 0, 0, 0, PM_REMOVE))
        DispatchMessageW(&msg);
}

/* "s<index>-<i>" in `text`, of 16 characters at least. */
static void sender_text(WCHAR *text, long index, int i)
{
    WCHAR digits[12];
    int n = 0, at = 0;
    text[at++] = L's';
    text[at++] = (WCHAR)(L'0' + index);
    text[at++] = L'-';
    do {
        digits[n++] = (WCHAR)(L'0' + i % 10);
        i /= 10;
    } while (i);
    while (n)
        text[at++] = digits[--n];
    text[at] = 0;
}

static BOOL same_text(const WCHAR *a, const WCHAR *b)
{
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

static DWORD WINAPI sender(void *parameter)
{
    long index = (long)parameter;
    WCHAR text[16], back[16];
    HWND next;
    int i;

    windows[index] = CreateWindowExW(0, L"MinoGuiSmp", L"Sender", 0, 0, 0, 0, 0, HWND_MESSAGE, 0,
                                     instance, 0);
    if (!windows[index]) FAIL("CreateWindowEx in sender %ld (error %lu)", index, GetLastError());
    __sync_fetch_and_add(&ready, 1);
    while (ready < HAMMERS) {
        pump();
        Sleep(1);
    }
    next = windows[(index + 1) % HAMMERS];
    for (i = 0; i < SENDS; i++) {
        sender_text(text, index, i);
        if (!SetWindowTextW(windows[index], text)) FAIL("SetWindowText %d of sender %ld", i, index);
        back[0] = 0;
        GetWindowTextW(windows[index], back, 16);
        if (!same_text(text, back)) FAIL("sender %ld read back a text other than its own at %d", index, i);
        if (SendMessageW(next, WM_NEXT, (WPARAM)i, 0) != (LRESULT)i + 1)
            FAIL("sender %ld: the next window answered wrong at %d", index, i);
        __sync_fetch_and_or(&processors_seen, 1ul << (apic_id() & 31));
        pump();
    }
    __sync_fetch_and_add(&finished, 1);
    while (finished < HAMMERS) {
        pump();
        Sleep(1);
    }
    DestroyWindow(windows[index]);
    return 0;
}

static DWORD WINAPI computer(void *parameter)
{
    HHOOK hook = become_gui();
    (void)parameter;
    while (computing)
        compute(1 << 16);
    UnhookWindowsHookEx(hook);
    return 0;
}

static void senders_and_computers(void)
{
    HANDLE threads[HAMMERS + COMPUTERS];
    DWORD start, elapsed, seen, count = 0;
    long i;

    computing = 1;
    for (i = 0; i < HAMMERS + COMPUTERS; i++) {
        threads[i] = CreateThread(0, 0, i < HAMMERS ? sender : computer, (void *)i, 0, 0);
        if (!threads[i]) FAIL("thread %ld not created (error %lu)", i, GetLastError());
    }
    start = GetTickCount();
    WaitForMultipleObjects(HAMMERS, threads, TRUE, INFINITE);
    elapsed = GetTickCount() - start;
    computing = 0;
    WaitForMultipleObjects(COMPUTERS, threads + HAMMERS, TRUE, INFINITE);
    for (i = 0; i < HAMMERS + COMPUTERS; i++)
        CloseHandle(threads[i]);
    for (seen = processors_seen; seen; seen &= seen - 1)
        count++;
    DbgPrint(TAG "senders: %d threads each changed their window's text and sent to the next one %d times, while %d "
                 "GUI threads computed, in %lu ms, on %lu processors\n",
             HAMMERS, SENDS, COMPUTERS, elapsed, count);
    if (count < 2) FAIL("the senders, GUI threads, all ran on one processor");
}

DWORD WINAPI GuiStartup(void)
{
    WNDCLASSW wc = {0};

    app_desktop();
    DbgPrint(TAG "on WinSta0\\Default\n");
    instance = GetModuleHandleW(0);
    wc.lpfnWndProc = procedure;
    wc.hInstance = instance;
    wc.lpszClassName = L"MinoGuiSmp";
    if (!RegisterClassW(&wc)) FAIL("RegisterClass (error %lu)", GetLastError());
    go = CreateEventW(0, TRUE, FALSE, 0);
    if (!go) FAIL("no event (error %lu)", GetLastError());

    parallel_gui_threads();
    held_gui_thread();
    senders_and_computers();
    DbgPrint(TAG "done\n");
    ExitProcess(0);
    return 0;
}
