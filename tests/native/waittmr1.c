/*
 * Waitable timers: a Win32 program (subsystem WINDOWS), compiled with MinGW
 * and linked to ReactOS's kernel32 and ntdll, which the scenario
 * `waitable-timer` puts on the boot disk in the place of winlogon.exe.
 *
 * A game keeps its pace with such a timer, in a thread of high priority:
 * WaitForSingleObject(timer, INFINITE), its work, SetWaitableTimer, again.
 * The kernel had no NtCreateTimer: CreateWaitableTimer gave NULL, each wait
 * for it failed at once, and the thread took the whole processor. Checked:
 * - that loop, whose turns must not outrun the clock;
 * - a synchronization timer lets one wait through, a notification timer
 *   every wait until it is set again;
 * - a period, a time of day to come, one already past, a wait for one object
 *   of two;
 * - CancelWaitableTimer and what NtSetTimer and NtCancelTimer give back, a
 *   BOOLEAN of one byte;
 * - NtQueryTimer; the arguments the services refuse; the access rights;
 * - a name, for a second handle;
 * - timers closed while armed, their memory taken again at once, and one
 *   that the end of the process closes, with a period of 1 ms.
 * A busy host is late, never early: only the time that must have passed is
 * exact. Each result goes to the debug port (DbgPrint), where the scenario
 * looks for it.
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
 * -nostdlib, entry point GuiStartup.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#define TAG "[wait-timer] "
#define MILLISECOND 10000LL /* in 100 ns */
#define HOUR 36000000000LL
#define LATE 2000 /* in ms */
#define NAME L"Mino waitable timer"

#define ACCESS_VIOLATION ((LONG)0xC0000005)
#define INFO_LENGTH_MISMATCH ((LONG)0xC0000004)
#define INVALID_INFO_CLASS ((LONG)0xC0000003)
#define INVALID_PARAMETER_4 ((LONG)0xC00000F2)
#define INVALID_PARAMETER_6 ((LONG)0xC00000F4)
#define TIMER_RESUME_IGNORED ((LONG)0x40000025)

typedef struct { LARGE_INTEGER Remaining; BOOLEAN Signaled; } BASIC;

__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *, ...);
__declspec(dllimport) LONG NTAPI NtCreateTimer(PHANDLE, ACCESS_MASK, void *, ULONG);
__declspec(dllimport) LONG NTAPI NtSetTimer(HANDLE, PLARGE_INTEGER, void *, void *, BOOLEAN, LONG, BOOLEAN *);
__declspec(dllimport) LONG NTAPI NtCancelTimer(HANDLE, BOOLEAN *);
__declspec(dllimport) LONG NTAPI NtQueryTimer(HANDLE, ULONG, void *, ULONG, ULONG *);
__declspec(dllimport) LONG NTAPI NtQuerySystemTime(PLARGE_INTEGER);

static int failures;
static LONGLONG frequency;

static void check(BOOL ok, const char *what, LONG value)
{
    if (!ok) {
        failures++;
        DbgPrint(TAG "FAIL %s (%lx, error %lu)\n", what, value, GetLastError());
    }
}

static LONGLONG now(void)
{
    LARGE_INTEGER counter;
    QueryPerformanceCounter(&counter);
    return counter.QuadPart;
}

/* Milliseconds since `start`, rounded down, without a 64-bit division (no C
 * runtime): a wait lasts a few seconds at most. */
static LONG since(LONGLONG start)
{
    LONGLONG passed = (now() - start) * 1000;
    LONG milliseconds = 0;
    int bit;
    for (bit = 20; bit >= 0; bit--)
        if (passed >= frequency << bit) {
            passed -= frequency << bit;
            milliseconds |= 1L << bit;
        }
    return milliseconds;
}

static BOOL set(HANDLE timer, LONGLONG due, LONG period)
{
    LARGE_INTEGER time;
    time.QuadPart = due;
    return SetWaitableTimer(timer, &time, period, 0, 0, FALSE);
}

/* The wait must end on the timer, `least` ms after `start` or later, LATE ms
 * more at most. */
static void ends(HANDLE timer, LONGLONG start, LONG least, const char *what)
{
    DWORD wait = WaitForSingleObject(timer, least + LATE);
    LONG passed = since(start);
    check(wait == WAIT_OBJECT_0, what, wait);
    check(passed >= least, what, passed);
}

static BOOL signaled(HANDLE timer) { return WaitForSingleObject(timer, 0) == WAIT_OBJECT_0; }

/* The loop of the game, for 300 ms: 10 ms at least to a turn. */
static volatile LONG turns, lasted;
static DWORD WINAPI game(void *unused)
{
    HANDLE timer = CreateWaitableTimerW(0, FALSE, 0);
    LONGLONG start = now();
    (void)unused;
    set(timer, -10 * MILLISECOND, 0);
    do {
        WaitForSingleObject(timer, INFINITE);
        turns++;
        set(timer, -10 * MILLISECOND, 0);
        lasted = since(start);
    } while (lasted < 300);
    CloseHandle(timer);
    return 0;
}

static void check_the_game(void)
{
    HANDLE thread = CreateThread(0, 0, game, 0, CREATE_SUSPENDED, 0);
    check(thread && SetThreadPriority(thread, THREAD_PRIORITY_TIME_CRITICAL), "a thread of high priority", 0);
    ResumeThread(thread);
    check(WaitForSingleObject(thread, 300 + LATE) == WAIT_OBJECT_0, "the loop ends", turns);
    CloseHandle(thread);
    DbgPrint(TAG "the loop of a game: %ld turns in %ld ms\n", turns, lasted);
    check(turns >= 1 && turns * 10 <= lasted, "the loop waits for its timer", turns);
}

static void check_kinds(HANDLE automatic, HANDLE manual)
{
    LONGLONG start = now();
    check(!signaled(automatic) && !signaled(manual), "a new timer is not signaled", 0);
    check(set(automatic, -30 * MILLISECOND, 0) && set(manual, -30 * MILLISECOND, 0), "SetWaitableTimer", 0);
    check(!signaled(automatic) || since(start) >= 30, "nor one just set", 0);
    ends(manual, start, 30, "a notification timer");
    check(signaled(manual) && signaled(manual), "it stays signaled", 0);
    ends(automatic, start, 30, "a synchronization timer");
    check(!signaled(automatic), "it lets one wait through", 0);
    start = now();
    check(set(manual, -30 * MILLISECOND, 0), "SetWaitableTimer again", 0);
    check(!signaled(manual) || since(start) >= 30, "setting it resets it", 0);
    ends(manual, start, 30, "a notification timer set again");
    DbgPrint(TAG "the two kinds of timers: checked\n");
}

static void check_times(HANDLE timer, HANDLE never)
{
    HANDLE both[2] = {never, timer};
    LARGE_INTEGER time;
    LONGLONG start = now();
    DWORD wait;
    int i;
    /* The first after 20 ms, then each 20 ms: the fifth after 100. */
    check(set(timer, -20 * MILLISECOND, 20), "a period", 0);
    for (i = 0; i < 5; i++) ends(timer, start, 20 * (i + 1), "a turn of a period");
    /* Set again without one, it has none any more. */
    start = now();
    check(set(timer, -20 * MILLISECOND, 0), "no period", 0);
    ends(timer, start, 20, "a timer that had a period");
    check(WaitForSingleObject(timer, 60) == WAIT_TIMEOUT, "it has none any more", 0);

    NtQuerySystemTime(&time);
    check(set(timer, time.QuadPart + 100 * MILLISECOND, 0), "a time of day", 0);
    check(WaitForSingleObject(timer, 100 + LATE) == WAIT_OBJECT_0, "a time to come", 0);
    time.QuadPart += 100 * MILLISECOND;
    {
        LARGE_INTEGER after;
        NtQuerySystemTime(&after);
        check(after.QuadPart >= time.QuadPart, "a time to come is there", (LONG)(time.QuadPart - after.QuadPart));
    }
    check(set(timer, time.QuadPart - HOUR, 0), "an hour ago", 0);
    check(WaitForSingleObject(timer, LATE) == WAIT_OBJECT_0, "a time already past", 0);
    check(set(timer, 0, 0), "no delay", 0);
    check(WaitForSingleObject(timer, LATE) == WAIT_OBJECT_0, "a delay of zero", 0);

    check(set(timer, -20 * MILLISECOND, 0), "SetWaitableTimer", 0);
    wait = WaitForMultipleObjects(2, both, FALSE, LATE);
    check(wait == WAIT_OBJECT_0 + 1, "one object of two", wait);
    DbgPrint(TAG "periods and times: checked\n");
}

static void check_services(HANDLE timer)
{
    LARGE_INTEGER due;
    BOOLEAN state[4] = {0x55, 0x55, 0x55, 0x55};
    BASIC basic;
    ULONG length = 0;
    HANDLE bad = 0;
    LONG status;

    check(set(timer, -30 * MILLISECOND, 0) && CancelWaitableTimer(timer), "CancelWaitableTimer", 0);
    check(WaitForSingleObject(timer, 90) == WAIT_TIMEOUT, "a cancelled timer", 0);
    status = NtCancelTimer(timer, state);
    check(status == 0 && state[0] == FALSE && state[1] == 0x55, "NtCancelTimer, not signaled", status);

    due.QuadPart = -5000 * MILLISECOND;
    status = NtSetTimer(timer, &due, 0, 0, FALSE, 0, 0);
    check(status == 0, "NtSetTimer", status);
    status = NtQueryTimer(timer, 0, &basic, sizeof(basic), &length);
    check(status == 0 && length == sizeof(basic) && !basic.Signaled && basic.Remaining.QuadPart > 0
              && basic.Remaining.QuadPart <= 5000 * MILLISECOND,
          "NtQueryTimer", status);
    status = NtQueryTimer(timer, 0, &basic, sizeof(basic) - 1, 0);
    check(status == INFO_LENGTH_MISMATCH, "a short NtQueryTimer", status);
    status = NtQueryTimer(timer, 1, &basic, sizeof(basic), 0);
    check(status == INVALID_INFO_CLASS, "another class of NtQueryTimer", status);

    /* A timer that would wake the machine: said to be ignored, set all the
     * same. Signaled, it says so to whoever sets it next, and is not. */
    due.QuadPart = 0;
    status = NtSetTimer(timer, &due, 0, 0, TRUE, 0, 0);
    check(status == TIMER_RESUME_IGNORED, "a timer that wakes the machine", status);
    Sleep(20);
    status = NtQueryTimer(timer, 0, &basic, sizeof(basic), 0);
    check(status == 0 && basic.Signaled && basic.Remaining.QuadPart <= 0, "NtQueryTimer, signaled", status);
    due.QuadPart = -5000 * MILLISECOND;
    status = NtSetTimer(timer, &due, 0, 0, FALSE, 0, state);
    check(status == 0 && state[0] == TRUE && state[1] == 0x55, "NtSetTimer, signaled before", status);
    check(!signaled(timer) && CancelWaitableTimer(timer), "not any more", 0);

    status = NtCreateTimer(&bad, TIMER_ALL_ACCESS, 0, 2);
    check(status == INVALID_PARAMETER_4 && !bad, "a third kind of timer", status);
    status = NtSetTimer(timer, &due, 0, 0, FALSE, -1, 0);
    check(status == INVALID_PARAMETER_6, "a period below zero", status);
    status = NtSetTimer(timer, 0, 0, 0, FALSE, 0, 0);
    check(status == ACCESS_VIOLATION, "no due time", status);
    DbgPrint(TAG "the services: checked\n");
}

static void check_names(void)
{
    HANDLE first = CreateWaitableTimerW(0, FALSE, NAME), second, weak, event;
    LONGLONG start = now();
    second = CreateWaitableTimerW(0, FALSE, NAME);
    check(first && second && GetLastError() == ERROR_ALREADY_EXISTS, "a second timer of that name", 0);
    CloseHandle(second);
    second = OpenWaitableTimerW(TIMER_ALL_ACCESS, FALSE, NAME);
    check(second && set(second, -20 * MILLISECOND, 0), "OpenWaitableTimerW", 0);
    ends(first, start, 20, "a timer set by its other handle");
    weak = OpenWaitableTimerW(SYNCHRONIZE, FALSE, NAME);
    check(weak && !set(weak, 0, 0) && GetLastError() == ERROR_ACCESS_DENIED, "a handle that only waits", 0);
    check(!CancelWaitableTimer(weak) && GetLastError() == ERROR_ACCESS_DENIED, "nor cancels", 0);
    event = CreateEventW(0, FALSE, FALSE, NAME);
    check(!event && GetLastError() == ERROR_INVALID_HANDLE, "an event of that name", 0);
    CloseHandle(weak);
    CloseHandle(second);
    CloseHandle(first);
    check(!OpenWaitableTimerW(TIMER_ALL_ACCESS, FALSE, NAME) && GetLastError() == ERROR_FILE_NOT_FOUND,
          "a timer whose handles are closed", 0);
    DbgPrint(TAG "names and rights: checked\n");
}

/* Closed while armed: nothing may touch their memory when they come due,
 * which events, of about their size, have taken by then. */
#define CLOSED 200
static void check_closed(void)
{
    static HANDLE events[CLOSED];
    int i, set_by_no_one = 0;
    for (i = 0; i < CLOSED; i++) {
        HANDLE timer = CreateWaitableTimerW(0, i & 1, 0);
        check(timer && set(timer, -(20 + i % 50) * MILLISECOND, i % 3), "a timer to close", i);
        CloseHandle(timer);
        events[i] = CreateEventW(0, TRUE, FALSE, 0);
    }
    Sleep(150);
    for (i = 0; i < CLOSED; i++) {
        set_by_no_one += signaled(events[i]);
        CloseHandle(events[i]);
    }
    check(set_by_no_one == 0, "events nobody set", set_by_no_one);
    DbgPrint(TAG "%d timers closed while armed: checked\n", CLOSED);
}

DWORD WINAPI GuiStartup(void)
{
    LARGE_INTEGER counts;
    HANDLE automatic, manual, never;
    QueryPerformanceFrequency(&counts);
    frequency = counts.QuadPart;
    DbgPrint(TAG "started\n");
    check_the_game();
    automatic = CreateWaitableTimerW(0, FALSE, 0);
    manual = CreateWaitableTimerW(0, TRUE, 0);
    never = CreateEventW(0, TRUE, FALSE, 0);
    check(automatic && manual && never, "CreateWaitableTimerW", 0);
    if (automatic && manual) {
        check_kinds(automatic, manual);
        check_times(automatic, never);
        check_services(manual);
        check_names();
        check_closed();
        /* The end of the process closes this one. */
        check(set(automatic, -MILLISECOND, 1), "a timer for the end", 0);
    }
    if (!failures) DbgPrint(TAG "done\n");
    ExitProcess(failures != 0);
    return 0;
}
