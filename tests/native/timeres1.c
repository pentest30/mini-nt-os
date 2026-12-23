/*
 * The clock's resolution (M8, ADR-028): a Win32 program (subsystem WINDOWS),
 * compiled with MinGW and linked to ReactOS's kernel32 and winmm, which the
 * scenario `timer-resolution` puts on the boot disk in the place of
 * winlogon.exe. Games call timeBeginPeriod(1), then expect Sleep(1), a wait
 * of 1 ms and a periodic multimedia timer of 1 ms to take about a
 * millisecond, as on XP. The pinned ReactOS's winmm (Wine's) never asks the
 * kernel: its timeBeginPeriod only makes timeGetTime read the performance
 * counter. With a clock at 10 ms, Sleep(1) took 10 ms.
 *
 * It measures, by the performance counter:
 * 1. NtQueryTimerResolution: the coarsest, the finest and the current
 *    resolution; the current must be 1 ms at most, NtSetTimerResolution of
 *    1 ms must give it back, and withdrawing the request must succeed once,
 *    then give STATUS_TIMER_RESOLUTION_NOT_SET;
 * 2. timeBeginPeriod(1), which must succeed;
 * 3. Sleep(1), ROUNDS times: the mean must stay under MEAN_LIMIT_US;
 * 4. a wait of 1 ms on an event never set, ROUNDS times: the same;
 * 5. a periodic multimedia timer of 1 ms (timeSetEvent) for one second: at
 *    least MIN_CALLBACKS callbacks, and at most MAX_LONG_GAPS gaps of more
 *    than LONG_GAP_US between two. Wine's winmm calls back the timers it
 *    missed when its thread wakes: with a clock at 10 ms, about a thousand
 *    callbacks still came, in bursts, with 95 gaps of more than 5 ms;
 * 6. the steps of GetTickCount, only printed;
 * then timeEndPeriod(1). Each result goes to the debug port (DbgPrint), where
 * the scenario looks for it.
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
 * -nostdlib, entry point GuiStartup.
 */

typedef unsigned int UINT;
typedef unsigned long DWORD;
typedef unsigned long ULONG;
typedef long LONG;
typedef long NTSTATUS;
typedef int BOOL;
typedef void *HANDLE;
typedef unsigned long DWORD_PTR;
typedef unsigned long long ULONGLONG;

typedef union {
    struct {
        DWORD LowPart;
        LONG HighPart;
    } u;
    long long QuadPart;
} LARGE_INTEGER;

#define TAG "[timer-res] "
#define ROUNDS 200
/* The mean of Sleep(1) and of a wait of 1 ms: a little more than 1 ms with a
 * clock armed for each timer due (ADR-028), one or two with a clock that
 * interrupts every millisecond, ten with a clock at 10 ms. */
#define MEAN_LIMIT_US 3000
/* Callbacks of a timer of 1 ms in one second, and the gaps between two
 * callbacks longer than LONG_GAP_US, half the period of a clock at 10 ms
 * (on a busy host, winmm's thread often wakes one or two milliseconds late:
 * gaps of 2 to 4 ms). */
#define MIN_CALLBACKS 500
#define LONG_GAP_US 5000
#define MAX_LONG_GAPS 25
#define TICK_STEPS 20
#define TIME_PERIODIC 1
#define TIMERR_NOERROR 0
#define WAIT_TIMEOUT 0x102
#define STATUS_SUCCESS 0
#define STATUS_TIMER_RESOLUTION_NOT_SET ((NTSTATUS)0xC0000245)

__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *format, ...);
__declspec(dllimport) NTSTATUS __stdcall NtQueryTimerResolution(ULONG *coarsest, ULONG *finest, ULONG *current);
__declspec(dllimport) NTSTATUS __stdcall NtSetTimerResolution(ULONG requested, BOOL set, ULONG *actual);

__declspec(dllimport) HANDLE __stdcall CreateEventW(void *attributes, BOOL manual, BOOL initial, const void *name);
__declspec(dllimport) void __stdcall ExitProcess(UINT code);
__declspec(dllimport) DWORD __stdcall GetTickCount(void);
__declspec(dllimport) BOOL __stdcall QueryPerformanceCounter(LARGE_INTEGER *counter);
__declspec(dllimport) BOOL __stdcall QueryPerformanceFrequency(LARGE_INTEGER *frequency);
__declspec(dllimport) void __stdcall Sleep(DWORD milliseconds);
__declspec(dllimport) DWORD __stdcall WaitForSingleObject(HANDLE handle, DWORD milliseconds);

typedef void(__stdcall *TIMECALLBACK)(UINT id, UINT message, DWORD_PTR user, DWORD_PTR first, DWORD_PTR second);
__declspec(dllimport) UINT __stdcall timeBeginPeriod(UINT period);
__declspec(dllimport) UINT __stdcall timeEndPeriod(UINT period);
__declspec(dllimport) UINT __stdcall timeKillEvent(UINT id);
__declspec(dllimport) UINT __stdcall timeSetEvent(UINT delay, UINT resolution, TIMECALLBACK callback, DWORD_PTR user,
                                                  UINT flags);

static ULONGLONG frequency;
static HANDLE never;
static volatile ULONG callbacks, long_gaps;
static volatile ULONGLONG last_callback, longest_gap;
static ULONGLONG long_gap;

static void finish(const char *verdict)
{
    DbgPrint(TAG "%s\n", verdict);
    ExitProcess(verdict[0] == 'F');
}

/* 64-bit division without the C runtime's __udivdi3. */
static ULONGLONG divide(ULONGLONG n, ULONGLONG d)
{
    ULONGLONG quotient = 0, remainder = 0;
    int bit;
    for (bit = 63; bit >= 0; --bit) {
        remainder = (remainder << 1) | ((n >> bit) & 1);
        if (remainder >= d) {
            remainder -= d;
            quotient |= 1ULL << bit;
        }
    }
    return quotient;
}

static ULONGLONG now(void)
{
    LARGE_INTEGER counter;
    QueryPerformanceCounter(&counter);
    return (ULONGLONG)counter.QuadPart;
}

static ULONG micros(ULONGLONG ticks)
{
    return (ULONG)divide(ticks * 1000000ULL, frequency);
}

static void sleep_step(void)
{
    Sleep(1);
}

static void wait_step(void)
{
    if (WaitForSingleObject(never, 1) != WAIT_TIMEOUT)
        finish("FAIL a wait of 1 ms on an event never set did not time out");
}

/* ROUNDS calls of `step`, each timed: their mean, shortest and longest. */
static void measure(const char *name, void (*step)(void))
{
    ULONGLONG total = 0, shortest = ~0ULL, longest = 0;
    ULONG mean;
    int i;

    step(); /* starts just after a clock interrupt, like the rounds */
    for (i = 0; i < ROUNDS; i++) {
        ULONGLONG start = now(), took;
        step();
        took = now() - start;
        total += took;
        if (took < shortest)
            shortest = took;
        if (took > longest)
            longest = took;
    }
    mean = micros(divide(total, ROUNDS));
    DbgPrint(TAG "%s: mean %lu us, shortest %lu us, longest %lu us (%d rounds)\n", name, mean, micros(shortest),
             micros(longest), ROUNDS);
    if (mean > MEAN_LIMIT_US) {
        DbgPrint(TAG "%s takes %lu us on average, more than %lu\n", name, mean, (ULONG)MEAN_LIMIT_US);
        finish("FAIL the clock is not at 1 ms");
    }
}

static void __stdcall on_timer(UINT id, UINT message, DWORD_PTR user, DWORD_PTR first, DWORD_PTR second)
{
    ULONGLONG at = now();
    (void)id, (void)message, (void)user, (void)first, (void)second;
    if (last_callback) {
        ULONGLONG gap = at - last_callback;
        if (gap > longest_gap)
            longest_gap = gap;
        if (gap > long_gap)
            long_gaps++;
    }
    last_callback = at;
    callbacks++;
}

/* The steps GetTickCount takes: printed, not checked (XP's are of 10 to
 * 16 ms whatever the resolution; Mino's follow the interrupt time). */
static void tick_count_steps(void)
{
    DWORD shortest = ~0UL, longest = 0, previous = GetTickCount();
    int steps = 0;
    while (steps < TICK_STEPS) {
        DWORD current = GetTickCount();
        if (current != previous) {
            DWORD step = current - previous;
            if (step < shortest)
                shortest = step;
            if (step > longest)
                longest = step;
            previous = current;
            steps++;
        }
    }
    DbgPrint(TAG "GetTickCount: steps of %lu to %lu ms (%d steps)\n", shortest, longest, TICK_STEPS);
}

DWORD __stdcall GuiStartup(void)
{
    LARGE_INTEGER counter_frequency;
    ULONG coarsest = 0, finest = 0, current = 0, actual = 0;
    NTSTATUS status, unset_again;
    UINT timer;

    QueryPerformanceFrequency(&counter_frequency);
    frequency = (ULONGLONG)counter_frequency.QuadPart;
    never = CreateEventW(0, 1, 0, 0);
    if (!frequency || !never)
        finish("FAIL no performance counter or no event");

    /* 1. The resolutions the kernel gives, in 100 ns. */
    status = NtQueryTimerResolution(&coarsest, &finest, &current);
    DbgPrint(TAG "resolution: coarsest %lu, finest %lu, current %lu (100 ns; status %lx)\n", coarsest, finest,
             current, (ULONG)status);
    if (status != STATUS_SUCCESS || coarsest < finest || current > 10000)
        finish("FAIL NtQueryTimerResolution does not give a current resolution of 1 ms");
    status = NtSetTimerResolution(10000, 1, &actual);
    DbgPrint(TAG "NtSetTimerResolution(1 ms): status %lx, actual %lu\n", (ULONG)status, actual);
    if (status != STATUS_SUCCESS || actual > 10000)
        finish("FAIL NtSetTimerResolution(1 ms) does not give 1 ms");
    /* The process's request withdrawn: once, then there is none. */
    status = NtSetTimerResolution(0, 0, &actual);
    unset_again = NtSetTimerResolution(0, 0, &actual);
    DbgPrint(TAG "NtSetTimerResolution withdrawn: status %lx, then %lx\n", (ULONG)status, (ULONG)unset_again);
    if (status != STATUS_SUCCESS || unset_again != STATUS_TIMER_RESOLUTION_NOT_SET)
        finish("FAIL NtSetTimerResolution does not withdraw the process's request once");

    /* 2. What a game does first. */
    if (timeBeginPeriod(1) != TIMERR_NOERROR)
        finish("FAIL timeBeginPeriod(1)");

    /* 3, 4. */
    measure("Sleep(1)", sleep_step);
    measure("wait of 1 ms", wait_step);

    /* 5. Wine's multimedia timers run in a thread of winmm, which waits for
     * the next one by WaitForSingleObject. */
    long_gap = divide(frequency * LONG_GAP_US, 1000000ULL);
    timer = timeSetEvent(1, 0, on_timer, 0, TIME_PERIODIC);
    if (!timer)
        finish("FAIL timeSetEvent(1 ms, TIME_PERIODIC)");
    Sleep(1000);
    timeKillEvent(timer);
    DbgPrint(TAG "periodic timer of 1 ms: %lu callbacks in 1 s, %lu gaps over %lu us, longest gap %lu us\n",
             callbacks, long_gaps, (ULONG)LONG_GAP_US, micros(longest_gap));
    if (callbacks < MIN_CALLBACKS || long_gaps > MAX_LONG_GAPS) {
        DbgPrint(TAG "at least %lu callbacks and at most %lu long gaps expected\n", (ULONG)MIN_CALLBACKS,
                 (ULONG)MAX_LONG_GAPS);
        finish("FAIL the multimedia timer of 1 ms does not run every millisecond");
    }

    /* 6. */
    tick_count_steps();

    timeEndPeriod(1);
    finish("done");
    return 0;
}
