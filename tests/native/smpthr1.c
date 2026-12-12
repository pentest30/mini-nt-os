/*
 * Threads on several processors (M8, ADR-029): a Win32 program (subsystem
 * WINDOWS), compiled with MinGW and linked to ReactOS's kernel32, which the
 * scenario `smp-threads` puts on the boot disk in the place of winlogon.exe,
 * on a machine of four processors. Ke schedules the threads of a process on
 * every processor; this program checks that its threads compute at the same
 * time, from what it can see: how long they take.
 * 1. One thread runs a loop of `work` iterations, doubled until it takes
 *    MINIMUM_MS at least.
 * 2. THREADS threads, released together by an event, each run the same
 *    loop: TN, from the release to the end of the last one. One thread runs
 *    it alone before and after: T1, the shorter of the two (a loaded host
 *    slows one of them now and then).
 * 3. The speedup THREADS * T1 / TN is about 1 on one processor, about
 *    THREADS on as many free processors of the host (QEMU runs each one in a
 *    thread of its own). It must reach SPEEDUP (in hundredths); a round that
 *    does not, on a loaded host, runs again, ROUNDS at most.
 * Each result goes to the debug port (DbgPrint), where the scenario looks
 * for it.
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
 * -nostdlib, entry point GuiStartup.
 */

typedef unsigned int UINT;
typedef unsigned long DWORD;
typedef int BOOL;
typedef void *HANDLE;

#define THREADS 4
#define ROUNDS 3
#define MINIMUM_MS 400
#define SPEEDUP 150
#define INFINITE 0xFFFFFFFF
#define WAIT_OBJECT_0 0

__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *format, ...);

__declspec(dllimport) BOOL __stdcall CloseHandle(HANDLE handle);
__declspec(dllimport) HANDLE __stdcall CreateEventW(void *attributes, BOOL manual, BOOL initial, const void *name);
__declspec(dllimport) HANDLE __stdcall CreateThread(void *attributes, DWORD stack, DWORD(__stdcall *start)(void *),
                                                    void *parameter, DWORD flags, DWORD *id);
__declspec(dllimport) void __stdcall ExitProcess(UINT code);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) DWORD __stdcall GetTickCount(void);
__declspec(dllimport) BOOL __stdcall ResetEvent(HANDLE event);
__declspec(dllimport) BOOL __stdcall SetEvent(HANDLE event);
__declspec(dllimport) void __stdcall Sleep(DWORD milliseconds);
__declspec(dllimport) DWORD __stdcall WaitForMultipleObjects(DWORD count, const HANDLE *handles, BOOL all,
                                                             DWORD milliseconds);
__declspec(dllimport) DWORD __stdcall WaitForSingleObject(HANDLE handle, DWORD milliseconds);

static HANDLE go;
static DWORD work;
static volatile long waiting;
static volatile DWORD results[THREADS];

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

static DWORD __stdcall worker(void *parameter)
{
    long index = (long)parameter;
    __sync_fetch_and_add(&waiting, 1);
    if (WaitForSingleObject(go, INFINITE) != WAIT_OBJECT_0)
        return 1;
    results[index] = compute(work);
    return 0;
}

/* The milliseconds one thread takes for `work` iterations. */
static DWORD alone(void)
{
    DWORD start = GetTickCount();
    results[0] = compute(work);
    return GetTickCount() - start;
}

/* The milliseconds THREADS threads take for `work` iterations each, from
 * their release; 0 if one could not be created. */
static DWORD together(void)
{
    HANDLE threads[THREADS];
    DWORD start, elapsed;
    long i;

    waiting = 0;
    ResetEvent(go);
    for (i = 0; i < THREADS; i++) {
        threads[i] = CreateThread(0, 0, worker, (void *)i, 0, 0);
        if (!threads[i]) {
            DbgPrint("[smpthr] thread %ld not created (error %lu)\n", i, GetLastError());
            return 0;
        }
    }
    while (waiting < THREADS)
        Sleep(1);
    start = GetTickCount();
    SetEvent(go);
    WaitForMultipleObjects(THREADS, threads, 1, INFINITE);
    elapsed = GetTickCount() - start;
    for (i = 0; i < THREADS; i++)
        CloseHandle(threads[i]);
    return elapsed;
}

DWORD __stdcall GuiStartup(void)
{
    DWORD one, after, many, a, b, speedup = 0;
    int round;

    go = CreateEventW(0, 1, 0, 0);
    if (!go) {
        DbgPrint("[smpthr] no event (error %lu)\n", GetLastError());
        ExitProcess(1);
    }
    work = 1 << 20;
    while ((one = alone()) < MINIMUM_MS && work < (1u << 30))
        work <<= 1;
    DbgPrint("[smpthr] %lu iterations: %lu ms on one thread\n", work, one);
    for (round = 1; round <= ROUNDS && speedup < SPEEDUP; round++) {
        one = alone();
        many = together();
        after = alone();
        if (after < one)
            one = after;
        if (!many || !one)
            break;
        /* THREADS * 100 * one / many, in 32 bits. */
        for (a = one, b = many; a > 0xFFFFF || b > 0xFFFFF; a >>= 1, b >>= 1)
            ;
        speedup = b ? THREADS * 100 * a / b : 0;
        DbgPrint("[smpthr] round %d: %lu ms on one thread, %lu ms on %d, speedup %lu.%02lu\n", round, one, many,
                 THREADS, speedup / 100, speedup % 100);
    }
    if (speedup >= SPEEDUP)
        DbgPrint("[smpthr] parallel: %d threads computed at once (speedup %lu.%02lu)\n", THREADS, speedup / 100,
                 speedup % 100);
    else
        DbgPrint("[smpthr] not parallel: speedup %lu.%02lu, %lu.%02lu needed\n", speedup / 100, speedup % 100,
                 (DWORD)SPEEDUP / 100, (DWORD)SPEEDUP % 100);
    DbgPrint("[smpthr] done\n");
    ExitProcess(0);
    return 0;
}
