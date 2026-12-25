/* The clock while a thread keeps a processor busy (M8, ADR-028 and ADR-029):
   the scenario `smp-clock` puts this program in the place of winlogon.exe, on
   a machine of four processors. The clock interrupt of the first processor
   alone moves the time that programs read and ends their waits. On each
   processor in turn, a thread that its affinity keeps there computes, then
   calls Sleep(0) again and again, as a game that waits for wined3d's thread;
   it notes the longest time, by the processor's own counter, for which
   GetTickCount stays the same: about 10 ms, more on a loaded host.

   Under VirtualBox through Hyper-V it failed (2026-12-25, 7.2.22, four
   processors): while the last processor is busy, VirtualBox's virtual clock
   stops, and the timers of every processor with it, for seconds
   (docs/compat/vbox.md). Mino now retires that processor at boot, there
   alone: the probe sees three and passes. */
#include "app_probe.h"

#define TAG "[smpclk] "
#define MEASURE_MS 2000
/* A clock interrupt 110 ms late has been seen under TCG on a loaded host. */
#define LIMIT_MS 1000
/* Of a measure past the limit, on a host that stops for a while. */
#define ROUNDS 3

/* Cycles of the processor's counter, by 1024, in a millisecond. */
static ULONG kilocycles;

static ULONG counter(void)
{
    unsigned int low, high;
    __asm__ volatile("rdtsc" : "=a"(low), "=d"(high));
    return high << 22 | low >> 10;
}

/* The longest time without a new tick count, in milliseconds, for a thread
   that does not wait, on processor `number`. */
static ULONG longest_gap(DWORD number, BOOL yields)
{
    DWORD seen, tick, moves = 0;
    ULONG start, last, time, longest = 0;
    app_check(SetThreadAffinityMask(GetCurrentThread(), 1u << number) != 0, "SetThreadAffinityMask");
    Sleep(20);
    seen = GetTickCount();
    start = last = counter();
    do {
        if (yields) Sleep(0);
        tick = GetTickCount();
        time = counter();
        if (tick != seen) {
            seen = tick;
            moves++;
            if (time - last > longest) longest = time - last;
            last = time;
        }
    } while (time - start < MEASURE_MS * kilocycles);
    if (time - last > longest) longest = time - last;
    longest /= kilocycles;
    DbgPrint(TAG "processor %lu, %s: the tick count moved %lu times in %lu ms, the longest time without %lu ms\n",
             number, yields ? "Sleep(0)" : "computing", moves, (ULONG)MEASURE_MS, longest);
    return longest;
}

DWORD WINAPI GuiStartup(void)
{
    SYSTEM_INFO system;
    LARGE_INTEGER frequency, before, after;
    ULONG start;
    DWORD number;
    int yields, round;

    GetSystemInfo(&system);
    app_check(QueryPerformanceFrequency(&frequency), "QueryPerformanceFrequency");
    QueryPerformanceCounter(&before);
    start = counter();
    Sleep(200);
    QueryPerformanceCounter(&after);
    kilocycles = (ULONG)((double)(int)(counter() - start) * (double)frequency.QuadPart / 1000.0 /
                         (double)(after.QuadPart - before.QuadPart));
    if (!kilocycles) {
        DbgPrint(TAG "FAIL the processor's counter does not move\n");
        ExitProcess(1);
    }
    DbgPrint(TAG "%lu processors, %lu x 1024 cycles a millisecond\n", system.dwNumberOfProcessors, kilocycles);
    for (number = 0; number < system.dwNumberOfProcessors; number++)
        for (yields = 0; yields < 2; yields++) {
            for (round = 0; round < ROUNDS && longest_gap(number, yields) > LIMIT_MS; round++) {}
            if (round == ROUNDS) {
                DbgPrint(TAG "FAIL the clock stops while processor %lu is busy\n", number);
                Sleep(INFINITE);
            }
        }
    DbgPrint(TAG "PASS the clock moves whichever processor is busy\n");
    Sleep(INFINITE);
    return 0;
}
