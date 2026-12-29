/* SuspendThread and the wait it falls on: a Win32 program (subsystem
   WINDOWS), compiled with MinGW and linked to ReactOS's kernel32, which the
   scenario `suspend-wait` puts on the boot disk in the place of
   winlogon.exe. A suspension is a kernel APC that waits until the thread is
   resumed. Mino read the result of the thread's own wait after that APC had
   run: a WaitForMultipleObjects that a suspension met returned 0, its first
   object, whatever had happened. Firefox 52, which suspends its threads as
   it starts, stopped there on a check of its own (js::ConditionVariable:
   woken by the event of index 1, told 0).
   1. a thread that waits for two events is suspended, then resumed: it
      still waits, and the second event ends its wait with 1;
   2. the second event is set, then the thread suspended before it runs
      again (its creator has the higher priority): resumed, it has 1;
   3. a wait of 400 ms, suspended every 100 ms: it times out, on time (its
      suspensions do not start it over).
   Each step goes to the debug port (DbgPrint); the program ends with 0. */
#include "app_probe.h"

#define TAG "[suspend] "
#define NOT_YET 0xDEADBEEF

static HANDLE events[2];
static volatile LONG waiting;
static volatile DWORD result;

static DWORD WINAPI waits(LPVOID timeout)
{
    InterlockedExchange(&waiting, 1);
    result = WaitForMultipleObjects(2, events, FALSE, (DWORD)(ULONG_PTR)timeout);
    return 0;
}

static void need(BOOL ok, const char *what)
{
    if (ok) return;
    DbgPrint(TAG "FAIL %s (error %lu)\n", what, GetLastError());
    ExitProcess(1);
}

/* A thread in its wait. */
static HANDLE start(DWORD timeout)
{
    result = NOT_YET;
    waiting = 0;
    HANDLE thread = CreateThread(0, 0, waits, (LPVOID)(ULONG_PTR)timeout, 0, 0);
    need(thread != 0, "CreateThread");
    while (!waiting) Sleep(1);
    Sleep(50);
    return thread;
}

static void end(HANDLE thread)
{
    need(WaitForSingleObject(thread, 10000) == WAIT_OBJECT_0, "the thread's end");
    CloseHandle(thread);
    ResetEvent(events[1]);
}

DWORD WINAPI GuiStartup(void)
{
    DbgPrint(TAG "started\n");
    events[0] = CreateEventW(0, FALSE, FALSE, 0);
    events[1] = CreateEventW(0, TRUE, FALSE, 0);
    need(events[0] && events[1], "CreateEvent");

    HANDLE thread = start(INFINITE);
    need(SuspendThread(thread) == 0, "SuspendThread");
    Sleep(50);
    need(ResumeThread(thread) == 1, "ResumeThread");
    DWORD ended = WaitForSingleObject(thread, 300);
    DbgPrint(TAG "step 1: suspended and resumed in its wait: %s\n", ended == WAIT_TIMEOUT ? "it still waits" : "it returned");
    SetEvent(events[1]);
    end(thread);
    DbgPrint(TAG "step 1: the second event ends its wait with %lu\n", result);

    thread = start(INFINITE);
    need(SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL), "SetThreadPriority");
    SetEvent(events[1]);
    need(SuspendThread(thread) == 0, "SuspendThread");
    DWORD before = result;
    Sleep(50);
    need(ResumeThread(thread) == 1, "ResumeThread");
    need(SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_NORMAL), "SetThreadPriority");
    end(thread);
    DbgPrint(TAG "step 2: suspended %s its event had woken it: %lu\n", before == NOT_YET ? "after" : "too late once", result);

    thread = start(400);
    int times = 0;
    while (times < 30 && WaitForSingleObject(thread, 100) == WAIT_TIMEOUT) {
        if (SuspendThread(thread) == (DWORD)-1) break;
        need(ResumeThread(thread) == 1, "ResumeThread");
        times++;
    }
    end(thread);
    DbgPrint(TAG "step 3: a wait of 400 ms, suspended every 100 ms: %lu, %s\n", result,
             times == 0 ? "at once" : times < 30 ? "in the meantime" : "once left alone");

    DbgPrint(TAG "done\n");
    return 0;
}
