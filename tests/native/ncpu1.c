/*
 * What a program learns of the processors (M8, ADR-029): a Win32 program
 * (subsystem WINDOWS), compiled with MinGW and linked to ReactOS's kernel32,
 * which the scenario `smp-count` puts on the boot disk in the place of
 * winlogon.exe, on a machine of PROCESSORS processors. It checks:
 * 1. GetSystemInfo: PROCESSORS processors and their mask
 *    (SystemBasicInformation, which kernel32 keeps); GetProcessAffinityMask:
 *    the process's mask (ProcessBasicInformation) and the system's (the copy
 *    of csrss); the PEB's NumberOfProcessors, which ntdll and kernel32 read
 *    (the spin count of critical sections); HKLM\HARDWARE's
 *    CentralProcessor\N of the last processor.
 * 2. A thread that SetThreadAffinityMask moves to each processor in turn
 *    runs there before the call returns, and after a wait: the initial APIC
 *    ID of CPUID leaf 1, read after each move, differs on each (Mesa finds
 *    the caches of AMD processors so). The call gives back the previous
 *    mask; a mask outside the processors fails (ERROR_INVALID_PARAMETER).
 * 3. SetProcessAffinityMask moves the process's threads, those that run and
 *    those to come; a thread may not leave its process's processors; a mask
 *    outside the processors fails.
 * 4. SetThreadIdealProcessor gives back the previous ideal processor;
 *    MAXIMUM_PROCESSORS only asks for it, more fails.
 * 5. Affinity changes at the same moment, ROUNDS times: two threads change
 *    the process's mask (to the first two processors, to the last two), a
 *    third gives a sleeping thread the first processor. Once all three have
 *    returned, every thread has the process's mask, and the sleeping one a
 *    part of it (Vortex and Codex on PR 257: unserialized, a thread could
 *    keep a mask outside its process's). The three stay until the last
 *    round is checked: a thread that has ended is no longer one of its
 *    process's, and keeps the mask it had (KeSetAffinityProcess of ReactOS
 *    walks the threads still in the process). Unserialized, the masks went
 *    wrong by the fourth round; 50 rounds stay within the 10 s the
 *    scenario's program has, at 90 ms a round on a loaded CI host. No round
 *    lasts STALL_MS: the threads that spin on Sleep(0) had a boost, and a
 *    yield gave them a fresh quantum without ending it, so they kept it and a
 *    ready thread of their base (the main thread, waiting for the three)
 *    waited 4 to 5 s for the starvation raise (2026-12-22: the program then
 *    passed its 10 s). The OK line gives the longest round.
 * Each result goes to the debug port (DbgPrint), where the scenario looks
 * for it: "[ncpu] ok" lines, "[ncpu] FAIL" for any difference.
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
 * -nostdlib, entry point GuiStartup.
 */

typedef unsigned int UINT;
typedef unsigned long DWORD;
typedef unsigned short WORD;
typedef int BOOL;
typedef void *HANDLE;
typedef long NTSTATUS;
typedef __WCHAR_TYPE__ WCHAR;

#define PROCESSORS 4
#define ALL ((1ul << PROCESSORS) - 1)
#define MAXIMUM_PROCESSORS 32
#define INFINITE 0xFFFFFFFF
#define ERROR_INVALID_PARAMETER 87
#define KEY_READ 0x20019
#define OBJ_CASE_INSENSITIVE 0x40
#define KEY_VALUE_PARTIAL_INFORMATION 2
#define REG_SZ 1

typedef struct {
    WORD processor_architecture;
    WORD reserved;
    DWORD page_size;
    void *minimum_application_address;
    void *maximum_application_address;
    DWORD active_processor_mask;
    DWORD number_of_processors;
    DWORD processor_type;
    DWORD allocation_granularity;
    WORD processor_level;
    WORD processor_revision;
} SYSTEM_INFO;

typedef struct {
    WORD length;
    WORD maximum_length;
    const WCHAR *buffer;
} UNICODE_STRING;

typedef struct {
    DWORD length;
    HANDLE root_directory;
    UNICODE_STRING *object_name;
    DWORD attributes;
    void *security_descriptor;
    void *security_quality_of_service;
} OBJECT_ATTRIBUTES;

__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *format, ...);
__declspec(dllimport) NTSTATUS __stdcall NtClose(HANDLE handle);
__declspec(dllimport) NTSTATUS __stdcall NtOpenKey(HANDLE *key, DWORD access, OBJECT_ATTRIBUTES *attributes);
__declspec(dllimport) NTSTATUS __stdcall NtQueryInformationThread(HANDLE thread, DWORD information_class,
                                                                  void *information, DWORD length,
                                                                  DWORD *result_length);
__declspec(dllimport) NTSTATUS __stdcall NtQueryValueKey(HANDLE key, UNICODE_STRING *name, DWORD information_class,
                                                         void *information, DWORD length, DWORD *result_length);

__declspec(dllimport) BOOL __stdcall CloseHandle(HANDLE handle);
__declspec(dllimport) HANDLE __stdcall CreateThread(void *attributes, DWORD stack, DWORD(__stdcall *start)(void *),
                                                    void *parameter, DWORD flags, DWORD *id);
__declspec(dllimport) void __stdcall ExitProcess(UINT code);
__declspec(dllimport) HANDLE __stdcall GetCurrentProcess(void);
__declspec(dllimport) HANDLE __stdcall GetCurrentThread(void);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) BOOL __stdcall GetProcessAffinityMask(HANDLE process, DWORD *process_mask, DWORD *system_mask);
__declspec(dllimport) void __stdcall GetSystemInfo(SYSTEM_INFO *info);
__declspec(dllimport) BOOL __stdcall SetProcessAffinityMask(HANDLE process, DWORD mask);
__declspec(dllimport) DWORD __stdcall SetThreadAffinityMask(HANDLE thread, DWORD mask);
__declspec(dllimport) DWORD __stdcall SetThreadIdealProcessor(HANDLE thread, DWORD processor);
__declspec(dllimport) void __stdcall Sleep(DWORD milliseconds);
__declspec(dllimport) DWORD __stdcall GetTickCount(void);
__declspec(dllimport) DWORD __stdcall WaitForSingleObject(HANDLE handle, DWORD milliseconds);

static int failures;
static DWORD apic_ids[PROCESSORS];

#define FAIL(format, ...) (failures++, DbgPrint("[ncpu] FAIL: " format "\n", ##__VA_ARGS__))

/* The initial APIC ID of the processor that runs the caller (CPUID leaf 1,
 * EBX bits 31 to 24). */
static DWORD apic_id(void)
{
    DWORD a = 1, b, c = 0, d;
    __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d));
    return b >> 24;
}

/* NumberOfProcessors of the PEB (fs:[0x30] + 0x64). */
static DWORD peb_processors(void)
{
    const unsigned char *peb;
    __asm__("movl %%fs:0x30, %0" : "=r"(peb));
    return *(const DWORD *)(peb + 0x64);
}

/* Some work in registers, between two readings of the APIC ID. */
static void compute(void)
{
    DWORD x = 1, i;
    for (i = 0; i < 2000000; i++) {
        x = x * 1664525 + 1013904223;
        __asm__ volatile("" : "+r"(x));
    }
}

/* Its Identifier, of the HARDWARE hive's CentralProcessor\N for the last
 * processor: "x86 Family ...". */
static void check_hardware_hive(void)
{
    static WCHAR path[] = L"\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0";
    static WCHAR identifier[] = L"Identifier";
    UNICODE_STRING name = {sizeof path - 2, sizeof path, path};
    UNICODE_STRING value = {sizeof identifier - 2, sizeof identifier, identifier};
    OBJECT_ATTRIBUTES attributes = {sizeof attributes, 0, &name, OBJ_CASE_INSENSITIVE, 0, 0};
    DWORD information[64], length = 0;
    const WCHAR *data = (const WCHAR *)&information[3];
    HANDLE key;
    NTSTATUS status;

    path[sizeof path / 2 - 2] = (WCHAR)('0' + PROCESSORS - 1);
    status = NtOpenKey(&key, KEY_READ, &attributes);
    if (status != 0) {
        FAIL("CentralProcessor\\%d does not open: %lx", PROCESSORS - 1, status);
        return;
    }
    status = NtQueryValueKey(key, &value, KEY_VALUE_PARTIAL_INFORMATION, information, sizeof information, &length);
    NtClose(key);
    if (status != 0 || information[1] != REG_SZ || data[0] != 'x' || data[1] != '8' || data[2] != '6')
        FAIL("CentralProcessor\\%d\\Identifier: status %lx, type %lu", PROCESSORS - 1, status, information[1]);
    else
        DbgPrint("[ncpu] ok: HARDWARE has CentralProcessor\\%d\n", PROCESSORS - 1);
}

/* 1. What the system says of its processors. */
static void check_counts(void)
{
    SYSTEM_INFO info;
    DWORD process_mask = 0, system_mask = 0;

    GetSystemInfo(&info);
    if (info.number_of_processors != PROCESSORS || info.active_processor_mask != ALL)
        FAIL("GetSystemInfo: %lu processors, mask %lx", info.number_of_processors, info.active_processor_mask);
    else
        DbgPrint("[ncpu] ok: GetSystemInfo gives %lu processors, mask %lx\n", info.number_of_processors,
                 info.active_processor_mask);
    if (!GetProcessAffinityMask(GetCurrentProcess(), &process_mask, &system_mask) || process_mask != ALL ||
        system_mask != ALL)
        FAIL("GetProcessAffinityMask: process %lx, system %lx", process_mask, system_mask);
    else
        DbgPrint("[ncpu] ok: GetProcessAffinityMask gives %lx, %lx\n", process_mask, system_mask);
    if (peb_processors() != PROCESSORS)
        FAIL("the PEB says %lu processors", peb_processors());
    else
        DbgPrint("[ncpu] ok: the PEB says %lu processors\n", peb_processors());
    check_hardware_hive();
}

/* 2. A thread moved to each processor in turn. */
static DWORD __stdcall mover(void *unused)
{
    HANDLE self = GetCurrentThread();
    DWORD previous = ALL, i, j;

    (void)unused;
    for (i = 0; i < PROCESSORS; i++) {
        DWORD old = SetThreadAffinityMask(self, 1ul << i);
        if (old != previous)
            FAIL("SetThreadAffinityMask gave back %lx, not %lx", old, previous);
        previous = 1ul << i;
        apic_ids[i] = apic_id();
        for (j = 0; j < i; j++)
            if (apic_ids[j] == apic_ids[i])
                FAIL("processors %lu and %lu have the APIC ID %lu", j, i, apic_ids[i]);
        compute();
        Sleep(10);
        if (apic_id() != apic_ids[i])
            FAIL("the thread left processor %lu (APIC ID %lu, then %lu)", i, apic_ids[i], apic_id());
    }
    if (SetThreadAffinityMask(self, 1ul << PROCESSORS) != 0 || GetLastError() != ERROR_INVALID_PARAMETER)
        FAIL("SetThreadAffinityMask accepts a processor that does not exist");
    DbgPrint("[ncpu] ok: SetThreadAffinityMask moved a thread to each processor (APIC IDs %lu %lu %lu %lu)\n",
             apic_ids[0], apic_ids[1], apic_ids[2], apic_ids[3]);
    return 0;
}

/* The processor of a thread created after SetProcessAffinityMask. */
static DWORD __stdcall reporter(void *where)
{
    compute();
    *(DWORD *)where = apic_id();
    return 0;
}

static void run(DWORD(__stdcall *start)(void *), void *parameter)
{
    HANDLE thread = CreateThread(0, 0, start, parameter, 0, 0);
    if (!thread) {
        FAIL("a thread not created (error %lu)", GetLastError());
        return;
    }
    WaitForSingleObject(thread, INFINITE);
    CloseHandle(thread);
}

/* 3. The process's mask. */
static void check_process_mask(void)
{
    HANDLE process = GetCurrentProcess(), self = GetCurrentThread();
    DWORD process_mask = 0, system_mask = 0, where = 0xFFFFFFFF, old;

    if (!SetProcessAffinityMask(process, 1ul << 2)) {
        FAIL("SetProcessAffinityMask(4) fails (error %lu)", GetLastError());
        return;
    }
    GetProcessAffinityMask(process, &process_mask, &system_mask);
    if (process_mask != 1ul << 2 || system_mask != ALL)
        FAIL("after SetProcessAffinityMask(4): process %lx, system %lx", process_mask, system_mask);
    run(reporter, &where);
    if (where != apic_ids[2])
        FAIL("a new thread runs on APIC ID %lu, not %lu", where, apic_ids[2]);
    /* The running thread followed: its mask is the process's. */
    old = SetThreadAffinityMask(self, 1ul << 2);
    if (old != 1ul << 2)
        FAIL("the main thread kept the mask %lx", old);
    if (apic_id() != apic_ids[2])
        FAIL("the main thread runs on APIC ID %lu, not %lu", apic_id(), apic_ids[2]);
    if (SetThreadAffinityMask(self, 1ul << 3) != 0 || GetLastError() != ERROR_INVALID_PARAMETER)
        FAIL("a thread leaves its process's processors");
    if (SetProcessAffinityMask(process, 1ul << PROCESSORS) || GetLastError() != ERROR_INVALID_PARAMETER)
        FAIL("SetProcessAffinityMask accepts a processor that does not exist");
    if (!SetProcessAffinityMask(process, ALL))
        FAIL("SetProcessAffinityMask(%lx) fails (error %lu)", ALL, GetLastError());
    if (SetThreadAffinityMask(self, ALL) != ALL)
        FAIL("SetProcessAffinityMask(%lx) did not reach the main thread", ALL);
    DbgPrint("[ncpu] ok: SetProcessAffinityMask moved the process's threads\n");
}

/* 4. The ideal processor. */
static void check_ideal_processor(void)
{
    HANDLE self = GetCurrentThread();
    DWORD first = SetThreadIdealProcessor(self, MAXIMUM_PROCESSORS), previous;

    if (first >= PROCESSORS)
        FAIL("SetThreadIdealProcessor(MAXIMUM_PROCESSORS) gives %lu", first);
    previous = SetThreadIdealProcessor(self, 3);
    if (previous != first)
        FAIL("SetThreadIdealProcessor(3) gave back %lu, not %lu", previous, first);
    if (SetThreadIdealProcessor(self, MAXIMUM_PROCESSORS) != 3)
        FAIL("the ideal processor is not 3");
    if (SetThreadIdealProcessor(self, MAXIMUM_PROCESSORS + 1) != 0xFFFFFFFF ||
        GetLastError() != ERROR_INVALID_PARAMETER)
        FAIL("SetThreadIdealProcessor accepts %d", MAXIMUM_PROCESSORS + 1);
    DbgPrint("[ncpu] ok: SetThreadIdealProcessor gave back %lu, then 3\n", first);
}

/* 5. Affinity changes at the same moment. */
#define SLEEPERS 8
#define ROUNDS 50
/* Far above a round (a few ms), below the starvation raise (4 s). */
#define STALL_MS 2000
#define CHANGERS 3

static volatile long round_number, finished;
static volatile int sleepers_stop;
static HANDLE sleeping_thread;

/* THREAD_BASIC_INFORMATION's AffinityMask (offset 16 of 28 bytes). */
static DWORD thread_mask(HANDLE thread)
{
    DWORD information[7] = {0}, length = 0;
    NTSTATUS status = NtQueryInformationThread(thread, 0, information, sizeof information, &length);
    if (status < 0)
        FAIL("ThreadBasicInformation fails (%lx)", (DWORD)status);
    return information[4];
}

static DWORD __stdcall sleeper(void *unused)
{
    (void)unused;
    while (!sleepers_stop)
        Sleep(5);
    return 0;
}

/* Waits for round `round`, given by the main thread. */
static void wait_round(long round)
{
    while (round_number < round)
        Sleep(0);
}

static DWORD __stdcall process_changer(void *mask)
{
    long round;
    for (round = 1; round <= ROUNDS; round++) {
        wait_round(round);
        SetProcessAffinityMask(GetCurrentProcess(), (DWORD)mask);
        __sync_fetch_and_add(&finished, 1);
    }
    /* Alive until the last round is checked. */
    wait_round(ROUNDS + 1);
    return 0;
}

static DWORD __stdcall thread_changer(void *unused)
{
    long round;
    (void)unused;
    for (round = 1; round <= ROUNDS; round++) {
        wait_round(round);
        /* Refused when the process no longer has the first processor. */
        SetThreadAffinityMask(sleeping_thread, 1);
        __sync_fetch_and_add(&finished, 1);
    }
    wait_round(ROUNDS + 1);
    return 0;
}

static void check_concurrent_changes(void)
{
    HANDLE process = GetCurrentProcess();
    HANDLE threads[SLEEPERS + CHANGERS + 1];
    DWORD process_mask, system_mask, mask, begun, took, longest = 0;
    long round;
    int i, count = 0, low = 0, bad = 0;

    for (i = 0; i < SLEEPERS; i++)
        threads[count++] = CreateThread(0, 0, sleeper, 0, 0, 0);
    sleeping_thread = threads[0];
    threads[count++] = CreateThread(0, 0, process_changer, (void *)0x3, 0, 0);
    threads[count++] = CreateThread(0, 0, process_changer, (void *)0xC, 0, 0);
    threads[count++] = CreateThread(0, 0, thread_changer, 0, 0, 0);
    for (i = 0; i < count; i++)
        if (!threads[i]) {
            FAIL("a thread not created (error %lu)", GetLastError());
            return;
        }
    threads[count++] = GetCurrentThread();
    for (round = 1; round <= ROUNDS && bad < 5; round++) {
        begun = GetTickCount();
        if (!SetProcessAffinityMask(process, ALL))
            FAIL("SetProcessAffinityMask(%lx) fails (error %lu)", ALL, GetLastError());
        finished = 0;
        __sync_synchronize();
        round_number = round;
        while (finished < CHANGERS)
            Sleep(0);
        GetProcessAffinityMask(process, &process_mask, &system_mask);
        if (process_mask == 0x3)
            low++;
        for (i = 0; i < count; i++) {
            mask = thread_mask(threads[i]);
            if (i == 0 ? (mask & ~process_mask) != 0 : mask != process_mask) {
                FAIL("round %ld: thread %d has the mask %lx, its process %lx", round, i, mask, process_mask);
                bad++;
            }
        }
        took = GetTickCount() - begun;
        if (took > longest)
            longest = took;
        if (took >= STALL_MS) {
            FAIL("round %ld took %lu ms: a ready thread waited for the starvation raise", round, took);
            bad++;
        }
    }
    /* Released, then ended. */
    round_number = ROUNDS + 1;
    sleepers_stop = 1;
    for (i = 0; i < count - 1; i++) {
        WaitForSingleObject(threads[i], INFINITE);
        CloseHandle(threads[i]);
    }
    SetProcessAffinityMask(process, ALL);
    if (!bad)
        DbgPrint("[ncpu] ok: concurrent affinity changes, %d rounds: every thread within its process's mask "
                 "(the first two processors kept %d times; the longest round %lu ms)\n",
                 ROUNDS, low, longest);
}

DWORD __stdcall GuiStartup(void)
{
    check_counts();
    run(mover, 0);
    check_process_mask();
    check_ideal_processor();
    check_concurrent_changes();
    DbgPrint("[ncpu] %d failures\n", failures);
    DbgPrint("[ncpu] done\n");
    ExitProcess(failures != 0);
    return 0;
}
