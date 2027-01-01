/* GlobalMemoryStatusEx and GlobalMemoryStatus: a Win32 program (subsystem
   WINDOWS), compiled with MinGW and linked to ReactOS's kernel32, which the
   scenario `memory-status` puts on the boot disk in the place of
   winlogon.exe. kernel32 asks NtQueryInformationProcess for the process's
   limits (ProcessQuotaLimits) and its memory (ProcessVmCounters), and
   NtQuerySystemInformation for what the system has committed. The first gave
   28 bytes where QUOTA_LIMITS has 32, the second did not exist, the third
   gave 0: GlobalMemoryStatusEx failed with ERROR_BAD_LENGTH (24).
   1. dwLength: 64, or ERROR_INVALID_PARAMETER, as on Windows 11;
   2. the values: about 256 MiB of memory (QEMU's), free less than total, the
      load they make, the 2 GiB of the address space;
   3. GlobalMemoryStatus says the same;
   4. memory reserved, committed, touched, then freed: each moves its own
      counter, by what was asked, as on Windows 11;
   5. a shared section is committed once, whatever its views;
   6. the lengths of the two classes of NtQueryInformationProcess.
   Each step goes to the debug port (DbgPrint); the program ends with 0. */
#include "app_probe.h"

#define TAG "[memstat] "
#define MIB (1024u * 1024u)
#define SLACK (2 * MIB) /* what the rest of the system may move meanwhile */

__declspec(dllimport) LONG NTAPI NtQueryInformationProcess(HANDLE, ULONG, void *, ULONG, ULONG *);

/* VM_COUNTERS, in ULONGs. */
enum { PEAK_VIRTUAL, VIRTUAL, FAULTS, PEAK_WORKING_SET, WORKING_SET, PAGEFILE = 9, PEAK_PAGEFILE, COUNTERS };

static void check(BOOL ok, const char *what)
{
    if (ok) return;
    DbgPrint(TAG "FAIL %s (error %lu)\n", what, GetLastError());
    ExitProcess(1);
}

static MEMORYSTATUSEX status(void)
{
    MEMORYSTATUSEX memory;
    memset(&memory, 0xAA, sizeof(memory));
    memory.dwLength = sizeof(memory);
    check(GlobalMemoryStatusEx(&memory), "GlobalMemoryStatusEx");
    return memory;
}

static void counters(ULONG *values)
{
    ULONG length = 0;
    check(NtQueryInformationProcess(GetCurrentProcess(), 3, values, COUNTERS * 4, &length) == 0 &&
              length == COUNTERS * 4,
          "ProcessVmCounters");
}

/* `after` is `before` and `moved` more, give or take `slack`. */
static BOOL about(DWORDLONG before, DWORDLONG after, LONGLONG moved, ULONG slack)
{
    LONGLONG off = (LONGLONG)(after - before) - moved;
    return off <= (LONGLONG)slack && off >= -(LONGLONG)slack;
}

DWORD WINAPI GuiStartup(void)
{
    DbgPrint(TAG "started\n");
    app_no_error_boxes();

    MEMORYSTATUSEX memory;
    for (DWORD length = 0; length <= 72; length += 4) {
        memory.dwLength = length;
        SetLastError(0);
        BOOL done = GlobalMemoryStatusEx(&memory);
        check(done == (length == 64), "a dwLength");
        check(done || GetLastError() == ERROR_INVALID_PARAMETER, "the error of a wrong dwLength");
    }
    DbgPrint(TAG "step 1: dwLength\n");

    memory = status();
    ULONG total = (ULONG)(memory.ullTotalPhys / MIB), free = (ULONG)(memory.ullAvailPhys / MIB);
    DbgPrint(TAG "memory %lu of %lu MiB free, commit %lu of %lu MiB free, addresses %lu of %lu MiB free, load %lu\n",
             free, total, (ULONG)(memory.ullAvailPageFile / MIB), (ULONG)(memory.ullTotalPageFile / MIB),
             (ULONG)(memory.ullAvailVirtual / MIB), (ULONG)(memory.ullTotalVirtual / MIB), memory.dwMemoryLoad);
    check(total >= 240 && total <= 256, "the total memory");
    check(free > 0 && memory.ullAvailPhys < memory.ullTotalPhys, "the free memory");
    ULONG load = 100 - free * 100 / total;
    check(memory.dwMemoryLoad <= 100 && about(load, memory.dwMemoryLoad, 0, 2), "the memory load");
    check(memory.ullTotalPageFile >= memory.ullTotalPhys, "the commit limit");
    check(memory.ullAvailPageFile > 0 && memory.ullAvailPageFile < memory.ullTotalPageFile, "the free commit");
    check(memory.ullTotalVirtual > 2046ull * MIB && memory.ullTotalVirtual <= 2048ull * MIB, "the address space");
    check(memory.ullAvailVirtual > 1024ull * MIB && memory.ullAvailVirtual < memory.ullTotalVirtual,
          "the free address space");
    check(memory.ullAvailExtendedVirtual == 0, "ullAvailExtendedVirtual");
    DbgPrint(TAG "step 2: the values of GlobalMemoryStatusEx\n");

    MEMORYSTATUS old;
    memset(&old, 0xAA, sizeof(old));
    GlobalMemoryStatus(&old);
    memory = status();
    check(old.dwLength == 32, "dwLength of GlobalMemoryStatus");
    check(old.dwTotalPhys == memory.ullTotalPhys, "its total memory");
    check(about(old.dwAvailPhys, memory.ullAvailPhys, 0, SLACK), "its free memory");
    check(about(old.dwTotalPageFile, memory.ullTotalPageFile, 0, SLACK), "its commit limit");
    check(about(old.dwAvailPageFile, memory.ullAvailPageFile, 0, SLACK), "its free commit");
    check(old.dwTotalVirtual == memory.ullTotalVirtual, "its address space");
    DbgPrint(TAG "step 3: GlobalMemoryStatus\n");

    ULONG was[COUNTERS], now[COUNTERS];
    MEMORYSTATUSEX before = status();
    counters(was);
    char *block = VirtualAlloc(0, 64 * MIB, MEM_RESERVE, PAGE_READWRITE);
    check(block != 0, "VirtualAlloc, to reserve");
    counters(now);
    memory = status();
    check(now[VIRTUAL] == was[VIRTUAL] + 64 * MIB, "VirtualSize after 64 MiB reserved");
    check(now[PAGEFILE] == was[PAGEFILE], "PagefileUsage after 64 MiB reserved");
    check(memory.ullAvailVirtual == before.ullAvailVirtual - 64 * MIB, "ullAvailVirtual after 64 MiB reserved");
    check(about(before.ullAvailPageFile, memory.ullAvailPageFile, 0, SLACK), "the free commit after a reservation");

    check(VirtualAlloc(block, 32 * MIB, MEM_COMMIT, PAGE_READWRITE) != 0, "VirtualAlloc, to commit");
    counters(now);
    memory = status();
    check(now[VIRTUAL] == was[VIRTUAL] + 64 * MIB, "VirtualSize after 32 MiB committed");
    check(now[PAGEFILE] == was[PAGEFILE] + 32 * MIB, "PagefileUsage after 32 MiB committed");
    check(about(was[WORKING_SET], now[WORKING_SET], 0, MIB), "WorkingSetSize after 32 MiB committed");
    check(about(before.ullAvailPageFile, memory.ullAvailPageFile, -32 * (LONGLONG)MIB, SLACK),
          "the free commit after 32 MiB");
    check(about(before.ullAvailPhys, memory.ullAvailPhys, 0, SLACK), "the free memory after 32 MiB committed");

    for (ULONG at = 0; at < 16 * MIB; at += 4096) block[at] = 1;
    counters(now);
    memory = status();
    check(now[PAGEFILE] == was[PAGEFILE] + 32 * MIB, "PagefileUsage after 16 MiB touched");
    check(about(was[WORKING_SET], now[WORKING_SET], 16 * MIB, MIB), "WorkingSetSize after 16 MiB touched");
    check(now[FAULTS] - was[FAULTS] >= 4096, "PageFaultCount after 4096 pages");
    check(about(before.ullAvailPhys, memory.ullAvailPhys, -16 * (LONGLONG)MIB, SLACK),
          "the free memory after 16 MiB touched");

    check(VirtualFree(block, 0, MEM_RELEASE), "VirtualFree");
    counters(now);
    memory = status();
    check(now[VIRTUAL] == was[VIRTUAL] && now[PAGEFILE] == was[PAGEFILE], "the counters after the release");
    check(about(was[WORKING_SET], now[WORKING_SET], 0, MIB), "WorkingSetSize after the release");
    check(now[PEAK_VIRTUAL] >= was[VIRTUAL] + 64 * MIB && now[PEAK_PAGEFILE] >= was[PAGEFILE] + 32 * MIB &&
              now[PEAK_WORKING_SET] >= was[WORKING_SET] + 15 * MIB,
          "the peaks after the release");
    check(about(before.ullAvailPageFile, memory.ullAvailPageFile, 0, SLACK), "the free commit after the release");
    check(about(before.ullAvailPhys, memory.ullAvailPhys, 0, SLACK), "the free memory after the release");
    DbgPrint(TAG "step 4: reserved, committed, touched, freed\n");

    before = status();
    counters(was);
    HANDLE section = CreateFileMappingW(INVALID_HANDLE_VALUE, 0, PAGE_READWRITE, 0, 24 * MIB, 0);
    check(section != 0, "CreateFileMappingW");
    void *first = MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, 0);
    void *second = MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, 0);
    check(first && second, "MapViewOfFile");
    counters(now);
    memory = status();
    check(now[VIRTUAL] == was[VIRTUAL] + 48 * MIB, "VirtualSize after two views");
    check(now[PAGEFILE] == was[PAGEFILE], "PagefileUsage after two views");
    check(about(before.ullAvailPageFile, memory.ullAvailPageFile, -24 * (LONGLONG)MIB, SLACK),
          "the free commit after a section");
    UnmapViewOfFile(first);
    UnmapViewOfFile(second);
    CloseHandle(section);
    memory = status();
    check(about(before.ullAvailPageFile, memory.ullAvailPageFile, 0, SLACK), "the free commit after the section");
    DbgPrint(TAG "step 5: a shared section\n");

    ULONG words[32], length;
    static const struct { ULONG class, length; BOOL taken; } lengths[] = {
        {1, 28, FALSE}, {1, 32, TRUE}, {3, 40, FALSE}, {3, 44, TRUE}, {3, 48, TRUE},
    };
    for (unsigned int i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i) {
        length = 0;
        ULONG got = (ULONG)NtQueryInformationProcess(GetCurrentProcess(), lengths[i].class, words, lengths[i].length,
                                                     &length);
        check(got == (lengths[i].taken ? 0 : 0xC0000004u), "the length of a class");
        check(!lengths[i].taken || length == lengths[i].length, "its ReturnLength");
        if (lengths[i].length == 48) check(words[11] == words[PAGEFILE], "PrivateUsage");
    }
    check((ULONG)NtQueryInformationProcess(0, 1, words, 32, 0) == 0xC0000008u, "a handle that is not one");
    SIZE_T least = 0, most = 0;
    check(GetProcessWorkingSetSize(GetCurrentProcess(), &least, &most) && least == 50 * 4096 && most == 345 * 4096,
          "GetProcessWorkingSetSize");
    DbgPrint(TAG "step 6: the classes of NtQueryInformationProcess\n");

    DbgPrint(TAG "done\n");
    ExitProcess(0);
    return 0;
}
