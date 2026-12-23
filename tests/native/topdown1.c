/* Memory at the top of the address space (MEM_TOP_DOWN): a Win32 program
   (subsystem WINDOWS), compiled with MinGW and linked to ReactOS's kernel32,
   which the scenario `mem-top-down` puts on the boot disk in the place of
   winlogon.exe. Delphi's memory manager takes each block above 264 KiB by
   VirtualAlloc(NULL, size, MEM_COMMIT | MEM_TOP_DOWN). Mino refused the
   flag (STATUS_INVALID_PARAMETER): the GOG installer of Ghost Recon, whose
   setup script is a string of 311,241 bytes, said "Out of memory." and
   stopped.
   1. Delphi's call, twice: each block committed, zeroed, writable, high in
      the address space, the second below the first;
   2. the same call without the flag: at the bottom;
   3. with ZeroBits (NtAllocateVirtualMemory), both ways: below the limit,
      the one from the top above the other;
   4. 32 MiB of the top reserved, then 128 threads alive at once, more than
      the pages that stay free between the 64 KiB granules: the TEBs go
      below what the program holds (Mino looked for their places in the
      16 MiB under the PEB only);
   5. a block freed: its place is the next one's.
   Each step goes to the debug port (DbgPrint); the program ends with 0. */
#include "app_probe.h"

#define TAG "[topdown] "

__declspec(dllimport) LONG NTAPI NtAllocateVirtualMemory(HANDLE process, void **base, ULONG_PTR zero_bits,
                                                         SIZE_T *size, ULONG type, ULONG protect);

#define DELPHI_BLOCK 0x50000
#define HIGH 0x70000000u
#define THREADS 128
#define TOP_BYTES (32u << 20)
#define GRANULE 0x10000u
#define PEB_ADDRESS 0x7FFDF000u

static HANDLE go;
static volatile LONG waiting;
static volatile ULONG_PTR lowest_teb = ~(ULONG_PTR)0;

static void failed(const char *what, ULONG_PTR value)
{
    DbgPrint(TAG "FAIL %s: %lx (error %lu)\n", what, (DWORD)value, GetLastError());
    ExitProcess(1);
}

/* `size` bytes at `block`: committed, all zero, then written at both ends. */
static void check_block(const char *what, BYTE *block, SIZE_T size)
{
    MEMORY_BASIC_INFORMATION info = {0};
    if (!VirtualQuery(block, &info, sizeof(info)) || info.State != MEM_COMMIT || info.AllocationBase != block ||
        info.RegionSize < size || info.Protect != PAGE_READWRITE)
        failed(what, info.State);
    for (SIZE_T i = 0; i < size; ++i)
        if (block[i]) failed("a byte not zero", (ULONG_PTR)block + i);
    block[0] = 0x5A;
    block[size - 1] = 0xA5;
}

static ULONG_PTR allocate_with_zero_bits(ULONG type)
{
    void *base = 0;
    SIZE_T size = DELPHI_BLOCK;
    LONG status = NtAllocateVirtualMemory(GetCurrentProcess(), &base, 4, &size, type, PAGE_READWRITE);
    if (status) failed("NtAllocateVirtualMemory with ZeroBits", status);
    if ((ULONG_PTR)base + size > 0x10000000u) failed("a block above the limit of ZeroBits", (ULONG_PTR)base);
    return (ULONG_PTR)base;
}

/* The pages still free between `from` and the PEB: the holes under 64 KiB. */
static DWORD free_pages(ULONG_PTR from)
{
    MEMORY_BASIC_INFORMATION info;
    DWORD pages = 0;
    while (from < PEB_ADDRESS && VirtualQuery((void *)from, &info, sizeof(info))) {
        ULONG_PTR end = (ULONG_PTR)info.BaseAddress + info.RegionSize;
        if (end > PEB_ADDRESS) end = PEB_ADDRESS;
        if (info.State == MEM_FREE) pages += (end - from) >> 12;
        from = end;
    }
    return pages;
}

static DWORD WINAPI waiter(LPVOID parameter)
{
    ULONG_PTR teb, seen = lowest_teb;
    (void)parameter;
    /* Not NtCurrentTeb: GCC 13 rejects its read of fs:0 (-Warray-bounds). */
    __asm__("movl %%fs:0x18, %0" : "=r"(teb));
    while (teb < seen) seen = (ULONG_PTR)__sync_val_compare_and_swap(&lowest_teb, seen, teb);
    InterlockedIncrement(&waiting);
    WaitForSingleObject(go, INFINITE);
    return 0;
}

DWORD WINAPI GuiStartup(void)
{
    static HANDLE threads[THREADS];
    DbgPrint(TAG "started\n");

    BYTE *first = VirtualAlloc(0, DELPHI_BLOCK, MEM_COMMIT | MEM_TOP_DOWN, PAGE_READWRITE);
    if (!first) failed("VirtualAlloc(MEM_COMMIT | MEM_TOP_DOWN)", 0);
    BYTE *second = VirtualAlloc(0, DELPHI_BLOCK, MEM_COMMIT | MEM_TOP_DOWN, PAGE_READWRITE);
    if (!second) failed("the second VirtualAlloc(MEM_COMMIT | MEM_TOP_DOWN)", 0);
    if ((ULONG_PTR)first < HIGH) failed("the first block is not at the top", (ULONG_PTR)first);
    if ((ULONG_PTR)second < HIGH || second + DELPHI_BLOCK > first)
        failed("the second block is not below the first", (ULONG_PTR)second);
    check_block("the first block", first, DELPHI_BLOCK);
    check_block("the second block", second, DELPHI_BLOCK);
    DbgPrint(TAG "step 1: two blocks at the top, committed, zeroed, the second below the first\n");

    BYTE *bottom = VirtualAlloc(0, DELPHI_BLOCK, MEM_COMMIT, PAGE_READWRITE);
    if (!bottom || (ULONG_PTR)bottom >= HIGH) failed("the block without the flag", (ULONG_PTR)bottom);
    DbgPrint(TAG "step 2: without MEM_TOP_DOWN, a block at the bottom\n");

    ULONG_PTR low = allocate_with_zero_bits(MEM_COMMIT);
    ULONG_PTR high = allocate_with_zero_bits(MEM_COMMIT | MEM_TOP_DOWN);
    if (high <= low) failed("ZeroBits: the block from the top is below the other", high);
    DbgPrint(TAG "step 3: with ZeroBits 4, both blocks below 0x10000000, the one from the top above\n");

    /* Every free granule of the top, down to 32 MiB under the PEB. */
    ULONG_PTR floor = PEB_ADDRESS - TOP_BYTES, place;
    do {
        place = (ULONG_PTR)VirtualAlloc(0, GRANULE, MEM_RESERVE | MEM_TOP_DOWN, PAGE_READWRITE);
        if (!place) failed("VirtualAlloc(MEM_RESERVE | MEM_TOP_DOWN)", 0);
    } while (place > floor);
    DbgPrint(TAG "the top taken from %lx: %lu pages left free for %d TEBs\n", (DWORD)place, free_pages(place), THREADS);
    go = CreateEventW(0, TRUE, FALSE, 0);
    int created = 0;
    while (created < THREADS && (threads[created] = CreateThread(0, 0, waiter, 0, 0, 0))) ++created;
    if (created < THREADS) DbgPrint(TAG "FAIL thread %d not created (error %lu)\n", created, GetLastError());
    for (int i = 0; i < 1000 && waiting < created; ++i) Sleep(10);
    DbgPrint(TAG "step 4: the top taken, %d of %d threads alive, the lowest TEB %s\n", (int)waiting, THREADS,
             lowest_teb < place ? "below it" : "in it");
    SetEvent(go);
    for (int i = 0; i < created; ++i) WaitForSingleObject(threads[i], INFINITE);

    if (!VirtualFree(first, 0, MEM_RELEASE)) failed("VirtualFree", (ULONG_PTR)first);
    BYTE *again = VirtualAlloc(0, DELPHI_BLOCK, MEM_COMMIT | MEM_TOP_DOWN, PAGE_READWRITE);
    if (again != first) failed("the place of the freed block", (ULONG_PTR)again);
    check_block("the block taken again", again, DELPHI_BLOCK);
    DbgPrint(TAG "step 5: a freed block's place taken again, zeroed\n");
    DbgPrint(TAG "done\n");
    ExitProcess(0);
    return 0;
}
