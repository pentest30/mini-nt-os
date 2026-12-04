/* Reading and writing a big file piece by piece on the FAT system volume: a
   Win32 program (subsystem WINDOWS), compiled with MinGW and linked to
   ReactOS's kernel32, which the scenario `sequential-file` puts on the boot
   disk in the place of winlogon.exe. Each read at an offset walked the
   file's chain of clusters from its first one, and each write the whole
   chain twice: a file read or written by pieces took a time that grew as
   the square of its size. Apache OpenOffice's installer (130 MB, read by
   32 KiB pieces to check its CRC, then to unpack its installation set)
   took 2600 s on the 512-byte clusters of the bench's disk before its
   Windows Installer package even started.
   1. C:\WINDOWS\SYSTEM32\SHELL32.DLL (the biggest file of the boot disk)
      read by 4 KiB pieces: its last whole MiB takes at most three times
      the time of its first (and 30 ms);
   2. C:\SEQFILE.BIN written by 4 KiB pieces, 3 MiB: its last 512 KiB at
      most three times the time of its first (and 30 ms);
   3. read back by 4 KiB pieces from its end to its start: what was
      written;
   4. cut to 1 MiB + 1000 bytes (SetEndOfFile), then 64 KiB appended: the
      bytes kept, the new ones, the size;
   5. deleted.
   Each step goes to the debug port (DbgPrint); the program ends with 0. */
#include "app_probe.h"

#define TAG "[seqfile] "
#define PIECE 4096u
#define MIB (1024u * 1024u)

static void fail(const char *what)
{
    DbgPrint(TAG "FAIL %s (error %lu)\n", what, GetLastError());
    ExitProcess(1);
}

/* The system's milliseconds (one tick of the clock at most off: the
   margin of `as_fast`). */
static ULONG now_ms(void)
{
    return GetTickCount();
}

/* The byte at `offset` of what step 2 writes. */
static unsigned char byte_at(DWORD offset, DWORD seed)
{
    return (unsigned char)((offset >> 12) * 7 + (offset & 0xFFF) + seed);
}

static void fill(unsigned char *piece, DWORD offset, DWORD length, DWORD seed)
{
    for (DWORD i = 0; i < length; ++i) piece[i] = byte_at(offset + i, seed);
}

static BOOL same(const unsigned char *piece, DWORD offset, DWORD length, DWORD seed)
{
    for (DWORD i = 0; i < length; ++i)
        if (piece[i] != byte_at(offset + i, seed)) return FALSE;
    return TRUE;
}

/* `last` took at most three times `first`, and 30 ms more. */
static const char *as_fast(ULONG first, ULONG last)
{
    return last <= 3 * first + 30 ? "as fast" : "SLOWER";
}

static unsigned char piece[PIECE];

static void read_at(HANDLE file, DWORD offset, DWORD length, const char *what)
{
    DWORD read = 0;
    if (SetFilePointer(file, (LONG)offset, 0, FILE_BEGIN) != offset) fail(what);
    if (!ReadFile(file, piece, length, &read, 0) || read != length) fail(what);
}

static void write_at_end(HANDLE file, DWORD offset, DWORD length, DWORD seed, const char *what)
{
    DWORD written = 0;
    fill(piece, offset, length, seed);
    if (!WriteFile(file, piece, length, &written, 0) || written != length) fail(what);
}

DWORD WINAPI GuiStartup(void)
{
    DbgPrint(TAG "started\n");

    /* 1. A file of the disk read from its start to its end. */
    HANDLE dll = CreateFileW(L"C:\\WINDOWS\\SYSTEM32\\SHELL32.DLL", GENERIC_READ, FILE_SHARE_READ, 0,
                             OPEN_EXISTING, 0, 0);
    if (dll == INVALID_HANDLE_VALUE) fail("step 1: SHELL32.DLL opened");
    DWORD size = GetFileSize(dll, 0), mibs = size / MIB;
    if (mibs < 4) fail("step 1: SHELL32.DLL holds 4 MiB");
    ULONG first = 0, last = 0;
    for (DWORD mib = 0; mib < mibs; ++mib) {
        ULONG start = now_ms();
        for (DWORD at = 0; at < MIB; at += PIECE) {
            DWORD read = 0;
            if (!ReadFile(dll, piece, PIECE, &read, 0) || read != PIECE) fail("step 1: SHELL32.DLL read");
        }
        ULONG took = now_ms() - start;
        if (mib == 0) first = took;
        last = took;
    }
    CloseHandle(dll);
    DbgPrint(TAG "step 1: %lu MiB read by 4 KiB pieces, the first in %lu ms, the last in %lu ms\n", mibs, first,
             last);
    DbgPrint(TAG "step 1: the last MiB read %s as the first\n", as_fast(first, last));

    /* 2. A new file written from its start to its end. */
    const DWORD total = 3 * MIB, half = MIB / 2;
    HANDLE file = CreateFileW(L"C:\\SEQFILE.BIN", GENERIC_READ | GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    if (file == INVALID_HANDLE_VALUE) fail("step 2: C:\\SEQFILE.BIN created");
    first = last = 0;
    for (DWORD part = 0; part < total / half; ++part) {
        ULONG start = now_ms();
        for (DWORD at = part * half; at < (part + 1) * half; at += PIECE)
            write_at_end(file, at, PIECE, 0, "step 2: a piece written");
        ULONG took = now_ms() - start;
        if (part == 0) first = took;
        last = took;
    }
    if (GetFileSize(file, 0) != total) fail("step 2: the size written");
    DbgPrint(TAG "step 2: 3 MiB written by 4 KiB pieces, the first 512 KiB in %lu ms, the last in %lu ms\n", first,
             last);
    DbgPrint(TAG "step 2: the last 512 KiB written %s as the first\n", as_fast(first, last));

    /* 3. Read back from its end to its start. */
    for (DWORD at = total; at > 0; at -= PIECE) {
        read_at(file, at - PIECE, PIECE, "step 3: a piece read back");
        if (!same(piece, at - PIECE, PIECE, 0)) {
            DbgPrint(TAG "FAIL step 3: the piece at %lu differs\n", at - PIECE);
            ExitProcess(1);
        }
    }
    DbgPrint(TAG "step 3: read back from its end to its start, what was written\n");

    /* 4. Cut, then appended to. */
    const DWORD cut = MIB + 1000, more = 64 * 1024;
    if (SetFilePointer(file, (LONG)cut, 0, FILE_BEGIN) != cut || !SetEndOfFile(file)) fail("step 4: cut");
    for (DWORD at = cut; at < cut + more; at += PIECE) {
        DWORD length = cut + more - at < PIECE ? cut + more - at : PIECE;
        write_at_end(file, at, length, 1, "step 4: appended");
    }
    BOOL kept = TRUE, added = TRUE;
    for (DWORD at = 0; at < cut; at += PIECE) {
        DWORD length = cut - at < PIECE ? cut - at : PIECE;
        read_at(file, at, length, "step 4: the bytes kept read");
        kept = kept && same(piece, at, length, 0);
    }
    for (DWORD at = cut; at < cut + more; at += PIECE) {
        DWORD length = cut + more - at < PIECE ? cut + more - at : PIECE;
        read_at(file, at, length, "step 4: the bytes appended read");
        added = added && same(piece, at, length, 1);
    }
    DbgPrint(TAG "step 4: cut to %lu bytes and appended to: %s, %s, size %lu\n", cut, kept ? "the bytes kept" : "KEPT WRONG",
             added ? "the bytes appended" : "APPENDED WRONG", GetFileSize(file, 0));
    CloseHandle(file);

    /* 5. Deleted. */
    if (!DeleteFileW(L"C:\\SEQFILE.BIN")) fail("step 5: deleted");
    DbgPrint(TAG "step 5: deleted\n");
    DbgPrint(TAG "done\n");
    return 0;
}
