/* The Ghost Recon bench of the GOG release (docs/compat/ghost-recon.md):
   the maintainer's installer of version 1.4, in C:\GOG of the ICD's disk
   (`requires = ghost-recon-gog`), installed silently by its own Inno Setup,
   then the game started with -nointro, drawing through wined3d and the Mesa
   ICD. It runs as the shell of the logged-on user (a scenario's `session`),
   on the user's desktop, under the user's token, with lsass and the user's
   profile.

   It judges nothing and works around nothing. The installation runs as the
   installer's own silent mode runs it (/VERYSILENT /SUPPRESSMSGBOXES, its
   log in C:\GOG\install.log, printed afterwards). Before the game's first
   start the bench checks what this release promises: a GhostRecon.exe
   without the stxt sections of SafeDisc's loader, and no secdrv service. It
   reports SafeDisc's files that the installation leaves in the game's
   directory (drvmgt.dll, secdrv.sys, 00000001.TMP), and renames the
   dbghelp.dll of Microsoft's that it puts there, as for the CD. It logs the
   processes that come and go (the installer's, GOG's scriptInterpreter,
   what the game starts), their exit codes, the windows on the screen and
   the texts of the dialogs. The kernel logs each service without a handler
   at its first call and each exception that ends a process; the scenario's
   markers say how far the game goes. */
#include "app_probe.h"
#include <tlhelp32.h>
#include <winsvc.h>

#define TAG "[grgog] "
#define GOG L"C:\\GOG"
#define INSTALLER GOG L"\\setup_tom_clancys_ghost_recon_1.4.0.0_(19232).exe"
#define INSTALL_LOG GOG L"\\install.log"
#define GAME_DIR L"C:\\GOG Games\\Ghost Recon"
#define GAME GAME_DIR L"\\GhostRecon.exe"
/* How long the installation may take, and the game run before the bench
   ends it. */
#define INSTALL_SECONDS 11000
#define GAME_SECONDS 600
/* With SafeDisc's files in the game's directory, 0: the bench reports them
   and does not start the game, the maintainer deciding what becomes of them
   (docs/compat/ghost-recon.md). */
#define START_BESIDE_SAFEDISC_FILES 0

static unsigned int wlength(const WCHAR *s) { unsigned int n = 0; while (s[n]) ++n; return n; }

/* /session on the command line: userinit started the bench as the shell. */
static BOOL in_session(void)
{
    const WCHAR *line = GetCommandLineW();
    for (; *line; ++line) {
        const WCHAR *word = L"/session", *at = line;
        while (*word && *at == *word) ++at, ++word;
        if (!*word) return TRUE;
    }
    return FALSE;
}

/* A wide string as ANSI for DbgPrint, cut to the buffer. */
static const char *narrow(const WCHAR *w, char *out, int size)
{
    if (!WideCharToMultiByte(CP_ACP, 0, w, -1, out, size, 0, 0)) out[0] = 0;
    out[size - 1] = 0;
    return out;
}

/* `a` then `b` into `out` (MAX_PATH units); FALSE when it does not fit. */
static BOOL join(WCHAR *out, const WCHAR *a, const WCHAR *b)
{
    unsigned int n = wlength(a), m = wlength(b);
    if (n + 1 + m >= MAX_PATH) return FALSE;
    for (unsigned int i = 0; i < n; ++i) out[i] = a[i];
    out[n] = L'\\';
    for (unsigned int i = 0; i <= m; ++i) out[n + 1 + i] = b[i];
    return TRUE;
}

static void print_free_room(void)
{
    ULARGE_INTEGER free_bytes, total, total_free;
    if (GetDiskFreeSpaceExW(L"C:\\", &free_bytes, &total, &total_free))
        DbgPrint(TAG "C: %lu MiB free of %lu MiB\n", (DWORD)(free_bytes.QuadPart >> 20), (DWORD)(total.QuadPart >> 20));
    else
        DbgPrint(TAG "GetDiskFreeSpaceEx failed (error %lu)\n", GetLastError());
}

/* The files under a directory, counted, their bytes summed; `print` lists
   those of the top level. */
static void count_files(const WCHAR *dir, DWORD *files, ULONGLONG *bytes, BOOL print)
{
    WCHAR pattern[MAX_PATH], path[MAX_PATH]; char line[300];
    WIN32_FIND_DATAW found;
    if (!join(pattern, dir, L"*")) return;
    HANDLE find = FindFirstFileW(pattern, &found);
    if (find == INVALID_HANDLE_VALUE) return;
    do {
        if (found.cFileName[0] == L'.' && (!found.cFileName[1] || (found.cFileName[1] == L'.' && !found.cFileName[2])))
            continue;
        if (!join(path, dir, found.cFileName)) continue;
        if (found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (print) DbgPrint(TAG "  dir  %s\n", narrow(path, line, sizeof(line)));
            count_files(path, files, bytes, FALSE);
        } else {
            if (print) DbgPrint(TAG "  file %s (%lu bytes)\n", narrow(path, line, sizeof(line)), found.nFileSizeLow);
            ++*files;
            *bytes += ((ULONGLONG)found.nFileSizeHigh << 32) | found.nFileSizeLow;
        }
    } while (FindNextFileW(find, &found));
    FindClose(find);
}

static void describe_dir(const WCHAR *dir, BOOL print)
{
    char line[300];
    DWORD files = 0; ULONGLONG bytes = 0;
    if (GetFileAttributesW(dir) == INVALID_FILE_ATTRIBUTES) {
        DbgPrint(TAG "%s: absent (error %lu)\n", narrow(dir, line, sizeof(line)), GetLastError());
        return;
    }
    count_files(dir, &files, &bytes, print);
    DbgPrint(TAG "%s: %lu files, %lu MiB\n", narrow(dir, line, sizeof(line)), files, (DWORD)(bytes >> 20));
}

/* The processes that came after the bench's start: each printed once when
   it appears, held by a handle, and printed again with its exit code when
   it ends. Those alive before (`elders`) are not watched. */
#define WATCHED 128
static DWORD elders[256];
static unsigned int elder_count;
static struct { DWORD pid; HANDLE handle; WCHAR name[64]; BOOL ended; } watched[WATCHED];
static unsigned int watched_count;

static BOOL is_elder(DWORD pid)
{
    for (unsigned int i = 0; i < elder_count; ++i)
        if (elders[i] == pid) return TRUE;
    return FALSE;
}
static BOOL is_watched(DWORD pid)
{
    for (unsigned int i = 0; i < watched_count; ++i)
        if (watched[i].pid == pid && !watched[i].ended) return TRUE;
    return FALSE;
}
static void note_elders(void)
{
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W entry;
    entry.dwSize = sizeof(entry);
    for (BOOL more = Process32FirstW(snapshot, &entry); more && elder_count < 256; more = Process32NextW(snapshot, &entry))
        elders[elder_count++] = entry.th32ProcessID;
    CloseHandle(snapshot);
}
/* The setup of a redistributable of Microsoft's (DirectX, Visual C++,
   .NET), by the name of its program. The installer bundles none
   (docs/compat/ghost-recon.md); one the bench sees anyway is terminated at
   once. */
static BOOL is_microsoft_redistributable(const WCHAR *name)
{
    static const WCHAR prefixes[6][10] = {L"DXSETUP", L"DSETUP", L"VCREDIST", L"VC_REDIST", L"DOTNETFX", L"NDP"};
    for (unsigned int p = 0; p < 6; ++p) {
        unsigned int i = 0;
        while (prefixes[p][i] && (name[i] == prefixes[p][i] || name[i] == prefixes[p][i] + (L'a' - L'A'))) ++i;
        if (!prefixes[p][i]) return TRUE;
    }
    return FALSE;
}
static void watch_processes(void)
{
    char a[100], b[100];
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W entry;
        entry.dwSize = sizeof(entry);
        for (BOOL more = Process32FirstW(snapshot, &entry); more; more = Process32NextW(snapshot, &entry)) {
            DWORD pid = entry.th32ProcessID;
            if (pid == GetCurrentProcessId() || is_elder(pid) || is_watched(pid) || watched_count == WATCHED) continue;
            unsigned int i = watched_count++;
            watched[i].pid = pid;
            watched[i].ended = FALSE;
            watched[i].handle = OpenProcess(PROCESS_QUERY_INFORMATION | SYNCHRONIZE, FALSE, pid);
            unsigned int n = 0;
            for (; entry.szExeFile[n] && n < 63; ++n) watched[i].name[n] = entry.szExeFile[n];
            watched[i].name[n] = 0;
            WCHAR parent[64] = L"?";
            for (unsigned int j = 0; j < watched_count; ++j)
                if (watched[j].pid == entry.th32ParentProcessID) {
                    for (n = 0; watched[j].name[n] && n < 63; ++n) parent[n] = watched[j].name[n];
                    parent[n] = 0;
                }
            DbgPrint(TAG "process: %s, PID %lu, started by PID %lu (%s)\n", narrow(watched[i].name, a, sizeof(a)), pid,
                     entry.th32ParentProcessID, narrow(parent, b, sizeof(b)));
            if (is_microsoft_redistributable(watched[i].name)) {
                HANDLE process = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
                DbgPrint(TAG "a redistributable of Microsoft's refused: %s terminated (%d)\n", a,
                         process && TerminateProcess(process, 0xDEAD));
                if (process) CloseHandle(process);
            }
        }
        CloseHandle(snapshot);
    }
    for (unsigned int i = 0; i < watched_count; ++i) {
        if (watched[i].ended || !watched[i].handle || WaitForSingleObject(watched[i].handle, 0) != WAIT_OBJECT_0)
            continue;
        DWORD code = 0;
        GetExitCodeProcess(watched[i].handle, &code);
        DbgPrint(TAG "process ended: %s, PID %lu, exit code %lx\n", narrow(watched[i].name, a, sizeof(a)), watched[i].pid,
                 code);
        CloseHandle(watched[i].handle);
        watched[i].handle = 0;
        watched[i].ended = TRUE;
    }
}
/* Ends every watched process still running. */
static void terminate_watched(void)
{
    char a[100];
    for (unsigned int i = 0; i < watched_count; ++i) {
        if (watched[i].ended) continue;
        HANDLE process = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, watched[i].pid);
        if (!process) continue;
        DbgPrint(TAG "still running: %s, PID %lu: terminated\n", narrow(watched[i].name, a, sizeof(a)), watched[i].pid);
        TerminateProcess(process, 0xDEAD);
        WaitForSingleObject(process, 5000);
        CloseHandle(process);
    }
    watch_processes();
}

/* The visible top-level windows of the other processes, and the texts of a
   dialog's controls: printed when they change. */
static DWORD windows_seen;
static BOOL CALLBACK print_child(HWND child, LPARAM count)
{
    WCHAR title[200], class_name[32]; char line[240], c[40];
    if (++*(int *)count > 24) return FALSE;
    if (!IsWindowVisible(child) || GetWindowTextW(child, title, 200) <= 0) return TRUE;
    GetClassNameW(child, class_name, 32);
    DbgPrint(TAG "   control %d (%s): %s\n", GetDlgCtrlID(child), narrow(class_name, c, sizeof(c)),
             narrow(title, line, sizeof(line)));
    return TRUE;
}
static BOOL CALLBACK sum_window(HWND window, LPARAM sum)
{
    WCHAR title[64];
    DWORD pid = 0;
    RECT rect;
    GetWindowThreadProcessId(window, &pid);
    if (!IsWindowVisible(window) || pid == GetCurrentProcessId()) return TRUE;
    DWORD hash = (DWORD)(ULONG_PTR)window;
    int n = GetWindowTextW(window, title, 64);
    for (int i = 0; i < n; ++i) hash = hash * 31 + title[i];
    /* A game window that changes its size (the switch to its mode) counts. */
    if (GetWindowRect(window, &rect)) hash = hash * 31 + (DWORD)(rect.right - rect.left) * 7 + (DWORD)(rect.bottom - rect.top);
    *(DWORD *)sum += hash;
    return TRUE;
}
static BOOL is_dialog(HWND window)
{
    WCHAR class_name[16];
    return GetClassNameW(window, class_name, 16) == 6 && class_name[0] == L'#' && class_name[1] == L'3' &&
           class_name[2] == L'2' && class_name[3] == L'7' && class_name[4] == L'7' && class_name[5] == L'0';
}
static BOOL CALLBACK print_window(HWND window, LPARAM unused)
{
    WCHAR title[160], class_name[64]; char a[200], b[80];
    DWORD pid = 0;
    RECT rect;
    (void)unused;
    GetWindowThreadProcessId(window, &pid);
    if (!IsWindowVisible(window) || pid == GetCurrentProcessId()) return TRUE;
    title[0] = class_name[0] = 0;
    GetWindowTextW(window, title, 160);
    GetClassNameW(window, class_name, 64);
    GetWindowRect(window, &rect);
    DbgPrint(TAG "window: PID %lu, class %s, \"%s\", %ldx%ld at (%ld,%ld)\n", pid, narrow(class_name, b, sizeof(b)),
             narrow(title, a, sizeof(a)), rect.right - rect.left, rect.bottom - rect.top, rect.left, rect.top);
    int children = 0;
    if (is_dialog(window)) EnumChildWindows(window, print_child, (LPARAM)&children);
    return TRUE;
}
static BOOL windows_changed(void)
{
    DWORD sum = 0;
    EnumWindows(sum_window, (LPARAM)&sum);
    if (sum == windows_seen) return FALSE;
    windows_seen = sum;
    return TRUE;
}
static void print_windows(void)
{
    EnumWindows(print_window, 0);
}

/* Runs the installer silently until it ends, `limit` seconds at most, its
   log in INSTALL_LOG. Returns its exit code. */
static DWORD run_installer(DWORD limit)
{
    /* Static: CreateProcessW writes into it, and a copy on the stack would
       need memcpy. */
    static WCHAR command[] = L"\"" INSTALLER L"\" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /DIR=\"" GAME_DIR
                      L"\" /LOG=\"" INSTALL_LOG L"\"";
    char line[400];
    STARTUPINFOW startup = {0}; PROCESS_INFORMATION process = {0};
    startup.cb = sizeof(startup); startup.lpDesktop = L"WinSta0\\Default";
    DWORD started = GetTickCount();
    DbgPrint(TAG "installer: %s\n", narrow(command, line, sizeof(line)));
    if (!CreateProcessW(INSTALLER, command, 0, 0, FALSE, 0, 0, GOG, &startup, &process)) {
        DbgPrint(TAG "the installer did not start (error %lu)\n", GetLastError());
        return 0xFFFFFFFF;
    }
    DbgPrint(TAG "installer started: PID %lu\n", process.dwProcessId);
    DWORD seconds = 0, next_report = 60;
    for (;;) {
        watch_processes();
        if (windows_changed()) {
            DbgPrint(TAG "the windows after %lu s:\n", seconds);
            print_windows();
        }
        if (WaitForSingleObject(process.hProcess, 1000) == WAIT_OBJECT_0) break;
        seconds = (GetTickCount() - started) / 1000;
        if (seconds >= next_report) {
            DbgPrint(TAG "still installing after %lu s\n", seconds);
            print_free_room();
            next_report = seconds + 60;
        }
        if (seconds >= limit) {
            DbgPrint(TAG "the installer still running after %lu s: the windows, then terminated\n", seconds);
            print_windows();
            break;
        }
    }
    DWORD code = 0;
    if (WaitForSingleObject(process.hProcess, 0) != WAIT_OBJECT_0) TerminateProcess(process.hProcess, 0xDEAD);
    WaitForSingleObject(process.hProcess, 10000);
    GetExitCodeProcess(process.hProcess, &code);
    DbgPrint(TAG "installer ended: exit code %lx after %lu s\n", code, (GetTickCount() - started) / 1000);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    /* What the installer started ends on its own. */
    for (int i = 0; i < 30; ++i) {
        watch_processes();
        Sleep(1000);
    }
    terminate_watched();
    return code;
}

/* A line of the log worth printing whatever its place: an error, what the
   installer ran. */
static BOOL notable(const char *line, unsigned int n)
{
    static const char *const words[] = {"rror", "ailed", "xception", "bort", "xecut", "Running", "xit code"};
    for (unsigned int w = 0; w < sizeof words / sizeof words[0]; ++w)
        for (unsigned int i = 0; i < n; ++i) {
            unsigned int k = 0;
            while (words[w][k] && i + k < n && line[i + k] == words[w][k]) ++k;
            if (!words[w][k]) return TRUE;
        }
    return FALSE;
}

/* The installer's log: its notable lines (40 at most), then its last 60. */
static void print_install_log(void)
{
    HANDLE file = CreateFileW(INSTALL_LOG, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, 0, 0);
    if (file == INVALID_HANDLE_VALUE) {
        DbgPrint(TAG "no installer's log (error %lu)\n", GetLastError());
        return;
    }
    DWORD size = GetFileSize(file, 0), got = 0;
    char *text = size != INVALID_FILE_SIZE ? LocalAlloc(LMEM_FIXED, size + 1) : 0;
    if (!text || !ReadFile(file, text, size, &got, 0)) {
        DbgPrint(TAG "the installer's log, %lu bytes, unread (error %lu)\n", size, GetLastError());
        CloseHandle(file);
        return;
    }
    CloseHandle(file);
    text[got] = 0;
    DWORD lines = 0;
    for (DWORD i = 0; i < got; ++i) lines += text[i] == '\n';
    DbgPrint(TAG "the installer's log: %lu bytes, %lu lines; its notable lines:\n", got, lines);
    DWORD printed = 0, line = 0;
    for (DWORD start = 0, i = 0; i <= got; ++i) {
        if (i < got && text[i] != '\n') continue;
        unsigned int n = i - start;
        while (n && (text[start + n - 1] == '\r')) --n;
        BOOL last = line + 60 >= lines;
        if (last || (notable(text + start, n) && printed < 40)) {
            DbgPrint(TAG "  log %lu: %.*s\n", line + 1, (int)(n > 220 ? 220 : n), text + start);
            if (!last) ++printed;
        }
        ++line;
        start = i + 1;
    }
    LocalFree(text);
}

/* The registry key `path` under HKLM: there or not. */
typedef LONG(WINAPI *RegOpenKeyExWFn)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);
typedef LONG(WINAPI *RegCloseKeyFn)(HKEY);
static void report_key(const WCHAR *path)
{
    char line[200];
    HMODULE advapi32 = LoadLibraryW(L"advapi32.dll");
    RegOpenKeyExWFn open_key = (RegOpenKeyExWFn)(void *)GetProcAddress(advapi32, "RegOpenKeyExW");
    RegCloseKeyFn close_key = (RegCloseKeyFn)(void *)GetProcAddress(advapi32, "RegCloseKey");
    HKEY key = 0;
    LONG status = open_key ? open_key(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &key) : -1;
    DbgPrint(TAG "HKLM\\%s: %s (%ld)\n", narrow(path, line, sizeof(line)), status ? "absent" : "there", status);
    if (!status) close_key(key);
}

/* The service secdrv, SafeDisc's driver: SECDRV_ABSENT only when the
   service manager says it has no such service (ERROR_SERVICE_DOES_NOT_EXIST);
   SECDRV_UNKNOWN when it cannot tell. */
enum secdrv { SECDRV_ABSENT, SECDRV_THERE, SECDRV_UNKNOWN };
#define GRGOG_ERROR_SERVICE_DOES_NOT_EXIST 1060
typedef SC_HANDLE(WINAPI *OpenSCManagerWFn)(LPCWSTR, LPCWSTR, DWORD);
typedef SC_HANDLE(WINAPI *OpenServiceWFn)(SC_HANDLE, LPCWSTR, DWORD);
typedef BOOL(WINAPI *QueryServiceStatusFn)(SC_HANDLE, LPSERVICE_STATUS);
typedef BOOL(WINAPI *CloseServiceHandleFn)(SC_HANDLE);
static enum secdrv secdrv_service(const char *when)
{
    HMODULE advapi32 = LoadLibraryW(L"advapi32.dll");
    OpenSCManagerWFn open_manager = (OpenSCManagerWFn)(void *)GetProcAddress(advapi32, "OpenSCManagerW");
    OpenServiceWFn open_service = (OpenServiceWFn)(void *)GetProcAddress(advapi32, "OpenServiceW");
    QueryServiceStatusFn query = (QueryServiceStatusFn)(void *)GetProcAddress(advapi32, "QueryServiceStatus");
    CloseServiceHandleFn close_handle = (CloseServiceHandleFn)(void *)GetProcAddress(advapi32, "CloseServiceHandle");
    SC_HANDLE manager = open_manager ? open_manager(0, 0, SC_MANAGER_CONNECT) : 0;
    if (!manager) {
        DbgPrint(TAG "service secdrv %s: unknown, no service manager (error %lu)\n", when, GetLastError());
        return SECDRV_UNKNOWN;
    }
    SC_HANDLE service = open_service(manager, L"secdrv", SERVICE_QUERY_STATUS);
    if (!service) {
        DWORD error = GetLastError();
        BOOL absent = error == GRGOG_ERROR_SERVICE_DOES_NOT_EXIST;
        DbgPrint(TAG "service secdrv %s: %s (error %lu)\n", when, absent ? "absent" : "unknown", error);
        close_handle(manager);
        return absent ? SECDRV_ABSENT : SECDRV_UNKNOWN;
    }
    SERVICE_STATUS status = {0};
    BOOL queried = query(service, &status);
    DbgPrint(TAG "service secdrv %s: there, state %lu (%d)\n", when, status.dwCurrentState, queried);
    close_handle(service);
    close_handle(manager);
    return SECDRV_THERE;
}

/* The section names of the PE image `path`, printed; FALSE if one starts
   with "stxt" (SafeDisc's loader) or the image cannot be read. */
static BOOL sections_without_stxt(const WCHAR *path)
{
    static BYTE head[4096];
    char line[200], names[200];
    DWORD got = 0;
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    if (file == INVALID_HANDLE_VALUE) {
        DbgPrint(TAG "%s: unread (error %lu)\n", narrow(path, line, sizeof(line)), GetLastError());
        return FALSE;
    }
    DWORD size = GetFileSize(file, 0);
    BOOL read = ReadFile(file, head, sizeof(head), &got, 0);
    CloseHandle(file);
    DWORD pe = got >= 0x40 ? *(DWORD *)(head + 0x3C) : 0;
    if (!read || head[0] != 'M' || head[1] != 'Z' || pe + 24 > got || *(DWORD *)(head + pe) != 0x4550) {
        DbgPrint(TAG "%s: not a PE image\n", narrow(path, line, sizeof(line)));
        return FALSE;
    }
    WORD count = *(WORD *)(head + pe + 6), optional = *(WORD *)(head + pe + 20);
    DWORD table = pe + 24 + optional, at = 0;
    BOOL stxt = FALSE;
    for (WORD i = 0; i < count && table + 40 * (i + 1) <= got && at + 10 < sizeof(names); ++i) {
        const BYTE *name = head + table + 40 * i;
        if (at) names[at++] = ' ';
        for (int k = 0; k < 8 && name[k]; ++k) names[at++] = (char)name[k];
        stxt |= name[0] == 's' && name[1] == 't' && name[2] == 'x' && name[3] == 't';
    }
    names[at] = 0;
    DbgPrint(TAG "%s: %lu bytes, %u sections: %s\n", narrow(path, line, sizeof(line)), size, count, names);
    return !stxt;
}

/* SafeDisc's files in the game's directory and the system's drivers:
   printed; TRUE if one is there. */
static BOOL safedisc_files(void)
{
    static const WCHAR *const files[] = {
        GAME_DIR L"\\secdrv.sys", GAME_DIR L"\\drvmgt.dll", GAME_DIR L"\\00000001.TMP",
        L"C:\\WINDOWS\\system32\\drivers\\secdrv.sys",
    };
    char line[200];
    BOOL any = FALSE;
    for (unsigned int i = 0; i < sizeof files / sizeof files[0]; ++i) {
        BOOL there = GetFileAttributesW(files[i]) != INVALID_FILE_ATTRIBUTES;
        DbgPrint(TAG "SafeDisc's %s: %s\n", narrow(files[i], line, sizeof(line)), there ? "there" : "absent");
        any |= there;
    }
    return any;
}

/* The dbghelp.dll that the installation puts in the game's directory, a
   library of Microsoft's that conflicts with the system's: renamed
   dbghelp.old.dll before the game's first start (docs/compat/ghost-recon.md),
   then checked absent. FALSE if it is still there. */
#define DBGHELP GAME_DIR L"\\dbghelp.dll"
static BOOL put_away_dbghelp(void)
{
    if (GetFileAttributesW(DBGHELP) != INVALID_FILE_ATTRIBUTES) {
        BOOL moved = MoveFileW(DBGHELP, GAME_DIR L"\\dbghelp.old.dll");
        DbgPrint(TAG "dbghelp.dll renamed dbghelp.old.dll: %d (error %lu)\n", moved, moved ? 0 : GetLastError());
    }
    BOOL absent = GetFileAttributesW(DBGHELP) == INVALID_FILE_ATTRIBUTES;
    DbgPrint(TAG "dbghelp.dll in the game's directory: %s\n", absent ? "absent" : "still there");
    return absent;
}

/* The first of `watched` that the game started (`run_game`): a visible
   window of one of them is the game's. */
static unsigned int game_first = WATCHED;
static BOOL CALLBACK find_game_window(HWND window, LPARAM found)
{
    DWORD pid = 0;
    GetWindowThreadProcessId(window, &pid);
    if (!IsWindowVisible(window)) return TRUE;
    for (unsigned int i = game_first; i < watched_count; ++i)
        if (watched[i].pid == pid && !watched[i].ended) {
            *(HWND *)found = window;
            return FALSE;
        }
    return TRUE;
}

/* Starts the game as its shortcut would, in its directory, with -nointro
   (`docs/compat/ghost-recon.md`), and watches it for `limit` seconds: its
   processes, its windows, its dialogs, unanswered. */
static void run_game(DWORD limit)
{
    static WCHAR command[] = L"\"" GAME L"\" -nointro";
    char a[200], b[80];
    STARTUPINFOW startup = {0}; PROCESS_INFORMATION process = {0};
    startup.cb = sizeof(startup); startup.lpDesktop = L"WinSta0\\Default";
    DWORD started = GetTickCount(), next_report = 60;
    game_first = watched_count;
    if (!CreateProcessW(GAME, command, 0, 0, FALSE, 0, 0, GAME_DIR, &startup, &process)) {
        DbgPrint(TAG "the game did not start (error %lu)\n", GetLastError());
        return;
    }
    DbgPrint(TAG "game started: PID %lu\n", process.dwProcessId);
    BOOL ended = FALSE;
    HWND shown = 0;
    for (DWORD seconds = 0; seconds < limit; seconds = (GetTickCount() - started) / 1000) {
        watch_processes();
        if (windows_changed()) {
            DbgPrint(TAG "the windows after %lu s:\n", seconds);
            print_windows();
            if (!shown) {
                EnumWindows(find_game_window, (LPARAM)&shown);
                if (shown) {
                    WCHAR title[160] = {0}, class_name[64] = {0};
                    GetWindowTextW(shown, title, 160);
                    GetClassNameW(shown, class_name, 64);
                    DbgPrint(TAG "the game shows a window after %lu s: class %s, \"%s\"\n", seconds,
                             narrow(class_name, b, sizeof(b)), narrow(title, a, sizeof(a)));
                }
            }
        }
        if (seconds >= next_report) {
            DbgPrint(TAG "the game still running after %lu s\n", seconds);
            next_report = seconds + 60;
        }
        if (WaitForSingleObject(process.hProcess, 1000) == WAIT_OBJECT_0) {
            ended = TRUE;
            break;
        }
    }
    DWORD code = 0;
    GetExitCodeProcess(process.hProcess, &code);
    if (ended) DbgPrint(TAG "game ended: exit code %lx after %lu s\n", code, (GetTickCount() - started) / 1000);
    else DbgPrint(TAG "game still running after %lu s\n", limit);
    if (!shown) DbgPrint(TAG "BLOCKED: no window of the game in %lu s\n", (GetTickCount() - started) / 1000);
    for (int i = 0; i < 10; ++i) {
        watch_processes();
        Sleep(1000);
    }
    if (windows_changed()) print_windows();
    terminate_watched();
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
}

DWORD WINAPI GuiStartup(void)
{
    char line[300];
    WCHAR temp[MAX_PATH];
    BOOL session = in_session();
    if (!session) app_desktop();
    DbgPrint(TAG "the bench starts%s\n", session ? " in the user's session" : "");
    if (GetEnvironmentVariableW(L"TEMP", temp, MAX_PATH)) DbgPrint(TAG "TEMP=%s\n", narrow(temp, line, sizeof(line)));
    print_free_room();
    describe_dir(GOG, TRUE);
    secdrv_service("before the installation");
    note_elders();
    run_installer(INSTALL_SECONDS);
    print_install_log();
    print_free_room();
    describe_dir(GAME_DIR, TRUE);
    report_key(L"SOFTWARE\\GOG.com\\Games\\1207658751");
    report_key(L"SOFTWARE\\Red Storm Entertainment\\Ghost Recon");
    if (GetFileAttributesW(GAME) == INVALID_FILE_ATTRIBUTES) {
        DbgPrint(TAG "not installed: %s (error %lu)\n", narrow(GAME, line, sizeof(line)), GetLastError());
    } else {
        DbgPrint(TAG "installed: %s\n", narrow(GAME, line, sizeof(line)));
        BOOL clean = sections_without_stxt(GAME);
        DbgPrint(TAG "GhostRecon.exe %s\n", clean ? "has no stxt section" : "STOP: has an stxt section, or is unread");
        enum secdrv service = secdrv_service("after the installation");
        BOOL files = safedisc_files();
        if (!clean || service != SECDRV_ABSENT) {
            DbgPrint(TAG "STOP: SafeDisc's loader or its service: the game is not started\n");
        } else if (files && !START_BESIDE_SAFEDISC_FILES) {
            DbgPrint(TAG "STOP: SafeDisc's files are in the game's directory: the game is not started\n");
        } else if (!put_away_dbghelp()) {
            DbgPrint(TAG "FAIL: dbghelp.dll is still in the game's directory: the game is not started\n");
        } else {
            run_game(GAME_SECONDS);
            secdrv_service("after the game");
        }
    }
    DbgPrint(TAG "report done\n");
    ExitProcess(0);
    return 0;
}
