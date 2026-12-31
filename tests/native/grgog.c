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
   without the stxt sections of SafeDisc's loader, the very file of the
   installer (its size and MD5, read in the installer's index), and no
   secdrv service. It reports SafeDisc's files that the installation leaves
   in the game's directory (drvmgt.dll, secdrv.sys, 00000001.TMP), left as
   GOG ships them, and renames the dbghelp.dll of Microsoft's that it puts
   there, as for the CD. While the game runs and at its end, the secdrv
   service must stay absent and drvmgt.dll unloaded in the game's
   processes: either would be SafeDisc in use, and the run fails there
   (docs/compat/ghost-recon.md). It logs the
   processes that come and go (the installer's, GOG's scriptInterpreter,
   what the game starts), their exit codes, the windows on the screen and
   the texts of the dialogs. The kernel logs each service without a handler
   at its first call and each exception that ends a process; the scenario's
   markers say how far the game goes. */
#include "app_probe.h"
#include "dialog_watch.h"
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
/* Installed files as the installer carries them: their size and MD5, which
   the installer's index gives (after_install, or before_install for a file
   GOG's code joins from its parts) and its decompressed data has.
   GhostRecon.exe first, then the largest files and a mission's map: a file
   that is not the installer's says the game's executable changed, or the
   disk read or wrote it wrong (docs/compat/ghost-recon.md). */
static const struct { const WCHAR *path; DWORD size; const char *md5; } installed[] = {
    {L"GhostRecon.exe", 6402084, "b520f5ae90916a45b27871a3cff20e8f"},
    {L"Data\\Video\\outro.avi", 81957354, "f858d92f222ccad3ad3fa0839c1bdc1a"},
    {L"Data\\Video\\intro.avi", 17981414, "970c878abc1a08ae5f8d4b869d1a2156"},
    {L"Mods\\Origmiss\\Sound\\Music\\kitmusic.wav", 16315460, "31791a33e778d30bc136e3edacd631ee"},
    {L"Mods\\Origmiss\\Map\\m13_Airbase\\m13_airbase.map", 6656018, "758e83ad3fb47ffb831fb8e6e463a513"},
};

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

/* A dialog of the installer's up this long stops the bench: started with
   /VERYSILENT /SUPPRESSMSGBOXES, it shows none that somebody answers. */
#define DIALOG_SECONDS 30
static BOOL installer_stuck;

/* Runs the installer silently until it ends, `limit` seconds at most, its
   log in INSTALL_LOG. Returns its exit code; `installer_stuck` is set when a
   dialog stopped it. */
static DWORD run_installer(DWORD limit)
{
    struct dialog_watch watch = {0};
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
        HWND dialog = waiting_dialog(&watch, is_watched, DIALOG_SECONDS * 1000);
        if (dialog) {
            DbgPrint(TAG "a dialog up for %d s, which nobody answers: the installer terminated\n", DIALOG_SECONDS);
            print_window(dialog, 0);
            installer_stuck = TRUE;
            break;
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
   SECDRV_UNKNOWN when it cannot tell. Printed, but with a NULL `when` only if
   it is not absent. */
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
    BOOL quiet = !when;
    if (quiet) when = "while the game runs";
    if (!manager) {
        DbgPrint(TAG "service secdrv %s: unknown, no service manager (error %lu)\n", when, GetLastError());
        return SECDRV_UNKNOWN;
    }
    SC_HANDLE service = open_service(manager, L"secdrv", SERVICE_QUERY_STATUS);
    if (!service) {
        DWORD error = GetLastError();
        BOOL absent = error == GRGOG_ERROR_SERVICE_DOES_NOT_EXIST;
        if (!quiet || !absent) DbgPrint(TAG "service secdrv %s: %s (error %lu)\n", when, absent ? "absent" : "unknown", error);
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

/* MD5 (RFC 1321), for the installer's hash of GhostRecon.exe. */
struct md5 { DWORD state[4]; ULONGLONG bytes; BYTE block[64]; };
static DWORD md5_rotate(DWORD x, int n) { return (x << n) | (x >> (32 - n)); }
static void md5_block(DWORD state[4], const BYTE *block)
{
    static const DWORD k[64] = {
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    };
    static const BYTE r[16] = {7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21};
    DWORD m[16], a = state[0], b = state[1], c = state[2], d = state[3];
    for (int i = 0; i < 16; ++i)
        m[i] = block[4 * i] | (DWORD)block[4 * i + 1] << 8 | (DWORD)block[4 * i + 2] << 16 | (DWORD)block[4 * i + 3] << 24;
    for (int i = 0; i < 64; ++i) {
        DWORD f;
        int g;
        if (i < 16) f = (b & c) | (~b & d), g = i;
        else if (i < 32) f = (d & b) | (~d & c), g = (5 * i + 1) % 16;
        else if (i < 48) f = b ^ c ^ d, g = (3 * i + 5) % 16;
        else f = c ^ (b | ~d), g = (7 * i) % 16;
        DWORD t = d;
        d = c;
        c = b;
        b += md5_rotate(a + f + k[i] + m[g], r[(i / 16) * 4 + i % 4]);
        a = t;
    }
    state[0] += a, state[1] += b, state[2] += c, state[3] += d;
}
static void md5_start(struct md5 *h)
{
    h->state[0] = 0x67452301, h->state[1] = 0xefcdab89, h->state[2] = 0x98badcfe, h->state[3] = 0x10325476;
    h->bytes = 0;
}
static void md5_add(struct md5 *h, const BYTE *data, DWORD size)
{
    for (DWORD i = 0; i < size; ++i) {
        h->block[h->bytes++ % 64] = data[i];
        if (h->bytes % 64 == 0) md5_block(h->state, h->block);
    }
}
static void md5_end(struct md5 *h, BYTE out[16])
{
    ULONGLONG bits = h->bytes * 8;
    static const BYTE one = 0x80, zero = 0;
    md5_add(h, &one, 1);
    while (h->bytes % 64 != 56) md5_add(h, &zero, 1);
    for (int i = 0; i < 8; ++i) {
        BYTE b = (BYTE)(bits >> (8 * i));
        md5_add(h, &b, 1);
    }
    for (int i = 0; i < 16; ++i) out[i] = (BYTE)(h->state[i / 4] >> (8 * (i % 4)));
}

/* The size and MD5 of the installed file `installed[which]` against the
   installer's: printed; TRUE if both are the same. */
static BOOL the_installers_file(unsigned int which)
{
    static BYTE buffer[65536];
    char line[200], hex[33];
    struct md5 hash;
    BYTE digest[16];
    WCHAR path[MAX_PATH];
    DWORD got = 0, size = 0, started = GetTickCount();
    if (!join(path, GAME_DIR, installed[which].path)) return FALSE;
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    if (file == INVALID_HANDLE_VALUE) {
        DbgPrint(TAG "%s: unread (error %lu)\n", narrow(path, line, sizeof(line)), GetLastError());
        return FALSE;
    }
    md5_start(&hash);
    while (ReadFile(file, buffer, sizeof(buffer), &got, 0) && got) {
        md5_add(&hash, buffer, got);
        size += got;
    }
    CloseHandle(file);
    md5_end(&hash, digest);
    BOOL same = size == installed[which].size;
    for (int i = 0; i < 16; ++i) {
        static const char digits[] = "0123456789abcdef";
        hex[2 * i] = digits[digest[i] >> 4], hex[2 * i + 1] = digits[digest[i] & 15];
        same &= hex[2 * i] == installed[which].md5[2 * i] && hex[2 * i + 1] == installed[which].md5[2 * i + 1];
    }
    hex[32] = 0;
    DbgPrint(TAG "%s: %lu bytes, MD5 %s: %s (read in %lu ms)\n", narrow(installed[which].path, line, sizeof(line)), size,
             hex, same ? "the installer's" : "NOT the installer's", GetTickCount() - started);
    return same;
}

/* The modules of the process `process` (its PEB's loader list, read from
   this process): `*count` set to their number; TRUE if one is drvmgt.dll,
   SafeDisc's. With `print`, their names are printed. */
__declspec(dllimport) LONG __stdcall NtQueryInformationProcess(HANDLE process, DWORD class, void *information,
                                                               DWORD length, DWORD *result_length);
typedef BOOL(WINAPI *ReadProcessMemoryFn)(HANDLE, LPCVOID, LPVOID, SIZE_T, SIZE_T *);
static BOOL loads_drvmgt(HANDLE process, DWORD *count, BOOL print)
{
    static ReadProcessMemoryFn read_memory;
    if (!read_memory)
        read_memory = (ReadProcessMemoryFn)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "ReadProcessMemory");
    struct { LONG status; DWORD peb, affinity, priority, pid, parent; } basic = {0};
    DWORD ldr = 0, link = 0, head, entry[13];
    WCHAR name[64];
    char a[80];
    BOOL drvmgt = FALSE;
    *count = 0;
    if (!read_memory || NtQueryInformationProcess(process, 0 /* ProcessBasicInformation */, &basic, sizeof basic, 0) < 0 ||
        !basic.peb || !read_memory(process, (void *)(basic.peb + 0x0C), &ldr, 4, 0) || !ldr ||
        !read_memory(process, (void *)(ldr + 0x0C), &link, 4, 0))
        return FALSE;
    head = ldr + 0x0C;
    /* LDR_DATA_TABLE_ENTRY: BaseDllName (a UNICODE_STRING) at 0x2C. */
    for (unsigned int n = 0; link && link != head && n < 512; ++n) {
        if (!read_memory(process, (void *)link, entry, sizeof entry, 0)) break;
        WORD length = (WORD)(entry[11] & 0xFFFF);
        if (length > sizeof name - 2) length = sizeof name - 2;
        if (!read_memory(process, (void *)entry[12], name, length, 0)) break;
        name[length / 2] = 0;
        static const WCHAR target[] = L"drvmgt.dll";
        BOOL same = length / 2 == sizeof target / 2 - 1;
        for (unsigned int i = 0; same && target[i]; ++i) {
            WCHAR c = name[i] >= 'A' && name[i] <= 'Z' ? (WCHAR)(name[i] + 32) : name[i];
            same = c == target[i];
        }
        drvmgt |= same;
        if (print) DbgPrint(TAG "  module %s at %lx\n", narrow(name, a, sizeof(a)), entry[6]);
        ++*count;
        link = entry[0];
    }
    return drvmgt;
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

/* SafeDisc in use while the game runs: drvmgt.dll loaded in one of the
   processes the game started (its modules printed when their number
   changes, and once if they cannot be read: the check would be blind), or
   the service secdrv there or unknown (checked every 10 s). Printed as the
   run's failure; TRUE if so. */
static DWORD game_modules = (DWORD)-1;
static BOOL safedisc_in_use(HANDLE game, DWORD seconds, BOOL check_service)
{
    char a[80];
    DWORD count = 0;
    if (loads_drvmgt(game, &count, FALSE)) {
        DbgPrint(TAG "FAIL: SafeDisc in use: drvmgt.dll loaded in GhostRecon.exe after %lu s\n", seconds);
        loads_drvmgt(game, &count, TRUE);
        return TRUE;
    }
    if (count != game_modules && (count || game_modules == (DWORD)-1)) {
        DbgPrint(TAG "the game's modules: %lu after %lu s%s\n", count, seconds, count ? ":" : ", none read");
        loads_drvmgt(game, &count, TRUE);
        game_modules = count;
    }
    for (unsigned int i = game_first; i < watched_count; ++i) {
        if (watched[i].ended) continue;
        HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, watched[i].pid);
        BOOL drvmgt = process && loads_drvmgt(process, &count, FALSE);
        if (process) CloseHandle(process);
        if (drvmgt) {
            DbgPrint(TAG "FAIL: SafeDisc in use: drvmgt.dll loaded in %s, PID %lu, after %lu s\n",
                     narrow(watched[i].name, a, sizeof(a)), watched[i].pid, seconds);
            return TRUE;
        }
    }
    if (check_service && secdrv_service(0) != SECDRV_ABSENT) {
        DbgPrint(TAG "FAIL: SafeDisc in use: the service secdrv while the game runs, after %lu s\n", seconds);
        return TRUE;
    }
    return FALSE;
}

/* Starts the game as its shortcut would, in its directory, with -nointro
   (`docs/compat/ghost-recon.md`), and watches it for `limit` seconds: its
   processes, its windows, its dialogs, unanswered, and SafeDisc
   (`safedisc_in_use`), which ends the run. */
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
    BOOL ended = FALSE, safedisc = FALSE;
    HWND shown = 0;
    DWORD next_service = 0;
    for (DWORD seconds = 0; seconds < limit; seconds = (GetTickCount() - started) / 1000) {
        watch_processes();
        if (safedisc_in_use(process.hProcess, seconds, seconds >= next_service)) {
            safedisc = TRUE;
            break;
        }
        if (seconds >= next_service) next_service = seconds + 10;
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
    DWORD code = 0, seconds = (GetTickCount() - started) / 1000;
    GetExitCodeProcess(process.hProcess, &code);
    if (!safedisc) safedisc = safedisc_in_use(process.hProcess, seconds, TRUE);
    if (safedisc) DbgPrint(TAG "the game is ended: SafeDisc in use (docs/compat/ghost-recon.md)\n");
    else if (ended) DbgPrint(TAG "game ended: exit code %lx after %lu s\n", code, seconds);
    else DbgPrint(TAG "game still running after %lu s\n", limit);
    if (!shown && !safedisc) DbgPrint(TAG "BLOCKED: no window of the game in %lu s\n", seconds);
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
    app_no_error_boxes();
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
    if (installer_stuck) {
        DbgPrint(TAG "FAIL: the installer stopped on a dialog: the game is not started\n");
    } else if (GetFileAttributesW(GAME) == INVALID_FILE_ATTRIBUTES) {
        DbgPrint(TAG "FAIL: not installed: %s (error %lu)\n", narrow(GAME, line, sizeof(line)), GetLastError());
    } else {
        DbgPrint(TAG "installed: %s\n", narrow(GAME, line, sizeof(line)));
        BOOL clean = sections_without_stxt(GAME);
        DbgPrint(TAG "GhostRecon.exe %s\n", clean ? "has no stxt section" : "STOP: has an stxt section, or is unread");
        BOOL same = the_installers_file(0), intact = TRUE;
        for (unsigned int i = 1; i < sizeof installed / sizeof installed[0]; ++i) intact &= the_installers_file(i);
        enum secdrv service = secdrv_service("after the installation");
        if (safedisc_files()) DbgPrint(TAG "SafeDisc's files left as GOG ships them\n");
        if (!clean || service != SECDRV_ABSENT) {
            DbgPrint(TAG "STOP: SafeDisc's loader or its service: the game is not started\n");
        } else if (!same) {
            DbgPrint(TAG "STOP: GhostRecon.exe is not the installer's: the game is not started\n");
        } else if (!intact) {
            DbgPrint(TAG "STOP: an installed file is not the installer's, the disk is suspect: the game is not started\n");
        } else if (!put_away_dbghelp()) {
            DbgPrint(TAG "FAIL: dbghelp.dll is still in the game's directory: the game is not started\n");
        } else {
            run_game(GAME_SECONDS);
            if (secdrv_service("after the game") != SECDRV_ABSENT)
                DbgPrint(TAG "FAIL: SafeDisc in use: the service secdrv after the game\n");
        }
    }
    DbgPrint(TAG "report done\n");
    ExitProcess(0);
    return 0;
}
