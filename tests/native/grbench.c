/* The Ghost Recon bench (docs/compat/ghost-recon.md): the maintainer's CD
   of 2001, its files in C:\GRECON (`requires = ghost-recon`), installed by
   its own InstallShield 6 then started, up to SafeDisc's check. It runs as
   the shell of the logged-on user (a scenario's `session`), on the user's
   desktop, under the user's token, with lsass and the user's profile.

   It judges nothing and works around nothing: it starts Setup.exe as a
   person would from the CD's directory, answers each page of the wizard
   that waits by its default button (DM_GETDEFID: Next, Yes, Finish; a
   dialog without one, a progress bar with only Cancel, waits), then
   starts the game the installation made with -nointro and watches it. It
   logs the processes that come and go (InstallShield's engine, what the
   game starts), their exit codes, the windows on the screen and the texts
   of the dialogs: SafeDisc's message is one of them. The kernel logs each
   service without a handler at its first call and each exception that ends
   a process; the scenario's markers say how far the game goes. */
#include "app_probe.h"
#include <tlhelp32.h>

#define TAG "[grbench] "
#define CD L"C:\\GRECON"
#define GAME_DIR L"C:\\Program Files\\Red Storm Entertainment\\Ghost Recon"
#define GAME GAME_DIR L"\\GhostRecon.exe"
/* How long the installation may take, and the game run before the bench
   ends it. */
#define INSTALL_SECONDS 11000
#define GAME_SECONDS 240
/* How long a dialog waits unchanged before the bench answers it, and how
   many it answers at most. */
#define ANSWER_AFTER_SECONDS 10
#define MAX_ANSWERS 16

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
    unsigned int n = wlength(dir);
    if (n + 3 >= MAX_PATH) return;
    for (unsigned int i = 0; i < n; ++i) pattern[i] = dir[i];
    pattern[n] = L'\\'; pattern[n + 1] = L'*'; pattern[n + 2] = 0;
    HANDLE find = FindFirstFileW(pattern, &found);
    if (find == INVALID_HANDLE_VALUE) return;
    do {
        if (found.cFileName[0] == L'.' && (!found.cFileName[1] || (found.cFileName[1] == L'.' && !found.cFileName[2])))
            continue;
        unsigned int m = wlength(found.cFileName);
        if (n + 1 + m >= MAX_PATH) continue;
        for (unsigned int i = 0; i < n; ++i) path[i] = dir[i];
        path[n] = L'\\';
        for (unsigned int i = 0; i <= m; ++i) path[n + 1 + i] = found.cFileName[i];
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
/* DXSETUP.EXE or DSETUP*: the DirectX redistributable's setup. directx8\
   is not on the disk; one the bench sees anyway is terminated at once. */
static BOOL is_directx_setup(const WCHAR *name)
{
    static const WCHAR prefixes[2][8] = {L"DXSETUP", L"DSETUP"};
    for (unsigned int p = 0; p < 2; ++p) {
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
            if (is_directx_setup(watched[i].name)) {
                HANDLE process = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
                DbgPrint(TAG "DirectX setup refused: %s terminated (%d)\n", a,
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
    GetWindowThreadProcessId(window, &pid);
    if (!IsWindowVisible(window) || pid == GetCurrentProcessId()) return TRUE;
    DWORD hash = (DWORD)(ULONG_PTR)window;
    int n = GetWindowTextW(window, title, 64);
    for (int i = 0; i < n; ++i) hash = hash * 31 + title[i];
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
            *(BOOL *)found = TRUE;
            return FALSE;
        }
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

/* The default button of a dialog (DM_GETDEFID), when it has one that a
   person could press: visible and enabled. 0 without one (a progress
   dialog with only Cancel, an empty frame), or when the dialog's thread
   does not answer within 2 s. */
#define GRBENCH_DM_GETDEFID 0x0400
#define GRBENCH_DC_HASDEFID 0x534B
static WORD default_button(HWND dialog)
{
    DWORD_PTR id = 0;
    if (!SendMessageTimeoutW(dialog, GRBENCH_DM_GETDEFID, 0, 0, SMTO_ABORTIFHUNG, 2000, &id)) return 0;
    if (HIWORD(id) != GRBENCH_DC_HASDEFID) return 0;
    HWND button = GetDlgItem(dialog, LOWORD(id));
    return button && IsWindowVisible(button) && IsWindowEnabled(button) ? LOWORD(id) : 0;
}

/* The word "DirectX" or "ubi.com" in a dialog's title or in the text of one
   of its controls: the CD's two redistributables. */
static BOOL has_redistributable(const WCHAR *text)
{
    static const WCHAR words[2][8] = {L"directx", L"ubi.com"}; /* in any case */
    for (; *text; ++text)
        for (unsigned int w = 0; w < 2; ++w) {
            unsigned int i = 0;
            while (words[w][i] && (text[i] | 0x20) == words[w][i]) ++i;
            if (!words[w][i]) return TRUE;
        }
    return FALSE;
}
static BOOL CALLBACK child_mentions_redistributable(HWND child, LPARAM found)
{
    WCHAR text[400];
    if (GetWindowTextW(child, text, 400) > 0 && has_redistributable(text)) {
        *(BOOL *)found = TRUE;
        return FALSE;
    }
    return TRUE;
}
static BOOL mentions_redistributable(HWND dialog)
{
    WCHAR title[160];
    BOOL found = GetWindowTextW(dialog, title, 160) > 0 && has_redistributable(title);
    if (!found) EnumChildWindows(dialog, child_mentions_redistributable, (LPARAM)&found);
    return found;
}

/* A visible dialog (#32770: a message box, a wizard page) of another
   process, with a default button to press. One that speaks of DirectX or
   ubi.com is answered No, when it has a No to press: the CD's
   redistributables, DirectX 8 and the ubi.com client (its cabinet carries
   Microsoft's C, C++, MFC and ATL runtimes), are never run. They are not on
   the disk either: xtask leaves `directx8\` and `ubicom\` out. */
struct answerable { HWND dialog; WORD button; };
static BOOL CALLBACK find_dialog_window(HWND window, LPARAM found)
{
    DWORD pid = 0;
    GetWindowThreadProcessId(window, &pid);
    if (pid == GetCurrentProcessId() || !IsWindowVisible(window) || !is_dialog(window)) return TRUE;
    WORD button = default_button(window);
    if (mentions_redistributable(window)) {
        HWND no = GetDlgItem(window, IDNO);
        button = no && IsWindowVisible(no) && IsWindowEnabled(no) ? IDNO : button;
        DbgPrint(TAG "a dialog speaks of DirectX or ubi.com: %s\n", button == IDNO ? "answered No" : "it has no No");
    }
    if (!button) return TRUE;
    ((struct answerable *)found)->dialog = window;
    ((struct answerable *)found)->button = button;
    return FALSE;
}

/* Runs Setup.exe from the CD's directory until it ends, `limit` seconds at
   most. A dialog that has not changed for ANSWER_AFTER_SECONDS is answered
   as a person would, by its default button, MAX_ANSWERS times at most.
   Returns Setup.exe's exit code. */
static DWORD run_setup(DWORD limit)
{
    char line[200];
    WCHAR command[] = L"\"" CD L"\\Setup.exe\"";
    STARTUPINFOW startup = {0}; PROCESS_INFORMATION process = {0};
    startup.cb = sizeof(startup); startup.lpDesktop = L"WinSta0\\Default";
    DWORD started = GetTickCount();
    if (!CreateProcessW(0, command, 0, 0, FALSE, 0, 0, CD, &startup, &process)) {
        DbgPrint(TAG "Setup.exe did not start (error %lu)\n", GetLastError());
        return 0xFFFFFFFF;
    }
    DbgPrint(TAG "setup started: PID %lu\n", process.dwProcessId);
    DWORD seconds = 0, next_report = 60, last_change = 0, answers = 0;
    for (;;) {
        watch_processes();
        if (windows_changed()) {
            last_change = seconds;
            print_windows();
        }
        if (WaitForSingleObject(process.hProcess, 1000) == WAIT_OBJECT_0) break;
        seconds = (GetTickCount() - started) / 1000;
        if (seconds >= next_report) {
            DbgPrint(TAG "still installing after %lu s\n", seconds);
            print_free_room();
            next_report = seconds + 60;
        }
        struct answerable found = {0, 0};
        if (seconds - last_change >= ANSWER_AFTER_SECONDS) EnumWindows(find_dialog_window, (LPARAM)&found);
        if (found.dialog) {
            if (++answers > MAX_ANSWERS) {
                DbgPrint(TAG "%u dialogs answered already: setup terminated\n", MAX_ANSWERS);
                break;
            }
            HWND button = GetDlgItem(found.dialog, found.button);
            WCHAR text[80] = {0};
            int children = 0;
            GetWindowTextW(button, text, 80);
            /* A wizard page that changes keeps its window and its title,
               which windows_changed does not see: its texts are printed
               here, with the answer. */
            DbgPrint(TAG "a dialog unchanged since %lu s:\n", last_change);
            EnumChildWindows(found.dialog, print_child, (LPARAM)&children);
            DbgPrint(TAG "  answered with its default button %u \"%s\"\n", found.button,
                     narrow(text, line, sizeof(line)));
            PostMessageW(found.dialog, WM_COMMAND, MAKEWPARAM(found.button, BN_CLICKED), (LPARAM)button);
            last_change = seconds;
        }
        if (seconds >= limit) {
            DbgPrint(TAG "setup still running after %lu s: the windows, then terminated\n", seconds);
            print_windows();
            break;
        }
    }
    DWORD code = 0;
    if (WaitForSingleObject(process.hProcess, 0) != WAIT_OBJECT_0) TerminateProcess(process.hProcess, 0xDEAD);
    WaitForSingleObject(process.hProcess, 10000);
    GetExitCodeProcess(process.hProcess, &code);
    DbgPrint(TAG "setup ended: exit code %lx after %lu s\n", code, (GetTickCount() - started) / 1000);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    /* InstallShield's engine and what it started end on their own. */
    for (int i = 0; i < 30; ++i) {
        watch_processes();
        Sleep(1000);
    }
    terminate_watched();
    return code;
}

/* `name` ends with `extension` (".dll"), without case. */
static BOOL ends_with(const WCHAR *name, const WCHAR *extension)
{
    unsigned int n = wlength(name), m = wlength(extension);
    if (n < m) return FALSE;
    for (unsigned int i = 0; i < m; ++i) {
        WCHAR c = name[n - m + i], e = extension[i];
        if (c >= L'A' && c <= L'Z') c += L'a' - L'A';
        if (c != e) return FALSE;
    }
    return TRUE;
}

/* The programs and libraries under `dir` (.exe, .dll, .sys, .ocx, .drv):
   what the installation took from data2.cab besides the game's data. */
static void list_binaries(const WCHAR *dir)
{
    static const WCHAR *const extensions[] = {L".exe", L".dll", L".sys", L".ocx", L".drv"};
    WCHAR pattern[MAX_PATH], path[MAX_PATH]; char line[300];
    WIN32_FIND_DATAW found;
    unsigned int n = wlength(dir);
    if (n + 3 >= MAX_PATH) return;
    for (unsigned int i = 0; i < n; ++i) pattern[i] = dir[i];
    pattern[n] = L'\\'; pattern[n + 1] = L'*'; pattern[n + 2] = 0;
    HANDLE find = FindFirstFileW(pattern, &found);
    if (find == INVALID_HANDLE_VALUE) return;
    do {
        if (found.cFileName[0] == L'.' && (!found.cFileName[1] || (found.cFileName[1] == L'.' && !found.cFileName[2])))
            continue;
        unsigned int m = wlength(found.cFileName);
        if (n + 1 + m >= MAX_PATH) continue;
        for (unsigned int i = 0; i < n; ++i) path[i] = dir[i];
        path[n] = L'\\';
        for (unsigned int i = 0; i <= m; ++i) path[n + 1 + i] = found.cFileName[i];
        if (found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            list_binaries(path);
            continue;
        }
        for (unsigned int e = 0; e < sizeof extensions / sizeof extensions[0]; ++e)
            if (ends_with(found.cFileName, extensions[e]))
                DbgPrint(TAG "  binary %s (%lu bytes)\n", narrow(path, line, sizeof(line)), found.nFileSizeLow);
    } while (FindNextFileW(find, &found));
    FindClose(find);
}

/* The dbghelp.dll that the installation puts in the game's directory, a
   Microsoft library that conflicts with the system's: renamed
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

/* Starts the game as its shortcut would, in its directory, with -nointro
   (`docs/compat/ghost-recon.md`), and watches it for `limit` seconds: its
   processes, its windows, its dialogs, unanswered. */
static void run_game(DWORD limit)
{
    WCHAR command[] = L"\"" GAME L"\" -nointro";
    STARTUPINFOW startup = {0}; PROCESS_INFORMATION process = {0};
    startup.cb = sizeof(startup); startup.lpDesktop = L"WinSta0\\Default";
    DWORD started = GetTickCount();
    game_first = watched_count;
    if (!CreateProcessW(GAME, command, 0, 0, FALSE, 0, 0, GAME_DIR, &startup, &process)) {
        DbgPrint(TAG "the game did not start (error %lu)\n", GetLastError());
        return;
    }
    DbgPrint(TAG "game started: PID %lu\n", process.dwProcessId);
    BOOL ended = FALSE, shown = FALSE;
    for (DWORD seconds = 0; seconds < limit; seconds = (GetTickCount() - started) / 1000) {
        watch_processes();
        if (windows_changed()) {
            DbgPrint(TAG "the windows after %lu s:\n", seconds);
            print_windows();
            if (!shown) {
                EnumWindows(find_game_window, (LPARAM)&shown);
                if (shown) DbgPrint(TAG "the game shows a window after %lu s\n", seconds);
            }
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
    /* Where the game stops, in SafeDisc's loader (docs/compat/ghost-recon.md):
       the floor of the scenario ghost-recon. */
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
    app_no_error_boxes();
    if (!session) app_desktop();
    DbgPrint(TAG "the bench starts%s\n", session ? " in the user's session" : "");
    if (GetEnvironmentVariableW(L"TEMP", temp, MAX_PATH)) DbgPrint(TAG "TEMP=%s\n", narrow(temp, line, sizeof(line)));
    print_free_room();
    describe_dir(CD, TRUE);
    note_elders();
    DWORD code = run_setup(INSTALL_SECONDS);
    (void)code;
    print_free_room();
    describe_dir(L"C:\\Program Files\\Red Storm Entertainment", FALSE);
    describe_dir(L"C:\\Program Files\\Common Files\\InstallShield", FALSE);
    HANDLE game = CreateFileW(GAME, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    if (game == INVALID_HANDLE_VALUE) {
        DbgPrint(TAG "not installed: %s (error %lu)\n", narrow(GAME, line, sizeof(line)), GetLastError());
    } else {
        DbgPrint(TAG "installed: %s, %lu bytes\n", narrow(GAME, line, sizeof(line)), GetFileSize(game, 0));
        CloseHandle(game);
        list_binaries(GAME_DIR);
        if (put_away_dbghelp()) run_game(GAME_SECONDS);
        else DbgPrint(TAG "FAIL: dbghelp.dll is still in the game's directory: the game is not started\n");
    }
    DbgPrint(TAG "report done\n");
    ExitProcess(0);
    return 0;
}
