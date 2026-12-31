/* The M7 bench (docs/compat/applications.md): runs silently the installer
   that C:\APPS\PROBE.TXT names, then the program it installed, and logs what
   it sees: the installer's exit code or how long it ran, the windows on the
   screen (a silent installer stuck on a message box shows it there), the
   installer's own log, what it put under its directory, then the program's
   first window and how it closes. It judges nothing: the kernel logs each
   service without a handler at its first call, and each exception that
   ends a process; the scenario's markers say how far an application goes.
   Taking WinSta0\Default, it replaces winlogon (initial-command); or,
   started with /session as the shell of the logged-on user (a scenario's
   `session`), it runs in that user's session, on the user's desktop, under
   the user's token, with lsass and the user's profile. */
#include "app_probe.h"
#include "sha256.h"
#include <tlhelp32.h>

#define TAG "[appbench] "
static char text[4096];
static WCHAR install[1024], visible[1024], log_path[MAX_PATH], program[MAX_PATH];
static char name[128];
static DWORD timeout_seconds = 300;
/* How long the program runs after its first window before WM_CLOSE. */
static DWORD settle_seconds = 5;
/* The route of the M7 list (route=), how long it may take, and the file
   it makes (route-output=). */
static WCHAR route[2048], route_output[MAX_PATH];
static DWORD route_seconds = 600;
/* A route through the program's windows (route-step= lines, in order):
   `start`, `close`, or a wait on its windows that prints its label. */
#define ROUTE_STEPS 24
static WCHAR route_steps[ROUTE_STEPS][160];
static unsigned int route_step_count, route_steps_dropped;

static unsigned int length(const char *s) { unsigned int n = 0; while (s[n]) ++n; return n; }
static unsigned int wlength(const WCHAR *s) { unsigned int n = 0; while (s[n]) ++n; return n; }
static BOOL prefix(const char *s, const char *p) { while (*p) if (*s++ != *p++) return FALSE; return TRUE; }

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

/* The value of `key` in the command file, as a wide string. */
static BOOL value_of(const char *key, WCHAR *out, int size)
{
    const char *line = text;
    unsigned int keylen = length(key);
    while (*line) {
        const char *end = line;
        while (*end && *end != '\r' && *end != '\n') ++end;
        if (prefix(line, key) && line[keylen] == '=') {
            int n = MultiByteToWideChar(CP_ACP, 0, line + keylen + 1, (int)(end - line - keylen - 1), out, size - 1);
            out[n > 0 ? n : 0] = 0;
            return TRUE;
        }
        line = end;
        while (*line == '\r' || *line == '\n') ++line;
    }
    return FALSE;
}

static void read_commands(void)
{
    HANDLE file = CreateFileW(L"C:\\APPS\\PROBE.TXT", GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    app_check(file != INVALID_HANDLE_VALUE, "C:\\APPS\\PROBE.TXT");
    DWORD count = 0;
    app_check(ReadFile(file, text, sizeof(text) - 1, &count, 0), "read PROBE.TXT");
    CloseHandle(file);
    text[count] = 0;
    WCHAR value[128];
    app_check(value_of("name", value, 128) && value_of("install", install, 1024) && value_of("program", program, MAX_PATH),
              "PROBE.TXT: name, install, program");
    narrow(value, name, sizeof(name));
    if (!value_of("log", log_path, MAX_PATH)) log_path[0] = 0;
    if (!value_of("visible", visible, 1024)) visible[0] = 0;
    if (!value_of("route", route, 2048)) route[0] = 0;
    if (!value_of("route-output", route_output, MAX_PATH)) route_output[0] = 0;
    if (value_of("route-seconds", value, 128)) {
        route_seconds = 0;
        for (WCHAR *d = value; *d >= L'0' && *d <= L'9'; ++d) route_seconds = route_seconds * 10 + (*d - L'0');
    }
    for (const char *line = text; *line;) {
        const char *end = line;
        while (*end && *end != '\r' && *end != '\n') ++end;
        if (prefix(line, "route-step=") && route_step_count == ROUTE_STEPS) {
            ++route_steps_dropped;
        } else if (prefix(line, "route-step=")) {
            WCHAR *step = route_steps[route_step_count++];
            int n = MultiByteToWideChar(CP_ACP, 0, line + 11, (int)(end - line - 11), step, 159);
            step[n > 0 ? n : 0] = 0;
        }
        line = end;
        while (*line == '\r' || *line == '\n') ++line;
    }
    if (value_of("settle", value, 128)) {
        settle_seconds = 0;
        for (WCHAR *d = value; *d >= L'0' && *d <= L'9'; ++d) settle_seconds = settle_seconds * 10 + (*d - L'0');
    }
    if (value_of("timeout", value, 128)) {
        timeout_seconds = 0;
        for (WCHAR *d = value; *d >= L'0' && *d <= L'9'; ++d) timeout_seconds = timeout_seconds * 10 + (*d - L'0');
    }
}

/* The visible top-level windows, and the texts of a dialog's controls: what
   a silent installer may be waiting on. Printed when they change. */
static DWORD windows_seen;
static BOOL CALLBACK print_child(HWND child, LPARAM count)
{
    WCHAR title[160]; char line[200];
    if (++*(int *)count > 12) return FALSE;
    if (GetWindowTextW(child, title, 160) > 0 && IsWindowVisible(child))
        DbgPrint(TAG "   control: %s\n", narrow(title, line, sizeof(line)));
    return TRUE;
}
static BOOL CALLBACK sum_window(HWND window, LPARAM sum)
{
    WCHAR title[64];
    if (!IsWindowVisible(window)) return TRUE;
    DWORD hash = (DWORD)(ULONG_PTR)window;
    int n = GetWindowTextW(window, title, 64);
    for (int i = 0; i < n; ++i) hash = hash * 31 + title[i];
    *(DWORD *)sum += hash;
    return TRUE;
}
static BOOL CALLBACK print_window(HWND window, LPARAM unused)
{
    WCHAR title[160], class_name[64]; char a[200], b[80];
    DWORD pid = 0;
    (void)unused;
    if (!IsWindowVisible(window)) return TRUE;
    GetWindowThreadProcessId(window, &pid);
    if (pid == GetCurrentProcessId()) return TRUE;
    title[0] = class_name[0] = 0;
    GetWindowTextW(window, title, 160);
    GetClassNameW(window, class_name, 64);
    DbgPrint(TAG "window: PID %lu, class %s, \"%s\"\n", pid, narrow(class_name, b, sizeof(b)), narrow(title, a, sizeof(a)));
    int children = 0;
    if (wlength(class_name) == 6 && class_name[0] == L'#' && class_name[1] == L'3')
        EnumChildWindows(window, print_child, (LPARAM)&children);
    return TRUE;
}
static void print_windows(BOOL always)
{
    DWORD sum = 0;
    EnumWindows(sum_window, (LPARAM)&sum);
    if (!always && sum == windows_seen) return;
    windows_seen = sum;
    EnumWindows(print_window, 0);
}

/* Prints the lines from `p`, `max` of them at most (0: all); returns where
   it stopped. */
static char *print_lines(char *p, unsigned int max)
{
    char line[220];
    for (unsigned int printed = 0; *p && (max == 0 || printed < max); ++printed) {
        unsigned int n = 0;
        while (p[n] && p[n] != '\n' && n < sizeof(line) - 1) { line[n] = p[n] == '\r' ? ' ' : p[n]; ++n; }
        line[n] = 0;
        if (n) DbgPrint(TAG "  log: %s\n", line);
        p += n;
        while (*p && *p != '\n') ++p;
        if (*p) ++p;
    }
    return p;
}

/* `word` is in the line from `p`, in any case. */
static BOOL line_has(const char *p, const char *word)
{
    for (; *p && *p != '\n'; ++p) {
        unsigned int i = 0;
        while (word[i] && (p[i] | 0x20) == word[i]) ++i;
        if (!word[i]) return TRUE;
    }
    return FALSE;
}

/* The lines from `p` to `end` that tell of a failure. */
static void print_failures(char *p, const char *end)
{
    static const char *const words[] = {"error", "fail", "exception", "rolling back", "abort"};
    while (p < end && *p) {
        BOOL failure = FALSE;
        for (unsigned int i = 0; i < sizeof(words) / sizeof(words[0]); ++i) failure |= line_has(p, words[i]);
        p = failure ? print_lines(p, 1) : p;
        if (!failure) {
            while (*p && *p != '\n') ++p;
            if (*p) ++p;
        }
    }
}

/* The first and the last lines of the installer's log (ANSI or UTF-16): the
   first ones say what the installer is and who runs it, those in between
   that tell of a failure why it stopped, the last ones where. */
static char log_bytes[65536];
static void print_log(void)
{
    char line[220];
    if (!log_path[0]) return;
    HANDLE file = CreateFileW(log_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, 0, 0);
    if (file == INVALID_HANDLE_VALUE) {
        DbgPrint(TAG "no installer log: %s (error %lu)\n", narrow(log_path, line, sizeof(line)), GetLastError());
        return;
    }
    DWORD size = GetFileSize(file, 0), count = 0;
    if (size > sizeof(log_bytes) - 2) SetFilePointer(file, (LONG)(size - (sizeof(log_bytes) - 2)), 0, FILE_BEGIN);
    ReadFile(file, log_bytes, sizeof(log_bytes) - 2, &count, 0);
    CloseHandle(file);
    log_bytes[count] = log_bytes[count + 1] = 0;
    if (count >= 2 && log_bytes[1] == 0) {   /* UTF-16: as ANSI, in place */
        static char converted[sizeof(log_bytes)];
        WideCharToMultiByte(CP_ACP, 0, (WCHAR *)log_bytes, (int)(count / 2), converted, sizeof(converted) - 1, 0, 0);
        converted[sizeof(converted) - 1] = 0;
        for (unsigned int i = 0; i <= length(converted); ++i) log_bytes[i] = converted[i];
        count = length(log_bytes);
    }
    DbgPrint(TAG "installer log, %lu bytes, its first and last lines:\n", size);
    /* Back from the end: 40 lines. */
    unsigned int start = count, lines = 0;
    while (start > 0 && lines < 40) if (log_bytes[--start] == '\n') ++lines;
    char *p = log_bytes;
    if (size <= sizeof(log_bytes) - 2) {   /* the whole log: its first 12 lines too */
        p = print_lines(p, 12);
        if (p < log_bytes + start) {
            DbgPrint(TAG "  log: ...\n");
            print_failures(p, log_bytes + start);
            DbgPrint(TAG "  log: ...\n");
        }
    }
    if (p < log_bytes + start) p = log_bytes + start;
    print_lines(p, 0);
}

/* What a directory holds, two levels down, 80 entries at most. */
static unsigned int listed;
static void list_dir(const WCHAR *dir, unsigned int depth)
{
    WCHAR pattern[MAX_PATH], path[MAX_PATH]; char line[260];
    WIN32_FIND_DATAW found;
    unsigned int n = wlength(dir);
    if (n + 3 >= MAX_PATH) return;
    for (unsigned int i = 0; i < n; ++i) pattern[i] = dir[i];
    pattern[n] = L'\\'; pattern[n + 1] = L'*'; pattern[n + 2] = 0;
    HANDLE find = FindFirstFileW(pattern, &found);
    if (find == INVALID_HANDLE_VALUE) {
        if (depth == 0) DbgPrint(TAG "%s: nothing (error %lu)\n", narrow(dir, line, sizeof(line)), GetLastError());
        return;
    }
    do {
        if (found.cFileName[0] == L'.' && (!found.cFileName[1] || (found.cFileName[1] == L'.' && !found.cFileName[2])))
            continue;
        unsigned int m = wlength(found.cFileName);
        if (n + 1 + m >= MAX_PATH) continue;
        for (unsigned int i = 0; i < n; ++i) path[i] = dir[i];
        path[n] = L'\\';
        for (unsigned int i = 0; i <= m; ++i) path[n + 1 + i] = found.cFileName[i];
        if (++listed > 80) break;
        if (found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            DbgPrint(TAG "  dir  %s\n", narrow(path, line, sizeof(line)));
            if (depth < 2) list_dir(path, depth + 1);
        } else {
            DbgPrint(TAG "  file %s (%lu bytes)\n", narrow(path, line, sizeof(line)), found.nFileSizeLow);
        }
    } while (FindNextFileW(find, &found));
    FindClose(find);
}

static void print_free_room(void)
{
    ULARGE_INTEGER free_bytes, total, total_free;
    if (GetDiskFreeSpaceExW(L"C:\\", &free_bytes, &total, &total_free))
        DbgPrint(TAG "C: %lu MiB free of %lu MiB\n", (DWORD)(free_bytes.QuadPart >> 20), (DWORD)(total.QuadPart >> 20));
    else
        DbgPrint(TAG "GetDiskFreeSpaceEx failed (error %lu)\n", GetLastError());
}

/* A visible dialog (#32770: a message box, a wizard page) of `pid`. */
struct find_dialog { DWORD pid; HWND window; };
static BOOL CALLBACK find_dialog_window(HWND window, LPARAM argument)
{
    struct find_dialog *find = (struct find_dialog *)argument;
    WCHAR class_name[16];
    DWORD pid = 0;
    GetWindowThreadProcessId(window, &pid);
    if (pid == find->pid && IsWindowVisible(window) && GetClassNameW(window, class_name, 16) == 6 &&
        class_name[0] == L'#' && class_name[1] == L'3' && class_name[2] == L'2' && class_name[3] == L'7') {
        find->window = window;
        return FALSE;
    }
    return TRUE;
}

/* The default button of a dialog (DM_GETDEFID): Yes in a question box, OK,
   Next or I Agree elsewhere; IDOK without one, or when the dialog's thread
   does not answer within 2 s (a hung installer must not hang the bench). */
#define APPBENCH_DM_GETDEFID 0x0400
#define APPBENCH_DC_HASDEFID 0x534B
static WORD default_button(HWND dialog)
{
    DWORD_PTR id = 0;
    if (!SendMessageTimeoutW(dialog, APPBENCH_DM_GETDEFID, 0, 0, SMTO_ABORTIFHUNG, 2000, &id)) return IDOK;
    return HIWORD(id) == APPBENCH_DC_HASDEFID ? LOWORD(id) : IDOK;
}

/* Runs an installer's command line for `limit` seconds at most. A dialog
   on the screen that has not changed for 10 s is answered as a person
   would, by its default button (DM_GETDEFID: Yes, OK, Next, I Agree), 8
   times at most; its texts are printed first. Returns the exit code. */
static DWORD run_installer(WCHAR *command, DWORD limit)
{
    char line[400];
    STARTUPINFOW startup = {0}; PROCESS_INFORMATION process = {0};
    startup.cb = sizeof(startup); startup.lpDesktop = L"WinSta0\\Default";
    DbgPrint(TAG "install: %s\n", narrow(command, line, sizeof(line)));
    DWORD started = GetTickCount();
    if (!CreateProcessW(0, command, 0, 0, FALSE, 0, 0, L"C:\\APPS", &startup, &process)) {
        DbgPrint(TAG "the installer did not start (error %lu)\n", GetLastError());
        return 0xFFFFFFFF;
    }
    DbgPrint(TAG "installer started: PID %lu\n", process.dwProcessId);
    DWORD seconds = 0, next_report = 30, last_change = 0, last_sum = 0, answers = 0;
    for (;;) {
        if (WaitForSingleObject(process.hProcess, 1000) == WAIT_OBJECT_0) break;
        seconds = (GetTickCount() - started) / 1000;
        DWORD sum = 0;
        EnumWindows(sum_window, (LPARAM)&sum);
        if (sum != last_sum) { last_sum = sum; last_change = seconds; }
        if (seconds >= next_report) {
            DbgPrint(TAG "still installing after %lu s\n", seconds);
            print_windows(FALSE);
            next_report = seconds + 30;
        }
        struct find_dialog dialog = {process.dwProcessId, 0};
        EnumWindows(find_dialog_window, (LPARAM)&dialog);
        if (dialog.window && seconds - last_change >= 10) {
            if (++answers > 8) {
                DbgPrint(TAG "8 dialogs answered already: the windows, then terminated\n");
                print_windows(TRUE);
                TerminateProcess(process.hProcess, 0xDEAD);
                WaitForSingleObject(process.hProcess, 10000);
                break;
            }
            DbgPrint(TAG "a dialog waits since %lu s: answered with its default button\n", last_change);
            print_windows(TRUE);
            WORD button = default_button(dialog.window);
            PostMessageW(dialog.window, WM_COMMAND, MAKEWPARAM(button, BN_CLICKED),
                         (LPARAM)GetDlgItem(dialog.window, button));
            last_change = seconds;
        }
        if (seconds >= limit) {
            DbgPrint(TAG "installer still running after %lu s: the windows, then terminated\n", seconds);
            print_windows(TRUE);
            TerminateProcess(process.hProcess, 0xDEAD);
            WaitForSingleObject(process.hProcess, 10000);
            break;
        }
    }
    DWORD code = 0;
    GetExitCodeProcess(process.hProcess, &code);
    DbgPrint(TAG "installer ended: exit code %lx after %lu s\n", code, (GetTickCount() - started) / 1000);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return code;
}

/* The program's processes: the one the bench started, the ones it started,
   and theirs. OpenOffice's soffice.exe starts soffice.bin, which shows the
   program's windows, and waits for it. A Toolhelp snapshot taken for that
   root before each look at the windows; without one, the root alone.
   A parent is only a process ID, which the system gives again once its
   process object is gone: the bench is a child of userinit, which ends
   during the installation, and soffice.bin took its ID; the family took
   the bench in, which terminated itself with OpenOffice. A process alive
   before the program started (an elder, noted just before) is never of
   its family. The bench holds a handle to each elder until the next start,
   so that no process of the program gets an elder's ID: a snapshot also
   lists a process that has ended but whose object lives on (a handle
   still open, csrss's), and the soffice.bin of the route took the ID of
   the one the welcome had, ended just before the elders were noted. */
static DWORD family[64], family_root, elders[256];
static HANDLE elder_handles[256];
static unsigned int family_count, elder_count;
static BOOL in_family(DWORD pid)
{
    for (unsigned int i = 0; i < family_count; ++i)
        if (family[i] == pid) return TRUE;
    return FALSE;
}
static BOOL is_elder(DWORD pid)
{
    for (unsigned int i = 0; i < elder_count; ++i)
        if (elders[i] == pid) return TRUE;
    return FALSE;
}
/* The processes alive, their IDs and their parents', at most `max`; 0 if
   there is no snapshot. */
static unsigned int snapshot_processes(DWORD *ids, DWORD *parents, unsigned int max)
{
    unsigned int n = 0;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        static BOOL said;
        if (!said) DbgPrint(TAG "no process snapshot (error %lu): the program's own process only\n", GetLastError());
        said = TRUE;
        return 0;
    }
    PROCESSENTRY32W entry;
    entry.dwSize = sizeof(entry);
    for (BOOL more = Process32FirstW(snapshot, &entry); more && n < max; more = Process32NextW(snapshot, &entry)) {
        ids[n] = entry.th32ProcessID;
        parents[n] = entry.th32ParentProcessID;
        ++n;
    }
    CloseHandle(snapshot);
    return n;
}
/* Before the bench starts a program: the processes still running, each
   held by a handle (those of the program before go). A process that has
   ended, or that does not open, is no elder: its ID may come again. */
static void note_elders(void)
{
    static DWORD ids[256], parents[256];
    static HANDLE handles[256];
    unsigned int n = snapshot_processes(ids, parents, 256), count = 0;
    for (unsigned int i = 0; i < n; ++i) {
        HANDLE handle = OpenProcess(SYNCHRONIZE, FALSE, ids[i]);
        if (!handle) continue;
        if (WaitForSingleObject(handle, 0) != WAIT_TIMEOUT) {
            CloseHandle(handle);
            continue;
        }
        ids[count] = ids[i];
        handles[count++] = handle;
    }
    for (unsigned int i = 0; i < elder_count; ++i) CloseHandle(elder_handles[i]);
    for (unsigned int i = 0; i < count; ++i) {
        elders[i] = ids[i];
        elder_handles[i] = handles[i];
    }
    elder_count = count;
}
static void take_family(DWORD root)
{
    static DWORD ids[256], parents[256];
    family_root = root;
    family[0] = root;
    family_count = 1;
    unsigned int n = snapshot_processes(ids, parents, 256);
    for (BOOL grew = TRUE; grew;) {
        grew = FALSE;
        for (unsigned int i = 0; i < n && family_count < 64; ++i)
            if (ids[i] != parents[i] && !is_elder(ids[i]) && !in_family(ids[i]) && in_family(parents[i])) {
                family[family_count++] = ids[i];
                grew = TRUE;
            }
    }
}
/* `pid` is one of the program's whose root is `root`. */
static BOOL of_program(DWORD pid, DWORD root)
{
    return pid == root || (family_root == root && in_family(pid));
}
/* Terminates the program: its processes, then the one the bench started.
   soffice.bin outlives a terminated soffice.exe, and the next start of
   OpenOffice hands its request to it, out of that start's processes. */
static void terminate_program(HANDLE process, DWORD root)
{
    take_family(root);
    for (unsigned int i = 1; i < family_count; ++i) {
        HANDLE member = OpenProcess(PROCESS_TERMINATE, FALSE, family[i]);
        if (!member) continue;
        TerminateProcess(member, 0xDEAD);
        CloseHandle(member);
    }
    TerminateProcess(process, 0xDEAD);
}

/* A program that starts itself again and ends (Firefox, once it has registered
   its components) goes on in its child: `process` becomes that child, if one is
   alive. The ended process keeps its ID while the bench has its handle. */
static BOOL goes_on(PROCESS_INFORMATION *process)
{
    take_family(process->dwProcessId);
    for (unsigned int i = 1; i < family_count; ++i) {
        HANDLE child = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_INFORMATION | PROCESS_TERMINATE, FALSE, family[i]);
        if (!child) continue;
        if (WaitForSingleObject(child, 0) == WAIT_TIMEOUT) {
            DbgPrint(TAG "the program ended, and goes on as PID %lu\n", family[i]);
            if (process->hThread) CloseHandle(process->hThread);
            CloseHandle(process->hProcess);
            process->hThread = 0;
            process->hProcess = child;
            process->dwProcessId = family[i];
            return TRUE;
        }
        CloseHandle(child);
    }
    return FALSE;
}

/* A visible top-level window of the program with a title. */
struct find_any { DWORD pid; HWND window; };
static BOOL CALLBACK find_titled(HWND window, LPARAM argument)
{
    struct find_any *find = (struct find_any *)argument;
    DWORD pid = 0;
    GetWindowThreadProcessId(window, &pid);
    if (of_program(pid, find->pid) && IsWindowVisible(window) && GetWindowTextLengthW(window) > 0) {
        find->window = window;
        return FALSE;
    }
    return TRUE;
}
/* A visible titled window of the program other than `first`. */
struct find_other { DWORD pid; HWND first; HWND window; };
static BOOL CALLBACK find_other_titled(HWND window, LPARAM argument)
{
    struct find_other *find = (struct find_other *)argument;
    DWORD pid = 0;
    GetWindowThreadProcessId(window, &pid);
    if (of_program(pid, find->pid) && window != find->first && IsWindowVisible(window) && GetWindowTextLengthW(window) > 0) {
        find->window = window;
        return FALSE;
    }
    return TRUE;
}
/* WM_CLOSE to the program's windows. A close then waits for the process
   the bench started, and does not terminate the others: one that outlived
   it would matter if a later start handed its request to it, but
   OpenOffice's soffice.exe, the only launcher of the ten programs, waits
   for soffice.bin and ends after it. */
static BOOL CALLBACK close_window(HWND window, LPARAM pid)
{
    DWORD owner = 0;
    GetWindowThreadProcessId(window, &owner);
    if (of_program(owner, (DWORD)pid) && IsWindowVisible(window)) PostMessageW(window, WM_CLOSE, 0, 0);
    return TRUE;
}

/* The installed program: its first window, then WM_CLOSE. */
/* How long the program step waits for a first window: OpenOffice's
   first start shows its welcome wizard after 78 to 175 s under QEMU. */
#define PROGRAM_WINDOW_SECONDS 300
static void run_program(void)
{
    char line[300];
    WCHAR dir[MAX_PATH], command[MAX_PATH + 2];
    unsigned int n = wlength(program), cut = 0;
    for (unsigned int i = 0; i <= n; ++i) {
        dir[i] = program[i];
        if (program[i] == L'\\') cut = i;
    }
    dir[cut] = 0;
    command[0] = L'"';
    for (unsigned int i = 0; i < n; ++i) command[i + 1] = program[i];
    command[n + 1] = L'"'; command[n + 2] = 0;
    STARTUPINFOW startup = {0}; PROCESS_INFORMATION process = {0};
    startup.cb = sizeof(startup); startup.lpDesktop = L"WinSta0\\Default";
    note_elders();
    if (!CreateProcessW(program, command, 0, 0, FALSE, 0, 0, dir, &startup, &process)) {
        DbgPrint(TAG "the program did not start (error %lu)\n", GetLastError());
        return;
    }
    DbgPrint(TAG "program started: PID %lu\n", process.dwProcessId);
    struct find_any find = {process.dwProcessId, 0};
    DWORD started = GetTickCount();
    while (!find.window && GetTickCount() - started < PROGRAM_WINDOW_SECONDS * 1000) {
        if (WaitForSingleObject(process.hProcess, 500) == WAIT_OBJECT_0 && !goes_on(&process)) break;
        find.pid = process.dwProcessId;
        take_family(process.dwProcessId);
        EnumWindows(find_titled, (LPARAM)&find);
    }
    if (find.window) {
        WCHAR title[160], class_name[64]; char b[80];
        GetWindowTextW(find.window, title, 160);
        GetClassNameW(find.window, class_name, 64);
        DbgPrint(TAG "program window after %lu s: class %s, \"%s\"\n", (GetTickCount() - started) / 1000,
                 narrow(class_name, b, sizeof(b)), narrow(title, line, sizeof(line)));
        /* A slow start (GIMP's splash, while it queries its plug-ins): up to
           its time (settle=), until it shows a window other than its first
           (then 10 s more), or ends by itself; its windows every minute. */
        if (settle_seconds > 5) {
            DWORD waited = 0;
            struct find_other other = {process.dwProcessId, find.window, 0};
            while (!other.window && waited < settle_seconds) {
                if (WaitForSingleObject(process.hProcess, 5000) == WAIT_OBJECT_0) break;
                waited += 5;
                take_family(process.dwProcessId);
                EnumWindows(find_other_titled, (LPARAM)&other);
                if (!other.window && waited % 60 == 0) {
                    DbgPrint(TAG "program running after %lu s:\n", (GetTickCount() - started) / 1000);
                    print_windows(TRUE);
                }
            }
            if (other.window) {
                WCHAR title[160];
                GetWindowTextW(other.window, title, 160);
                DbgPrint(TAG "program shows another window after %lu s: \"%s\"\n", (GetTickCount() - started) / 1000,
                         narrow(title, line, sizeof(line)));
                if (WaitForSingleObject(process.hProcess, 10000) != WAIT_OBJECT_0) print_windows(TRUE);
            }
        } else if (WaitForSingleObject(process.hProcess, settle_seconds * 1000) != WAIT_OBJECT_0) {
            print_windows(TRUE);
        }
    }
    DWORD code = 0;
    if (WaitForSingleObject(process.hProcess, 0) == WAIT_OBJECT_0) {
        GetExitCodeProcess(process.hProcess, &code);
        DbgPrint(TAG "program ended by itself: exit code %lx\n", code);
    } else if (!find.window) {
        DbgPrint(TAG "program shows no window after %u s: the windows, then terminated\n", PROGRAM_WINDOW_SECONDS);
        print_windows(TRUE);
        terminate_program(process.hProcess, process.dwProcessId);
    } else {
        take_family(process.dwProcessId);
        EnumWindows(close_window, (LPARAM)process.dwProcessId);
        if (WaitForSingleObject(process.hProcess, 15000) == WAIT_OBJECT_0) {
            GetExitCodeProcess(process.hProcess, &code);
            DbgPrint(TAG "program closed: exit code %lx\n", code);
        } else {
            DbgPrint(TAG "program still running 15 s after WM_CLOSE: the windows, then terminated\n");
            print_windows(TRUE);
            terminate_program(process.hProcess, process.dwProcessId);
        }
    }
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
}

/* The lines of `p`, each as "  WHAT: line". */
static void print_tagged(const char *p, const char *what)
{
    char line[300];
    while (*p) {
        unsigned int n = 0;
        while (p[n] && p[n] != '\n' && n < sizeof(line) - 1) { line[n] = p[n] == '\r' ? ' ' : p[n]; ++n; }
        line[n] = 0;
        if (n) DbgPrint(TAG "  %s: %s\n", what, line);
        p += n;
        while (*p && *p != '\n') ++p;
        if (*p) ++p;
    }
}

/* What the file the route makes is (route-output=): its size, whether it
   is a PNG, its first bytes, its SHA-256; a short text, its lines. */
static char output_bytes[4097];
static void describe_output(void)
{
    if (!route_output[0]) return;
    const WCHAR *name = route_output;
    for (const WCHAR *c = route_output; *c; ++c)
        if (*c == L'\\') name = c + 1;
    char shown[64];
    narrow(name, shown, sizeof(shown));
    HANDLE made = CreateFileW(route_output, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    if (made == INVALID_HANDLE_VALUE) {
        /* Where the route's files went: C:\APPS, two levels down. */
        DbgPrint(TAG "route: no %s (error %lu); C:\\APPS has:\n", shown, GetLastError());
        listed = 0;
        list_dir(L"C:\\APPS", 1);
        return;
    }
    DWORD read = 0, size = GetFileSize(made, 0);
    static unsigned char piece[0x10000];
    struct sha256 hash;
    char hashed[65];
    DWORD got = 0;
    sha256_start(&hash);
    while (ReadFile(made, piece, sizeof(piece), &got, 0) && got) sha256_add(&hash, piece, got);
    sha256_end(&hash, hashed);
    SetFilePointer(made, 0, 0, FILE_BEGIN);
    ReadFile(made, output_bytes, sizeof(output_bytes) - 1, &read, 0);
    CloseHandle(made);
    output_bytes[read] = 0;
    unsigned char signature[8] = {0};
    for (unsigned int i = 0; i < 8 && i < read; ++i) signature[i] = (unsigned char)output_bytes[i];
    static const unsigned char png[8] = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'};
    BOOL is_png = read >= 8, is_text = size == read;
    for (unsigned int i = 0; i < 8; ++i) is_png &= signature[i] == png[i];
    /* A text in UTF-8 may begin with its byte order mark (SumatraPDF's
       settings): the text is after it. */
    unsigned int text = read >= 3 && signature[0] == 0xEF && signature[1] == 0xBB && signature[2] == 0xBF ? 3 : 0;
    for (unsigned int i = text; i < read; ++i) {
        unsigned char c = (unsigned char)output_bytes[i];
        is_text &= (c >= 0x20 && c < 0x7F) || c == '\t' || c == '\r' || c == '\n';
    }
    DbgPrint(TAG "route: %s, %lu bytes, a PNG %d, begins %02x %02x %02x %02x %02x %02x\n", shown, size, is_png,
             signature[0], signature[1], signature[2], signature[3], signature[4], signature[5]);
    DbgPrint(TAG "route: SHA-256 %s\n", sha256_works() ? hashed : "not worked out: the probe is wrong");
    if (is_text) print_tagged(output_bytes + text, "route file");
}

/* The route (the "Parcours" column of docs/compat/applications.md): its
   command line, its output (stdout and stderr) in C:\APPS\ROUTE.LOG, its
   exit code, then its output line by line and what the file it makes is. */
static char route_text[16384];
static void run_route(void)
{
    char line[300];
    SECURITY_ATTRIBUTES inherit = {sizeof(inherit), 0, TRUE};
    HANDLE log = CreateFileW(L"C:\\APPS\\ROUTE.LOG", GENERIC_WRITE, FILE_SHARE_READ, &inherit, CREATE_ALWAYS, 0, 0);
    if (log == INVALID_HANDLE_VALUE) {
        DbgPrint(TAG "route: no log (error %lu)\n", GetLastError());
        return;
    }
    STARTUPINFOW startup = {0}; PROCESS_INFORMATION process = {0};
    startup.cb = sizeof(startup); startup.lpDesktop = L"WinSta0\\Default";
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdOutput = log; startup.hStdError = log;
    DbgPrint(TAG "route: %s\n", narrow(route, line, sizeof(line)));
    DWORD started = GetTickCount(), code = 0;
    if (!CreateProcessW(0, route, 0, 0, TRUE, 0, 0, L"C:\\APPS", &startup, &process)) {
        DbgPrint(TAG "route did not start (error %lu)\n", GetLastError());
        CloseHandle(log);
        return;
    }
    CloseHandle(log);
    if (WaitForSingleObject(process.hProcess, route_seconds * 1000) == WAIT_OBJECT_0) {
        GetExitCodeProcess(process.hProcess, &code);
        DbgPrint(TAG "route ended: exit code %lx after %lu s\n", code, (GetTickCount() - started) / 1000);
    } else {
        DbgPrint(TAG "route still running after %lu s: the windows, then terminated\n", route_seconds);
        print_windows(TRUE);
        TerminateProcess(process.hProcess, 0xDEAD);
        WaitForSingleObject(process.hProcess, 5000);
    }
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    HANDLE file = CreateFileW(L"C:\\APPS\\ROUTE.LOG", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0,
                              OPEN_EXISTING, 0, 0);
    DWORD count = 0;
    if (file != INVALID_HANDLE_VALUE) {
        ReadFile(file, route_text, sizeof(route_text) - 1, &count, 0);
        CloseHandle(file);
    }
    route_text[count] = 0;
    DbgPrint(TAG "route output, %lu bytes:\n", count);
    print_tagged(route_text, "route");
    describe_output();
}

/* `s` begins with `p`. */
static BOOL prefix_w(const WCHAR *s, const WCHAR *p)
{
    while (*p)
        if (*s++ != *p++) return FALSE;
    return TRUE;
}

/* `part` is in `s`. */
static BOOL contains(const WCHAR *s, const WCHAR *part)
{
    for (; *s; ++s) {
        unsigned int i = 0;
        while (part[i] && s[i] == part[i]) ++i;
        if (!part[i]) return TRUE;
    }
    return !*part;
}
/* A visible top-level window of `pid` whose title holds `part`. */
struct find_part { DWORD pid; const WCHAR *part; HWND window; HWND except; };
static BOOL CALLBACK find_part_window(HWND window, LPARAM argument)
{
    struct find_part *find = (struct find_part *)argument;
    WCHAR title[260];
    DWORD pid = 0;
    GetWindowThreadProcessId(window, &pid);
    if (of_program(pid, find->pid) && window != find->except && IsWindowVisible(window) &&
        GetWindowTextW(window, title, 260) > 0 &&
        contains(title, find->part)) {
        find->window = window;
        return FALSE;
    }
    return TRUE;
}

/* The visible window of the process holding a visible child whose title
   holds the part: an MDI child (WinMerge's compare, "LEFT - RIGHT"). */
static BOOL CALLBACK find_part_child(HWND child, LPARAM argument)
{
    struct find_part *find = (struct find_part *)argument;
    WCHAR title[260];
    if (IsWindowVisible(child) && GetWindowTextW(child, title, 260) > 0 && contains(title, find->part)) {
        find->window = child;
        return FALSE;
    }
    return TRUE;
}
static BOOL CALLBACK find_child_window(HWND window, LPARAM argument)
{
    struct find_part *find = (struct find_part *)argument;
    DWORD pid = 0;
    GetWindowThreadProcessId(window, &pid);
    if (!of_program(pid, find->pid) || window == find->except || !IsWindowVisible(window)) return TRUE;
    struct find_part child = {find->pid, find->part, 0, 0};
    EnumChildWindows(window, find_part_child, (LPARAM)&child);
    if (!child.window) return TRUE;
    find->window = window;
    return FALSE;
}

/* The controls of the visible windows of a process: class and text. */
static BOOL CALLBACK print_control(HWND child, LPARAM count)
{
    WCHAR text[120], class_name[64]; char a[160], b[80];
    if (++*(int *)count > 30) return FALSE;
    text[0] = class_name[0] = 0;
    GetWindowTextW(child, text, 120);
    GetClassNameW(child, class_name, 64);
    DbgPrint(TAG "   control %s%s: \"%s\"\n", narrow(class_name, b, sizeof(b)), IsWindowVisible(child) ? "" : " (hidden)",
             narrow(text, a, sizeof(a)));
    return TRUE;
}
static BOOL CALLBACK print_controls_of(HWND window, LPARAM pid)
{
    DWORD owner = 0;
    GetWindowThreadProcessId(window, &owner);
    if (of_program(owner, (DWORD)pid) && IsWindowVisible(window)) {
        WCHAR title[160]; char line[200];
        int count = 0;
        title[0] = 0;
        GetWindowTextW(window, title, 160);
        RECT place = {0}, seen = {0};
        GetWindowRect(window, &place);
        /* Its visible area: the clip box of its window DC (its frame
           included); NULLREGION (1) when nothing of it can be drawn. */
        HDC dc = GetWindowDC(window);
        int kind = dc ? GetClipBox(dc, &seen) : 0;
        if (dc) ReleaseDC(window, dc);
        DbgPrint(TAG "route controls of \"%s\" (%ld,%ld)-(%ld,%ld), style %08lx, ex %08lx%s, visible %d "
                     "(%ld,%ld)-(%ld,%ld):\n",
                 narrow(title, line, sizeof(line)), place.left, place.top, place.right, place.bottom,
                 (DWORD)GetWindowLongW(window, GWL_STYLE), (DWORD)GetWindowLongW(window, GWL_EXSTYLE),
                 IsIconic(window) ? ", minimized" : "", kind, seen.left, seen.top, seen.right, seen.bottom);
        EnumChildWindows(window, print_control, (LPARAM)&count);
    }
    return TRUE;
}

/* The text on the clipboard (CF_UNICODETEXT), line by line. A program that
   copies changes the clipboard, then keeps it open while it offers its
   formats: Writer for more than two seconds on a slow host. Said when it is
   long, with the window that has it. */
#define CLIPBOARD_WAIT_MS 60000
static char clipboard_text[4096];
static void print_clipboard(void)
{
    DWORD started = GetTickCount(), waited;
    while (!OpenClipboard(0)) {
        DWORD error = GetLastError();
        waited = GetTickCount() - started;
        if (waited >= CLIPBOARD_WAIT_MS) {
            DbgPrint(TAG "route clipboard: not opened in %lu ms (error %lu)\n", waited, error);
            return;
        }
        if (waited / 1000 != (waited + 100) / 1000) {
            HWND holder = GetOpenClipboardWindow();
            WCHAR class_name[64] = {0};
            char line[64];
            DWORD pid = 0;
            GetWindowThreadProcessId(holder, &pid);
            GetClassNameW(holder, class_name, 64);
            DbgPrint(TAG "route clipboard held for %lu ms by window %p, class \"%s\", PID %lu\n", waited, holder,
                     narrow(class_name, line, sizeof(line)), pid);
        }
        Sleep(100);
    }
    waited = GetTickCount() - started;
    if (waited >= 1000) DbgPrint(TAG "route clipboard opened after %lu ms\n", waited);
    HANDLE data = GetClipboardData(CF_UNICODETEXT);
    const WCHAR *text = data ? GlobalLock(data) : 0;
    if (text) {
        narrow(text, clipboard_text, sizeof(clipboard_text));
        GlobalUnlock(data);
        print_tagged(clipboard_text, "route clipboard");
    } else {
        DbgPrint(TAG "route clipboard: no text (error %lu)\n", GetLastError());
    }
    CloseClipboard();
}

/* A route through the program's windows (route-step=, in order), the keys
   typed by the scenario (`keys`) when a step prints its label:
   - `start`: starts the route's command line (route=), in C:\APPS;
     `start ARGUMENTS`: with these after it;
   - `window TEXT => LABEL`: waits for a visible window of the program
     whose title holds TEXT;
   - `no-window TEXT => LABEL`: waits until none has;
   - `child TEXT => LABEL`: waits for a visible window of the program
     holding a visible child whose title holds TEXT (an MDI child), the
     window it found being the program's;
   - `clipboard => LABEL`: waits for the clipboard to change, then prints
     its text;
   - `close`: WM_CLOSE to the program's windows, then its exit code;
   - `new-window TEXT => LABEL`: the same, for another window than the
     one the last wait found (a second dialog with the first one's title);
   - `file PATH => LABEL`: waits for the file PATH to exist; the program
     may have ended meanwhile (it gave the work to another process);
   - `size BYTES PATH => LABEL`: waits until the file PATH has that size (a
     download over);
   - `pixel X Y RRGGBB => LABEL`: waits until that pixel of the screen has
     that colour;
   - `show SECONDS => LABEL`: waits that long, then prints the windows,
     the controls of the program's windows and the clipboard: to find a
     route's windows, not for a floor (a time is not an event).
   Each wait prints "route step: LABEL"; all of them have route-seconds.
   Then what the file it makes is (route-output=). */
static DWORD take_number(const WCHAR **text, DWORD base)
{
    DWORD number = 0;
    for (; **text && **text != L' '; ++*text) {
        DWORD digit = **text <= L'9' ? **text - L'0' : (**text | 32) - L'a' + 10;
        number = number * base + digit;
    }
    if (**text) ++*text;
    return number;
}
static void run_window_route(void)
{
    char line[300], label[160];
    STARTUPINFOW startup = {0}; PROCESS_INFORMATION process = {0};
    startup.cb = sizeof(startup); startup.lpDesktop = L"WinSta0\\Default";
    DWORD started = GetTickCount();
    if (route_steps_dropped) DbgPrint(TAG "route: %u steps beyond %u not taken\n", route_steps_dropped, ROUTE_STEPS);
    /* The window the last wait found. */
    HWND found = 0;
    for (unsigned int i = 0; i < route_step_count; ++i) {
        WCHAR *step = route_steps[i];
        label[0] = 0;
        for (WCHAR *c = step; *c; ++c)
            if (c[0] == L' ' && c[1] == L'=' && c[2] == L'>' && c[3] == L' ') {
                *c = 0;
                narrow(c + 4, label, sizeof(label));
                break;
            }
        if (prefix_w(step, L"start") && (step[5] == 0 || step[5] == L' ')) {
            static WCHAR command[2400];
            unsigned int n = 0;
            for (const WCHAR *c = route; *c && n < 2300; ++c) command[n++] = *c;
            for (const WCHAR *c = step + 5; *c && n < 2398; ++c) command[n++] = *c;
            command[n] = 0;
            DbgPrint(TAG "route: %s\n", narrow(command, line, sizeof(line)));
            note_elders();
            if (!CreateProcessW(0, command, 0, 0, FALSE, 0, 0, L"C:\\APPS", &startup, &process)) {
                DbgPrint(TAG "route did not start (error %lu)\n", GetLastError());
                return;
            }
            DbgPrint(TAG "route started: PID %lu\n", process.dwProcessId);
            continue;
        }
        if (!process.hProcess) {
            DbgPrint(TAG "route step %u without a program: %s\n", i, narrow(step, line, sizeof(line)));
            return;
        }
        if (prefix_w(step, L"close") && step[5] == 0) {
            DWORD code = 0;
            take_family(process.dwProcessId);
            EnumWindows(close_window, (LPARAM)process.dwProcessId);
            if (WaitForSingleObject(process.hProcess, 15000) == WAIT_OBJECT_0) {
                GetExitCodeProcess(process.hProcess, &code);
                DbgPrint(TAG "route program closed: exit code %lx\n", code);
            } else {
                DbgPrint(TAG "route program still running 15 s after WM_CLOSE: the windows, then terminated\n");
                print_windows(TRUE);
                terminate_program(process.hProcess, process.dwProcessId);
                WaitForSingleObject(process.hProcess, 5000);
            }
            CloseHandle(process.hThread);
            CloseHandle(process.hProcess);
            process.hProcess = 0;
            continue;
        }
        if (prefix_w(step, L"show ")) {
            DWORD seconds = 0;
            for (const WCHAR *d = step + 5; *d >= L'0' && *d <= L'9'; ++d) seconds = seconds * 10 + (*d - L'0');
            WaitForSingleObject(process.hProcess, seconds * 1000);
            DbgPrint(TAG "route windows after %lu s:\n", (GetTickCount() - started) / 1000);
            print_windows(TRUE);
            take_family(process.dwProcessId);
            EnumWindows(print_controls_of, (LPARAM)process.dwProcessId);
            /* Whether the program takes the keys: the foreground window, and
               whether its window answers a sent message. */
            WCHAR title[160];
            HWND foreground = GetForegroundWindow();
            title[0] = 0;
            if (foreground) GetWindowTextW(foreground, title, 160);
            DbgPrint(TAG "route foreground: %p \"%s\"\n", foreground, narrow(title, line, sizeof(line)));
            struct find_part first = {process.dwProcessId, L"", 0, 0};
            EnumWindows(find_part_window, (LPARAM)&first);
            DWORD_PTR answer = 0;
            BOOL answered = first.window && SendMessageTimeoutW(first.window, WM_NULL, 0, 0, SMTO_ABORTIFHUNG, 2000, &answer);
            DbgPrint(TAG "route window %p answers WM_NULL: %d (error %lu)\n", first.window, answered, GetLastError());
            DbgPrint(TAG "route clipboard sequence %lu\n", GetClipboardSequenceNumber());
            print_clipboard();
            DbgPrint(TAG "route step: %s, after %lu s\n", label, (GetTickCount() - started) / 1000);
            continue;
        }
        BOOL clipboard = contains(step, L"clipboard") && step[9] == 0;
        BOOL none = prefix_w(step, L"no-window ");
        BOOL fresh = prefix_w(step, L"new-window ");
        BOOL file = prefix_w(step, L"file ");
        BOOL child = prefix_w(step, L"child ");
        BOOL size = prefix_w(step, L"size ");
        BOOL pixel = prefix_w(step, L"pixel ");
        const WCHAR *part = step;
        while (*part && *part != L' ') ++part;
        if (*part) ++part;
        DWORD bytes = size ? take_number(&part, 10) : 0;
        DWORD x = pixel ? take_number(&part, 10) : 0, y = pixel ? take_number(&part, 10) : 0;
        DWORD color = pixel ? take_number(&part, 16) : 0;
        DWORD sequence = GetClipboardSequenceNumber();
        BOOL said_ended = FALSE;
        for (;;) {
            BOOL done;
            if (clipboard) {
                done = GetClipboardSequenceNumber() != sequence;
            } else if (file) {
                done = GetFileAttributesW(part) != INVALID_FILE_ATTRIBUTES;
            } else if (size) {
                WIN32_FILE_ATTRIBUTE_DATA found_file;
                done = GetFileAttributesExW(part, GetFileExInfoStandard, &found_file) && found_file.nFileSizeLow == bytes;
            } else if (pixel) {
                HDC screen = GetDC(0);
                DWORD seen = GetPixel(screen, x, y);
                ReleaseDC(0, screen);
                done = seen == RGB(color >> 16 & 255, color >> 8 & 255, color & 255);
            } else {
                struct find_part find = {process.dwProcessId, part, 0, fresh ? found : 0};
                take_family(process.dwProcessId);
                EnumWindows(child ? find_child_window : find_part_window, (LPARAM)&find);
                done = none ? !find.window : find.window != 0;
                if (done && !none) found = find.window;
            }
            if (done) break;
            DWORD code = 0;
            /* One wait: its program may end between two (a race). */
            BOOL ended = WaitForSingleObject(process.hProcess, 250) == WAIT_OBJECT_0 && !goes_on(&process);
            if (ended && file) {
                /* A program may end before its file appears (PeaZip's
                   extraction, by a child): said once, the wait goes on. */
                if (!said_ended) {
                    GetExitCodeProcess(process.hProcess, &code);
                    DbgPrint(TAG "route program ended at \"%s\" before its file: exit code %lx\n", label, code);
                    said_ended = TRUE;
                }
                Sleep(250);
            } else if (ended) {
                GetExitCodeProcess(process.hProcess, &code);
                DbgPrint(TAG "route program ended by itself at \"%s\": exit code %lx\n", label, code);
                CloseHandle(process.hThread);
                CloseHandle(process.hProcess);
                return;
            }
            if (GetTickCount() - started >= route_seconds * 1000) {
                DbgPrint(TAG "route still running after %lu s, at \"%s\": the windows, then terminated\n",
                         route_seconds, label);
                print_windows(TRUE);
                terminate_program(process.hProcess, process.dwProcessId);
                WaitForSingleObject(process.hProcess, 5000);
                CloseHandle(process.hThread);
                CloseHandle(process.hProcess);
                return;
            }
        }
        DbgPrint(TAG "route step: %s, after %lu s\n", label, (GetTickCount() - started) / 1000);
        if (clipboard) print_clipboard();
    }
    if (process.hProcess) {
        DbgPrint(TAG "route ends with the program running: terminated\n");
        terminate_program(process.hProcess, process.dwProcessId);
        WaitForSingleObject(process.hProcess, 5000);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
    }
    DbgPrint(TAG "route ended after %lu s\n", (GetTickCount() - started) / 1000);
    describe_output();
}

DWORD WINAPI GuiStartup(void)
{
    char line[300];
    WCHAR temp[MAX_PATH];
    BOOL session = in_session();
    app_no_error_boxes();
    if (!session) app_desktop();
    read_commands();
    DbgPrint(TAG "%s: the bench starts%s\n", name, session ? " in the user's session" : "");
    /* The installers unpack in %TEMP%: the system's own, created. */
    CreateDirectoryW(L"C:\\WINDOWS\\TEMP", 0);
    if (!GetEnvironmentVariableW(L"TEMP", temp, MAX_PATH)) {
        SetEnvironmentVariableW(L"TEMP", L"C:\\WINDOWS\\TEMP");
        SetEnvironmentVariableW(L"TMP", L"C:\\WINDOWS\\TEMP");
        DbgPrint(TAG "TEMP was not set: C:\\WINDOWS\\TEMP\n");
    } else {
        DbgPrint(TAG "TEMP=%s\n", narrow(temp, line, sizeof(line)));
    }
    print_free_room();
    DWORD code = run_installer(install, timeout_seconds);
    /* A silent NSIS that fails says nothing (an integrity check that fails
       gives 2): its visible run shows why. Not one that ran out of time. */
    if (code != 0 && code != 0xDEAD && visible[0]) {
        DbgPrint(TAG "the silent installation failed: once more, visible\n");
        run_installer(visible, 180);
    }
    print_log();
    print_free_room();
    listed = 0;
    DbgPrint(TAG "C:\\Program Files after the installation:\n");
    list_dir(L"C:\\Program Files", 0);
    if (GetFileAttributesW(program) == INVALID_FILE_ATTRIBUTES) {
        DbgPrint(TAG "not installed: %s\n", narrow(program, line, sizeof(line)));
        if (!(program[0] == L'C' && program[3] == L'P')) {   /* outside Program Files: its parent */
            WCHAR dir[MAX_PATH]; unsigned int n = wlength(program), cut = 0;
            for (unsigned int i = 0; i <= n; ++i) { dir[i] = program[i]; if (program[i] == L'\\') cut = i; }
            dir[cut] = 0;
            listed = 0;
            list_dir(dir, 1);
        }
    } else {
        DbgPrint(TAG "installed: %s\n", narrow(program, line, sizeof(line)));
        run_program();
        if (route[0] && route_step_count) run_window_route();
        else if (route[0]) run_route();
    }
    DbgPrint(TAG "%s: report done\n", name);
    ExitProcess(0);
    return 0;
}
