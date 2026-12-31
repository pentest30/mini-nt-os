/* M8: the reference game of the second criterion (docs/compat/m8-direct3d.md,
   « Le jeu de référence du second critère ») : Quake, the LibreQuake data
   under the Direct3D 8 build of Mark V, from C:\QUAKE (`requires = game`,
   with the Mesa ICD). The launcher replaces winlogon (initial-command),
   takes WinSta0\Default, starts the engine windowed at 800x600 on the
   `timedemo` of LibreQuake's demo1, with `-condebug`, and relays each new
   line of its console log (qconsole.log) to the serial port, with the time
   since the start. It ends when the engine prints the result of the demo
   ("N frames S seconds F fps": PASS, the engine terminated), when one of
   its windows is a dialog (Sys_Error shows a message box: its controls are
   printed, then "blocked by the engine's error: TEXT", the engine
   terminated: BLOCKED, how the game stops before its timedemo), when the
   engine ends (on an exception, its code an NTSTATUS error: BLOCKED too;
   otherwise FAIL), DEMO_LIMIT_MS after the demo starts without its result
   (BELOW: the demo is too slow to end within the limit, the engine
   terminated),
   when the image of the demo stops changing (FAIL: a demo that no longer
   moves is not a slow one, the engine terminated), or after LIMIT_MS
   (FAIL). Each window of the engine is printed when it first shows.
   The engine gets APPDATA, as winlogon gives it to the programs of a session
   (CreateUserEnvironment, base/system/winlogon/environment.c): Mark V copies
   getenv("APPDATA") without checking it (dx8_mark_v.exe at 0x494960,
   dx9_mark_v.exe at 0x48f110: strlcpy of NULL, an access violation), and
   the launcher, which replaces winlogon, has no session. */
#include "app_probe.h"

#define TAG "[quake] "
#define LIMIT_MS 2700000
#define POLL_MS 500

/* The frames of the timedemo: the message blocks of demo1.dem in the pinned
   pak0.pak of LibreQuake (a timedemo reads one per frame, CL_GetMessage).
   The criterion asks for the whole demo, its speed noted (changed by the
   maintainer on 2026-12-24; the 20 fps went to M10). DEMO_LIMIT_MS fits the
   4533 frames at 1.9 fps: 4.7 to 6.4 were measured with an accelerator on
   the host's performance cores, 2.2 without affinity (docs/compat/m8-smp.md,
   steps 7 and 9). LIMIT_MS adds the start of the engine and the load of the
   demo's level. */
#define DEMO_FRAMES 4533u
#define DEMO_LIMIT_MS 2400000u
/* The frame rate the limit needs, in tenths of fps, rounded up. */
#define NEEDED_TENTHS ((DEMO_FRAMES * 100000u / DEMO_LIMIT_MS + 9u) / 10u)

/* The demo must move. Once it plays, the launcher samples the engine's image
   every SAMPLE_MS: GRID x GRID pixels of its window's client area, read from
   the screen through the window's DC (GetPixel), where the engine presents
   each frame. An image that has not changed for STILL_MS is a demo that no
   longer moves: a frame takes 0.5 to 2.5 s at the floor's rate, and the
   level loads in about 10 s when the demo starts, more than 60 s on a host
   loaded by other virtual machines. */
#define SAMPLE_MS 2000u
#define STILL_MS 120000u
#define GRID 16

static const WCHAR appdata[] = L"C:\\QUAKE\\Application Data";

static WCHAR command[] =
    L"C:\\QUAKE\\dx8_mark_v.exe -basedir C:\\QUAKE -condebug -window -width 800 -height 600 "
    L"-nosound -nocdaudio -nojoy +timedemo demo1";

/* The engine writes its log in its base directory or in the game's. */
static const WCHAR *const logs[] = {L"C:\\QUAKE\\id1\\qconsole.log", L"C:\\QUAKE\\qconsole.log"};

static DWORD started;
static DWORD engine_pid;
static char pending[1024];
static unsigned int pending_length;
static DWORD log_offset;
static int log_found = -1;
static char result[256];
static BOOL demo_playing;
static DWORD demo_started;
static HWND game_window;
static BOOL image_sampled;
static DWORD image_sum;
static DWORD image_changes;
static DWORD image_changed;
static DWORD last_sample;

static void finish(const char *verdict)
{
    DbgPrint(TAG "%s\n", verdict);
    DbgPrint(TAG "the launcher ends\n");
    for (;;) Sleep(1000);
}

static const char *narrow(const WCHAR *w, char *out, int size)
{
    int n = WideCharToMultiByte(CP_ACP, 0, w, -1, out, size, 0, 0);
    if (n <= 0) out[0] = 0;
    out[size - 1] = 0;
    return out;
}

static DWORD elapsed_tenths(void) { return (GetTickCount() - started) / 100; }

static BOOL prefix_at(const char *s, const char *p)
{
    while (*p)
        if (*s++ != *p++) return FALSE;
    return TRUE;
}

/* "N frames S seconds F fps", the line the engine prints at the end of a
   timedemo (CL_FinishTimeDemo). */
static BOOL is_result(const char *line)
{
    const char *p = line;
    while (*p == ' ') ++p;
    if (*p < '0' || *p > '9') return FALSE;
    for (; *p; ++p)
        if (prefix_at(p, " frames ")) {
            for (; *p; ++p)
                if (prefix_at(p, " seconds ")) {
                    for (; *p; ++p)
                        if (prefix_at(p, " fps")) return TRUE;
                    return FALSE;
                }
            return FALSE;
        }
    return FALSE;
}

static void line_done(void)
{
    DWORD t = elapsed_tenths();
    pending[pending_length] = 0;
    if (pending_length && pending[pending_length - 1] == '\r') pending[--pending_length] = 0;
    DbgPrint(TAG "+%lu.%lu s log: %s\n", t / 10, t % 10, pending);
    if (!demo_playing && prefix_at(pending, "Playing demo from ")) {
        demo_playing = TRUE;
        demo_started = GetTickCount();
        image_changed = demo_started;
    }
    if (!result[0] && is_result(pending)) {
        unsigned int i;
        for (i = 0; i + 1 < sizeof(result) && pending[i]; ++i) result[i] = pending[i];
        result[i] = 0;
    }
    pending_length = 0;
}

/* Prints the lines of the log written since the last call. */
static void relay_log(void)
{
    static char chunk[4096];
    HANDLE file = INVALID_HANDLE_VALUE;
    int which;
    DWORD got = 0, i;
    for (which = 0; which < 2 && file == INVALID_HANDLE_VALUE; ++which) {
        if (log_found >= 0 && which != log_found) continue;
        file = CreateFileW(logs[which], GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0,
                           OPEN_EXISTING, 0, 0);
        if (file != INVALID_HANDLE_VALUE && log_found < 0) {
            char name[MAX_PATH];
            log_found = which;
            DbgPrint(TAG "the console log: %s\n", narrow(logs[which], name, sizeof(name)));
        }
    }
    if (file == INVALID_HANDLE_VALUE) return;
    if (SetFilePointer(file, (LONG)log_offset, 0, FILE_BEGIN) != INVALID_SET_FILE_POINTER) {
        while (ReadFile(file, chunk, sizeof(chunk), &got, 0) && got) {
            log_offset += got;
            for (i = 0; i < got; ++i) {
                if (chunk[i] == '\n') {
                    line_done();
                } else if (pending_length + 1 < sizeof(pending)) {
                    pending[pending_length++] = chunk[i];
                }
            }
        }
    }
    CloseHandle(file);
}

/* The engine's windows: each printed when first seen, with its class; a
   dialog (Sys_Error's message box) printed with its text. */
static HWND seen[32];
static unsigned int seen_count;
static HWND dialog;
static char dialog_text[512];

static BOOL same_class(const WCHAR *a, const WCHAR *b)
{
    while (*a && *a == *b) ++a, ++b;
    return *a == *b;
}

static BOOL CALLBACK print_control(HWND control, LPARAM unused)
{
    WCHAR text[512], class_name[64];
    char a[512], b[64];
    (void)unused;
    GetClassNameW(control, class_name, 64);
    if (GetWindowTextW(control, text, 512) > 0) {
        narrow(text, a, sizeof(a));
        DbgPrint(TAG "   %s: \"%s\"\n", narrow(class_name, b, sizeof(b)), a);
        /* The message: a static that is not the icon ("#0"). */
        if (same_class(class_name, L"Static") && text[0] != '#') lstrcpynA(dialog_text, a, sizeof(dialog_text));
    }
    return TRUE;
}

static BOOL CALLBACK look_at_window(HWND window, LPARAM unused)
{
    DWORD pid = 0;
    unsigned int i;
    WCHAR title[256], class_name[64];
    char a[256], b[64];
    RECT rect, client;
    (void)unused;
    GetWindowThreadProcessId(window, &pid);
    if (pid != engine_pid || !IsWindowVisible(window)) return TRUE;
    for (i = 0; i < seen_count; ++i)
        if (seen[i] == window) return TRUE;
    if (seen_count < 32) seen[seen_count++] = window;
    title[0] = 0;
    GetWindowTextW(window, title, 256);
    GetClassNameW(window, class_name, 64);
    GetWindowRect(window, &rect);
    GetClientRect(window, &client);
    DbgPrint(TAG "+%lu s a window: class %s, \"%s\", at (%ld, %ld), client area %ldx%ld\n", elapsed_tenths() / 10,
             narrow(class_name, b, sizeof(b)), narrow(title, a, sizeof(a)), rect.left, rect.top, client.right,
             client.bottom);
    if (same_class(class_name, L"#32770")) {
        EnumChildWindows(window, print_control, 0);
        dialog = window;
    } else if (!game_window && client.right > 0 && client.bottom > 0) {
        game_window = window;
    }
    return TRUE;
}

/* A checksum of GRID x GRID pixels of the game window's client area. */
static DWORD image_checksum(void)
{
    RECT client;
    HDC dc;
    DWORD sum = 2166136261u;
    int x, y;
    if (!game_window || !GetClientRect(game_window, &client) || !(dc = GetDC(game_window))) return 0;
    for (y = 0; y < GRID; ++y)
        for (x = 0; x < GRID; ++x) {
            COLORREF color = GetPixel(dc, (2 * x + 1) * client.right / (2 * GRID),
                                      (2 * y + 1) * client.bottom / (2 * GRID));
            sum = (sum ^ color) * 16777619u;
        }
    ReleaseDC(game_window, dc);
    return sum;
}

/* Samples the image of the demo; FALSE once it has not changed for
   STILL_MS (since the demo started, if it never changed). */
static BOOL demo_moves(void)
{
    DWORD now = GetTickCount();
    if (now - last_sample >= SAMPLE_MS) {
        DWORD sum = image_checksum();
        last_sample = now;
        if (image_sampled && sum != image_sum) {
            ++image_changes;
            image_changed = now;
        }
        image_sampled = TRUE;
        image_sum = sum;
    }
    return now - image_changed <= STILL_MS;
}

/* The fps of the result line, in tenths: its last number. */
static DWORD fps_tenths(const char *line)
{
    const char *p = line, *last = 0;
    DWORD whole = 0, tenth = 0;
    for (; *p; ++p)
        if (prefix_at(p, " seconds ")) last = p + 9;
    if (!last) return 0;
    while (*last == ' ') ++last;
    while (*last >= '0' && *last <= '9') whole = whole * 10 + (DWORD)(*last++ - '0');
    if (*last == '.' && last[1] >= '0' && last[1] <= '9') tenth = (DWORD)(last[1] - '0');
    return whole * 10 + tenth;
}

DWORD WINAPI GuiStartup(void)
{
    STARTUPINFOW startup = {0};
    PROCESS_INFORMATION process = {0};
    DWORD code = 0;
    char text[512];

    DbgPrint(TAG "the launcher starts\n");
    app_no_error_boxes();
    app_desktop();
    startup.cb = sizeof(startup);
    startup.lpDesktop = L"WinSta0\\Default";
    if (!CreateDirectoryW(appdata, 0) && GetLastError() != ERROR_ALREADY_EXISTS) {
        DbgPrint(TAG "no directory for APPDATA (error %lu)\n", GetLastError());
        finish("FAIL");
    }
    if (!SetEnvironmentVariableW(L"APPDATA", appdata)) {
        DbgPrint(TAG "APPDATA not set (error %lu)\n", GetLastError());
        finish("FAIL");
    }
    DbgPrint(TAG "APPDATA: %s\n", narrow(appdata, text, sizeof(text)));
    DbgPrint(TAG "command: %s\n", narrow(command, text, sizeof(text)));
    started = GetTickCount();
    if (!CreateProcessW(0, command, 0, 0, FALSE, 0, 0, L"C:\\QUAKE", &startup, &process)) {
        DbgPrint(TAG "the engine did not start (error %lu)\n", GetLastError());
        finish("FAIL");
    }
    engine_pid = process.dwProcessId;
    DbgPrint(TAG "the engine starts: PID %lu\n", engine_pid);

    for (;;) {
        BOOL ended = WaitForSingleObject(process.hProcess, POLL_MS) == WAIT_OBJECT_0;
        relay_log();
        if (!ended) EnumWindows(look_at_window, 0);
        if (result[0]) {
            DWORD fps = fps_tenths(result);
            DbgPrint(TAG "timedemo demo1: %s\n", result);
            DbgPrint(TAG "the frame rate: %lu.%lu fps\n", fps / 10, fps % 10);
            DbgPrint(TAG "the demo moved: its image changed %lu times, the last %lu s ago\n", image_changes,
                     (GetTickCount() - image_changed) / 1000);
            TerminateProcess(process.hProcess, 0);
            finish("PASS");
        }
        if (ended) {
            if (pending_length) line_done();
            GetExitCodeProcess(process.hProcess, &code);
            DbgPrint(TAG "+%lu s the engine ended, code %08lx, without a timedemo\n", elapsed_tenths() / 10,
                     code);
            if (code >= 0xC0000000) {
                DbgPrint(TAG "blocked by the engine's exception: %08lx\n", code);
                finish("BLOCKED");
            }
            finish("FAIL");
        }
        if (dialog) {
            Sleep(2000);
            relay_log();
            if (pending_length) line_done();
            DbgPrint(TAG "+%lu s blocked by the engine's error: %s\n", elapsed_tenths() / 10, dialog_text);
            TerminateProcess(process.hProcess, 1);
            finish("BLOCKED");
        }
        if (demo_playing && !demo_moves()) {
            if (pending_length) line_done();
            DbgPrint(TAG "+%lu s the demo stopped moving: its image has not changed for %lu s (%lu changes since "
                         "it started)\n",
                     elapsed_tenths() / 10, (DWORD)(STILL_MS / 1000), image_changes);
            TerminateProcess(process.hProcess, 1);
            finish("FAIL");
        }
        if (demo_playing && GetTickCount() - demo_started > DEMO_LIMIT_MS) {
            if (pending_length) line_done();
            DbgPrint(TAG "+%lu s no timedemo %lu s after the demo started (its %u frames need %lu.%lu fps)\n",
                     elapsed_tenths() / 10, (DWORD)(DEMO_LIMIT_MS / 1000), DEMO_FRAMES,
                     (DWORD)(NEEDED_TENTHS / 10u), (DWORD)(NEEDED_TENTHS % 10u));
            DbgPrint(TAG "the demo moves: its image changed %lu times, the last %lu s ago\n", image_changes,
                     (GetTickCount() - image_changed) / 1000);
            TerminateProcess(process.hProcess, 1);
            finish("BELOW");
        }
        if (GetTickCount() - started > LIMIT_MS) {
            if (pending_length) line_done();
            DbgPrint(TAG "no timedemo within %lu s\n", LIMIT_MS / 1000);
            finish("FAIL");
        }
    }
}
