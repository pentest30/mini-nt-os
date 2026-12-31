/* A program that dies from an exception shows the message box of XP: a Win32
   program (subsystem WINDOWS), compiled with MinGW and linked to ReactOS's
   ntdll, kernel32 and user32, which the scenario `hard-error` puts on the boot
   disk in the place of winlogon.exe. The kernel had no NtRaiseHardError: the
   program vanished without a word.

   kernel32 (UnhandledExceptionFilter) raises a hard error; the kernel sends it
   to csrss, whose winsrv shows the box, and the program waits for the answer.

   The program takes WinSta0\Default, then:
   1. raises errors with parameters no kernel should believe: too many, out of
      the process, misaligned, a string so long that winsrv would copy it over
      the heap of csrss, an answer it could not write, a shutdown without the
      privilege. Each comes back at once with its status, without a box; so
      does an error that its process, or its thread, does not want.
   2. "HARDERR1.EXE silent": SEM_NOGPFAULTERRORBOX, then the fault. No box, the
      exception is the exit code. The same for a program that inherits that
      mode, on which the benches rely (app_no_error_boxes).
   3. "HARDERR1.EXE fault": a window, active, then the fault. The box comes in
      front, with the program's window and file in its title, the address in its
      text; the program waits. The scenario presses Enter: the box closes and
      the program ends with the exception.
   4. An error with two strings, raised by a thread: the box shows both, and
      the answer (No) reaches the thread.
   5. The same with a string that nobody can read, with the longest string that
      winsrv can hold, of an odd length and longer than its own maximum, and
      with numbers where the text has strings: csrss shows a box each time, and
      lives on.
   6. A program killed while its box is up ends at once; the box waits for its
      answer, as in ReactOS.
   7. A thread that csrss does not know (RtlCreateUserThread) gets no box: winsrv
      would read a null pointer and take the system with it.
   8. "HARDERR1.EXE game": the fault of a full-screen game, in 640x480, whose
      window is topmost, as Direct3D makes them, above an ordinary one, as
      explorer's desktop is in a session. The box is over the game, where the
      user can read it, and stays on the screen for the capture. ReactOS's
      user32 leaves it between the two: the game looked frozen
      (docs/compat/m9-erreurs-graves.md).
   Each step goes to the debug port (DbgPrint), where the scenario looks for it.

   Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
   -nostdlib, entry point GuiStartup. */
#include "app_probe.h"

#define TAG "[harderr] "

typedef LONG NTSTATUS;
struct unicode_string {
    USHORT length, maximum_length;
    const WCHAR *buffer;
};
struct client_id {
    HANDLE process, thread;
};

__declspec(dllimport) NTSTATUS WINAPI NtRaiseHardError(NTSTATUS status, ULONG number, ULONG mask,
                                                       const void *parameters, ULONG options, ULONG *response);
__declspec(dllimport) NTSTATUS WINAPI RtlSetThreadErrorMode(ULONG mode, ULONG *old);
__declspec(dllimport) NTSTATUS WINAPI RtlAdjustPrivilege(ULONG privilege, BOOLEAN enable, BOOLEAN thread,
                                                         BOOLEAN *old);
__declspec(dllimport) NTSTATUS WINAPI RtlCreateUserThread(HANDLE process, void *security, BOOLEAN suspended,
                                                          ULONG zero_bits, ULONG *reserve, ULONG *commit, void *start,
                                                          void *parameter, HANDLE *thread, struct client_id *client);
__declspec(dllimport) NTSTATUS WINAPI NtTerminateThread(HANDLE thread, NTSTATUS status);

/* The status of the error, whatever the error mode of the process. */
#define OVERRIDE 0x10000000
#define DLL_NOT_FOUND ((NTSTATUS)0xC0000135)
#define SHUTDOWN_PRIVILEGE 19
#define THREAD_FAILCRITICALERRORS 0x10
/* HARDERROR_RESPONSE_OPTION. */
enum { OPTION_OK = 1, OPTION_YES_NO = 4, OPTION_SHUTDOWN = 6 };
/* HARDERROR_RESPONSE. */
enum { RETURN_TO_CALLER = 0, NOT_HANDLED = 1, ANSWER_NO = 5, ANSWER_OK = 6 };
/* No answer written. */
#define UNTOUCHED 0xAAAAAAAA
/* The control of the text of a message box. */
#define BOX_TEXT 0xFFFF
/* Where the program writes. */
#define FAULT_ADDRESS 0x10
#define KILLED 0x1234
/* winsrv adds a final null to the length of a string, in a USHORT: past this
   one it is 0 or 1, the size of the block it then copies the string to. */
#define LONGEST_STRING 0xFFFD

static int failures;

static void fail(const char *what, ULONG found, ULONG wanted)
{
    failures++;
    DbgPrint(TAG "FAIL %s: %08lx (%08lx expected)\n", what, found, wanted);
}

/* An error that must come back at once, with `wanted`, and with `answer` in
   `response` when it is a place to write. */
static void refused(const char *what, NTSTATUS error, ULONG number, ULONG mask, const void *parameters, ULONG options,
                    ULONG *response, NTSTATUS wanted, ULONG answer)
{
    ULONG place = UNTOUCHED;
    NTSTATUS status = NtRaiseHardError(error, number, mask, parameters, options, response ? response : &place);
    if (status != wanted) fail(what, status, wanted);
    if (!response && place != answer) fail(what, place, answer);
}

/* 64 KiB of the letter A. */
static WCHAR *letters;

static void hostile_parameters(void)
{
    const ULONG kernel = 0x90000000, last = 0x7FFF0000, unmapped = 0x00000100;
    ULONG none[5] = {0};
    char *page = VirtualAlloc(0, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    ULONG *read_only = VirtualAlloc(0, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    app_check(page && read_only, "VirtualAlloc");
    const NTSTATUS error = DLL_NOT_FOUND | OVERRIDE;
    const NTSTATUS violation = (NTSTATUS)0xC0000005, misaligned = (NTSTATUS)0x80000002;
    const NTSTATUS second = (NTSTATUS)0xC00000F0, fourth = (NTSTATUS)0xC00000F2;
    const NTSTATUS invalid = (NTSTATUS)0xC000000D;

    refused("six parameters", error, 6, 0, none, OPTION_OK, 0, second, UNTOUCHED);
    refused("4 billion parameters", error, ~0ul, ~0ul, none, OPTION_OK, 0, second, UNTOUCHED);
    refused("parameters, but none", error, 0, 0, none, OPTION_OK, 0, second, UNTOUCHED);
    refused("an unknown option", error, 0, 0, 0, 9, 0, fourth, UNTOUCHED);
    refused("option -1", error, 0, 0, 0, ~0ul, 0, fourth, UNTOUCHED);

    refused("an answer at 0x100", error, 0, 0, 0, OPTION_OK, (ULONG *)unmapped, violation, 0);
    refused("an answer in the kernel", error, 0, 0, 0, OPTION_OK, (ULONG *)kernel, violation, 0);
    refused("an answer past the last address", error, 0, 0, 0, OPTION_OK, (ULONG *)last, violation, 0);
    refused("a misaligned answer", error, 0, 0, 0, OPTION_OK, (ULONG *)(page + 2), misaligned, 0);
    refused("a read-only answer", error, 0, 0, 0, OPTION_OK, read_only, violation, 0);

    refused("parameters at 0x100", error, 1, 0, (void *)unmapped, OPTION_OK, 0, violation, UNTOUCHED);
    refused("parameters in the kernel", error, 1, 0, (void *)kernel, OPTION_OK, 0, violation, UNTOUCHED);
    refused("misaligned parameters", error, 1, 0, page + 1, OPTION_OK, 0, misaligned, UNTOUCHED);
    refused("parameters cut by the last address", error, 5, 0, (void *)(last - 8), OPTION_OK, 0, violation, UNTOUCHED);

    struct unicode_string string = {4, 6, L"ab"};
    ULONG parameters[5] = {(ULONG)&string, 0};
    refused("no second string", error, 2, 3, parameters, OPTION_OK, 0, violation, UNTOUCHED);
    parameters[1] = kernel;
    refused("a string in the kernel", error, 2, 3, parameters, OPTION_OK, 0, violation, UNTOUCHED);
    parameters[1] = (ULONG)(page + 2);
    refused("a misaligned string", error, 2, 3, parameters, OPTION_OK, 0, misaligned, UNTOUCHED);
    string.buffer = (const WCHAR *)kernel;
    refused("characters in the kernel", error, 1, 1, parameters, OPTION_OK, 0, violation, UNTOUCHED);
    string.buffer = (const WCHAR *)(last - 2);
    refused("characters past the last address", error, 1, 1, parameters, OPTION_OK, 0, violation, UNTOUCHED);
    string = (struct unicode_string){LONGEST_STRING + 1, LONGEST_STRING + 1, letters};
    refused("a string of 0xfffe bytes", error, 1, 1, parameters, OPTION_OK, 0, invalid, UNTOUCHED);
    string.length = LONGEST_STRING + 2;
    refused("a string of 0xffff bytes", error, 1, 1, parameters, OPTION_OK, 0, invalid, UNTOUCHED);

    BOOLEAN old;
    RtlAdjustPrivilege(SHUTDOWN_PRIVILEGE, FALSE, FALSE, &old);
    refused("a shutdown without the privilege", error, 0, 0, 0, OPTION_SHUTDOWN, 0, (NTSTATUS)0xC0000061, NOT_HANDLED);
    VirtualFree(page, 0, MEM_RELEASE);
    VirtualFree(read_only, 0, MEM_RELEASE);
    DbgPrint(TAG "step 1: parameters refused\n");

    UINT mode = SetErrorMode(SEM_FAILCRITICALERRORS);
    refused("an error its process does not want", DLL_NOT_FOUND, 0, 0, 0, OPTION_OK, 0, 0, RETURN_TO_CALLER);
    SetErrorMode(mode);
    ULONG thread_mode = 0;
    RtlSetThreadErrorMode(THREAD_FAILCRITICALERRORS, &thread_mode);
    refused("an error its thread does not want", error, 0, 0, 0, OPTION_OK, 0, 0, RETURN_TO_CALLER);
    RtlSetThreadErrorMode(thread_mode, 0);
    DbgPrint(TAG "step 1: errors not wanted\n");
}

/* 50 ms, during which this thread's window hears what it is sent. */
static void pause(void)
{
    MSG message;
    while (PeekMessageW(&message, 0, 0, 0, PM_REMOVE)) DispatchMessageW(&message);
    Sleep(50);
}

/* The box on the screen: 60 s at most, for a loaded host. */
static HWND wait_for_box(void)
{
    for (int n = 0; n < 1200; ++n) {
        HWND box = FindWindowW(L"#32770", 0);
        if (box && IsWindowVisible(box)) return box;
        pause();
    }
    return 0;
}

/* `box` comes in front within 5 s: it has the keyboard that will answer it. */
static void wait_in_front(HWND box)
{
    for (int n = 0; n < 100 && GetForegroundWindow() != box; ++n) pause();
    if (GetForegroundWindow() != box) fail("the window in front", (ULONG)GetForegroundWindow(), (ULONG)box);
}

/* The title and the text of `box`, which must be in front, for the scenario;
   its lines on one. */
static void describe_box(int step, HWND box)
{
    WCHAR title[128] = {0}, text[384] = {0};
    if (!box) {
        fail("no box", 0, 1);
        return;
    }
    GetWindowTextW(box, title, 128);
    GetWindowTextW(GetDlgItem(box, BOX_TEXT), text, 384);
    for (WCHAR *c = text; *c; ++c)
        if (*c == '\r' || *c == '\n') *c = ' ';
    wait_in_front(box);
    DbgPrint(TAG "step %d: box \"%ws\"\n", step, title);
    DbgPrint(TAG "step %d: text \"%ws\"\n", step, text);
}

/* What the user sees at the middle of `box` is the box. */
static void expect_on_top(HWND box)
{
    RECT place = {0};
    GetWindowRect(box, &place);
    POINT middle = {(place.left + place.right) / 2, (place.top + place.bottom) / 2};
    HWND seen = GetAncestor(WindowFromPoint(middle), GA_ROOT);
    if (seen != box) fail("the window at the middle of the box", (ULONG)seen, (ULONG)box);
}

static void wait_for_no_box(HWND box)
{
    for (int n = 0; n < 200 && IsWindow(box); ++n) Sleep(50);
    if (IsWindow(box)) fail("the box after its answer", 1, 0);
}

static PROCESS_INFORMATION run(const WCHAR *mode)
{
    WCHAR command[64];
    lstrcpynW(command, L"C:\\HARDERR1.EXE ", 64);
    lstrcpynW(command + 16, mode, 48);
    return app_start(L"C:\\HARDERR1.EXE", command);
}

/* The process ends within 30 s, with `wanted`. */
static void expect_end(PROCESS_INFORMATION *process, DWORD wanted, const char *what)
{
    DWORD code = 0;
    if (WaitForSingleObject(process->hProcess, 30000) != WAIT_OBJECT_0) fail(what, STILL_ACTIVE, wanted);
    else if (!GetExitCodeProcess(process->hProcess, &code) || code != wanted) fail(what, code, wanted);
    CloseHandle(process->hThread);
    CloseHandle(process->hProcess);
}

static ULONG two_parameters[2], two_parameters_mask;
static DWORD WINAPI raise_with_two_parameters(void *unused)
{
    ULONG response = UNTOUCHED;
    (void)unused;
    NTSTATUS status = NtRaiseHardError(DLL_NOT_FOUND | OVERRIDE, 2, two_parameters_mask, two_parameters, OPTION_YES_NO,
                                       &response);
    if (status) fail("an error with two parameters", status, 0);
    return response;
}

/* The box of an error whose text takes two strings: `mask` says which of
   `first` and `second` are. The answer is No. */
static void two_parameters_step(int step, const char *what, ULONG mask, const void *first, const void *second)
{
    two_parameters[0] = (ULONG)first;
    two_parameters[1] = (ULONG)second;
    two_parameters_mask = mask;
    HANDLE thread = CreateThread(0, 0, raise_with_two_parameters, 0, 0, 0);
    app_check(thread != 0, "CreateThread");
    HWND box = wait_for_box();
    describe_box(step, box);
    DbgPrint(TAG "step %d: %s, answer No\n", step, what);
    DWORD answer = UNTOUCHED;
    if (WaitForSingleObject(thread, 30000) != WAIT_OBJECT_0) fail("the thread after its answer", STILL_ACTIVE, 0);
    else if (!GetExitCodeThread(thread, &answer) || answer != ANSWER_NO) fail("the answer", answer, ANSWER_NO);
    CloseHandle(thread);
    wait_for_no_box(box);
}

static volatile ULONG native_answer = UNTOUCHED;
static volatile NTSTATUS native_status = -1;
static DWORD WINAPI native_thread(void *unused)
{
    ULONG response = UNTOUCHED;
    (void)unused;
    native_status = NtRaiseHardError(DLL_NOT_FOUND | OVERRIDE, 0, 0, 0, OPTION_OK, &response);
    native_answer = response;
    NtTerminateThread(GetCurrentThread(), 0);
    return 0;
}

static __attribute__((noinline)) void fault(void)
{
    static volatile ULONG address = FAULT_ADDRESS;
    *(volatile ULONG *)address = 1;
}

/* The screen for the program alone, as a full-screen game takes it. */
static void take_the_screen(int width, int height)
{
    DEVMODEW mode = {0};
    mode.dmSize = sizeof mode;
    mode.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_BITSPERPEL;
    mode.dmPelsWidth = width;
    mode.dmPelsHeight = height;
    mode.dmBitsPerPel = 32;
    app_check(ChangeDisplaySettingsW(&mode, CDS_FULLSCREEN) == DISP_CHANGE_SUCCESSFUL, "ChangeDisplaySettingsW");
}

static void faulty_program(BOOL game)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(0);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"FaultyWindow";
    app_check(RegisterClassW(&wc) != 0, "RegisterClassW");
    if (game) take_the_screen(640, 480);
    HWND window = game ? CreateWindowExW(WS_EX_TOPMOST, wc.lpszClassName, L"Faulty game", WS_POPUP | WS_VISIBLE, 0, 0,
                                         640, 480, 0, 0, wc.hInstance, 0)
                       : CreateWindowExW(0, wc.lpszClassName, L"Faulty window", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40, 40,
                                         400, 300, 0, 0, wc.hInstance, 0);
    app_check(window != 0, "CreateWindowExW");
    UpdateWindow(window);
    if (GetForegroundWindow() != window) DbgPrint(TAG "the faulty window is not in front\n");
    DbgPrint(TAG "a window, then the fault\n");
    fault();
}

/* The first letter after the program's name, 0 without one. */
static WCHAR mode_of_command(void)
{
    const WCHAR *c = GetCommandLineW();
    while (*c && *c != ' ') ++c;
    while (*c == ' ') ++c;
    return *c;
}

DWORD WINAPI GuiStartup(void)
{
    switch (mode_of_command()) {
    case 'f': faulty_program(FALSE); ExitProcess(2);
    case 'g': faulty_program(TRUE); ExitProcess(2);
    case 's': SetErrorMode(SEM_NOGPFAULTERRORBOX); fault(); ExitProcess(2);
    }
    app_desktop();
    DbgPrint(TAG "on WinSta0\\Default\n");
    letters = VirtualAlloc(0, 0x10000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    app_check(letters != 0, "VirtualAlloc");
    for (int n = 0; n < 0x8000; ++n) letters[n] = 'A';
    hostile_parameters();
    if (FindWindowW(L"#32770", 0)) fail("a box for a refused error", 1, 0);

    PROCESS_INFORMATION process = run(L"silent");
    expect_end(&process, 0xC0000005, "the silent program");
    if (FindWindowW(L"#32770", 0)) fail("a box for the silent program", 1, 0);
    DbgPrint(TAG "step 2: no box for SEM_NOGPFAULTERRORBOX\n");

    UINT mode = SetErrorMode(0);
    app_no_error_boxes();
    process = run(L"fault");
    SetErrorMode(mode);
    expect_end(&process, 0xC0000005, "a program started without error boxes");
    if (FindWindowW(L"#32770", 0)) fail("a box for a program started without them", 1, 0);
    DbgPrint(TAG "step 2: a program inherits the error mode\n");

    process = run(L"fault");
    HWND box = wait_for_box();
    describe_box(3, box);
    if (WaitForSingleObject(process.hProcess, 0) != WAIT_TIMEOUT) fail("the program waits for its answer", 0, 1);
    DbgPrint(TAG "step 3: answer OK\n");
    expect_end(&process, 0xC0000005, "the faulty program");
    wait_for_no_box(box);
    DbgPrint(TAG "step 3: the program ended\n");

    static const struct unicode_string file = {22, 24, L"MISSING.DLL"}, place = {20, 22, L"C:\\SOMEDIR"};
    two_parameters_step(4, "two strings", 3, &file, &place);
    DbgPrint(TAG "step 4: the answer came back\n");
    const struct unicode_string unreadable = {20, 22, (const WCHAR *)0x00000100};
    two_parameters_step(5, "a string that nobody can read", 3, &file, &unreadable);
    const struct unicode_string longest = {LONGEST_STRING, 2, letters};
    two_parameters_step(5, "the longest string", 3, &longest, &place);
    two_parameters_step(5, "numbers for strings", 0, (void *)1, (void *)0x90000000);
    DbgPrint(TAG "step 5: csrss lives\n");

    process = run(L"fault");
    box = wait_for_box();
    if (!box) fail("no box to kill under", 0, 1);
    wait_in_front(box);
    app_check(TerminateProcess(process.hProcess, KILLED), "TerminateProcess");
    expect_end(&process, KILLED, "the program killed");
    if (!IsWindow(box)) fail("the box of a program killed", 0, 1);
    DbgPrint(TAG "step 6: killed, answer its box\n");
    wait_for_no_box(box);
    DbgPrint(TAG "step 6: its box is closed\n");

    HANDLE thread = 0;
    NTSTATUS status = RtlCreateUserThread(GetCurrentProcess(), 0, FALSE, 0, 0, 0, native_thread, 0, &thread, 0);
    if (status) fail("RtlCreateUserThread", status, 0);
    if (WaitForSingleObject(thread, 30000) != WAIT_OBJECT_0) fail("the thread csrss does not know", STILL_ACTIVE, 0);
    if (native_status != 0) fail("its error", native_status, 0);
    if (native_answer != RETURN_TO_CALLER) fail("its answer", native_answer, RETURN_TO_CALLER);
    CloseHandle(thread);
    DbgPrint(TAG "step 7: no box for a thread that csrss does not know\n");

    HWND ordinary = CreateWindowExW(0, L"Static", L"An ordinary window", WS_POPUP, 0, 0, 200, 200, 0, 0,
                                    GetModuleHandleW(0), 0);
    app_check(ordinary != 0, "CreateWindowExW");
    ShowWindow(ordinary, SW_SHOWNA);
    process = run(L"game");
    box = wait_for_box();
    describe_box(8, box);
    expect_on_top(box);
    if (!failures) DbgPrint(TAG "done, the box is up\n");
    for (int n = 0; n < 400; ++n) pause();
    ExitProcess(failures != 0);
    return 0;
}
