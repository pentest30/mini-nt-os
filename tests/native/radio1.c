/*
 * The radio button a dialog opens with: a Win32 program (subsystem WINDOWS),
 * compiled with MinGW and linked to ReactOS's kernel32 and user32, which the
 * scenario `radio-buttons` puts on the boot disk in the place of winlogon.exe.
 *
 * A dialog gives the keyboard to its first control that is a tab stop. A radio
 * button that gets the keyboard without being checked tells the dialog it was
 * clicked. So a radio button is the tab stop of its group only while it is
 * checked: BM_SETCHECK changes its style, by NtUserAlterWindowStyle. Without
 * that service, a dialog that opens with its second button checked went back to
 * the first one: the settings of TCP/IP forgot the address they showed.
 *
 * Three radio buttons, the second checked in WM_INITDIALOG, and OK. Then:
 * - the button checked, the tab stop, the one with the keyboard, and the
 *   clicks the dialog was told of;
 * - a style changed this way sends no WM_STYLECHANGING nor WM_STYLECHANGED;
 *   SetWindowLong sends both;
 * - BM_SETSTYLE changes the kind of a button, which its window then has.
 * Each result goes to the debug port (DbgPrint), where the scenario looks for
 * it.
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime: -nostdlib,
 * entry point GuiStartup.
 */

#include <windows.h>

__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *format, ...);

#define TAG "[radio] "
#define FIRST 101
#define SECOND 102
#define THIRD 103
#define EXIT_STATUS 0x7005

/* The template, DWORD-aligned as CreateDialogIndirect wants it. */
static DWORD template_words[128];

static WNDPROC button_procedure;
static int style_messages, clicks, last_clicked;

static void word(WORD **at, WORD value)
{
    *(*at)++ = value;
}

static void dword(WORD **at, DWORD value)
{
    word(at, LOWORD(value));
    word(at, HIWORD(value));
}

static void string(WORD **at, const WCHAR *text)
{
    do
        word(at, *text);
    while (*text++);
}

static void button(WORD **at, DWORD style, short y, WORD id, const WCHAR *text)
{
    if ((ULONG_PTR)*at & 2) word(at, 0);
    dword(at, WS_CHILD | WS_VISIBLE | style);
    dword(at, 0);
    word(at, 10);
    word(at, (WORD)y);
    word(at, 120);
    word(at, 12);
    word(at, id);
    word(at, 0xFFFF);
    word(at, 0x0080);
    string(at, text);
    word(at, 0);
}

static const DLGTEMPLATE *make_template(void)
{
    WORD *at = (WORD *)template_words;
    dword(&at, WS_POPUP | WS_VISIBLE | WS_CAPTION | DS_CENTER);
    dword(&at, 0);
    word(&at, 4);
    word(&at, 0);
    word(&at, 0);
    word(&at, 140);
    word(&at, 70);
    word(&at, 0);
    word(&at, 0);
    string(&at, L"Radio buttons");
    button(&at, BS_AUTORADIOBUTTON | WS_GROUP | WS_TABSTOP, 5, FIRST, L"First");
    button(&at, BS_AUTORADIOBUTTON, 20, SECOND, L"Second");
    button(&at, BS_AUTORADIOBUTTON, 35, THIRD, L"Third");
    button(&at, BS_DEFPUSHBUTTON | WS_GROUP | WS_TABSTOP, 50, IDOK, L"OK");
    return (const DLGTEMPLATE *)template_words;
}

static LRESULT CALLBACK watched_button(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    if (message == WM_STYLECHANGING || message == WM_STYLECHANGED) style_messages++;
    return CallWindowProcW(button_procedure, window, message, wparam, lparam);
}

static INT_PTR CALLBACK dialog_procedure(HWND dialog, UINT message, WPARAM wparam, LPARAM lparam)
{
    (void)lparam;
    if (message == WM_INITDIALOG) {
        button_procedure = (WNDPROC)SetWindowLongW(GetDlgItem(dialog, SECOND), GWL_WNDPROC, (LONG)watched_button);
        CheckRadioButton(dialog, FIRST, THIRD, SECOND);
        return TRUE;
    }
    if (message == WM_COMMAND && HIWORD(wparam) == BN_CLICKED) {
        clicks++;
        last_clicked = LOWORD(wparam);
    }
    return FALSE;
}

static void pump(DWORD ms)
{
    DWORD start = GetTickCount();
    MSG message;
    while (GetTickCount() - start < ms) {
        while (PeekMessageW(&message, 0, 0, 0, PM_REMOVE)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        Sleep(10);
    }
}

/* Of the three buttons, which are checked, and which are tab stops. */
static void show(HWND dialog, const char *when)
{
    int checked[3], stop[3], i;
    for (i = 0; i < 3; i++) {
        HWND window = GetDlgItem(dialog, FIRST + i);
        checked[i] = SendMessageW(window, BM_GETCHECK, 0, 0) == BST_CHECKED;
        stop[i] = (GetWindowLongW(window, GWL_STYLE) & WS_TABSTOP) != 0;
    }
    DbgPrint(TAG "%s: checked %d %d %d, tab stops %d %d %d\n", when, checked[0], checked[1], checked[2], stop[0], stop[1],
             stop[2]);
}

DWORD WINAPI GuiStartup(void)
{
    HWND dialog = CreateDialogIndirectParamW(GetModuleHandleW(0), make_template(), 0, dialog_procedure, 0);
    HWND second = GetDlgItem(dialog, SECOND);
    LONG style;

    pump(500);
    show(dialog, "opened");
    DbgPrint(TAG "keyboard at %d, %d clicks (last %d), %d style messages\n", GetDlgCtrlID(GetFocus()), clicks,
             last_clicked, style_messages);

    CheckRadioButton(dialog, FIRST, THIRD, THIRD);
    show(dialog, "third chosen");

    SendMessageW(second, BM_SETSTYLE, BS_AUTOCHECKBOX, FALSE);
    style = GetWindowLongW(second, GWL_STYLE);
    DbgPrint(TAG "second made a check box: kind %ld, a visible child %d, %d style messages\n", style & BS_TYPEMASK,
             (style & (WS_CHILD | WS_VISIBLE)) == (WS_CHILD | WS_VISIBLE), style_messages);

    SetWindowLongW(second, GWL_STYLE, style | WS_TABSTOP);
    DbgPrint(TAG "SetWindowLong: %d style messages\n", style_messages);
    DbgPrint(TAG "done\n");
    ExitProcess(EXIT_STATUS);
}
