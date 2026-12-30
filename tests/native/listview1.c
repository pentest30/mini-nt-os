/*
 * comctl32's ListView: a Win32 program (subsystem WINDOWS), compiled with
 * MinGW and linked to ReactOS's kernel32 and user32, which the scenario
 * `listview` puts on the boot disk in the place of winlogon.exe (like
 * gui1.c). It takes a desktop like winlogon, loads comctl32 (whose
 * DllMain registers its classes), opens a parent window and, in it, a
 * ListView in report view (SysListView32, control id 100), as taskmgr's
 * process page does, then checks:
 * - SystemParametersInfo: SPI_GETNONCLIENTMETRICS (the message font,
 *   Tahoma of 8 points) and SPI_GETICONTITLELOGFONT (the ListView's default
 *   font);
 * - the ListView is created (its WM_CREATE loads uxtheme for OpenThemeData)
 *   and has a header;
 * - GetDlgItem finds it (user32 lists the parent's children:
 *   NtUserBuildHwndList), EnumChildWindows sees it and its header,
 *   EnumThreadWindows and EnumWindows the parent;
 * - a column and three items, read back;
 * - a window "Files" whose WM_CREATE does what shell32's file view does
 *   with its ListView in list view (file_view_columns): SendMessage to its
 *   header, not there yet, gives 0, and the Name column inserted at the
 *   end creates the header and reads back as subitem 0;
 * - once painted: the ListView's background and the parent's;
 * - a right click on the second item (QEMU's mouse): the ListView selects
 *   it, then sends WM_CONTEXTMENU with the place GetMessagePos gives, the
 *   mouse's. Without it (0, 0), shell32's file view opened its menu in the
 *   corner of the screen and selected every file;
 * - GetMessagePos and GetMessageTime follow each message out of the queue,
 *   and a posted message and WM_TIMER carry the cursor's place.
 * Then it ends with EXIT_STATUS. Each result goes to the debug port
 * (DbgPrint), where the scenario looks for it.
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
 * -nostdlib, entry point GuiStartup.
 */

typedef unsigned short WCHAR;
typedef unsigned short ATOM;
typedef unsigned char BYTE;
typedef unsigned int UINT;
typedef unsigned long DWORD;
typedef int BOOL;
typedef long LONG;
typedef void *HANDLE;
typedef void *HWND;
typedef void *HINSTANCE;
typedef void *HMODULE;
typedef void *HMENU;
typedef void *HICON;
typedef void *HBRUSH;
typedef void *HWINSTA;
typedef void *HDESK;
typedef unsigned int WPARAM;
typedef long LPARAM;
typedef long LRESULT;
typedef LRESULT(__stdcall *WNDPROC)(HWND, UINT, WPARAM, LPARAM);
typedef BOOL(__stdcall *WNDENUMPROC)(HWND, LPARAM);

typedef struct {
    UINT cbSize;
    UINT style;
    WNDPROC lpfnWndProc;
    int cbClsExtra;
    int cbWndExtra;
    HINSTANCE hInstance;
    HICON hIcon;
    HICON hCursor;
    HBRUSH hbrBackground;
    const WCHAR *lpszMenuName;
    const WCHAR *lpszClassName;
    HICON hIconSm;
} WNDCLASSEXW;

typedef struct {
    LONG x;
    LONG y;
} POINT;

typedef struct {
    LONG left;
    LONG top;
    LONG right;
    LONG bottom;
} RECT;

typedef struct {
    HWND hwnd;
    UINT message;
    WPARAM wParam;
    LPARAM lParam;
    DWORD time;
    POINT pt;
} MSG;

typedef struct {
    LONG lfHeight;
    LONG lfWidth;
    LONG lfEscapement;
    LONG lfOrientation;
    LONG lfWeight;
    BYTE lfItalic;
    BYTE lfUnderline;
    BYTE lfStrikeOut;
    BYTE lfCharSet;
    BYTE lfOutPrecision;
    BYTE lfClipPrecision;
    BYTE lfQuality;
    BYTE lfPitchAndFamily;
    WCHAR lfFaceName[32];
} LOGFONTW;

typedef struct {
    UINT cbSize;
    int iBorderWidth;
    int iScrollWidth;
    int iScrollHeight;
    int iCaptionWidth;
    int iCaptionHeight;
    LOGFONTW lfCaptionFont;
    int iSmCaptionWidth;
    int iSmCaptionHeight;
    LOGFONTW lfSmCaptionFont;
    int iMenuWidth;
    int iMenuHeight;
    LOGFONTW lfMenuFont;
    LOGFONTW lfStatusFont;
    LOGFONTW lfMessageFont;
} NONCLIENTMETRICSW;

typedef struct {
    UINT mask;
    int fmt;
    int cx;
    WCHAR *pszText;
    int cchTextMax;
    int iSubItem;
    int iImage;
    int iOrder;
} LVCOLUMNW;

typedef struct {
    UINT mask;
    int iItem;
    int iSubItem;
    UINT state;
    UINT stateMask;
    WCHAR *pszText;
    int cchTextMax;
    int iImage;
    LPARAM lParam;
    int iIndent;
} LVITEMW;

#define WS_OVERLAPPEDWINDOW 0x00CF0000
#define WS_CHILD 0x40000000
#define WS_VISIBLE 0x10000000
#define LVS_REPORT 0x0001
#define LVCF_WIDTH 0x0002
#define LVCF_TEXT 0x0004
#define LVIF_TEXT 0x0001
#define LVM_GETITEMCOUNT 0x1004
#define LVM_GETHEADER 0x101F
#define LVM_INSERTITEMW 0x104D
#define LVM_INSERTCOLUMNW 0x1061
#define LVM_GETITEMTEXTW 0x1073
#define LVM_GETCOLUMNW 0x105F
#define LVCF_FMT 0x0001
#define LVCF_SUBITEM 0x0008
#define HDM_GETITEMCOUNT 0x1200
#define LVM_GETITEMRECT 0x100E
#define LVM_GETITEMSTATE 0x102C
#define LVM_GETSELECTEDCOUNT 0x1032
#define LVIR_LABEL 2
#define LVIS_SELECTED 0x0002
#define WM_CREATE 0x0001
#define WM_PAINT 0x000F
#define WM_CONTEXTMENU 0x007B
#define WM_TIMER 0x0113
#define WM_APP 0x8000
#define SPI_GETICONTITLELOGFONT 0x001F
#define SPI_GETNONCLIENTMETRICS 0x0029
#define PM_REMOVE 0x0001
#define COLOR_BTNFACE 15
#define MAXIMUM_ALLOWED 0x02000000
#define EXIT_STATUS 0x7003

__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *format, ...);

__declspec(dllimport) void __stdcall ExitProcess(UINT code);
__declspec(dllimport) DWORD __stdcall GetCurrentProcessId(void);
__declspec(dllimport) DWORD __stdcall GetCurrentThreadId(void);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) void __stdcall SetLastError(DWORD error);
__declspec(dllimport) HINSTANCE __stdcall GetModuleHandleW(const WCHAR *name);
__declspec(dllimport) HMODULE __stdcall LoadLibraryW(const WCHAR *name);
__declspec(dllimport) void __stdcall Sleep(DWORD milliseconds);

__declspec(dllimport) BOOL __stdcall ClientToScreen(HWND window, POINT *point);
__declspec(dllimport) HDESK __stdcall CreateDesktopW(const WCHAR *name, const WCHAR *device, void *mode, DWORD flags,
                                                     DWORD access, void *attributes);
__declspec(dllimport) HWND __stdcall CreateWindowExW(DWORD ex_style, const WCHAR *class_name, const WCHAR *name,
                                                     DWORD style, int x, int y, int width, int height, HWND parent,
                                                     HMENU menu, HINSTANCE instance, void *param);
__declspec(dllimport) HWINSTA __stdcall CreateWindowStationW(const WCHAR *name, DWORD flags, DWORD access,
                                                             void *attributes);
__declspec(dllimport) LRESULT __stdcall DefWindowProcW(HWND window, UINT message, WPARAM w, LPARAM l);
__declspec(dllimport) LRESULT __stdcall DispatchMessageW(const MSG *message);
__declspec(dllimport) BOOL __stdcall EnumChildWindows(HWND parent, WNDENUMPROC procedure, LPARAM l);
__declspec(dllimport) BOOL __stdcall EnumThreadWindows(DWORD thread, WNDENUMPROC procedure, LPARAM l);
__declspec(dllimport) BOOL __stdcall EnumWindows(WNDENUMPROC procedure, LPARAM l);
__declspec(dllimport) BOOL __stdcall GetCursorPos(POINT *point);
__declspec(dllimport) HWND __stdcall GetDlgItem(HWND dialog, int id);
__declspec(dllimport) DWORD __stdcall GetMessagePos(void);
__declspec(dllimport) LONG __stdcall GetMessageTime(void);
__declspec(dllimport) BOOL __stdcall PeekMessageW(MSG *message, HWND window, UINT min, UINT max, UINT remove);
__declspec(dllimport) BOOL __stdcall PostMessageW(HWND window, UINT message, WPARAM w, LPARAM l);
__declspec(dllimport) ATOM __stdcall RegisterClassExW(const WNDCLASSEXW *class_info);
__declspec(dllimport) BOOL __stdcall RegisterLogonProcess(DWORD process, BOOL logon);
__declspec(dllimport) LRESULT __stdcall SendMessageW(HWND window, UINT message, WPARAM w, LPARAM l);
__declspec(dllimport) BOOL __stdcall SetProcessWindowStation(HWINSTA station);
__declspec(dllimport) BOOL __stdcall SetThreadDesktop(HDESK desktop);
__declspec(dllimport) UINT __stdcall SetTimer(HWND window, UINT id, UINT elapse, void *procedure);
__declspec(dllimport) BOOL __stdcall SwitchDesktop(HDESK desktop);
__declspec(dllimport) BOOL __stdcall SystemParametersInfoW(UINT action, UINT param, void *pv, UINT win_ini);
__declspec(dllimport) BOOL __stdcall TranslateMessage(const MSG *message);
__declspec(dllimport) BOOL __stdcall UpdateWindow(HWND window);

static HWND parent;
static HWND list;
/* The parent's WM_CONTEXTMENU came. */
static int context_menu;

void *memset(void *destination, int value, unsigned int count)
{
    unsigned char *bytes = destination;
    while (count--)
        *bytes++ = (unsigned char)value;
    return destination;
}

/* Like winlogon: the logon process, WinSta0, a desktop, on it. */
static BOOL take_a_desktop(void)
{
    HWINSTA station;
    HDESK desktop;

    if (!RegisterLogonProcess(GetCurrentProcessId(), 1))
        return 0;
    station = CreateWindowStationW(L"WinSta0", 0, MAXIMUM_ALLOWED, 0);
    if (!station || !SetProcessWindowStation(station))
        return 0;
    desktop = CreateDesktopW(L"Default", 0, 0, 0, MAXIMUM_ALLOWED, 0);
    if (!desktop || !SetThreadDesktop(desktop) || !SwitchDesktop(desktop))
        return 0;
    return 1;
}

/* What shell32's file view (CDefView::LoadColumns) does with its ListView,
 * in its parent's WM_CREATE: a list view (LVS_LIST) has no header yet, and
 * Header_GetItemCount of it is SendMessage to no window, which must give 0
 * (user32 returns what win32k writes in its result, an uninitialised
 * variable otherwise: shell32 then believed it had columns, set instead of
 * inserting, and asserted); then the Name column, folder column 0, inserted
 * at the end, creates the header and reads back as subitem 0. */
static void file_view_columns(HWND window)
{
    static WCHAR name[] = L"Name";
    HWND files, header;
    LVCOLUMNW column;
    long count, at, got;
    DWORD error;

    files = CreateWindowExW(0x200 /* WS_EX_CLIENTEDGE */, L"SysListView32", L"", 0x56010b4f /* LVS_LIST */, 0, 0,
                            280, 100, window, (HMENU)1, GetModuleHandleW(0), 0);
    header = (HWND)SendMessageW(files, LVM_GETHEADER, 0, 0);
    SetLastError(0);
    count = SendMessageW(header, HDM_GETITEMCOUNT, 0, 0);
    error = GetLastError();
    memset(&column, 0, sizeof column);
    column.mask = LVCF_TEXT | LVCF_FMT | LVCF_WIDTH | LVCF_SUBITEM;
    column.pszText = name;
    column.cx = 120;
    at = SendMessageW(files, LVM_INSERTCOLUMNW, 0x7fffffff, (LPARAM)&column);
    memset(&column, 0, sizeof column);
    column.mask = LVCF_SUBITEM;
    column.iSubItem = 77;
    got = SendMessageW(files, LVM_GETCOLUMNW, 0, (LPARAM)&column);
    DbgPrint("[list] a file view: no header %d, its item count %ld (error %lu); Name inserted at %ld, header %s, "
             "column 0 read %ld, subitem %d\n",
             header == 0, count, error, at, SendMessageW(files, LVM_GETHEADER, 0, 0) ? "present" : "missing", got,
             column.iSubItem);
}

static LRESULT __stdcall files_procedure(HWND window, UINT message, WPARAM w, LPARAM l)
{
    if (message == WM_CREATE)
        file_view_columns(window);
    return DefWindowProcW(window, message, w, l);
}

static LRESULT __stdcall procedure(HWND window, UINT message, WPARAM w, LPARAM l)
{
    if (message == WM_CONTEXTMENU) {
        /* From the ListView, whose DefWindowProc gives it to its parent. */
        POINT cursor;

        context_menu = 1;
        if (!GetCursorPos(&cursor))
            cursor.x = cursor.y = -1;
        DbgPrint("[list] WM_CONTEXTMENU of the ListView %d at %d,%d, the cursor %ld,%ld; selected: %ld, the second "
                 "%d\n",
                 (HWND)w == list, (short)(l & 0xFFFF), (short)((l >> 16) & 0xFFFF), cursor.x, cursor.y,
                 SendMessageW(list, LVM_GETSELECTEDCOUNT, 0, 0),
                 SendMessageW(list, LVM_GETITEMSTATE, 1, LVIS_SELECTED) == LVIS_SELECTED);
        return 0;
    }
    return DefWindowProcW(window, message, w, l);
}

/* Counts the windows an enumeration gives, and whether `list` was one. */
static int counted;
static int saw_list;

static BOOL __stdcall count(HWND window, LPARAM l)
{
    (void)l;
    counted++;
    if (window == list)
        saw_list = 1;
    return 1;
}

/* Whether `face` is Tahoma. */
static int is_tahoma(const WCHAR *face)
{
    const WCHAR *tahoma = L"Tahoma";
    while (*tahoma && *face == *tahoma)
        face++, tahoma++;
    return *tahoma == 0 && *face == 0;
}

static void system_parameters(void)
{
    NONCLIENTMETRICSW metrics;
    LOGFONTW font;
    BOOL got;

    memset(&metrics, 0, sizeof metrics);
    metrics.cbSize = sizeof metrics;
    got = SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof metrics, &metrics, 0);
    DbgPrint("[list] SPI_GETNONCLIENTMETRICS: %d, message font Tahoma %d, height %ld, caption weight %ld\n", got,
             is_tahoma(metrics.lfMessageFont.lfFaceName), metrics.lfMessageFont.lfHeight,
             metrics.lfCaptionFont.lfWeight);
    memset(&font, 0, sizeof font);
    got = SystemParametersInfoW(SPI_GETICONTITLELOGFONT, sizeof font, &font, 0);
    DbgPrint("[list] SPI_GETICONTITLELOGFONT: %d, Tahoma %d, height %ld\n", got, is_tahoma(font.lfFaceName),
             font.lfHeight);
}

static void items(void)
{
    static WCHAR column_name[] = L"Image";
    static WCHAR *names[] = {L"System", L"smss.exe", L"csrss.exe"};
    LVCOLUMNW column;
    LVITEMW item;
    WCHAR text[32];
    int i;

    memset(&column, 0, sizeof column);
    column.mask = LVCF_TEXT | LVCF_WIDTH;
    column.cx = 150;
    column.pszText = column_name;
    DbgPrint("[list] column inserted at %ld\n", SendMessageW(list, LVM_INSERTCOLUMNW, 0, (LPARAM)&column));
    for (i = 0; i < 3; i++) {
        memset(&item, 0, sizeof item);
        item.mask = LVIF_TEXT;
        item.iItem = i;
        item.pszText = names[i];
        SendMessageW(list, LVM_INSERTITEMW, 0, (LPARAM)&item);
    }
    memset(&item, 0, sizeof item);
    memset(text, 0, sizeof text);
    item.iSubItem = 0;
    item.pszText = text;
    item.cchTextMax = 32;
    SendMessageW(list, LVM_GETITEMTEXTW, 1, (LPARAM)&item);
    DbgPrint("[list] items: %ld, the second %ls\n", SendMessageW(list, LVM_GETITEMCOUNT, 0, 0), text);
}

/* Whether `message`, just out of the queue, is at `cursor`. */
static int is_at(const MSG *message, const POINT *cursor)
{
    return message->pt.x == cursor->x && message->pt.y == cursor->y;
}

/* The right click on the second item, then messages that are not the
 * mouse's: each one's place and time are GetMessagePos's and
 * GetMessageTime's once it is out (WM_PAINT has none). */
static void right_click(void)
{
    MSG message;
    RECT label;
    POINT corner = {0, 0}, cursor;
    int i, seen = 0, wrong = 0, posted = -1, timer = -1;

    memset(&label, 0, sizeof label);
    label.left = LVIR_LABEL;
    SendMessageW(list, LVM_GETITEMRECT, 1, (LPARAM)&label);
    ClientToScreen(list, &corner);
    DbgPrint("[list] right-click the second item: its label from %ld,%ld to %ld,%ld\n", corner.x + label.left,
             corner.y + label.top, corner.x + label.right, corner.y + label.bottom);
    for (i = 0; i < 1500 && timer < 0; i++) {
        while (PeekMessageW(&message, 0, 0, 0, PM_REMOVE)) {
            if (message.message != WM_PAINT) {
                seen = 1;
                if (GetMessagePos() != ((message.pt.x & 0xFFFF) | (DWORD)message.pt.y << 16) ||
                    GetMessageTime() != (LONG)message.time)
                    wrong++;
            }
            GetCursorPos(&cursor);
            if (message.message == WM_APP) {
                posted = is_at(&message, &cursor);
                SetTimer(parent, 1, 10, 0);
            } else if (message.message == WM_TIMER && message.hwnd == parent) {
                timer = is_at(&message, &cursor);
            }
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        if (context_menu == 1) {
            context_menu = 2;
            PostMessageW(parent, WM_APP, 0, 0);
        }
        Sleep(20);
    }
    DbgPrint("[list] GetMessagePos and GetMessageTime: messages seen %d, wrong %d; at the cursor: posted %d, "
             "WM_TIMER %d\n",
             seen, wrong, posted, timer);
}

DWORD __stdcall GuiStartup(void)
{
    WNDCLASSEXW class_info;
    HINSTANCE instance = GetModuleHandleW(0);
    MSG message;
    int i;

    if (!take_a_desktop())
        ExitProcess(1);
    system_parameters();
    DbgPrint("[list] comctl32 %s\n", LoadLibraryW(L"comctl32.dll") ? "loaded" : "missing");
    memset(&class_info, 0, sizeof class_info);
    class_info.cbSize = sizeof class_info;
    class_info.lpfnWndProc = procedure;
    class_info.hInstance = instance;
    class_info.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    class_info.lpszClassName = L"MinoList";
    if (!RegisterClassExW(&class_info))
        ExitProcess(2);
    parent = CreateWindowExW(0, L"MinoList", L"Processes", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 100, 100, 500, 300, 0,
                             0, instance, 0);
    if (!parent)
        ExitProcess(3);
    list = CreateWindowExW(0, L"SysListView32", L"", WS_CHILD | WS_VISIBLE | LVS_REPORT, 10, 10, 400, 200, parent,
                           (HMENU)100, instance, 0);
    DbgPrint("[list] ListView %s; header %s\n", list ? "created" : "missing",
             list && SendMessageW(list, LVM_GETHEADER, 0, 0) ? "present" : "missing");
    DbgPrint("[list] GetDlgItem(100) is the ListView: %d\n", list && GetDlgItem(parent, 100) == list);
    counted = saw_list = 0;
    EnumChildWindows(parent, count, 0);
    DbgPrint("[list] EnumChildWindows: %d, the ListView among them %d\n", counted, saw_list);
    counted = 0;
    EnumThreadWindows(GetCurrentThreadId(), count, 0);
    DbgPrint("[list] EnumThreadWindows: %d\n", counted);
    counted = 0;
    EnumWindows(count, 0);
    DbgPrint("[list] EnumWindows: %d\n", counted);
    if (list)
        items();
    class_info.lpfnWndProc = files_procedure;
    class_info.lpszClassName = L"MinoFiles";
    if (!RegisterClassExW(&class_info) || !CreateWindowExW(0, L"MinoFiles", L"Files", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                                           700, 450, 300, 150, 0, 0, instance, 0))
        ExitProcess(4);
    UpdateWindow(parent);
    for (i = 0; i < 100; i++) {
        while (PeekMessageW(&message, 0, 0, 0, PM_REMOVE)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        Sleep(20);
    }
    DbgPrint("[list] painted\n");
    right_click();
    Sleep(5000);
    ExitProcess(EXIT_STATUS);
    return 0;
}
