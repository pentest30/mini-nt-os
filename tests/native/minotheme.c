/*
 * MINOTHEM.DLL: what turns ReactOS's visual styles on. winlogon.exe loads it
 * at each boot as a notification package (HKLM\SOFTWARE\Microsoft\Windows
 * NT\CurrentVersion\Winlogon\Notify\minotheme, tools/mkhive/mino.inf) and
 * calls ThemeStartup before anybody logs on. ADR-037.
 *
 * It registers uxtheme.dll as the user API hook: each program that has windows
 * loads it (win32k::apihook), and it draws their frames when the user has
 * chosen a style. In ReactOS its Themes service does this (shsvcs.dll, by
 * uxtheme's ThemeHooksInstall); on a system whose version is XP's, 5.1, which
 * Mino reports (ADR-003), ThemeHooksInstall calls RegisterUserApiHook as XP's
 * user32 has it (a module, a function), while ReactOS's user32 has that of
 * 5.2 (a USERAPIHOOKINFO): it refuses, and no style is ever drawn. This makes
 * the call that ReactOS's user32 expects.
 *
 * The hook belongs to the process that registers it: winlogon.exe lives as
 * long as the system does.
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime: a DLL
 * without an entry point.
 */

typedef unsigned short WCHAR;
typedef unsigned long DWORD;
typedef int BOOL;

/* USERAPIHOOKINFO: the DLL and its function for 32-bit programs, then two
 * more names, which user32 does not read. */
typedef struct {
    DWORD size;
    const WCHAR *library;
    const WCHAR *function;
    const WCHAR *library2;
    const WCHAR *function2;
} USERAPIHOOKINFO;

__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *format, ...);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) BOOL __stdcall RegisterUserApiHook(const USERAPIHOOKINFO *info);

/* A PWLX_NOTIFY_HANDLER; its WLX_NOTIFICATION_INFO is not needed. */
__declspec(dllexport) void __stdcall ThemeStartup(void *info)
{
    static const USERAPIHOOKINFO hook = {sizeof hook, L"uxtheme.dll", L"ThemeInitApiHook", 0, 0};

    (void)info;
    if (RegisterUserApiHook(&hook))
        DbgPrint("[minotheme] uxtheme is the user API hook\n");
    else
        DbgPrint("[minotheme] RegisterUserApiHook failed: %lu\n", GetLastError());
}
