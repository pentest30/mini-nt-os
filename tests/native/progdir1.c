/* The directories of the programs, as the logged-on user finds them: started
   by userinit as the shell of Administrator (a scenario's `session`), it
   reads %ProgramFiles% and %CommonProgramFiles% from its environment (userenv
   sets them at the logon from the ProgramFilesDir and CommonFilesDir of
   HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion), checks that each is a
   directory, then makes a directory in %ProgramFiles%, as an installer makes
   its own (CreateDirectory: the parent must exist). minoinit
   makes both at setup, as syssetup's InitializeProgramFilesDir; before, the
   disk had neither, and that installer ended with 0 and installed nothing.
   Each line goes to the debug port (DbgPrint); a failure says FAIL. */
#include "app_probe.h"

#define TAG "[progdir] "

static char narrow_buffer[MAX_PATH * 2];
static const char *narrow(const WCHAR *w)
{
    if (!WideCharToMultiByte(CP_ACP, 0, w, -1, narrow_buffer, sizeof(narrow_buffer), 0, 0)) narrow_buffer[0] = 0;
    return narrow_buffer;
}

/* The directory that the environment variable `variable` names, into
   `path`; FALSE (with FAIL said) if it is missing or not a directory. */
static BOOL directory_of(const WCHAR *variable, WCHAR *path)
{
    char name[64];
    WideCharToMultiByte(CP_ACP, 0, variable, -1, name, sizeof(name), 0, 0);
    DWORD n = GetEnvironmentVariableW(variable, path, MAX_PATH);
    if (!n || n >= MAX_PATH) {
        DbgPrint(TAG "FAIL %%%s%% is not set (error %lu)\n", name, GetLastError());
        return FALSE;
    }
    DbgPrint(TAG "%s=%s\n", name, narrow(path));
    DWORD attributes = GetFileAttributesW(path);
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        DbgPrint(TAG "FAIL %s does not exist (error %lu)\n", narrow(path), GetLastError());
        return FALSE;
    }
    if (!(attributes & FILE_ATTRIBUTE_DIRECTORY)) {
        DbgPrint(TAG "FAIL %s is not a directory (attributes %lx)\n", narrow(path), attributes);
        return FALSE;
    }
    DbgPrint(TAG "%s is a directory\n", narrow(path));
    return TRUE;
}

DWORD WINAPI GuiStartup(void)
{
    WCHAR programs[MAX_PATH], common[MAX_PATH], own[MAX_PATH + 16];
    BOOL ok = directory_of(L"ProgramFiles", programs);
    ok &= directory_of(L"CommonProgramFiles", common);
    if (ok) {
        /* An installer's own directory, made in it, then taken away. */
        static const WCHAR leaf[] = L"\\PROGDIR1";
        unsigned int n = 0;
        for (; programs[n]; ++n) own[n] = programs[n];
        for (unsigned int i = 0; i < sizeof(leaf) / sizeof(leaf[0]); ++i) own[n + i] = leaf[i];
        if (CreateDirectoryW(own, 0)) {
            DbgPrint(TAG "created %s\n", narrow(own));
            if (!RemoveDirectoryW(own)) DbgPrint(TAG "FAIL %s not removed (error %lu)\n", narrow(own), GetLastError());
        } else {
            DbgPrint(TAG "FAIL %s not created (error %lu)\n", narrow(own), GetLastError());
        }
    }
    DbgPrint(TAG "done\n");
    ExitProcess(0);
    return 0;
}
