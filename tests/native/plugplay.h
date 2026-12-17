/* The user-mode PnP manager, waited for by the sound tests (ADR-030).

   services.exe of ReactOS lets winlogon log on (SvcctrlStartEvent) before it
   starts the auto-start services, PlugPlay among them (ScmAutoStartServices):
   a session's shell can start before umpnpmgr listens on \pipe\plugplay.
   setupapi's device functions then fail (CreateDeviceInfo asks
   CM_Locate_DevNode_ExW by RPC), and with them wdmaud.drv, which finds the
   audio filters by SetupDiGetClassDevs: its DRV_LOAD returns 0, winmm has no
   wave output, waveOutGetNumDevs gives 0 and DirectSoundCreate
   DSERR_NODRIVER (`dsound`, in CI, 2026-12-17). winmm loads its drivers as
   it loads (MMDRV_Init in its DllMain): a program that waits for PlugPlay
   loads winmm, and dsound which imports it, after the wait, by LoadLibrary.

   Include after app_probe.h (DbgPrint). */
#ifndef PLUGPLAY_H
#define PLUGPLAY_H

#define PLUGPLAY_WAIT_MS 60000

typedef DWORD(WINAPI *PlugPlayLocateFn)(DWORD *, WCHAR *, DWORD);

/* Waits until PlugPlay answers (CM_Locate_DevNodeW of the root by RPC),
   PLUGPLAY_WAIT_MS at most, and says how long it waited if it had to; past
   that, "<tag>FAIL" and the end of the process. */
static void wait_for_plug_and_play(const char *tag)
{
    HMODULE setupapi = LoadLibraryW(L"setupapi.dll");
    PlugPlayLocateFn locate =
        setupapi ? (PlugPlayLocateFn)(void *)GetProcAddress(setupapi, "CM_Locate_DevNodeW") : 0;
    DWORD root, result, tries = 0, start = GetTickCount();
    if (!locate) {
        DbgPrint("%sFAIL setupapi: CM_Locate_DevNodeW (error %lu)\n", tag, GetLastError());
        ExitProcess(1);
    }
    while ((result = locate(&root, 0, 0)) != 0) {
        if (GetTickCount() - start >= PLUGPLAY_WAIT_MS) {
            DbgPrint("%sFAIL PlugPlay does not answer: CM_Locate_DevNodeW %lu for %lu ms\n", tag, result,
                     GetTickCount() - start);
            ExitProcess(1);
        }
        tries++;
        Sleep(100);
    }
    if (tries) DbgPrint("%sPlugPlay answered after %lu ms (%lu tries)\n", tag, GetTickCount() - start, tries);
}

#endif
