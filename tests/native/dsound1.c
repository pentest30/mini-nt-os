/* Sound played by DirectSound (M8, ADR-030), started by userinit as the
   shell of Administrator (a scenario's `session`, with `audio = hda`).

   dsound.dll is Wine's. Without a driver of its own (wdmaud.drv refuses
   DRV_QUERYDSOUNDIFACE), it mixes the secondary buffers into a primary ring
   of 64 KiB, 10 ms at a time, from a winmm timer of 10 ms, and writes each
   fragment to waveOut 0 (WAVE_MAPPED: winmm's wave mapper, msacm32.drv,
   passes this format through; without a mapper, winmm opens the output
   itself). The program streams like a game: a looping secondary buffer
   of two halves of 250 ms, notified at the end of each (IDirectSoundNotify);
   each notification refills the half just played. It plays 440 Hz for 1 s,
   250 ms of silence, 660 Hz for 500 ms, then silence. It checks that the
   notifications come in order and at the pace of the sound, and that the
   play cursor moves. The scenario finds the two tones in QEMU's sound.wav.
   It loads dsound.dll once PlugPlay answers (plugplay.h): dsound imports
   winmm, which loads wdmaud.drv as it loads. Each line goes to the debug
   port (DbgPrint). */
#define COBJMACROS
#include "app_probe.h"
#include <initguid.h>
#include <mmsystem.h>
#include <dsound.h>
#include "plugplay.h"

typedef HRESULT(WINAPI *DirectSoundCreateFn)(const GUID *, IDirectSound **, IUnknown *);

#define TAG "[dsound] "
#define RATE 44100
#define FRAME 4 /* 16-bit stereo */
#define HALF_MS 250
#define HALF_BYTES (RATE * HALF_MS / 1000 * FRAME)
#define AMPLITUDE 8000.0
#define PI 3.14159265358979323846

/* One half each: a tone's frequency, or 0 for silence. 440 Hz and 660 Hz
   make whole periods in 250 ms: the halves join without a jump. */
static const int parts[] = {440, 440, 440, 440, 0, 660, 660, 0, 0};
#define PARTS ((int)(sizeof(parts) / sizeof(parts[0])))
/* The notifications waited for: up to the end of the silence after the
   660 Hz tone, mixed about 100 ms before it is played. */
#define NOTIFIED 8

static void fail(const char *what, unsigned long result)
{
    DbgPrint(TAG "FAIL %s (0x%lx)\n", what, result);
    ExitProcess(1);
}

static void check(HRESULT result, const char *what)
{
    if (FAILED(result)) fail(what, (unsigned long)result);
}

/* The cosine and sine of a small angle, by their series (no C runtime). */
static void rotation(double angle, double *cosine, double *sine)
{
    double square = angle * angle, term = 1;
    int k;
    *cosine = 1;
    for (k = 1; k < 10; k++) {
        term *= -square / ((2 * k - 1) * (2 * k));
        *cosine += term;
    }
    term = angle;
    *sine = angle;
    for (k = 1; k < 10; k++) {
        term *= -square / ((2 * k) * (2 * k + 1));
        *sine += term;
    }
}

/* `bytes` of a sine of `hertz` from phase 0 (silence for 0), the same on
   both channels. */
static void tone(short *at, int hertz, DWORD bytes)
{
    double c, s, x = 0, y = 1;
    DWORD frames = bytes / FRAME, i;
    rotation(2 * PI * hertz / RATE, &c, &s);
    for (i = 0; i < frames; i++) {
        double nx = x * c + y * s, ny = y * c - x * s;
        short value = hertz ? (short)(AMPLITUDE * x) : 0;
        *at++ = value;
        *at++ = value;
        x = nx;
        y = ny;
    }
}

/* Writes part `part` into half `half` of the buffer. */
static void fill(IDirectSoundBuffer *buffer, int half, int part)
{
    void *first, *second;
    DWORD first_bytes, second_bytes;
    check(IDirectSoundBuffer_Lock(buffer, half * HALF_BYTES, HALF_BYTES, &first, &first_bytes, &second,
                                  &second_bytes, 0),
          "Lock");
    if (first_bytes != HALF_BYTES || second) fail("Lock: the half in two pieces", first_bytes);
    tone(first, parts[part], first_bytes);
    check(IDirectSoundBuffer_Unlock(buffer, first, first_bytes, second, second_bytes), "Unlock");
}

void WINAPI GuiStartup(void)
{
    IDirectSound *sound;
    IDirectSoundBuffer *primary, *buffer;
    IDirectSoundNotify *notify;
    DSBUFFERDESC description;
    DSBPOSITIONNOTIFY positions[2];
    WAVEFORMATEX format;
    HANDLE events[2];
    DWORD at[NOTIFIED], cursors[NOTIFIED], start, status, write;
    int next, done, moved = 0, i;
    HMODULE dsound;
    DirectSoundCreateFn create;

    events[0] = CreateEventW(0, FALSE, FALSE, 0);
    events[1] = CreateEventW(0, FALSE, FALSE, 0);
    if (!events[0] || !events[1]) fail("CreateEvent", GetLastError());

    wait_for_plug_and_play(TAG);
    dsound = LoadLibraryW(L"dsound.dll");
    if (!dsound) fail("LoadLibrary(dsound.dll)", GetLastError());
    create = (DirectSoundCreateFn)(void *)GetProcAddress(dsound, "DirectSoundCreate");
    if (!create) fail("DirectSoundCreate not found", GetLastError());
    check(create(0, &sound, 0), "DirectSoundCreate");
    check(IDirectSound_SetCooperativeLevel(sound, GetDesktopWindow(), DSSCL_PRIORITY), "SetCooperativeLevel");

    format.wFormatTag = WAVE_FORMAT_PCM;
    format.nChannels = 2;
    format.nSamplesPerSec = RATE;
    format.wBitsPerSample = 16;
    format.nBlockAlign = FRAME;
    format.nAvgBytesPerSec = RATE * FRAME;
    format.cbSize = 0;

    /* The primary buffer's format, as games set it. */
    memset(&description, 0, sizeof(description));
    description.dwSize = sizeof(description);
    description.dwFlags = DSBCAPS_PRIMARYBUFFER;
    check(IDirectSound_CreateSoundBuffer(sound, &description, &primary, 0), "CreateSoundBuffer (primary)");
    /* Ghost Recon's: 22050 Hz, which the kernel converts. */
    format.nSamplesPerSec = RATE / 2;
    format.nAvgBytesPerSec = RATE / 2 * FRAME;
    check(IDirectSoundBuffer_SetFormat(primary, &format), "SetFormat (primary, 22050 Hz)");
    DbgPrint(TAG "DirectSound: the primary buffer at %lu Hz, %u channels\n", format.nSamplesPerSec,
             format.nChannels);
    format.nSamplesPerSec = RATE;
    format.nAvgBytesPerSec = RATE * FRAME;
    check(IDirectSoundBuffer_SetFormat(primary, &format), "SetFormat (primary)");
    DbgPrint(TAG "DirectSound: the primary buffer at %lu Hz, %u channels\n", format.nSamplesPerSec,
             format.nChannels);

    memset(&description, 0, sizeof(description));
    description.dwSize = sizeof(description);
    description.dwFlags = DSBCAPS_CTRLPOSITIONNOTIFY | DSBCAPS_GETCURRENTPOSITION2 | DSBCAPS_GLOBALFOCUS;
    description.dwBufferBytes = 2 * HALF_BYTES;
    description.lpwfxFormat = &format;
    check(IDirectSound_CreateSoundBuffer(sound, &description, &buffer, 0), "CreateSoundBuffer");
    check(IDirectSoundBuffer_QueryInterface(buffer, &IID_IDirectSoundNotify, (void **)&notify),
          "QueryInterface (IDirectSoundNotify)");
    positions[0].dwOffset = HALF_BYTES - FRAME;
    positions[0].hEventNotify = events[0];
    positions[1].dwOffset = 2 * HALF_BYTES - FRAME;
    positions[1].hEventNotify = events[1];
    check(IDirectSoundNotify_SetNotificationPositions(notify, 2, positions), "SetNotificationPositions");

    fill(buffer, 0, 0);
    fill(buffer, 1, 1);
    next = 2;
    start = GetTickCount();
    check(IDirectSoundBuffer_Play(buffer, 0, 0, DSBPLAY_LOOPING), "Play");
    for (done = 0; done < NOTIFIED; done++) {
        DWORD which = WaitForMultipleObjects(2, events, FALSE, 3000);
        if (which != WAIT_OBJECT_0 + (DWORD)(done % 2)) fail("notification out of order or missing", which);
        at[done] = GetTickCount() - start;
        check(IDirectSoundBuffer_GetCurrentPosition(buffer, &cursors[done], &write), "GetCurrentPosition");
        if (cursors[done] >= 2 * HALF_BYTES) fail("play cursor out of the buffer", cursors[done]);
        if (done > 0 && cursors[done] != cursors[done - 1]) moved++;
        if (next < PARTS) {
            fill(buffer, next % 2, next);
            next++;
        }
    }
    check(IDirectSoundBuffer_Stop(buffer), "Stop");
    check(IDirectSoundBuffer_GetStatus(buffer, &status), "GetStatus");
    if (status & DSBSTATUS_PLAYING) fail("still playing after Stop", status);

    for (i = 0; i < NOTIFIED; i++) DbgPrint(TAG "notification %d at %lu ms, play cursor %lu\n", i, at[i], cursors[i]);
    DbgPrint(TAG "%d notifications in %lu ms\n", NOTIFIED, at[NOTIFIED - 1]);
    /* Each half is notified when mixed, at most some 100 ms before it is
       played: the last one comes about 8 halves (2 s) after Play. Mixed as
       fast as dsound can, they would all come within some milliseconds.
       Three quarters leave room for a guest clock calibrated on a loaded
       host. */
    if (at[NOTIFIED - 1] < NOTIFIED * HALF_MS * 3 / 4) fail("notified before played (ms)", at[NOTIFIED - 1]);
    if (moved < NOTIFIED / 2) fail("the play cursor does not move", moved);
    DbgPrint(TAG "the play cursor moved %d times\n", moved);

    IDirectSoundNotify_Release(notify);
    IDirectSoundBuffer_Release(buffer);
    IDirectSoundBuffer_Release(primary);
    /* The trailing silence reaches sound.wav before the device closes. */
    Sleep(300);
    IDirectSound_Release(sound);
    DbgPrint(TAG "done\n");
    ExitProcess(0);
}
