/* Sound beside programs that compute (M8, ADR-030), started by userinit as
   the shell of Administrator (a scenario's `session`, with `audio = hda`).

   mmebuddy's sound thread, which gives the kernel the next piece of a sound
   when one ends, has the normal priority. NT gives the thread that the end
   of a sound I/O wakes a boost of IO_SOUND_INCREMENT (8), so that threads
   which compute do not delay it: a game computes all the time. The program
   starts BUSY threads that spin at the normal priority, then plays BUFFERS
   buffers of 20 ms, each written when the one before is done (its own thread
   is time-critical: only mmebuddy's can wait). With the boost, a buffer
   comes back some 90 ms after its write: the stream has run dry, so it is
   copied 70 ms ahead of the reader. Without it, mmebuddy's thread waits its
   turn behind BUSY quantums of 20 ms each time. It loads winmm once PlugPlay
   answers (plugplay.h). Each line goes to the debug port (DbgPrint). */
#include "app_probe.h"
#include <mmsystem.h>
#include "plugplay.h"

#define TAG "[busy] "
#define RATE 44100
#define FRAME 4 /* 16-bit stereo */
#define BUFFER_BYTES (RATE * 20 / 1000 * FRAME)
#define BUFFERS 25
#define BUSY 16
/* A buffer's mean time from its write to its end: 90 ms expected, 90 ms and
   a round of the BUSY threads (320 ms) without the boost. */
#define MEAN_LIMIT_MS 220

static void fail(const char *what, unsigned long result)
{
    DbgPrint(TAG "FAIL %s (%lu)\n", what, result);
    ExitProcess(1);
}

static volatile LONG stop;
static volatile LONG turns[BUSY];

static DWORD WINAPI spin(void *argument)
{
    volatile LONG *mine = argument;
    while (!stop) (*mine)++;
    return 0;
}

static struct {
    MMRESULT(WINAPI *Open)(HWAVEOUT *, UINT, const WAVEFORMATEX *, DWORD_PTR, DWORD_PTR, DWORD);
    MMRESULT(WINAPI *PrepareHeader)(HWAVEOUT, WAVEHDR *, UINT);
    MMRESULT(WINAPI *Write)(HWAVEOUT, WAVEHDR *, UINT);
    MMRESULT(WINAPI *Close)(HWAVEOUT);
} wave;

#define WAVE_ENTRY(field, name)                                                       \
    if (!(wave.field = (__typeof__(wave.field))(void *)GetProcAddress(winmm, name))) \
    fail(name " not found", GetLastError())

void WINAPI GuiStartup(void)
{
    static BYTE sound[BUFFER_BYTES];
    static WAVEHDR header;
    WAVEFORMATEX format;
    HWAVEOUT out;
    HMODULE winmm;
    HANDLE event = CreateEventW(0, FALSE, FALSE, 0);
    DWORD i, start, elapsed, longest = 0;
    MMRESULT result;

    if (!event) fail("CreateEvent", GetLastError());
    wait_for_plug_and_play(TAG);
    winmm = LoadLibraryW(L"winmm.dll");
    if (!winmm) fail("LoadLibrary(winmm.dll)", GetLastError());
    WAVE_ENTRY(Open, "waveOutOpen");
    WAVE_ENTRY(PrepareHeader, "waveOutPrepareHeader");
    WAVE_ENTRY(Write, "waveOutWrite");
    WAVE_ENTRY(Close, "waveOutClose");

    format.wFormatTag = WAVE_FORMAT_PCM;
    format.nChannels = 2;
    format.nSamplesPerSec = RATE;
    format.wBitsPerSample = 16;
    format.nBlockAlign = FRAME;
    format.nAvgBytesPerSec = RATE * FRAME;
    format.cbSize = 0;
    result = wave.Open(&out, 0, &format, (DWORD_PTR)event, 0, CALLBACK_EVENT);
    if (result != MMSYSERR_NOERROR) fail("waveOutOpen", result);
    header.lpData = (LPSTR)sound;
    header.dwBufferLength = BUFFER_BYTES;
    result = wave.PrepareHeader(out, &header, sizeof(header));
    if (result != MMSYSERR_NOERROR) fail("waveOutPrepareHeader", result);

    if (!SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL)) fail("SetThreadPriority", GetLastError());
    for (i = 0; i < BUSY; i++)
        if (!CreateThread(0, 0, spin, (void *)&turns[i], 0, 0)) fail("CreateThread", GetLastError());
    /* Every one of them has run before the first buffer. */
    for (start = GetTickCount();; Sleep(20)) {
        DWORD ran = 0;
        for (i = 0; i < BUSY; i++) ran += turns[i] != 0;
        if (ran == BUSY) break;
        if (GetTickCount() - start > 20000) fail("busy threads that did not start", BUSY - ran);
    }

    start = GetTickCount();
    for (i = 0; i < BUFFERS; i++) {
        DWORD written = GetTickCount(), took;
        header.dwFlags &= ~WHDR_DONE;
        result = wave.Write(out, &header, sizeof(header));
        if (result != MMSYSERR_NOERROR) fail("waveOutWrite", result);
        while (!(header.dwFlags & WHDR_DONE))
            if (WaitForSingleObject(event, 10000) != WAIT_OBJECT_0) fail("a buffer not done", i);
        took = GetTickCount() - written;
        if (took > longest) longest = took;
    }
    elapsed = GetTickCount() - start;
    stop = 1;
    DbgPrint(TAG "%d buffers one by one beside %d busy threads: %lu ms each, the longest %lu ms\n", BUFFERS, BUSY,
             elapsed / BUFFERS, longest);
    if (elapsed / BUFFERS > MEAN_LIMIT_MS) fail("the sound waits for the busy threads (ms)", elapsed / BUFFERS);
    wave.Close(out);
    DbgPrint(TAG "done\n");
    ExitProcess(0);
}
