/* Two programs play at once (ADR-030, docs/compat/m8-son.md, "Le
   mélange"), started by userinit as the shell of Administrator (a
   scenario's `session`, with `audio = hda`).

   The shell is the bed: it starts a second process of itself (`voice`),
   opens waveOut 0 in stereo and queues 440 Hz for 3 s. The voice opens
   waveOut 0 in mono (its own pin of the kernel's filter, from another
   process) and, told to play once the bed has queued its sound, queues
   660 Hz for 1 s then 770 Hz for 2 s, louder: where they meet, the sum
   passes the 16-bit range, and the kernel holds it at its bounds. Once 200
   ms of its 770 Hz part are played, the voice resets its output: its
   buffers come back at once and its position is 0, while the bed plays on.
   The voice closes its output, still during the bed. The bed checks that
   its buffers came back when its sound ended and its own position, which
   the other stream did not change. The scenario finds the three tones in
   QEMU's sound.wav (`voice`): 440 Hz unbroken for 3 s, 660 Hz for 1 s and
   770 Hz for at most some hundreds of ms during it, no sum wrapped around.
   Each line goes to the debug port (DbgPrint). */
#include "app_probe.h"
#include <mmsystem.h>
#include "plugplay.h"

#define TAG "[mix] "
#define RATE 44100
#define PI 3.14159265358979323846

#define BED_HZ 440
#define BED_MS 3000
#define BED_AMPLITUDE 16000.0
#define BED_FRAME 4 /* 16-bit stereo */
#define BED_PART_MS 100
#define BED_PARTS (BED_MS / BED_PART_MS)
#define BED_PART_BYTES (RATE * BED_PART_MS / 1000 * BED_FRAME)

#define VOICE_AMPLITUDE 20000.0
#define VOICE_FRAME 2 /* 16-bit mono */
#define VOICE_HZ 660
#define VOICE_MS 1000
#define VOICE_PART_MS 100
#define VOICE_PARTS (VOICE_MS / VOICE_PART_MS)
#define VOICE_PART_BYTES (RATE * VOICE_PART_MS / 1000 * VOICE_FRAME)
#define CUT_HZ 770
#define CUT_MS 2000
#define CUT_PARTS 2
#define CUT_PART_BYTES (RATE * CUT_MS / CUT_PARTS / 1000 * VOICE_FRAME)
#define CUT_PLAYED_MS 200
#define RESET_AT_BYTES (RATE * (VOICE_MS + CUT_PLAYED_MS) / 1000 * VOICE_FRAME)
#define ALL_VOICE_PARTS (VOICE_PARTS + CUT_PARTS)

#define READY_EVENT L"MinoMixVoiceReady"
#define GO_EVENT L"MinoMixVoiceGo"

static void fail(const char *what, unsigned long result)
{
    DbgPrint(TAG "FAIL %s (%lu)\n", what, result);
    ExitProcess(1);
}

/* The word `word` on the command line. */
static BOOL has_switch(const WCHAR *word)
{
    const WCHAR *line = GetCommandLineW();
    for (; *line; ++line) {
        const WCHAR *w = word, *at = line;
        while (*w && *at == *w) ++at, ++w;
        if (!*w) return TRUE;
    }
    return FALSE;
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

/* `milliseconds` of a sine of `hertz` at `at`, on `channels` channels;
   returns where it ends. */
static short *tone(short *at, int channels, double hertz, double amplitude, int milliseconds)
{
    double c, s, x = 0, y = 1;
    int frames = RATE * milliseconds / 1000, i, k;
    rotation(2 * PI * hertz / RATE, &c, &s);
    for (i = 0; i < frames; i++) {
        double nx = x * c + y * s, ny = y * c - x * s;
        short value = (short)(amplitude * x);
        for (k = 0; k < channels; k++) *at++ = value;
        x = nx;
        y = ny;
    }
    return at;
}

/* winmm's wave output functions, taken once PlugPlay answers. */
static struct {
    UINT(WINAPI *GetNumDevs)(void);
    MMRESULT(WINAPI *Open)(HWAVEOUT *, UINT, const WAVEFORMATEX *, DWORD_PTR, DWORD_PTR, DWORD);
    MMRESULT(WINAPI *PrepareHeader)(HWAVEOUT, WAVEHDR *, UINT);
    MMRESULT(WINAPI *UnprepareHeader)(HWAVEOUT, WAVEHDR *, UINT);
    MMRESULT(WINAPI *Write)(HWAVEOUT, WAVEHDR *, UINT);
    MMRESULT(WINAPI *Reset)(HWAVEOUT);
    MMRESULT(WINAPI *Close)(HWAVEOUT);
    MMRESULT(WINAPI *GetPosition)(HWAVEOUT, MMTIME *, UINT);
} wave;

#define WAVE_ENTRY(field, name)                                                       \
    if (!(wave.field = (__typeof__(wave.field))(void *)GetProcAddress(winmm, name))) \
    fail(name " not found", GetLastError())

static void load_winmm(void)
{
    HMODULE winmm;
    wait_for_plug_and_play(TAG);
    winmm = LoadLibraryW(L"winmm.dll");
    if (!winmm) fail("LoadLibrary(winmm.dll)", GetLastError());
    WAVE_ENTRY(GetNumDevs, "waveOutGetNumDevs");
    WAVE_ENTRY(Open, "waveOutOpen");
    WAVE_ENTRY(PrepareHeader, "waveOutPrepareHeader");
    WAVE_ENTRY(UnprepareHeader, "waveOutUnprepareHeader");
    WAVE_ENTRY(Write, "waveOutWrite");
    WAVE_ENTRY(Reset, "waveOutReset");
    WAVE_ENTRY(Close, "waveOutClose");
    WAVE_ENTRY(GetPosition, "waveOutGetPosition");
}

/* waveOut 0 in 16 bits at RATE, on `channels` channels, its buffers
   signalled to `event`. */
static HWAVEOUT open_output(int channels, HANDLE event)
{
    WAVEFORMATEX format;
    HWAVEOUT out;
    MMRESULT result;
    if (wave.GetNumDevs() != 1) fail("waveOutGetNumDevs", wave.GetNumDevs());
    format.wFormatTag = WAVE_FORMAT_PCM;
    format.nChannels = channels;
    format.nSamplesPerSec = RATE;
    format.wBitsPerSample = 16;
    format.nBlockAlign = channels * 2;
    format.nAvgBytesPerSec = RATE * channels * 2;
    format.cbSize = 0;
    result = wave.Open(&out, 0, &format, (DWORD_PTR)event, 0, CALLBACK_EVENT);
    if (result != MMSYSERR_NOERROR) fail("waveOutOpen", result);
    return out;
}

/* Prepares `count` headers of `bytes` each from `sound`. */
static void prepare(HWAVEOUT out, WAVEHDR *headers, int count, BYTE *sound, DWORD bytes)
{
    int i;
    for (i = 0; i < count; i++) {
        MMRESULT result;
        headers[i].lpData = (LPSTR)(sound + i * bytes);
        headers[i].dwBufferLength = bytes;
        result = wave.PrepareHeader(out, &headers[i], sizeof(WAVEHDR));
        if (result != MMSYSERR_NOERROR) fail("waveOutPrepareHeader", result);
    }
}

static void write_all(HWAVEOUT out, WAVEHDR *headers, int count)
{
    int i;
    for (i = 0; i < count; i++) {
        MMRESULT result = wave.Write(out, &headers[i], sizeof(WAVEHDR));
        if (result != MMSYSERR_NOERROR) fail("waveOutWrite", result);
    }
}

/* Waits until `count` headers are done, `limit` ms at most. */
static BOOL wait_done(HANDLE event, WAVEHDR *list, int count, DWORD limit)
{
    DWORD start = GetTickCount();
    for (;;) {
        int i, done = 0;
        for (i = 0; i < count; i++) done += (list[i].dwFlags & WHDR_DONE) != 0;
        if (done == count) return TRUE;
        if (GetTickCount() - start > limit) return FALSE;
        WaitForSingleObject(event, 50);
    }
}

static DWORD position(HWAVEOUT out)
{
    MMTIME time;
    MMRESULT result;
    time.wType = TIME_BYTES;
    result = wave.GetPosition(out, &time, sizeof(time));
    if (result != MMSYSERR_NOERROR) fail("waveOutGetPosition", result);
    if (time.wType != TIME_BYTES) fail("waveOutGetPosition: not in bytes", time.wType);
    return time.u.cb;
}

static WAVEHDR bed_headers[BED_PARTS];
static WAVEHDR voice_headers[ALL_VOICE_PARTS];

/* The second process: its own output, mixed with the bed's. */
static void voice(void)
{
    HANDLE ready = CreateEventW(0, TRUE, FALSE, READY_EVENT);
    HANDLE go = CreateEventW(0, TRUE, FALSE, GO_EVENT);
    HANDLE event = CreateEventW(0, FALSE, FALSE, 0);
    BYTE *sound = VirtualAlloc(0, VOICE_PARTS * VOICE_PART_BYTES + CUT_PARTS * CUT_PART_BYTES, MEM_COMMIT,
                               PAGE_READWRITE);
    HWAVEOUT out;
    MMRESULT result;
    DWORD start, at, back, after;
    int i;

    if (!ready || !go || !event || !sound) fail("voice: events or memory", GetLastError());
    tone(tone((short *)sound, 1, VOICE_HZ, VOICE_AMPLITUDE, VOICE_MS), 1, CUT_HZ, VOICE_AMPLITUDE, CUT_MS);
    load_winmm();
    out = open_output(1, event);
    prepare(out, voice_headers, VOICE_PARTS, sound, VOICE_PART_BYTES);
    prepare(out, voice_headers + VOICE_PARTS, CUT_PARTS, sound + VOICE_PARTS * VOICE_PART_BYTES, CUT_PART_BYTES);
    DbgPrint(TAG "voice: waveOutOpen, 1 channel, ready\n");
    SetEvent(ready);
    if (WaitForSingleObject(go, 120000) != WAIT_OBJECT_0) fail("voice: not told to play", GetLastError());
    write_all(out, voice_headers, ALL_VOICE_PARTS);

    /* Until CUT_PLAYED_MS of the second tone are played: then a reset,
       with nearly 2 s of it still queued. */
    start = GetTickCount();
    while ((at = position(out)) < RESET_AT_BYTES) {
        if (GetTickCount() - start > 30000) fail("voice: the position does not reach the reset (bytes)", at);
        Sleep(10);
    }
    start = GetTickCount();
    result = wave.Reset(out);
    if (result != MMSYSERR_NOERROR) fail("voice: waveOutReset", result);
    if (!wait_done(event, voice_headers, ALL_VOICE_PARTS, 1000)) fail("voice: buffers not back", position(out));
    back = GetTickCount() - start;
    after = position(out);
    DbgPrint(TAG "voice: reset at %lu bytes, its buffers back in %lu ms, position %lu\n", at, back, after);
    if (back > 1500) fail("voice: buffers back late (ms)", back);
    if (after != 0) fail("voice: position after the reset", after);
    for (i = 0; i < ALL_VOICE_PARTS; i++) wave.UnprepareHeader(out, &voice_headers[i], sizeof(WAVEHDR));
    result = wave.Close(out);
    if (result != MMSYSERR_NOERROR) fail("voice: waveOutClose", result);
    DbgPrint(TAG "voice: done\n");
    ExitProcess(0);
}

/* The shell: the bed, and the voice started from it. */
static void bed(void)
{
    static WCHAR command_line[] = L"C:\\MIX1.EXE voice";
    HANDLE ready = CreateEventW(0, TRUE, FALSE, READY_EVENT);
    HANDLE go = CreateEventW(0, TRUE, FALSE, GO_EVENT);
    HANDLE event = CreateEventW(0, FALSE, FALSE, 0);
    BYTE *sound = VirtualAlloc(0, BED_PARTS * BED_PART_BYTES, MEM_COMMIT, PAGE_READWRITE);
    STARTUPINFOW startup;
    PROCESS_INFORMATION process;
    HWAVEOUT out;
    MMRESULT result;
    DWORD start, elapsed, played, code = 0;
    int i;

    if (!ready || !go || !event || !sound) fail("bed: events or memory", GetLastError());
    memset(&startup, 0, sizeof startup);
    startup.cb = sizeof startup;
    startup.lpDesktop = L"WinSta0\\Default";
    if (!CreateProcessW(L"C:\\MIX1.EXE", command_line, 0, 0, FALSE, 0, 0, 0, &startup, &process))
        fail("bed: CreateProcessW", GetLastError());
    tone((short *)sound, 2, BED_HZ, BED_AMPLITUDE, BED_MS);
    load_winmm();
    out = open_output(2, event);
    prepare(out, bed_headers, BED_PARTS, sound, BED_PART_BYTES);
    DbgPrint(TAG "bed: waveOutOpen, 2 channels\n");
    if (WaitForSingleObject(ready, 120000) != WAIT_OBJECT_0) fail("bed: the voice is not ready", GetLastError());

    start = GetTickCount();
    write_all(out, bed_headers, BED_PARTS);
    SetEvent(go);
    if (!wait_done(event, bed_headers, BED_PARTS, BED_MS + 8000)) fail("bed: buffers not done", position(out));
    elapsed = GetTickCount() - start;
    played = position(out);
    DbgPrint(TAG "bed: played %d buffers in %lu ms\n", BED_PARTS, elapsed);
    /* Done at play time, as in wave1.c: three quarters of the sound at
       least. */
    if (elapsed < BED_MS * 3 / 4) fail("bed: buffers done before they were played (ms)", elapsed);
    DbgPrint(TAG "bed: position: %lu bytes\n", played);
    if (played != BED_PARTS * BED_PART_BYTES) fail("bed: position", played);

    if (WaitForSingleObject(process.hProcess, 60000) != WAIT_OBJECT_0) fail("bed: the voice does not end", 0);
    GetExitCodeProcess(process.hProcess, &code);
    if (code != 0) fail("bed: the voice failed", code);
    for (i = 0; i < BED_PARTS; i++) wave.UnprepareHeader(out, &bed_headers[i], sizeof(WAVEHDR));
    /* The trailing silence reaches sound.wav before the stream stops. */
    Sleep(300);
    result = wave.Close(out);
    if (result != MMSYSERR_NOERROR) fail("bed: waveOutClose", result);
    DbgPrint(TAG "done\n");
    ExitProcess(0);
}

void WINAPI GuiStartup(void)
{
    if (has_switch(L" voice"))
        voice();
    else
        bed();
}
