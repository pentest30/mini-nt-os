/* Sound played by waveOut (ADR-030), started by userinit as the shell of
   Administrator (a scenario's `session`, with `audio = hda`).

   winmm's wave output 0 is wdmaud.drv, whose mmixer creates a pin on the
   kernel's render filter (KsCreatePin) and runs it; mmebuddy's sound thread
   cuts each buffer in writes of 16 KiB (IOCTL_KS_WRITE_STREAM), which the
   kernel finishes once their last byte is played: WOM_DONE comes at play
   time. The program plays a tone of 440 Hz for 1 s, 300 ms of silence, then
   660 Hz for 500 ms, in buffers of 50 ms, and checks that the last buffer
   came back when the sound ended, and the byte position. Then it
   writes 2 s of silence and resets the output 300 ms later: the buffer comes
   back at once (its writes cancelled), and the position is 0 again. Then two
   more outputs, one after the other, in formats the codec does not play and
   the kernel converts: 880 Hz at 22050 Hz in 16-bit stereo (the primary
   buffer of Ghost Recon), 550 Hz at 11025 Hz in 8-bit mono. The scenario
   finds the four tones in QEMU's sound.wav. It loads winmm once PlugPlay
   answers (plugplay.h): winmm loads wdmaud.drv as it loads. Each line goes
   to the debug port (DbgPrint). */
#include "app_probe.h"
#include <mmsystem.h>
#include "plugplay.h"

#define TAG "[wave] "
#define RATE 44100
#define FRAME 4 /* 16-bit stereo */
#define PART_MS 50
#define PART_BYTES (RATE * PART_MS / 1000 * FRAME)
#define AMPLITUDE 8000.0
#define PI 3.14159265358979323846

#define FIRST_MS 1000
#define GAP_MS 300
#define SECOND_MS 500
#define TOTAL_MS (FIRST_MS + GAP_MS + SECOND_MS)
#define PARTS (TOTAL_MS / PART_MS)
#define SILENCE_BYTES (RATE * FRAME * 2)

static void fail(const char *what, unsigned long result)
{
    DbgPrint(TAG "FAIL %s (%lu)\n", what, result);
    ExitProcess(1);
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

/* `milliseconds` of a sine of `hertz` at `at`, the same on both channels;
   returns where it ends. */
static short *tone(short *at, double hertz, int milliseconds)
{
    double c, s, x = 0, y = 1;
    int frames = RATE * milliseconds / 1000, i;
    rotation(2 * PI * hertz / RATE, &c, &s);
    for (i = 0; i < frames; i++) {
        double nx = x * c + y * s, ny = y * c - x * s;
        short value = (short)(AMPLITUDE * x);
        *at++ = value;
        *at++ = value;
        x = nx;
        y = ny;
    }
    return at;
}

static WAVEHDR headers[PARTS];
static WAVEHDR silent;
static WAVEHDR converted;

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

/* `CONVERTED_MS` of a sine of `hertz` in a format of its own, on an output
   of its own, written at once: played whole, at its pace. */
#define CONVERTED_MS 500
static void play_converted(DWORD rate, WORD channels, WORD bits, double hertz, HANDLE event)
{
    WAVEFORMATEX format;
    HWAVEOUT out;
    MMRESULT result;
    DWORD frames = rate * CONVERTED_MS / 1000, i, start, elapsed, played;
    double c, s, x = 0, y = 1;
    BYTE *sound;

    format.wFormatTag = WAVE_FORMAT_PCM;
    format.nChannels = channels;
    format.nSamplesPerSec = rate;
    format.wBitsPerSample = bits;
    format.nBlockAlign = (WORD)(channels * bits / 8);
    format.nAvgBytesPerSec = rate * format.nBlockAlign;
    format.cbSize = 0;
    sound = VirtualAlloc(0, frames * format.nBlockAlign, MEM_COMMIT, PAGE_READWRITE);
    if (!sound) fail("memory", GetLastError());
    rotation(2 * PI * hertz / rate, &c, &s);
    for (i = 0; i < frames; i++) {
        double nx = x * c + y * s, ny = y * c - x * s;
        short value = (short)(AMPLITUDE * x);
        WORD channel;
        for (channel = 0; channel < channels; channel++) {
            if (bits == 8)
                sound[i * channels + channel] = (BYTE)((value >> 8) + 128);
            else
                ((short *)sound)[i * channels + channel] = value;
        }
        x = nx;
        y = ny;
    }
    result = wave.Open(&out, 0, &format, (DWORD_PTR)event, 0, CALLBACK_EVENT);
    if (result != MMSYSERR_NOERROR) fail("waveOutOpen (a converted format)", result);
    memset(&converted, 0, sizeof(converted));
    converted.lpData = (LPSTR)sound;
    converted.dwBufferLength = frames * format.nBlockAlign;
    result = wave.PrepareHeader(out, &converted, sizeof(WAVEHDR));
    if (result != MMSYSERR_NOERROR) fail("waveOutPrepareHeader", result);
    start = GetTickCount();
    result = wave.Write(out, &converted, sizeof(WAVEHDR));
    if (result != MMSYSERR_NOERROR) fail("waveOutWrite", result);
    if (!wait_done(event, &converted, 1, CONVERTED_MS + 8000)) fail("the buffer not done", position(out));
    elapsed = GetTickCount() - start;
    played = position(out);
    /* The position counts the bytes given, not those of the converter. */
    DbgPrint(TAG "%lu Hz, %u channel(s), %u bits: played, position %lu bytes\n", rate, channels, bits, played);
    if (elapsed < CONVERTED_MS * 3 / 4) fail("the buffer done before it was played (ms)", elapsed);
    if (played != converted.dwBufferLength) fail("position", played);
    wave.UnprepareHeader(out, &converted, sizeof(WAVEHDR));
    Sleep(300);
    result = wave.Close(out);
    if (result != MMSYSERR_NOERROR) fail("waveOutClose", result);
}

void WINAPI GuiStartup(void)
{
    WAVEFORMATEX format;
    HWAVEOUT out;
    HANDLE event = CreateEventW(0, FALSE, FALSE, 0);
    BYTE *sound = VirtualAlloc(0, PARTS * PART_BYTES + SILENCE_BYTES, MEM_COMMIT, PAGE_READWRITE);
    short *at;
    MMRESULT result;
    DWORD start, elapsed, played;
    int i;

    if (!event || !sound) fail("memory", GetLastError());
    load_winmm();
    if (wave.GetNumDevs() != 1) fail("waveOutGetNumDevs", wave.GetNumDevs());
    at = tone((short *)sound, 440, FIRST_MS);
    at += RATE * GAP_MS / 1000 * 2; /* zeros */
    tone(at, 660, SECOND_MS);

    format.wFormatTag = WAVE_FORMAT_PCM;
    format.nChannels = 2;
    format.nSamplesPerSec = RATE;
    format.wBitsPerSample = 16;
    format.nBlockAlign = FRAME;
    format.nAvgBytesPerSec = RATE * FRAME;
    format.cbSize = 0;
    result = wave.Open(&out, 0, &format, (DWORD_PTR)event, 0, CALLBACK_EVENT);
    if (result != MMSYSERR_NOERROR) fail("waveOutOpen", result);
    DbgPrint(TAG "waveOutOpen: %lu Hz, %u channels\n", format.nSamplesPerSec, format.nChannels);

    for (i = 0; i < PARTS; i++) {
        headers[i].lpData = (LPSTR)(sound + i * PART_BYTES);
        headers[i].dwBufferLength = PART_BYTES;
        result = wave.PrepareHeader(out, &headers[i], sizeof(WAVEHDR));
        if (result != MMSYSERR_NOERROR) fail("waveOutPrepareHeader", result);
    }
    start = GetTickCount();
    for (i = 0; i < PARTS; i++) {
        result = wave.Write(out, &headers[i], sizeof(WAVEHDR));
        if (result != MMSYSERR_NOERROR) fail("waveOutWrite", result);
    }
    if (!wait_done(event, headers, PARTS, TOTAL_MS + 8000)) fail("buffers not done", position(out));
    elapsed = GetTickCount() - start;
    played = position(out);
    DbgPrint(TAG "played %d buffers in %lu ms\n", PARTS, elapsed);
    /* Done at play time: the last one when the sound ends. Done when
       accepted, they would all be back within some milliseconds; done when
       copied to the ring of 743 ms, the last one about 1.1 s after the
       first write. Three quarters of the sound tells them apart and leaves
       room for a guest clock calibrated on a loaded host (8 % slow seen). */
    if (elapsed < TOTAL_MS * 3 / 4) fail("buffers done before they were played (ms)", elapsed);
    DbgPrint(TAG "position: %lu bytes\n", played);
    if (played != PARTS * PART_BYTES) fail("position", played);

    /* 2 s of silence, reset after 300 ms: back at once, position 0. */
    silent.lpData = (LPSTR)(sound + PARTS * PART_BYTES);
    silent.dwBufferLength = SILENCE_BYTES;
    result = wave.PrepareHeader(out, &silent, sizeof(WAVEHDR));
    if (result != MMSYSERR_NOERROR) fail("waveOutPrepareHeader", result);
    start = GetTickCount();
    result = wave.Write(out, &silent, sizeof(WAVEHDR));
    if (result != MMSYSERR_NOERROR) fail("waveOutWrite", result);
    Sleep(300);
    result = wave.Reset(out);
    if (result != MMSYSERR_NOERROR) fail("waveOutReset", result);
    if (!wait_done(event, &silent, 1, 1000)) fail("the reset buffer not back", GetTickCount() - start);
    elapsed = GetTickCount() - start;
    if (elapsed > 1500) fail("the reset buffer back late (ms)", elapsed);
    DbgPrint(TAG "reset: the buffer back, position %lu\n", position(out));

    for (i = 0; i < PARTS; i++) wave.UnprepareHeader(out, &headers[i], sizeof(WAVEHDR));
    wave.UnprepareHeader(out, &silent, sizeof(WAVEHDR));
    /* The trailing silence reaches sound.wav before the stream stops. */
    Sleep(300);
    result = wave.Close(out);
    if (result != MMSYSERR_NOERROR) fail("waveOutClose", result);

    play_converted(22050, 2, 16, 880, event);
    play_converted(11025, 1, 8, 550, event);
    DbgPrint(TAG "done\n");
    ExitProcess(0);
}
