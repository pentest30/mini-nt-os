/* Sound captured by waveIn (ADR-030, docs/compat/m8-son.md, "La capture"),
   started by userinit as the shell of Administrator (a scenario's `session`,
   with `audio = hda-duplex`).

   QEMU's duplex codec takes its input from the `none` audio backend: silence,
   at the stream's rate. What can be checked of it: the rhythm, the sizes, and
   that the bytes come from the DMA and are copied to the buffers. Its
   content beyond silence cannot.

   winmm's wave input 0 is wdmaud.drv, whose mmixer creates the kernel's
   capture pin (KsCreatePin); mmebuddy commits each buffer in reads of 16 KiB
   at most (IOCTL_KS_READ_STREAM) as soon as it is added, and runs the pin at
   waveInStart. The kernel finishes a read once it is full, with the bytes the
   input stream's DMA wrote; the ring is filled with 0xA5 before the stream
   runs (`hda::device::UNWRITTEN`), the buffers with 0x55 here: zeros prove
   both the DMA's writes and their copy.

   The program checks: one wave input, its capabilities; buffers added before
   waveInStart stay (nothing is captured while the pin is stopped); ten
   buffers of 100 ms come back full, of silence, no sooner than three
   quarters of their sound; then three buffers of 1 s, and waveInReset 500 ms
   later: the first comes back with what it had (whole frames, less than its
   length), the others empty, at once. It loads winmm once PlugPlay answers
   (plugplay.h). Each line goes to the debug port (DbgPrint). */
#include "app_probe.h"
#include <mmsystem.h>
#include "plugplay.h"

#define TAG "[wavein] "
#define RATE 44100
#define FRAME 4 /* 16-bit stereo */
#define PART_MS 100
#define PART_BYTES (RATE * PART_MS / 1000 * FRAME)
#define PARTS 10
#define LONG_MS 1000
#define LONG_BYTES (RATE * LONG_MS / 1000 * FRAME)
#define LONGS 3
#define RESET_AFTER_MS 500
#define READ_BYTES 16384 /* a read of mmebuddy, at most */
#define UNWRITTEN 0xA5
#define UNCOPIED 0x55

static void fail(const char *what, unsigned long result)
{
    DbgPrint(TAG "FAIL %s (%lu)\n", what, result);
    ExitProcess(1);
}

/* Fills `length` bytes with `value`; volatile, or GCC would call memset,
   which nothing gives (no C runtime). */
static void fill(BYTE *data, DWORD length, BYTE value)
{
    volatile BYTE *at = data;
    while (length--) *at++ = value;
}

static WAVEHDR parts[PARTS];
static WAVEHDR longs[LONGS];

/* winmm's functions, taken once PlugPlay answers. */
static struct {
    UINT(WINAPI *GetNumDevs)(void);
    MMRESULT(WINAPI *GetDevCaps)(UINT_PTR, WAVEINCAPSW *, UINT);
    MMRESULT(WINAPI *Open)(HWAVEIN *, UINT, const WAVEFORMATEX *, DWORD_PTR, DWORD_PTR, DWORD);
    MMRESULT(WINAPI *PrepareHeader)(HWAVEIN, WAVEHDR *, UINT);
    MMRESULT(WINAPI *UnprepareHeader)(HWAVEIN, WAVEHDR *, UINT);
    MMRESULT(WINAPI *AddBuffer)(HWAVEIN, WAVEHDR *, UINT);
    MMRESULT(WINAPI *Start)(HWAVEIN);
    MMRESULT(WINAPI *Stop)(HWAVEIN);
    MMRESULT(WINAPI *Reset)(HWAVEIN);
    MMRESULT(WINAPI *Close)(HWAVEIN);
    UINT(WINAPI *OutGetNumDevs)(void);
    UINT(WINAPI *MixerGetNumDevs)(void);
    MMRESULT(WINAPI *MixerGetDevCaps)(UINT_PTR, MIXERCAPSW *, UINT);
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
    WAVE_ENTRY(GetNumDevs, "waveInGetNumDevs");
    WAVE_ENTRY(GetDevCaps, "waveInGetDevCapsW");
    WAVE_ENTRY(Open, "waveInOpen");
    WAVE_ENTRY(PrepareHeader, "waveInPrepareHeader");
    WAVE_ENTRY(UnprepareHeader, "waveInUnprepareHeader");
    WAVE_ENTRY(AddBuffer, "waveInAddBuffer");
    WAVE_ENTRY(Start, "waveInStart");
    WAVE_ENTRY(Stop, "waveInStop");
    WAVE_ENTRY(Reset, "waveInReset");
    WAVE_ENTRY(Close, "waveInClose");
    WAVE_ENTRY(OutGetNumDevs, "waveOutGetNumDevs");
    WAVE_ENTRY(MixerGetNumDevs, "mixerGetNumDevs");
    WAVE_ENTRY(MixerGetDevCaps, "mixerGetDevCapsW");
}

/* The headers of `list` that are done. */
static int done_count(WAVEHDR *list, int count)
{
    int i, done = 0;
    for (i = 0; i < count; i++) done += (list[i].dwFlags & WHDR_DONE) != 0;
    return done;
}

/* Waits until `count` headers are done, `limit` ms at most. */
static BOOL wait_done(HANDLE event, WAVEHDR *list, int count, DWORD limit)
{
    DWORD start = GetTickCount();
    for (;;) {
        if (done_count(list, count) == count) return TRUE;
        if (GetTickCount() - start > limit) return FALSE;
        WaitForSingleObject(event, 50);
    }
}

/* The first `length` bytes of `header` are silence: neither the ring's fill
   (the DMA did not write them) nor the buffer's (they were not copied). */
static void check_silence(const WAVEHDR *header, DWORD length, const char *which)
{
    const BYTE *bytes = (const BYTE *)header->lpData;
    DWORD i;
    for (i = 0; i < length; i++) {
        if (bytes[i] == 0) continue;
        DbgPrint(TAG "FAIL %s: byte %lu is 0x%02x\n", which, i, bytes[i]);
        if (bytes[i] == UNWRITTEN) fail("a byte the DMA did not write", i);
        if (bytes[i] == UNCOPIED) fail("a byte not copied to the buffer", i);
        fail("not silence", i);
    }
}

static void prepare(HWAVEIN in, WAVEHDR *header, BYTE *data, DWORD length)
{
    MMRESULT result;
    fill(data, length, UNCOPIED);
    header->lpData = (LPSTR)data;
    header->dwBufferLength = length;
    header->dwFlags = 0;
    result = wave.PrepareHeader(in, header, sizeof(WAVEHDR));
    if (result != MMSYSERR_NOERROR) fail("waveInPrepareHeader", result);
    result = wave.AddBuffer(in, header, sizeof(WAVEHDR));
    if (result != MMSYSERR_NOERROR) fail("waveInAddBuffer", result);
}

void WINAPI GuiStartup(void)
{
    WAVEFORMATEX format;
    WAVEINCAPSW caps;
    MIXERCAPSW mixer;
    HWAVEIN in;
    HANDLE event = CreateEventW(0, FALSE, FALSE, 0);
    BYTE *memory = VirtualAlloc(0, PARTS * PART_BYTES + LONGS * LONG_BYTES, MEM_COMMIT, PAGE_READWRITE);
    MMRESULT result;
    DWORD start, elapsed, first;
    int i;

    if (!event || !memory) fail("memory", GetLastError());
    load_winmm();
    if (wave.GetNumDevs() != 1) fail("waveInGetNumDevs", wave.GetNumDevs());
    if (wave.OutGetNumDevs() != 1) fail("waveOutGetNumDevs", wave.OutGetNumDevs());
    result = wave.GetDevCaps(0, &caps, sizeof(caps));
    if (result != MMSYSERR_NOERROR) fail("waveInGetDevCaps", result);
    if (caps.wChannels != 2) fail("waveInGetDevCaps: channels", caps.wChannels);
    if (!(caps.dwFormats & WAVE_FORMAT_4S16)) fail("waveInGetDevCaps: no 44.1 kHz 16-bit stereo", caps.dwFormats);
    DbgPrint(TAG "waveInGetDevCaps: %ls, %u channels, formats 0x%lx\n", caps.szPname, caps.wChannels,
             caps.dwFormats);
    if (wave.MixerGetNumDevs() != 1) fail("mixerGetNumDevs", wave.MixerGetNumDevs());
    result = wave.MixerGetDevCaps(0, &mixer, sizeof(mixer));
    if (result != MMSYSERR_NOERROR) fail("mixerGetDevCaps", result);
    /* The speakers and the capture, at least (ks::audio::duplex_filter). */
    if (mixer.cDestinations < 2) fail("mixerGetDevCaps: destinations", mixer.cDestinations);
    DbgPrint(TAG "mixer: %lu destinations\n", mixer.cDestinations);

    format.wFormatTag = WAVE_FORMAT_PCM;
    format.nChannels = 2;
    format.nSamplesPerSec = RATE;
    format.wBitsPerSample = 16;
    format.nBlockAlign = FRAME;
    format.nAvgBytesPerSec = RATE * FRAME;
    format.cbSize = 0;
    result = wave.Open(&in, 0, &format, (DWORD_PTR)event, 0, CALLBACK_EVENT);
    if (result != MMSYSERR_NOERROR) fail("waveInOpen", result);
    DbgPrint(TAG "waveInOpen: %lu Hz, %u channels\n", format.nSamplesPerSec, format.nChannels);

    for (i = 0; i < PARTS; i++) prepare(in, &parts[i], memory + i * PART_BYTES, PART_BYTES);
    /* Stopped: the reads wait, nothing comes back. */
    Sleep(300);
    if (done_count(parts, PARTS)) fail("buffers back before waveInStart", done_count(parts, PARTS));
    DbgPrint(TAG "stopped: nothing captured\n");

    start = GetTickCount();
    result = wave.Start(in);
    if (result != MMSYSERR_NOERROR) fail("waveInStart", result);
    if (!wait_done(event, parts, PARTS, PARTS * PART_MS + 10000)) fail("buffers not done", done_count(parts, PARTS));
    elapsed = GetTickCount() - start;
    DbgPrint(TAG "captured %d buffers in %lu ms\n", PARTS, elapsed);
    /* Done when full: the last one when its sound has come. Three quarters
       leave room for a guest clock calibrated on a loaded host. */
    if (elapsed < PARTS * PART_MS * 3 / 4) fail("buffers done before their sound came (ms)", elapsed);
    for (i = 0; i < PARTS; i++) {
        if (parts[i].dwBytesRecorded != PART_BYTES) fail("a buffer not full", parts[i].dwBytesRecorded);
        check_silence(&parts[i], PART_BYTES, "a full buffer");
    }
    DbgPrint(TAG "silence: %lu bytes\n", (unsigned long)(PARTS * PART_BYTES));

    /* Three buffers of 1 s, reset 500 ms later: the first back with what it
       had, the others empty, at once. */
    for (i = 0; i < LONGS; i++)
        prepare(in, &longs[i], memory + PARTS * PART_BYTES + i * LONG_BYTES, LONG_BYTES);
    Sleep(RESET_AFTER_MS);
    start = GetTickCount();
    result = wave.Reset(in);
    if (result != MMSYSERR_NOERROR) fail("waveInReset", result);
    if (!wait_done(event, longs, LONGS, 1000)) fail("buffers not back after the reset", done_count(longs, LONGS));
    elapsed = GetTickCount() - start;
    if (elapsed > 1500) fail("buffers back late after the reset (ms)", elapsed);
    first = longs[0].dwBytesRecorded;
    if (first == 0) fail("nothing captured before the reset", first);
    if (first >= LONG_BYTES) fail("the first buffer full before the reset", first);
    if (first % FRAME) fail("a partial frame", first);
    check_silence(&longs[0], first, "the reset buffer");
    for (i = 1; i < LONGS; i++)
        if (longs[i].dwBytesRecorded) fail("a buffer after the reset not empty", longs[i].dwBytesRecorded);
    /* mmebuddy reads 16 KiB at a time: the rest is the read the reset cut,
       ended with STATUS_CANCELLED and what it had (0 only by chance). */
    DbgPrint(TAG "reset: the first buffer back with %lu bytes (%lu in the cut read), the others empty\n", first,
             first % READ_BYTES);

    result = wave.Stop(in);
    if (result != MMSYSERR_NOERROR) fail("waveInStop", result);
    for (i = 0; i < PARTS; i++) wave.UnprepareHeader(in, &parts[i], sizeof(WAVEHDR));
    for (i = 0; i < LONGS; i++) wave.UnprepareHeader(in, &longs[i], sizeof(WAVEHDR));
    result = wave.Close(in);
    if (result != MMSYSERR_NOERROR) fail("waveInClose", result);
    DbgPrint(TAG "done\n");
    ExitProcess(0);
}
