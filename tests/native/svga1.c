/* The card draws for a program (M8, ADR-033, docs/compat/m8-carte-3d.md):
   \Device\Svga0, by hand under VirtualBox (a VMSVGA or VBoxSVGA adapter with
   3D). As the initial command, on WinSta0\Default:

   1. opens the device, says what it offers;
   2. draws the triangle of the kernel's self-test (drivers/video/vmsvga,
      triangle.rs and shader.rs) by commands it composes itself, which name
      its own handles, in a surface whose pixels come back in a section it
      maps, and checks each of the 65536 pixels: the background exactly, the
      triangle within 2 of the interpolated colours; the same check must fail
      on the background alone;
   3. gives commands that must be refused: a memory object of its own, the
      handle of nothing, a surface larger than its buffer, a truncated one;
      then draws again, so that the refusals broke nothing;
   4. shows the triangle (StretchDIBits), changes the screen to 800x600 while
      the card is on, draws and shows again, and times 200 frames;
   5. starts itself again as a child that draws without end, and kills it
      midway (TerminateProcess): three times, then ten in a row. The kernel
      turns the card off two seconds after its last file, once it took
      everything back, and logs the pages of Mm that sections and buffers
      hold: they must not grow (a buffer of the child is 256 pages). Then it
      draws once more.

   Without the device (QEMU, a card without 3D), says so and ends: the
   scenario svga-device. Each line goes to the debug port. */
#include "app_probe.h"

#define TAG "[svga1] "
#define NT_SUCCESS(status) ((LONG)(status) >= 0)

typedef struct { USHORT length, maximum; const WCHAR *buffer; } NAME;
typedef struct { ULONG length; HANDLE root; NAME *name; ULONG attributes; void *security, *qos; } ATTRIBUTES;
typedef struct { LONG status; ULONG information; } IOSB;

__declspec(dllimport) LONG WINAPI NtCreateFile(HANDLE *, ULONG, ATTRIBUTES *, IOSB *, void *, ULONG, ULONG, ULONG,
                                               ULONG, void *, ULONG);
__declspec(dllimport) LONG WINAPI NtDeviceIoControlFile(HANDLE, HANDLE, void *, void *, IOSB *, ULONG, const void *,
                                                        ULONG, void *, ULONG);

/* The requests of abi::svga. */
#define SVGA(function) (0x23E000u + (function) * 4u)
#define GET_PARAMETER SVGA(0)
#define GET_CAPABILITIES SVGA(1)
#define CREATE_CONTEXT SVGA(2)
#define DESTROY_CONTEXT SVGA(3)
#define CREATE_BUFFER SVGA(4)
#define DESTROY_BUFFER SVGA(5)
#define CREATE_SURFACE SVGA(6)
#define DESTROY_SURFACE SVGA(7)
#define EXECUTE SVGA(8)
#define WAIT_FENCE SVGA(9)

#define STATUS_PENDING_ 0x103L
#define STATUS_INVALID_PARAMETER_ ((LONG)0xC000000D)
#define STATUS_INVALID_HANDLE_ ((LONG)0xC0000008)

typedef struct { ULONG handle, section; } BUFFER;
typedef struct { ULONG flags, format, width, height, depth, levels, layers; } SURFACE_REQUEST;
typedef struct { ULONG handle, bytes; } SURFACE;
typedef struct { const ULONG *commands; ULONG bytes, context, flags; } EXECUTION;
typedef struct { ULONGLONG fence; ULONG timeout_us, flags; } WAIT;
typedef struct { ULONGLONG given, passed; } FENCES;

/* The commands and constants of VMware's headers (drivers/video/vmsvga,
   vmware.rs, where their origin and licence are). */
enum {
    DESTROY_GB_MOB = 1094,
    BIND_GB_SURFACE = 1099,
    UPDATE_GB_SURFACE = 1102,
    READBACK_GB_SURFACE = 1104,
    DEFINE_GB_MOB64 = 1135,
    DX_SET_SHADER = 1150,
    DX_DRAW = 1152,
    DX_SET_INPUT_LAYOUT = 1157,
    DX_SET_VERTEX_BUFFERS = 1158,
    DX_SET_TOPOLOGY = 1160,
    DX_SET_RENDERTARGETS = 1161,
    DX_SET_BLEND_STATE = 1162,
    DX_SET_DEPTHSTENCIL_STATE = 1163,
    DX_SET_RASTERIZER_STATE = 1164,
    DX_SET_VIEWPORTS = 1174,
    DX_CLEAR_RENDERTARGET_VIEW = 1176,
    DX_DEFINE_RENDERTARGET_VIEW = 1187,
    DX_DEFINE_ELEMENTLAYOUT = 1191,
    DX_DEFINE_BLEND_STATE = 1193,
    DX_DEFINE_DEPTHSTENCIL_STATE = 1195,
    DX_DEFINE_RASTERIZER_STATE = 1197,
    DX_DEFINE_SHADER = 1201,
    DX_BIND_SHADER = 1203,
};
#define HINT_VERTEX_BUFFER (1u << 4)
#define HINT_RENDER_TARGET (1u << 6)
#define BIND_VERTEX_BUFFER (1u << 20)
#define BIND_RENDER_TARGET (1u << 24)
#define FORMAT_BUFFER 37
#define FORMAT_FLOAT4 122
#define FORMAT_B8G8R8A8 141
#define TEXTURE_2D 3
#define TRIANGLE_LIST 1
#define VERTEX_SHADER 1
#define PIXEL_SHADER 2
#define NONE 0xFFFFFFFFu

#define F0 0u
#define F1 0x3F800000u        /* 1.0 */
#define HALF 0x3F000000u      /* 0.5 */
#define MINUS_HALF 0xBF000000u
#define F256 0x43800000u

#define SIZE 256
#define IMAGE_BYTES (SIZE * SIZE * 4)
#define BACKGROUND 0xFF3366CCu /* 0.2, 0.4, 0.8 */
#define SENTINEL 0xDEADBEEFu
#define DATA_BYTES 4096
#define VERTEX_SHADER_AT 1024
#define PIXEL_SHADER_AT 2048

/* A position and a colour for each corner. */
static const ULONG vertices[24] = {
    F0, HALF, F0, F1, F1, F0, F0, F1,
    HALF, MINUS_HALF, F0, F1, F0, F1, F0, F1,
    MINUS_HALF, MINUS_HALF, F0, F1, F0, F0, F1, F1,
};

/* The shaders of shader.rs, in VGPU10 tokens, each followed by its
   signatures. */
#define OP(opcode, controls, length) ((opcode) | (controls) << 11 | (length) << 24)
#define WHOLE(kind) (2u | 0xFu << 4 | (kind) << 12 | 1u << 20)
#define READ(kind) (2u | 1u << 2 | 0xE4u << 4 | (kind) << 12 | 1u << 20)
#define IN_ 1u
#define OUT_ 2u
#define SIGNATURES(inputs, outputs) 0x08A92D12u, inputs, outputs, 0
#define REGISTER(number, semantic) number, semantic, 0xF, 0, 0
static const ULONG vertex_shader[50] = {
    1u << 16 | 4 << 4, 26,
    OP(95u, 0, 3u), WHOLE(IN_), 0,
    OP(95u, 0, 3u), WHOLE(IN_), 1,
    OP(103u, 0, 4u), WHOLE(OUT_), 0, 1,
    OP(101u, 0, 3u), WHOLE(OUT_), 1,
    OP(54u, 0, 5u), WHOLE(OUT_), 0, READ(IN_), 0,
    OP(54u, 0, 5u), WHOLE(OUT_), 1, READ(IN_), 1,
    OP(62u, 0, 1u),
    SIGNATURES(2, 2), REGISTER(0, 0), REGISTER(1, 0), REGISTER(0, 1), REGISTER(1, 0),
};
static const ULONG pixel_shader[33] = {
    4 << 4, 14,
    OP(98u, 2u, 3u), WHOLE(IN_), 1,
    OP(101u, 0, 3u), WHOLE(OUT_), 0,
    OP(54u, 0, 5u), WHOLE(OUT_), 0, READ(IN_), 1,
    OP(62u, 0, 1u),
    SIGNATURES(2, 1), REGISTER(0, 1), REGISTER(1, 0), REGISTER(0, 0),
};

void *memcpy(void *to, const void *from, unsigned int count)
{
    unsigned char *t = to;
    const unsigned char *f = from;
    while (count--) *t++ = *f++;
    return to;
}

static void fail(const char *what, LONG status)
{
    DbgPrint(TAG "FAIL %s (%08lx, error %lu)\n", what, status, GetLastError());
    ExitProcess(1);
}

/* An open device and what is made to draw with it. */
typedef struct {
    HANDLE file, event;
    ULONG context, target, vertices;
    BUFFER image, data;
    volatile ULONG *pixels, *shaders;
} BENCH;

static LONG open_device(BENCH *bench)
{
    static const WCHAR path[] = L"\\Device\\Svga0";
    NAME name = {sizeof(path) - 2, sizeof(path), path};
    ATTRIBUTES attributes = {sizeof(attributes), 0, &name, 0x40, 0, 0};
    IOSB block;
    bench->event = CreateEventW(0, TRUE, FALSE, 0);
    return NtCreateFile(&bench->file, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &attributes, &block, 0, 0,
                        FILE_SHARE_READ | FILE_SHARE_WRITE, 1, 0, 0, 0);
}

/* A request, waited for. */
static LONG request(BENCH *bench, ULONG code, const void *input, ULONG input_bytes, void *output, ULONG output_bytes)
{
    IOSB block = {0, 0};
    LONG status = NtDeviceIoControlFile(bench->file, bench->event, 0, 0, &block, code, input, input_bytes, output,
                                        output_bytes);
    if (status != STATUS_PENDING_) return status;
    WaitForSingleObject(bench->event, INFINITE);
    return block.status;
}

static void must(BENCH *bench, const char *what, ULONG code, const void *input, ULONG input_bytes, void *output,
                 ULONG output_bytes)
{
    LONG status = request(bench, code, input, input_bytes, output, output_bytes);
    if (status != 0) fail(what, status);
}

/* Commands being composed. */
static ULONG commands[1024];
static ULONG length;

static void put(ULONG id, const ULONG *body, ULONG words)
{
    commands[length++] = id;
    commands[length++] = words * 4;
    while (words--) commands[length++] = *body++;
}
#define PUT(id, ...)                                             \
    do {                                                         \
        const ULONG body_[] = {__VA_ARGS__};                     \
        put(id, body_, sizeof(body_) / sizeof(body_[0]));        \
    } while (0)

static LONG give(BENCH *bench, ULONG context, FENCES *fences)
{
    EXECUTION execution = {commands, length * 4, context, 0};
    length = 0;
    return request(bench, EXECUTE, &execution, sizeof(execution), fences, sizeof(*fences));
}

/* Executes the commands composed, and waits until the card did them. */
static void run(BENCH *bench, const char *what, ULONG context)
{
    FENCES fences;
    WAIT wait = {0, 5000000, 0};
    LONG status = give(bench, context, &fences);
    if (status != 0) fail(what, status);
    wait.fence = fences.given;
    must(bench, what, WAIT_FENCE, &wait, sizeof(wait), &fences, sizeof(fences));
}

static volatile ULONG *make_buffer(BENCH *bench, ULONG bytes, BUFFER *buffer)
{
    void *view;
    must(bench, "a buffer", CREATE_BUFFER, &bytes, 4, buffer, sizeof(*buffer));
    view = MapViewOfFile((HANDLE)(ULONG_PTR)buffer->section, FILE_MAP_WRITE, 0, 0, bytes);
    if (!view) fail("the view of a buffer", 0);
    return view;
}

static ULONG make_surface(BENCH *bench, ULONG flags, ULONG format, ULONG width, ULONG height)
{
    SURFACE_REQUEST asked = {flags, format, width, height, 1, 1, 1};
    SURFACE surface;
    must(bench, "a surface", CREATE_SURFACE, &asked, sizeof(asked), &surface, sizeof(surface));
    return surface.handle;
}

/* The objects, the shaders and the states; everything has the number 0 in
   its table, but the second shader. */
static void prepare(BENCH *bench)
{
    ULONG blend[26] = {0}, target;
    unsigned int i;
    must(bench, "a context", CREATE_CONTEXT, 0, 0, &bench->context, 4);
    bench->pixels = make_buffer(bench, IMAGE_BYTES, &bench->image);
    bench->shaders = make_buffer(bench, DATA_BYTES, &bench->data);
    bench->target = make_surface(bench, HINT_RENDER_TARGET | BIND_RENDER_TARGET, FORMAT_B8G8R8A8, SIZE, SIZE);
    bench->vertices = make_surface(bench, HINT_VERTEX_BUFFER | BIND_VERTEX_BUFFER, FORMAT_BUFFER, DATA_BYTES, 1);
    for (i = 0; i < 24; i++) bench->shaders[i] = vertices[i];
    for (i = 0; i < 50; i++) bench->shaders[VERTEX_SHADER_AT / 4 + i] = vertex_shader[i];
    for (i = 0; i < 33; i++) bench->shaders[PIXEL_SHADER_AT / 4 + i] = pixel_shader[i];

    PUT(BIND_GB_SURFACE, bench->target, bench->image.handle);
    PUT(BIND_GB_SURFACE, bench->vertices, bench->data.handle);
    PUT(UPDATE_GB_SURFACE, bench->vertices);
    PUT(DX_DEFINE_RENDERTARGET_VIEW, 0, bench->target, FORMAT_B8G8R8A8, TEXTURE_2D, 0, 0, 1);
    PUT(DX_DEFINE_SHADER, 0, VERTEX_SHADER, sizeof(vertex_shader));
    PUT(DX_BIND_SHADER, bench->context, 0, bench->data.handle, VERTEX_SHADER_AT);
    PUT(DX_DEFINE_SHADER, 1, PIXEL_SHADER, sizeof(pixel_shader));
    PUT(DX_BIND_SHADER, bench->context, 1, bench->data.handle, PIXEL_SHADER_AT);
    PUT(DX_DEFINE_ELEMENTLAYOUT, 0, 0, 0, FORMAT_FLOAT4, 0, 0, 0, 0, 16, FORMAT_FLOAT4, 0, 0, 1);
    for (target = 0; target < 8; target++) {
        blend[2 + target * 3] = 0x01010200;     /* off; one, zero, add */
        blend[3 + target * 3] = 0x0F010102;     /* one, zero, add; all channels */
        blend[4 + target * 3] = 0x00000100;     /* no logic operation: copy */
    }
    put(DX_DEFINE_BLEND_STATE, blend, 26);
    PUT(DX_DEFINE_DEPTHSTENCIL_STATE, 0, 0x00080000, 0xFFFF0000, 0x08010101, 0x08010101);
    PUT(DX_DEFINE_RASTERIZER_STATE, 0, 0x00000103, 0, F0, F0, 0x00000001, F1, 0);
    run(bench, "the objects", bench->context);
}

/* The background, and with `triangle` the triangle on it. */
static void frame(BENCH *bench, BOOL triangle)
{
    PUT(DX_CLEAR_RENDERTARGET_VIEW, 0, 0x3E4CCCCD, 0x3ECCCCCD, 0x3F4CCCCD, F1);
    if (triangle) {
        PUT(DX_SET_RENDERTARGETS, NONE, 0);
        PUT(DX_SET_VIEWPORTS, 0, F0, F0, F256, F256, F0, F1);
        PUT(DX_SET_BLEND_STATE, 0, F1, F1, F1, F1, NONE);
        PUT(DX_SET_DEPTHSTENCIL_STATE, 0, 0);
        PUT(DX_SET_RASTERIZER_STATE, 0);
        PUT(DX_SET_SHADER, 0, VERTEX_SHADER);
        PUT(DX_SET_SHADER, 1, PIXEL_SHADER);
        PUT(DX_SET_INPUT_LAYOUT, 0);
        PUT(DX_SET_VERTEX_BUFFERS, 0, bench->vertices, 32, 0);
        PUT(DX_SET_TOPOLOGY, TRIANGLE_LIST);
        PUT(DX_DRAW, 3, 0);
    }
    PUT(READBACK_GB_SURFACE, bench->target);
}

/* The colour of the triangle at a pixel, by whole numbers (triangle.rs);
   FALSE outside of it. */
static BOOL colour_at(int x, int y, int *colour)
{
    static const int corners[3][2] = {{128, 64}, {192, 192}, {64, 192}};
    int weights[3], area = 0, corner, px = 2 * x + 1, py = 2 * y + 1;
    for (corner = 0; corner < 3; corner++) {
        const int *a = corners[(corner + 1) % 3], *b = corners[(corner + 2) % 3];
        weights[corner] = (2 * b[0] - 2 * a[0]) * (py - 2 * a[1]) - (2 * b[1] - 2 * a[1]) * (px - 2 * a[0]);
        if (weights[corner] < 0) return FALSE;
        area += weights[corner];
    }
    for (corner = 0; corner < 3; corner++) colour[corner] = (weights[corner] * 255 + area / 2) / area;
    return TRUE;
}

typedef struct { unsigned int inside, outside, wrong, difference, x, y; ULONG found; } CHECK;

/* Every pixel against the triangle. */
static CHECK check_pixels(const BENCH *bench)
{
    CHECK check = {0, 0, 0, 0, 0, 0, 0};
    int x, y, channel;
    for (y = 0; y < SIZE; y++)
        for (x = 0; x < SIZE; x++) {
            ULONG pixel = bench->pixels[y * SIZE + x];
            int colour[3];
            unsigned int off = 0;
            BOOL inside = colour_at(x, y, colour), right;
            if (inside) {
                for (channel = 0; channel < 3; channel++) {
                    int difference = (int)(pixel >> (16 - 8 * channel) & 0xFF) - colour[channel];
                    if (difference < 0) difference = -difference;
                    if ((unsigned int)difference > off) off = difference;
                }
                right = off <= 2 && pixel >> 24 == 0xFF;
                check.inside++;
            } else {
                right = pixel == BACKGROUND;
                check.outside++;
            }
            if (right) {
                if (off > check.difference) check.difference = off;
            } else if (!check.wrong++) {
                check.x = x, check.y = y, check.found = pixel;
            }
        }
    return check;
}

static void clear_pixels(BENCH *bench)
{
    unsigned int i;
    for (i = 0; i < SIZE * SIZE; i++) bench->pixels[i] = SENTINEL;
}

/* Draws the triangle and checks it. */
static void draw(BENCH *bench, const char *when)
{
    CHECK check;
    clear_pixels(bench);
    frame(bench, TRUE);
    run(bench, "the triangle", bench->context);
    check = check_pixels(bench);
    if (check.wrong) {
        DbgPrint(TAG "FAIL %s: %u wrong pixels, the first at (%u, %u): %08lx\n", when, check.wrong, check.x, check.y,
                 check.found);
        ExitProcess(1);
    }
    DbgPrint(TAG "%s: the triangle, %u pixels inside, %u outside, off by %u at most\n", when, check.inside,
             check.outside, check.difference);
}

/* Commands that the kernel must refuse whole. */
static void refused(BENCH *bench, const char *what, ULONG context)
{
    FENCES fences;
    LONG status = give(bench, context, &fences);
    if (status != STATUS_INVALID_PARAMETER_) fail(what, status);
}

static void hostile(BENCH *bench)
{
    ULONG small = 4096, handle = 0x1234;
    BUFFER buffer;
    LONG status;
    /* The first 16 MiB of the machine, as its own. */
    PUT(DEFINE_GB_MOB64, 500, 3, 0, 0, 16 << 20);
    refused(bench, "a memory object", 0);
    PUT(DESTROY_GB_MOB, 1);
    refused(bench, "the destruction of a memory object", 0);
    PUT(BIND_GB_SURFACE, bench->target, 0x1234);
    refused(bench, "a buffer that is not there", 0);
    must(bench, "a small buffer", CREATE_BUFFER, &small, 4, &buffer, sizeof(buffer));
    /* A good command first: the whole is refused. */
    PUT(READBACK_GB_SURFACE, bench->target);
    PUT(BIND_GB_SURFACE, bench->target, buffer.handle);
    refused(bench, "a buffer too small", 0);
    PUT(DX_DRAW, 3, 0);
    commands[length - 3] = 400;
    refused(bench, "a command past the end", bench->context);
    PUT(DX_DRAW, 3, 0);
    refused(bench, "a draw without a context", 0);
    status = request(bench, DESTROY_SURFACE, &handle, 4, 0, 0);
    if (status != STATUS_INVALID_HANDLE_) fail("a surface that is not there", status);
    must(bench, "a small buffer's end", DESTROY_BUFFER, &buffer.handle, 4, 0, 0);
    CloseHandle((HANDLE)(ULONG_PTR)buffer.section);
    DbgPrint(TAG "7 hostile requests refused\n");
}

static void show(const BENCH *bench)
{
    BITMAPINFO info = {{sizeof(BITMAPINFOHEADER), SIZE, -SIZE, 1, 32, BI_RGB, 0, 0, 0, 0, 0}, {{0, 0, 0, 0}}};
    HDC screen = GetDC(0);
    int lines = StretchDIBits(screen, 0, 0, SIZE, SIZE, 0, 0, SIZE, SIZE, (const void *)bench->pixels, &info,
                              DIB_RGB_COLORS, SRCCOPY);
    ReleaseDC(0, screen);
    DbgPrint(TAG "SCREEN: %d lines shown\n", lines);
    Sleep(1500);
}

/* The screen in another mode, by the display driver: a card that is on must
   follow (a picture of the machine's screen shows it). */
static void change_mode(DWORD width, DWORD height)
{
    DEVMODEW mode = {0};
    LONG result;
    mode.dmSize = sizeof(mode);
    mode.dmPelsWidth = width;
    mode.dmPelsHeight = height;
    mode.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT;
    result = ChangeDisplaySettingsW(&mode, 0);
    if (result != DISP_CHANGE_SUCCESSFUL) fail("ChangeDisplaySettingsW", result);
    DbgPrint(TAG "the screen is %lux%lu\n", width, height);
}

static void time_frames(BENCH *bench)
{
    LARGE_INTEGER frequency, start, end;
    ULONG most = 0, total = 0, i;
    QueryPerformanceFrequency(&frequency);
    for (i = 0; i < 200; i++) {
        ULONG took;
        QueryPerformanceCounter(&start);
        frame(bench, TRUE);
        run(bench, "a timed frame", bench->context);
        QueryPerformanceCounter(&end);
        /* The counter is the processor's: past 31 bits a second. */
        took = MulDiv((int)((end.QuadPart - start.QuadPart) >> 8), 1000000, (int)(frequency.QuadPart >> 8));
        total += took;
        if (took > most) most = took;
    }
    DbgPrint(TAG "200 frames of 256x256 read back: %lu us on average, %lu at most\n", total / 200, most);
}

static void close_device(BENCH *bench)
{
    UnmapViewOfFile((const void *)bench->pixels);
    UnmapViewOfFile((const void *)bench->shaders);
    CloseHandle((HANDLE)(ULONG_PTR)bench->image.section);
    CloseHandle((HANDLE)(ULONG_PTR)bench->data.section);
    CloseHandle(bench->file);
    CloseHandle(bench->event);
}

/* The child: draws without end, never waiting for the card, and says after 50
   frames that it does. */
static void draw_for_ever(void)
{
    static BENCH bench;
    HANDLE drawing = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"MinoSvgaDrawing");
    ULONG frames = 0;
    LONG status = open_device(&bench);
    if (status != 0 || !drawing) fail("the child's device", status);
    prepare(&bench);
    for (;;) {
        FENCES fences;
        BUFFER buffer;
        ULONG bytes = 1 << 20;
        frame(&bench, TRUE);
        status = give(&bench, bench.context, &fences);
        if (status != 0) fail("a frame of the child", status);
        /* Buffers come and go too. */
        must(&bench, "a buffer of the child", CREATE_BUFFER, &bytes, 4, &buffer, sizeof(buffer));
        must(&bench, "the end of a buffer of the child", DESTROY_BUFFER, &buffer.handle, 4, 0, 0);
        CloseHandle((HANDLE)(ULONG_PTR)buffer.section);
        if (++frames == 50) {
            DbgPrint(TAG "the child draws: fence %lu given, %lu passed\n", (ULONG)fences.given, (ULONG)fences.passed);
            SetEvent(drawing);
        }
    }
}

static void kill_a_child(ULONG round, HANDLE drawing, BOOL wait)
{
    WCHAR command[] = L"SVGA1.EXE child";
    PROCESS_INFORMATION child;
    DWORD code = 0;
    child = app_start(L"C:\\SVGA1.EXE", command);
    if (WaitForSingleObject(drawing, 30000) != WAIT_OBJECT_0) fail("the child does not draw", 0);
    /* Not always at the same point of its loop. */
    Sleep(1 + 7 * round);
    if (!TerminateProcess(child.hProcess, 0x51)) fail("TerminateProcess", 0);
    if (WaitForSingleObject(child.hProcess, 10000) != WAIT_OBJECT_0) fail("the child does not end", 0);
    GetExitCodeProcess(child.hProcess, &code);
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
    DbgPrint(TAG "child %lu killed while it drew (code %lx)\n", round, code);
    /* The card goes off after two seconds without a file. */
    if (wait) Sleep(3000);
}

static BOOL is_child(void)
{
    const WCHAR *line = GetCommandLineW();
    for (; *line; line++)
        if (line[0] == ' ' && line[1] == 'c' && line[2] == 'h' && line[3] == 'i' && line[4] == 'l' && line[5] == 'd')
            return TRUE;
    return FALSE;
}

void WINAPI GuiStartup(void)
{
    static BENCH bench;
    static const char *const names[] = {"version", "capabilities", "shader model", "largest buffer", "memory",
                                        "largest commands"};
    static ULONG capabilities[512];
    HANDLE drawing;
    CHECK check;
    LONG status;
    ULONG i;

    if (is_child()) draw_for_ever();
    app_desktop();
    status = open_device(&bench);
    if (status != 0) {
        DbgPrint(TAG "no \\Device\\Svga0 (%08lx): the card does not draw\n" TAG "done\n", status);
        Sleep(INFINITE);
    }
    for (i = 0; i < 6; i++) {
        ULONGLONG value;
        must(&bench, names[i], GET_PARAMETER, &i, 4, &value, 8);
        DbgPrint(TAG "%s: %08lx%08lx\n", names[i], (ULONG)(value >> 32), (ULONG)value);
    }
    must(&bench, "the capabilities", GET_CAPABILITIES, 0, 0, capabilities, sizeof(capabilities));
    DbgPrint(TAG "textures up to %lu, a render target of B8G8R8A8: %lx\n", capabilities[19], capabilities[240]);

    prepare(&bench);
    clear_pixels(&bench);
    frame(&bench, FALSE);
    run(&bench, "the background", bench.context);
    check = check_pixels(&bench);
    if (check.wrong != check.inside || bench.pixels[0] != BACKGROUND || bench.pixels[SIZE * 128 + 128] != BACKGROUND)
        fail("the background, or a check that sees no difference", check.wrong);
    DbgPrint(TAG "the background alone: %u pixels are not the triangle's, as they should\n", check.wrong);
    draw(&bench, "first");
    hostile(&bench);
    draw(&bench, "after the refusals");
    show(&bench);
    change_mode(800, 600);
    draw(&bench, "in another mode");
    show(&bench);
    time_frames(&bench);
    close_device(&bench);
    DbgPrint(TAG "closed\n");
    Sleep(3000);

    drawing = CreateEventW(0, FALSE, FALSE, L"MinoSvgaDrawing");
    for (i = 1; i <= 13; i++) kill_a_child(i, drawing, i <= 3 || i == 13);

    /* The card is off. */
    change_mode(1024, 768);
    status = open_device(&bench);
    if (status != 0) fail("the device after the kills", status);
    prepare(&bench);
    draw(&bench, "after the kills");
    show(&bench);
    close_device(&bench);
    Sleep(3000);
    DbgPrint(TAG "PASS\n" TAG "done\n");
    Sleep(INFINITE);
}
