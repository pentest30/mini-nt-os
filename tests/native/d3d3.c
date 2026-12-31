/* M8, the 3D card's plan, step 4 (docs/compat/m8-carte-3d.md): what Direct3D
   9 costs a game, by the card of the virtual machine and by llvmpipe, at
   800x600. D3D2.EXE draws the same frame again and again; a game also draws
   with shaders and states never seen before, which each driver compiles at
   their first draw (the long stops of Ghost Recon by llvmpipe), and makes
   many draw calls. Three measures:

   - first draws: of new pixel shaders (ps_2_0, whose constants change at each
     run, so that no cache of the host has seen them), of new settings of the
     fixed pipeline's texture stages, and of new blending and depth states.
     Each is drawn and shown twice, each time waited for; the first draw's
     time less the second's is what the newness costs. The pixel shown must be
     the same both times, the background's never, and the shaders' is
     computed;
   - small draws: 400 squares, each written then drawn, as a game shows a text
     letter by letter. By DrawPrimitiveUP, whose small buffer d3d9 throws away
     at nearly each draw, then again after a pause between two frames, which
     Mesa's free buffers must outlast; in one buffer filled as it goes
     (D3DLOCK_NOOVERWRITE); in a buffer thrown away at each square
     (D3DLOCK_DISCARD), of three sizes. VirtualBox waits for its GPU before it
     updates a part of a buffer, and Mesa makes the card's buffers a power of
     two: those of another size must go whole too (xtask/src/icd/svga.rs). The
     colour of each square is checked;
   - a scene as a game makes them: 300 patches of ground of 96 triangles, each
     with its textures and its transform, fog, 40 blended quads, the camera
     moving. The frames are not waited for one by one: wined3d holds the
     program back when it is late. The longest time between two Presents is
     printed too.

   As the initial command, on WinSta0\Default, it starts itself as is (the
   driver that the ICD chooses), then, if the card drew, with
   GALLIUM_DRIVER=llvmpipe. `/as-is` or `/forced` on its command line runs one
   of the two alone. The adapter's name tells the driver: wined3d knows the
   card's, and takes llvmpipe for a card of its own table. */
#define COBJMACROS
#include "app_probe.h"
#include <d3d9.h>

#define TAG "[draws] "
#define WIDTH 800
#define HEIGHT 600
/* Of each kind of first draw. */
#define NEW 12
#define BACKGROUND D3DCOLOR_XRGB(0, 0, 64)

/* The squares of the small draws, in rows of ACROSS, STEP pixels apart. */
#define SQUARES 400
#define ACROSS 25
#define STEP 24
#define SMALL_US 1500000.0
#define SMALL_FRAMES 30
#define SMALL_PAUSES 6
/* What the card's DrawPrimitiveUP may cost, in microseconds. */
#define SMALL_LIMIT_US 400

#define PATCHES_X 20
#define PATCHES_Z 15
#define PATCHES (PATCHES_X * PATCHES_Z)
#define CELLS_X 8
#define CELLS_Z 6
#define PATCH_VERTICES ((CELLS_X + 1) * (CELLS_Z + 1))
#define PATCH_TRIANGLES (CELLS_X * CELLS_Z * 2)
/* World units. */
#define PATCH_SIZE 10.0f
#define QUADS 40
#define TEXTURES 8
#define TEXTURE_SIZE 256
#define MEASURE_US 8000000.0
#define MIN_FRAMES 3
#define MAX_FRAMES 400
#define FRAME_LIMIT_MS 120000

/* The exit codes of a child: its driver. */
enum { FAILED, LLVMPIPE, CARD };

typedef struct {
    float x, y, z, rhw;
    DWORD colour;
    float u, v, u2, v2;
} FLAT;

typedef struct {
    float x, y, z;
    DWORD colour;
    float u, v, u2, v2;
} VERTEX;

/* Four of them are 80 bytes, in the buffer of 144 that d3d9 made for four
   FLAT, and the card of 256. */
typedef struct {
    float x, y, z, rhw;
    DWORD colour;
} SPOT;

typedef union {
    float value;
    DWORD bits;
} FLOAT_BITS;

static const char *name = "?";
static double frequency;
static HWND window;
static IDirect3DDevice9 *device;
static IDirect3DQuery9 *query;
static IDirect3DTexture9 *textures[TEXTURES];
static DWORD seed;

static LRESULT CALLBACK procedure(HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam)
{
    return DefWindowProcW(hwnd, message, wparam, lparam);
}

static void pump(void)
{
    MSG msg;
    while (PeekMessageW(&msg, 0, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

static void fail(const char *what, DWORD detail)
{
    DbgPrint(TAG "FAIL (%s) %s: %lx, error %lu\n", name, what, detail, GetLastError());
    ExitProcess(FAILED);
}

static void must(HRESULT hr, const char *what)
{
    if (FAILED(hr)) fail(what, (DWORD)hr);
}

/* Microseconds. */
static double now(void)
{
    LARGE_INTEGER counter;
    QueryPerformanceCounter(&counter);
    return (double)counter.QuadPart * 1000000.0 / frequency;
}

static DWORD random_bits(void)
{
    seed = seed * 1664525 + 1013904223;
    return seed >> 8;
}

/* In [from, from + width). */
static float random_float(float from, float width)
{
    return from + width * (float)(int)(random_bits() & 0xFFFF) / 65536.0f;
}

/* Until wined3d's thread is done with the frame, and the driver with it. */
static void wait_frame(void)
{
    DWORD start = GetTickCount();
    HRESULT hr;
    must(IDirect3DQuery9_Issue(query, D3DISSUE_END), "Issue(END)");
    while ((hr = IDirect3DQuery9_GetData(query, 0, 0, D3DGETDATA_FLUSH)) == S_FALSE) {
        if (GetTickCount() - start > FRAME_LIMIT_MS) fail("a frame not done in time", 0);
        Sleep(0);
    }
    if (hr != S_OK) fail("GetData", (DWORD)hr);
}

static void present(void)
{
    must(IDirect3DDevice9_Present(device, 0, 0, 0, 0), "Present");
}

/* ---- First draws ---- */

static void clear(void)
{
    must(IDirect3DDevice9_Clear(device, 0, 0, D3DCLEAR_TARGET | D3DCLEAR_ZBUFFER, BACKGROUND, 1.0f, 0), "Clear");
}

/* A quad of 200x200 at (300, 200), at depth 0.5. */
static void draw_quad(DWORD colour)
{
    static const float corners[4][2] = {{0, 0}, {1, 0}, {0, 1}, {1, 1}};
    FLAT quad[4];
    int i;
    for (i = 0; i < 4; i++) {
        quad[i].x = 300.0f + 200.0f * corners[i][0];
        quad[i].y = 200.0f + 200.0f * corners[i][1];
        quad[i].z = 0.5f;
        quad[i].rhw = 1.0f;
        quad[i].colour = colour;
        quad[i].u = quad[i].u2 = corners[i][0];
        quad[i].v = quad[i].v2 = corners[i][1];
    }
    must(IDirect3DDevice9_BeginScene(device), "BeginScene");
    must(IDirect3DDevice9_DrawPrimitiveUP(device, D3DPT_TRIANGLESTRIP, 2, quad, sizeof(FLAT)), "DrawPrimitiveUP");
    must(IDirect3DDevice9_EndScene(device), "EndScene");
}

/* What the window shows in the quad. */
static COLORREF shown(void)
{
    HDC dc = GetDC(window);
    COLORREF colour = GetPixel(dc, 390, 290);
    ReleaseDC(window, dc);
    return colour;
}

/* The times of a kind's first and second draws, in microseconds. */
typedef struct { double sum[2], most[2]; } TIMES;

/* Draws and shows the quad twice, the time of each into `times`; the colour
   shown must be the same, and not the background. */
static COLORREF twice(TIMES *times, const char *what, int number, DWORD colour, double start)
{
    COLORREF seen[2];
    int i;
    for (i = 0; i < 2; i++) {
        double took;
        if (i) start = now();
        clear();
        draw_quad(colour);
        present();
        wait_frame();
        took = now() - start;
        times->sum[i] += took;
        if (took > times->most[i]) times->most[i] = took;
        seen[i] = shown();
        pump();
    }
    if (seen[0] != seen[1] || seen[0] == RGB(0, 0, 64)) {
        DbgPrint(TAG "%s: %s %d: %06lx then %06lx\n", name, what, number, seen[0], seen[1]);
        fail("a first draw is not the second", number);
    }
    return seen[0];
}

static void report_first(const char *what, const TIMES *times)
{
    ULONG first = (ULONG)(times->sum[0] / NEW), second = (ULONG)(times->sum[1] / NEW);
    ULONG most = (ULONG)times->most[0], most_again = (ULONG)times->most[1];
    DbgPrint(TAG "%s: first draws of %d %s: %lu.%03lu ms each, the longest %lu.%03lu; "
                 "drawn again %lu.%03lu ms each, the longest %lu.%03lu\n",
             name, NEW, what, first / 1000, first % 1000, most / 1000, most % 1000, second / 1000, second % 1000,
             most_again / 1000, most_again % 1000);
}

/* ps_2_0: r0 = v0, then `steps` times r0 = r0 * c(2n) + c(2n+1), each
   constant defined in the shader; oC0 = r0. With white, the colour that each
   channel must have is in `expected`, from 0 to 255. */
static IDirect3DPixelShader9 *new_shader(int steps, int expected[3])
{
    static DWORD code[256];
    IDirect3DPixelShader9 *shader = 0;
    float value[4] = {1.0f, 1.0f, 1.0f, 1.0f};
    DWORD *at = code;
    int step, channel;
    *at++ = 0xFFFF0200;
    for (step = 0; step < steps; step++) {
        FLOAT_BITS scale[4], offset[4];
        for (channel = 0; channel < 4; channel++) {
            /* Within [0, 1] at each step. */
            scale[channel].value = random_float(0.25f, 0.5f);
            offset[channel].value = random_float(0.0f, 0.25f);
            value[channel] = value[channel] * scale[channel].value + offset[channel].value;
        }
        *at++ = 0x05000051; /* def c(2n), scale */
        *at++ = 0xA00F0000 | (2 * step);
        for (channel = 0; channel < 4; channel++) *at++ = scale[channel].bits;
        *at++ = 0x05000051; /* def c(2n+1), offset */
        *at++ = 0xA00F0000 | (2 * step + 1);
        for (channel = 0; channel < 4; channel++) *at++ = offset[channel].bits;
    }
    *at++ = 0x0200001F; /* dcl v0 */
    *at++ = 0x80000000;
    *at++ = 0x900F0000;
    *at++ = 0x02000001; /* mov r0, v0 */
    *at++ = 0x800F0000;
    *at++ = 0x90E40000;
    for (step = 0; step < steps; step++) {
        *at++ = 0x04000004; /* mad r0, r0, c(2n), c(2n+1) */
        *at++ = 0x800F0000;
        *at++ = 0x80E40000;
        *at++ = 0xA0E40000 | (2 * step);
        *at++ = 0xA0E40000 | (2 * step + 1);
    }
    *at++ = 0x02000001; /* mov oC0, r0 */
    *at++ = 0x800F0800;
    *at++ = 0x80E40000;
    *at++ = 0x0000FFFF;
    for (channel = 0; channel < 3; channel++) expected[channel] = (int)(value[channel] * 255.0f + 0.5f);
    must(IDirect3DDevice9_CreatePixelShader(device, code, &shader), "CreatePixelShader");
    return shader;
}

static void new_shaders(void)
{
    TIMES times = {{0, 0}, {0, 0}};
    int i, channel;
    for (i = 0; i < NEW; i++) {
        int expected[3], found[3];
        double start = now();
        IDirect3DPixelShader9 *shader = new_shader(i + 2, expected);
        COLORREF colour;
        must(IDirect3DDevice9_SetPixelShader(device, shader), "SetPixelShader");
        colour = twice(&times, "shader", i, 0xFFFFFFFF, start);
        found[0] = GetRValue(colour);
        found[1] = GetGValue(colour);
        found[2] = GetBValue(colour);
        for (channel = 0; channel < 3; channel++) {
            int off = found[channel] - expected[channel];
            if (off < -2 || off > 2) {
                DbgPrint(TAG "%s: shader %d: %d for %d in channel %d\n", name, i, found[channel], expected[channel],
                         channel);
                fail("a shader's colour", i);
            }
        }
        must(IDirect3DDevice9_SetPixelShader(device, 0), "SetPixelShader(0)");
        IDirect3DPixelShader9_Release(shader);
    }
    report_first("pixel shaders", &times);
}

static void stage(DWORD number, D3DTEXTURESTAGESTATETYPE state, DWORD value)
{
    must(IDirect3DDevice9_SetTextureStageState(device, number, state, value), "SetTextureStageState");
}

static void state(D3DRENDERSTATETYPE which, DWORD value)
{
    must(IDirect3DDevice9_SetRenderState(device, which, value), "SetRenderState");
}

static void no_textures(void)
{
    must(IDirect3DDevice9_SetTexture(device, 0, 0), "SetTexture(0)");
    must(IDirect3DDevice9_SetTexture(device, 1, 0), "SetTexture(1)");
    stage(0, D3DTSS_COLOROP, D3DTOP_SELECTARG2);
    stage(0, D3DTSS_COLORARG1, D3DTA_TEXTURE);
    stage(0, D3DTSS_COLORARG2, D3DTA_DIFFUSE);
    stage(0, D3DTSS_ALPHAOP, D3DTOP_SELECTARG2);
    stage(0, D3DTSS_ALPHAARG2, D3DTA_DIFFUSE);
    stage(1, D3DTSS_COLOROP, D3DTOP_DISABLE);
    stage(1, D3DTSS_ALPHAOP, D3DTOP_DISABLE);
}

/* Two textures and the colour of the vertices, combined in ways that the
   fixed pipeline turns into as many shaders. */
static void new_stages(void)
{
    static const BYTE operations[NEW][2] = {
        {D3DTOP_MODULATE, D3DTOP_MODULATE}, {D3DTOP_MODULATE, D3DTOP_ADD},
        {D3DTOP_MODULATE, D3DTOP_ADDSIGNED}, {D3DTOP_MODULATE2X, D3DTOP_MODULATE},
        {D3DTOP_MODULATE2X, D3DTOP_ADDSMOOTH}, {D3DTOP_ADD, D3DTOP_MODULATE},
        {D3DTOP_ADDSMOOTH, D3DTOP_MODULATE2X}, {D3DTOP_SELECTARG1, D3DTOP_MODULATE},
        {D3DTOP_SELECTARG1, D3DTOP_ADDSMOOTH}, {D3DTOP_ADDSIGNED, D3DTOP_ADD},
        {D3DTOP_MODULATE4X, D3DTOP_MODULATE}, {D3DTOP_BLENDDIFFUSEALPHA, D3DTOP_ADD},
    };
    TIMES times = {{0, 0}, {0, 0}};
    int i;
    must(IDirect3DDevice9_SetTexture(device, 0, (IDirect3DBaseTexture9 *)textures[0]), "SetTexture");
    must(IDirect3DDevice9_SetTexture(device, 1, (IDirect3DBaseTexture9 *)textures[1]), "SetTexture");
    for (i = 0; i < NEW; i++) {
        double start = now();
        stage(0, D3DTSS_COLOROP, operations[i][0]);
        stage(1, D3DTSS_COLORARG1, D3DTA_TEXTURE);
        stage(1, D3DTSS_COLORARG2, D3DTA_CURRENT);
        stage(1, D3DTSS_COLOROP, operations[i][1]);
        twice(&times, "stages", i, 0xC0FFE0C0, start);
    }
    no_textures();
    report_first("settings of the texture stages", &times);
}

/* One shader, the driver's own, and a new way to blend or to compare. */
static void new_states(void)
{
    static const BYTE factors[NEW][2] = {
        {D3DBLEND_SRCALPHA, D3DBLEND_INVSRCALPHA}, {D3DBLEND_ONE, D3DBLEND_ONE},
        {D3DBLEND_SRCALPHA, D3DBLEND_ONE}, {D3DBLEND_ONE, D3DBLEND_INVSRCCOLOR},
        {D3DBLEND_ONE, D3DBLEND_SRCCOLOR}, {D3DBLEND_INVDESTCOLOR, D3DBLEND_ONE},
        {D3DBLEND_ONE, D3DBLEND_INVSRCALPHA}, {D3DBLEND_SRCCOLOR, D3DBLEND_ONE},
        {D3DBLEND_SRCCOLOR, D3DBLEND_INVSRCCOLOR}, {D3DBLEND_SRCALPHA, D3DBLEND_SRCALPHA},
        {D3DBLEND_ONE, D3DBLEND_ZERO}, {D3DBLEND_SRCALPHA, D3DBLEND_SRCCOLOR},
    };
    static const BYTE compare[NEW] = {
        D3DCMP_LESS, D3DCMP_LESSEQUAL, D3DCMP_ALWAYS, D3DCMP_NOTEQUAL, D3DCMP_LESS, D3DCMP_ALWAYS,
        D3DCMP_LESSEQUAL, D3DCMP_NOTEQUAL, D3DCMP_LESS, D3DCMP_ALWAYS, D3DCMP_LESSEQUAL, D3DCMP_NOTEQUAL,
    };
    TIMES times = {{0, 0}, {0, 0}};
    int i;
    state(D3DRS_ALPHABLENDENABLE, TRUE);
    for (i = 0; i < NEW; i++) {
        double start = now();
        state(D3DRS_SRCBLEND, factors[i][0]);
        state(D3DRS_DESTBLEND, factors[i][1]);
        state(D3DRS_ZFUNC, compare[i]);
        state(D3DRS_ZWRITEENABLE, i & 1);
        twice(&times, "states", i, 0xC0FFC080, start);
    }
    state(D3DRS_ALPHABLENDENABLE, FALSE);
    state(D3DRS_ZFUNC, D3DCMP_LESSEQUAL);
    state(D3DRS_ZWRITEENABLE, TRUE);
    report_first("blending and depth states", &times);
}

/* ---- Small draws ---- */

/* Another at each square and at each frame, never the background. */
static DWORD square_colour(int square, int frame)
{
    int green = 40 + (square * 7 + frame * 31) % 200, red = 40 + (square / ACROSS * 12 + frame * 5) % 200;
    return D3DCOLOR_XRGB(red, green, 128 + square % 100);
}

static void make_square(SPOT *corners, int square, int frame)
{
    int corner;
    for (corner = 0; corner < 4; corner++) {
        corners[corner].x = (float)(STEP * (square % ACROSS) + (corner & 1 ? 16 : 4));
        corners[corner].y = (float)(STEP * (square / ACROSS) + (corner & 2 ? 16 : 4));
        corners[corner].z = 0.5f;
        corners[corner].rhw = 1.0f;
        corners[corner].colour = square_colour(square, frame);
    }
}

/* One frame: by DrawPrimitiveUP without a buffer, else in `buffer`, thrown
   away before each square, or, if it `fills`, before the first only. */
static void draw_squares(IDirect3DVertexBuffer9 *buffer, BOOL fills, int frame)
{
    SPOT corners[4], *at;
    int square;
    clear();
    must(IDirect3DDevice9_BeginScene(device), "BeginScene");
    for (square = 0; square < SQUARES; square++) {
        UINT first = fills ? 4 * square : 0;
        if (!buffer) {
            make_square(corners, square, frame);
            must(IDirect3DDevice9_DrawPrimitiveUP(device, D3DPT_TRIANGLESTRIP, 2, corners, sizeof(SPOT)),
                 "a square by DrawPrimitiveUP");
            continue;
        }
        must(IDirect3DVertexBuffer9_Lock(buffer, first * sizeof(SPOT), sizeof(corners), (void **)&at,
                                         first ? D3DLOCK_NOOVERWRITE : D3DLOCK_DISCARD),
             "the lock of a square");
        make_square(at, square, frame);
        must(IDirect3DVertexBuffer9_Unlock(buffer), "the unlock of a square");
        must(IDirect3DDevice9_DrawPrimitive(device, D3DPT_TRIANGLESTRIP, first, 2), "a square of a buffer");
    }
    must(IDirect3DDevice9_EndScene(device), "EndScene");
    present();
}

/* The colours of the last frame's squares, one by one. */
static void check_squares(const char *what, int frame)
{
    HDC dc = GetDC(window);
    int square;
    for (square = 0; square < SQUARES; square++) {
        DWORD wanted = square_colour(square, frame);
        COLORREF found = GetPixel(dc, STEP * (square % ACROSS) + 10, STEP * (square / ACROSS) + 10);
        if (found != RGB((wanted >> 16) & 0xFF, (wanted >> 8) & 0xFF, wanted & 0xFF)) {
            DbgPrint(TAG "%s: %s: square %d is %06lx, its colour %06lx (red first)\n", name, what, square, found, wanted);
            fail("a square's colour", square);
        }
    }
    ReleaseDC(window, dc);
}

/* `bytes` of a buffer of the program's, 0 for DrawPrimitiveUP; `pause`
   milliseconds between two frames, not counted. */
static ULONG measure_squares(const char *what, UINT bytes, BOOL fills, DWORD pause)
{
    IDirect3DVertexBuffer9 *buffer = 0;
    double start, took = 0;
    ULONG each;
    int frames = 0;
    must(IDirect3DDevice9_SetFVF(device, D3DFVF_XYZRHW | D3DFVF_DIFFUSE), "SetFVF");
    if (bytes) {
        must(IDirect3DDevice9_CreateVertexBuffer(device, bytes, D3DUSAGE_DYNAMIC | D3DUSAGE_WRITEONLY,
                                                 D3DFVF_XYZRHW | D3DFVF_DIFFUSE, D3DPOOL_DEFAULT, &buffer, 0),
             "CreateVertexBuffer(DYNAMIC)");
        must(IDirect3DDevice9_SetStreamSource(device, 0, buffer, 0, sizeof(SPOT)), "SetStreamSource");
    }
    draw_squares(buffer, fills, 0);
    wait_frame();
    do {
        if (pause) Sleep(pause);
        start = now();
        draw_squares(buffer, fills, ++frames);
        pump();
        if (pause || frames == SMALL_FRAMES || took + now() - start >= SMALL_US) wait_frame();
        took += now() - start;
    } while (frames < (pause ? SMALL_PAUSES : SMALL_FRAMES) && took < SMALL_US);
    wait_frame();
    check_squares(what, frames);
    each = (ULONG)(took / ((double)frames * SQUARES) * 10.0);
    DbgPrint(TAG "%s: small draws, %s: %lu.%lu us each, in %d frames\n", name, what, each / 10, each % 10, frames);
    if (buffer) {
        must(IDirect3DDevice9_SetStreamSource(device, 0, 0, 0, 0), "SetStreamSource(0)");
        IDirect3DVertexBuffer9_Release(buffer);
    }
    return each / 10;
}

static void small_draws(BOOL card)
{
    ULONG each = measure_squares("DrawPrimitiveUP", 0, FALSE, 0);
    ULONG paused = measure_squares("DrawPrimitiveUP after 0.3 s", 0, FALSE, 300);
    measure_squares("a buffer of 64 KiB filled as it goes", 64 * 1024, TRUE, 0);
    measure_squares("a buffer of 64 KiB thrown away", 64 * 1024, FALSE, 0);
    measure_squares("a buffer of 96 KiB thrown away", 96 * 1024, FALSE, 0);
    measure_squares("a buffer of 1 MiB thrown away", 1024 * 1024, FALSE, 0);
    if (card && each > SMALL_LIMIT_US) fail("DrawPrimitiveUP waits for the GPU, us", each);
    if (card && paused > SMALL_LIMIT_US) fail("the buffers did not last a pause, us", paused);
    must(IDirect3DDevice9_SetFVF(device, D3DFVF_XYZRHW | D3DFVF_DIFFUSE | D3DFVF_TEX2), "SetFVF");
}

/* ---- The scene ---- */

/* A checkerboard with noise, its alpha falling from the middle to the edges,
   each level of detail filled. */
static void make_textures(void)
{
    int i;
    for (i = 0; i < TEXTURES; i++) {
        DWORD level, levels, size = TEXTURE_SIZE, x, y;
        must(IDirect3DDevice9_CreateTexture(device, TEXTURE_SIZE, TEXTURE_SIZE, 0, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED,
                                            &textures[i], 0),
             "CreateTexture");
        levels = IDirect3DTexture9_GetLevelCount(textures[i]);
        for (level = 0; level < levels; level++, size = size > 1 ? size / 2 : 1) {
            D3DLOCKED_RECT locked;
            must(IDirect3DTexture9_LockRect(textures[i], level, &locked, 0, 0), "LockRect");
            for (y = 0; y < size; y++) {
                DWORD *row = (DWORD *)((BYTE *)locked.pBits + y * locked.Pitch);
                for (x = 0; x < size; x++) {
                    DWORD across = x * 256 / size, down = y * 256 / size, shade, edge;
                    DWORD from_x = across < 128 ? across : 255 - across, from_y = down < 128 ? down : 255 - down;
                    edge = from_x < from_y ? from_x : from_y;
                    shade = (((across ^ down) & 32) ? 200 : 120) + (x * 31 + y * 17 + i * 7) % 48;
                    row[x] = (edge * 2) << 24 | (i & 1 ? shade : shade / 2) << 16 | (i & 2 ? shade : shade * 3 / 4) << 8 |
                             (i & 4 ? shade : shade / 3);
                }
            }
            must(IDirect3DTexture9_UnlockRect(textures[i], level), "UnlockRect");
        }
    }
}

static float height(int x, int z)
{
    return (float)((x * 7 + z * 13) % 5) * 0.4f;
}

static IDirect3DVertexBuffer9 *make_ground(void)
{
    IDirect3DVertexBuffer9 *buffer = 0;
    VERTEX *at;
    int patch, x, z;
    must(IDirect3DDevice9_CreateVertexBuffer(device, PATCHES * PATCH_VERTICES * sizeof(VERTEX), D3DUSAGE_WRITEONLY,
                                             D3DFVF_XYZ | D3DFVF_DIFFUSE | D3DFVF_TEX2, D3DPOOL_MANAGED, &buffer, 0),
         "CreateVertexBuffer");
    must(IDirect3DVertexBuffer9_Lock(buffer, 0, 0, (void **)&at, 0), "the lock of the vertices");
    for (patch = 0; patch < PATCHES; patch++)
        for (z = 0; z <= CELLS_Z; z++)
            for (x = 0; x <= CELLS_X; x++, at++) {
                int grey = 160 + (x * 5 + z * 11 + patch) % 96;
                at->x = PATCH_SIZE * (float)x / CELLS_X;
                at->y = height(patch % PATCHES_X * CELLS_X + x, patch / PATCHES_X * CELLS_Z + z);
                at->z = PATCH_SIZE * (float)z / CELLS_Z;
                at->colour = D3DCOLOR_XRGB(grey, grey, grey);
                at->u = (float)x / 4.0f;
                at->v = (float)z / 3.0f;
                at->u2 = (float)x / CELLS_X;
                at->v2 = (float)z / CELLS_Z;
            }
    must(IDirect3DVertexBuffer9_Unlock(buffer), "the unlock of the vertices");
    return buffer;
}

static IDirect3DIndexBuffer9 *make_indices(void)
{
    IDirect3DIndexBuffer9 *buffer = 0;
    WORD *at;
    int x, z;
    must(IDirect3DDevice9_CreateIndexBuffer(device, PATCH_TRIANGLES * 3 * sizeof(WORD), D3DUSAGE_WRITEONLY,
                                            D3DFMT_INDEX16, D3DPOOL_MANAGED, &buffer, 0),
         "CreateIndexBuffer");
    must(IDirect3DIndexBuffer9_Lock(buffer, 0, 0, (void **)&at, 0), "the lock of the indices");
    for (z = 0; z < CELLS_Z; z++)
        for (x = 0; x < CELLS_X; x++) {
            WORD corner = (WORD)(z * (CELLS_X + 1) + x);
            *at++ = corner;
            *at++ = corner + CELLS_X + 1;
            *at++ = corner + 1;
            *at++ = corner + 1;
            *at++ = corner + CELLS_X + 1;
            *at++ = corner + CELLS_X + 2;
        }
    must(IDirect3DIndexBuffer9_Unlock(buffer), "the unlock of the indices");
    return buffer;
}

static void set_float(D3DRENDERSTATETYPE which, float value)
{
    FLOAT_BITS bits;
    bits.value = value;
    state(which, bits.bits);
}

static void identity(D3DMATRIX *matrix)
{
    int i;
    memset(matrix, 0, sizeof(*matrix));
    for (i = 0; i < 4; i++) matrix->m[i][i] = 1.0f;
}

/* The camera over the ground, looking ahead and down (0.96 and 0.28: the
   cosine and the sine). */
static void set_camera(float x)
{
    const float y = 12.0f, z = -4.0f, c = 0.96f, s = 0.28f, reach = 180.0f;
    D3DMATRIX matrix;
    identity(&matrix);
    matrix.m[1][1] = c;
    matrix.m[2][1] = s;
    matrix.m[1][2] = -s;
    matrix.m[2][2] = c;
    matrix.m[3][0] = -x;
    matrix.m[3][1] = -(y * c + z * s);
    matrix.m[3][2] = y * s - z * c;
    must(IDirect3DDevice9_SetTransform(device, D3DTS_VIEW, &matrix), "SetTransform(VIEW)");
    memset(&matrix, 0, sizeof(matrix));
    matrix.m[0][0] = 1.299f;
    matrix.m[1][1] = 1.732f;
    matrix.m[2][2] = reach / (reach - 1.0f);
    matrix.m[2][3] = 1.0f;
    matrix.m[3][2] = -reach / (reach - 1.0f);
    must(IDirect3DDevice9_SetTransform(device, D3DTS_PROJECTION, &matrix), "SetTransform(PROJECTION)");
}

static void draw_scene(int number)
{
    D3DMATRIX world;
    int i;
    must(IDirect3DDevice9_Clear(device, 0, 0, D3DCLEAR_TARGET | D3DCLEAR_ZBUFFER, D3DCOLOR_XRGB(160, 176, 192), 1.0f,
                                0),
         "Clear");
    must(IDirect3DDevice9_BeginScene(device), "BeginScene");
    set_camera((float)(number % 200) * 0.1f - 10.0f);
    identity(&world);
    for (i = 0; i < PATCHES; i++) {
        world.m[3][0] = PATCH_SIZE * (float)(i % PATCHES_X - PATCHES_X / 2);
        world.m[3][2] = PATCH_SIZE * (float)(i / PATCHES_X);
        IDirect3DDevice9_SetTransform(device, D3DTS_WORLD, &world);
        IDirect3DDevice9_SetTexture(device, 0, (IDirect3DBaseTexture9 *)textures[i % TEXTURES]);
        IDirect3DDevice9_SetTexture(device, 1, (IDirect3DBaseTexture9 *)textures[i / 3 % TEXTURES]);
        must(IDirect3DDevice9_DrawIndexedPrimitive(device, D3DPT_TRIANGLELIST, i * PATCH_VERTICES, 0, PATCH_VERTICES, 0,
                                                   PATCH_TRIANGLES),
             "DrawIndexedPrimitive");
    }
    state(D3DRS_ALPHABLENDENABLE, TRUE);
    state(D3DRS_ZWRITEENABLE, FALSE);
    stage(1, D3DTSS_COLOROP, D3DTOP_DISABLE);
    identity(&world);
    IDirect3DDevice9_SetTransform(device, D3DTS_WORLD, &world);
    for (i = QUADS - 1; i >= 0; i--) {
        VERTEX quad[4];
        int corner;
        for (corner = 0; corner < 4; corner++) {
            quad[corner].x = (float)((i * 37) % 80 - 40) + (corner & 1 ? 8.0f : 0.0f);
            quad[corner].y = corner & 2 ? 0.0f : 8.0f;
            quad[corner].z = 15.0f + 3.0f * (float)i;
            quad[corner].colour = 0xC0FFFFFF;
            quad[corner].u = quad[corner].u2 = corner & 1 ? 1.0f : 0.0f;
            quad[corner].v = quad[corner].v2 = corner & 2 ? 1.0f : 0.0f;
        }
        IDirect3DDevice9_SetTexture(device, 0, (IDirect3DBaseTexture9 *)textures[i % TEXTURES]);
        must(IDirect3DDevice9_DrawPrimitiveUP(device, D3DPT_TRIANGLESTRIP, 2, quad, sizeof(VERTEX)), "a blended quad");
    }
    state(D3DRS_ALPHABLENDENABLE, FALSE);
    state(D3DRS_ZWRITEENABLE, TRUE);
    stage(1, D3DTSS_COLOROP, D3DTOP_MODULATE2X);
    must(IDirect3DDevice9_EndScene(device), "EndScene");
}

static void scene(void)
{
    /* On the ground, near and far, and in the sky. */
    static const POINT points[] = {{400, 560}, {200, 420}, {600, 300}, {400, 20}};
    double start, last, first, longest = 0;
    IDirect3DVertexBuffer9 *ground = make_ground();
    IDirect3DIndexBuffer9 *indices = make_indices();
    COLORREF colours[4];
    ULONG frames = 0, each, rate, worst, total;
    HDC dc;
    int i;
    for (i = 0; i < 2; i++) {
        must(IDirect3DDevice9_SetSamplerState(device, i, D3DSAMP_MINFILTER, D3DTEXF_LINEAR), "SetSamplerState");
        must(IDirect3DDevice9_SetSamplerState(device, i, D3DSAMP_MAGFILTER, D3DTEXF_LINEAR), "SetSamplerState");
        must(IDirect3DDevice9_SetSamplerState(device, i, D3DSAMP_MIPFILTER, D3DTEXF_LINEAR), "SetSamplerState");
        stage(i, D3DTSS_COLORARG1, D3DTA_TEXTURE);
        stage(i, D3DTSS_COLORARG2, i ? D3DTA_CURRENT : D3DTA_DIFFUSE);
        stage(i, D3DTSS_COLOROP, i ? D3DTOP_MODULATE2X : D3DTOP_MODULATE);
    }
    stage(1, D3DTSS_TEXCOORDINDEX, 1);
    stage(0, D3DTSS_ALPHAARG1, D3DTA_TEXTURE);
    stage(0, D3DTSS_ALPHAARG2, D3DTA_DIFFUSE);
    stage(0, D3DTSS_ALPHAOP, D3DTOP_MODULATE);
    state(D3DRS_SRCBLEND, D3DBLEND_SRCALPHA);
    state(D3DRS_DESTBLEND, D3DBLEND_INVSRCALPHA);
    state(D3DRS_FOGENABLE, TRUE);
    state(D3DRS_FOGCOLOR, D3DCOLOR_XRGB(160, 176, 192));
    state(D3DRS_FOGTABLEMODE, D3DFOG_LINEAR);
    set_float(D3DRS_FOGSTART, 40.0f);
    set_float(D3DRS_FOGEND, 170.0f);
    must(IDirect3DDevice9_SetFVF(device, D3DFVF_XYZ | D3DFVF_DIFFUSE | D3DFVF_TEX2), "SetFVF");
    must(IDirect3DDevice9_SetStreamSource(device, 0, ground, 0, sizeof(VERTEX)), "SetStreamSource");
    must(IDirect3DDevice9_SetIndices(device, indices), "SetIndices");

    start = now();
    draw_scene(0);
    present();
    wait_frame();
    first = now() - start;
    start = last = now();
    do {
        double time;
        /* DrawPrimitiveUP unsets the stream. */
        must(IDirect3DDevice9_SetStreamSource(device, 0, ground, 0, sizeof(VERTEX)), "SetStreamSource");
        draw_scene((int)++frames);
        present();
        pump();
        time = now();
        if (time - last > longest) longest = time - last;
        last = time;
    } while (frames < MAX_FRAMES && (frames < MIN_FRAMES || last - start < MEASURE_US));
    wait_frame();
    last = now() - start;
    total = (ULONG)(last / 1000.0);
    each = (ULONG)(last / frames);
    rate = (ULONG)(frames * 100000000.0 / last);
    worst = (ULONG)longest;
    DbgPrint(TAG "%s: the scene, %d draws and %d triangles: first %lu ms; %lu frames in %lu ms: %lu.%03lu ms each, "
                 "%lu.%02lu a second; the longest %lu.%03lu ms\n",
             name, PATCHES + QUADS, PATCHES * PATCH_TRIANGLES + QUADS * 2, (ULONG)(first / 1000.0), frames, total,
             each / 1000, each % 1000, rate / 100, rate % 100, worst / 1000, worst % 1000);

    /* A frame that is always the same, to compare the drivers' pictures. */
    must(IDirect3DDevice9_SetStreamSource(device, 0, ground, 0, sizeof(VERTEX)), "SetStreamSource");
    draw_scene(50);
    present();
    wait_frame();
    dc = GetDC(window);
    for (i = 0; i < 4; i++) colours[i] = GetPixel(dc, points[i].x, points[i].y);
    ReleaseDC(window, dc);
    DbgPrint(TAG "%s: SCREEN: the scene shows %06lx %06lx %06lx, its sky %06lx\n", name, colours[0], colours[1],
             colours[2], colours[3]);
    if (colours[0] == colours[3] || colours[1] == colours[3] || colours[0] == colours[1]) fail("the scene", 0);
}

/* ---- The child, then its parent ---- */

static BOOL starts_with(const char *text, const char *start)
{
    while (*start) if (*text++ != *start++) return FALSE;
    return TRUE;
}

static void child(void)
{
    RECT rect = {0, 0, WIDTH, HEIGHT};
    WNDCLASSW class = {0};
    LARGE_INTEGER counter;
    D3DADAPTER_IDENTIFIER9 adapter;
    D3DPRESENT_PARAMETERS wanted;
    IDirect3D9 *d3d;
    double start;
    int driver;

    if (!QueryPerformanceFrequency(&counter) || counter.QuadPart <= 0) fail("QueryPerformanceFrequency", 0);
    frequency = (double)counter.QuadPart;
    QueryPerformanceCounter(&counter);
    seed = counter.LowPart;
    class.lpfnWndProc = procedure;
    class.hInstance = GetModuleHandleW(0);
    class.lpszClassName = L"MinoDraws";
    class.hCursor = LoadCursorW(0, (LPCWSTR)IDC_ARROW);
    if (!RegisterClassW(&class)) fail("RegisterClassW", 0);
    AdjustWindowRectEx(&rect, WS_OVERLAPPEDWINDOW, FALSE, 0);
    window = CreateWindowExW(0, L"MinoDraws", L"Mino D3D9 draws", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0,
                             rect.right - rect.left, rect.bottom - rect.top, 0, 0, class.hInstance, 0);
    if (!window) fail("CreateWindowExW", 0);
    pump();

    start = now();
    d3d = Direct3DCreate9(D3D_SDK_VERSION);
    if (!d3d) fail("Direct3DCreate9", 0);
    must(IDirect3D9_GetAdapterIdentifier(d3d, 0, 0, &adapter), "GetAdapterIdentifier");
    driver = starts_with(adapter.Description, "VMware SVGA 3D") ? CARD : LLVMPIPE;
    name = driver == CARD ? "card" : "llvmpipe";
    memset(&wanted, 0, sizeof(wanted));
    wanted.Windowed = TRUE;
    wanted.SwapEffect = D3DSWAPEFFECT_DISCARD;
    wanted.BackBufferWidth = WIDTH;
    wanted.BackBufferHeight = HEIGHT;
    wanted.BackBufferFormat = D3DFMT_UNKNOWN;
    wanted.EnableAutoDepthStencil = TRUE;
    wanted.AutoDepthStencilFormat = D3DFMT_D24S8;
    wanted.hDeviceWindow = window;
    wanted.PresentationInterval = D3DPRESENT_INTERVAL_IMMEDIATE;
    must(IDirect3D9_CreateDevice(d3d, D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, window, D3DCREATE_HARDWARE_VERTEXPROCESSING,
                                 &wanted, &device),
         "CreateDevice");
    must(IDirect3DDevice9_CreateQuery(device, D3DQUERYTYPE_EVENT, &query), "CreateQuery");
    DbgPrint(TAG "%s: adapter \"%s\", the device after %lu ms\n", name, adapter.Description,
             (ULONG)((now() - start) / 1000.0));

    make_textures();
    state(D3DRS_LIGHTING, FALSE);
    state(D3DRS_CULLMODE, D3DCULL_NONE);
    must(IDirect3DDevice9_SetFVF(device, D3DFVF_XYZRHW | D3DFVF_DIFFUSE | D3DFVF_TEX2), "SetFVF");
    no_textures();
    {
        /* What the first frame of all costs is not a shader's. */
        TIMES warm = {{0, 0}, {0, 0}};
        int i;
        for (i = 0; i < 3; i++) twice(&warm, "warm-up", i, 0xFF80FF80, now());
    }
    new_shaders();
    new_stages();
    new_states();
    small_draws(driver == CARD);
    scene();
    {
        /* The last frame stays in the window for a while. */
        double end = now() + 2000000.0;
        while (now() < end) {
            pump();
            Sleep(10);
        }
    }
    DbgPrint(TAG "%s: ends\n", name);
    ExitProcess(driver);
}

/* The last word of the command line: 0, 'a' (as is), 'f' (forced). */
static WCHAR role(void)
{
    const WCHAR *line = GetCommandLineW();
    WCHAR found = 0;
    for (; *line; line++) if (line[0] == '/' && (line[1] == 'a' || line[1] == 'f')) found = line[1];
    return found;
}

/* Starts itself with `argument`; the driver it had. */
static DWORD start_child(WCHAR *command)
{
    PROCESS_INFORMATION process = app_start(L"C:\\D3D3.EXE", command);
    DWORD driver = FAILED;
    while (WaitForSingleObject(process.hProcess, 50) == WAIT_TIMEOUT) pump();
    GetExitCodeProcess(process.hProcess, &driver);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    if (driver != LLVMPIPE && driver != CARD) {
        DbgPrint(TAG "FAIL a child ends with %08lx\n", driver);
        Sleep(INFINITE);
    }
    return driver;
}

DWORD WINAPI GuiStartup(void)
{
    static WCHAR as_is[] = L"D3D3.EXE /as-is", forced[] = L"D3D3.EXE /forced";
    if (role()) child();
    app_desktop();
    DbgPrint(TAG "the probe starts\n");
    if (start_child(as_is) == CARD) {
        SetEnvironmentVariableW(L"GALLIUM_DRIVER", L"llvmpipe");
        if (start_child(forced) != LLVMPIPE) {
            DbgPrint(TAG "FAIL GALLIUM_DRIVER=llvmpipe, and the card draws\n");
            Sleep(INFINITE);
        }
    }
    DbgPrint(TAG "PASS\n");
    Sleep(INFINITE);
    return 0;
}
