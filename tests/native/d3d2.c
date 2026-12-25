/* M8: the frame rate of Direct3D 9 under Mino at 800x600, through the
   pinned ReactOS stack and the Mesa ICD (llvmpipe, or the card of the
   virtual machine), and where a frame's time goes. Four measures, each a warm-up frame, then frames until 8 s
   (4 s for StretchDIBits; at least 3, at most 120), each frame waited for
   by an event query (wined3d renders in a thread of its own):
   - StretchDIBits of an 800x600 DIB of 32 bits to the window: the copy the
     ICD's SwapBuffers makes of each frame (win32k, without Direct3D);
   - empty frames: Clear of the target and depth, then Present;
   - the scene without Present: Clear, a full-window quad, then a grid of
     40x30 cells (2400 triangles) in a red and green checkerboard;
   - the scene with Present: what a game's frame costs.
   Before the device, it prints what one call to QueryPerformanceCounter,
   GetTickCount and Sleep(0) costs, and each measure the turns of its wait
   and its longest frame.
   It replaces winlogon (initial-command), taking WinSta0\Default. */
#define COBJMACROS
#include "app_probe.h"
#include <d3d9.h>

#define TAG "[fps] "
#define WIDTH 800
#define HEIGHT 600
#define CELLS_X 40
#define CELLS_Y 30
#define MEASURE_MS 8000
#define MIN_FRAMES 3
#define MAX_FRAMES 120
#define FRAME_LIMIT_MS 120000
#define CALLS 10000
#define MAX_TURNS 500
/* The name wined3d gives to the card of the virtual machine; llvmpipe has
   that of a card of wined3d's table. */
#define CARD "VMware SVGA 3D"

typedef struct {
    float x, y, z, rhw;
    DWORD color;
} Vertex;

static Vertex quad[6];
static Vertex grid[CELLS_X * CELLS_Y * 6];
static DWORD bits[WIDTH * HEIGHT];
static ULONGLONG frequency;

static BOOL starts_with(const char *text, const char *start)
{
    while (*start) if (*text++ != *start++) return FALSE;
    return TRUE;
}

static LRESULT CALLBACK proc(HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam)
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

static void finish(const char *verdict)
{
    DWORD end = GetTickCount() + 15000;
    DbgPrint(TAG "%s\n", verdict);
    DbgPrint(TAG "the probe ends\n");
    while ((LONG)(GetTickCount() - end) < 0) {
        pump();
        Sleep(10);
    }
    ExitProcess(0);
}

/* n / d by shifts and subtractions: the probe has no libgcc (__udivdi3). */
static ULONGLONG divide(ULONGLONG n, ULONGLONG d)
{
    ULONGLONG quotient = 0, remainder = 0;
    int bit;
    for (bit = 63; bit >= 0; --bit) {
        remainder = (remainder << 1) | ((n >> bit) & 1);
        if (remainder >= d) {
            remainder -= d;
            quotient |= 1ULL << bit;
        }
    }
    return quotient;
}

static ULONGLONG now(void)
{
    LARGE_INTEGER counter;
    QueryPerformanceCounter(&counter);
    return (ULONGLONG)counter.QuadPart;
}

/* Microseconds of performance counter ticks. */
static ULONG micros(ULONGLONG ticks)
{
    return (ULONG)divide(ticks * 1000000ULL, frequency);
}

static void vertex(Vertex *v, float x, float y, DWORD color)
{
    v->x = x;
    v->y = y;
    v->z = 0.5f;
    v->rhw = 1.0f;
    v->color = color;
}

/* Two triangles of the rectangle (x0, y0)-(x1, y1), clockwise. */
static Vertex *rectangle(Vertex *v, float x0, float y0, float x1, float y1, DWORD color)
{
    vertex(v++, x0, y0, color);
    vertex(v++, x1, y0, color);
    vertex(v++, x0, y1, color);
    vertex(v++, x1, y0, color);
    vertex(v++, x1, y1, color);
    vertex(v++, x0, y1, color);
    return v;
}

static void build_scene(void)
{
    Vertex *v = grid;
    int i, j;
    const float w = (float)WIDTH / CELLS_X, h = (float)HEIGHT / CELLS_Y;
    rectangle(quad, 0.0f, 0.0f, (float)WIDTH, (float)HEIGHT, 0xFF404040);
    for (j = 0; j < CELLS_Y; ++j)
        for (i = 0; i < CELLS_X; ++i)
            v = rectangle(v, i * w, j * h, (i + 1) * w, (j + 1) * h, ((i + j) & 1) ? 0xFF00C000 : 0xFFC00000);
}

/* Turns of wait_frame's loop since the measure began its frames. */
static ULONG turns;

/* wined3d's thread computes the frame, on the probe's own processor: only
   then do the turns of the wait tell whether Sleep(0) gives it up. */
static BOOL shares_the_processor;

/* Issues an event query and waits for it: the frame went through wined3d's
   thread. Sleep(0) leaves the processor to that thread, which also does
   llvmpipe's work (on one processor, llvmpipe has no threads of its own):
   a turn of the loop lasts about a quantum of that thread, and the turns
   of a frame stay few. With the card, or several processors, there is
   nothing to give the processor to, and the loop turns. A frame not done in FRAME_LIMIT_MS (as d3d1.c waits
   for its one frame) fails the probe at once, rather than at the
   scenario's timeout. The tick count times it, as in d3d1.c. A
   QueryPerformanceCounter each turn would cost the frame nothing
   measurable either (docs/compat/m8-direct3d.md). */
static void wait_frame(IDirect3DQuery9 *query)
{
    DWORD start = GetTickCount();
    HRESULT hr = IDirect3DQuery9_Issue(query, D3DISSUE_END);
    if (FAILED(hr)) {
        DbgPrint(TAG "Issue(END): %lx\n", (DWORD)hr);
        finish("FAIL Issue");
    }
    while ((hr = IDirect3DQuery9_GetData(query, 0, 0, D3DGETDATA_FLUSH)) == S_FALSE) {
        if (GetTickCount() - start > FRAME_LIMIT_MS) {
            DbgPrint(TAG "GetData: S_FALSE for %lu ms\n", (ULONG)FRAME_LIMIT_MS);
            finish("FAIL a frame not done in time");
        }
        ++turns;
        pump();
        Sleep(0);
    }
    if (hr != S_OK) {
        DbgPrint(TAG "GetData: %lx\n", (DWORD)hr);
        finish("FAIL GetData");
    }
}

static void frame(IDirect3DDevice9 *device, BOOL scene, BOOL present)
{
    HRESULT hr = IDirect3DDevice9_Clear(device, 0, 0, D3DCLEAR_TARGET | D3DCLEAR_ZBUFFER, D3DCOLOR_XRGB(0, 0, 255),
                                        1.0f, 0);
    if (FAILED(hr)) {
        DbgPrint(TAG "Clear: %lx\n", (DWORD)hr);
        finish("FAIL Clear");
    }
    if (scene) {
        IDirect3DDevice9_BeginScene(device);
        hr = IDirect3DDevice9_DrawPrimitiveUP(device, D3DPT_TRIANGLELIST, 2, quad, sizeof(Vertex));
        if (SUCCEEDED(hr))
            hr = IDirect3DDevice9_DrawPrimitiveUP(device, D3DPT_TRIANGLELIST, CELLS_X * CELLS_Y * 2, grid,
                                                  sizeof(Vertex));
        IDirect3DDevice9_EndScene(device);
        if (FAILED(hr)) {
            DbgPrint(TAG "DrawPrimitiveUP: %lx\n", (DWORD)hr);
            finish("FAIL DrawPrimitiveUP");
        }
    }
    if (present) {
        hr = IDirect3DDevice9_Present(device, 0, 0, 0, 0);
        if (FAILED(hr)) {
            DbgPrint(TAG "Present: %lx\n", (DWORD)hr);
            finish("FAIL Present");
        }
    }
}

/* The tick count over a measure of `total` microseconds by the
   performance counter: both follow the TSC (ADR-026), the tick count as of
   the last clock interrupt, so they agree within an interrupt's gap at each
   end. Counted by interrupts, it fell to 64 to 68 % of the performance
   counter under TCG on a Windows host that throttled QEMU's timers
   (docs/compat/m8-direct3d.md). */
static void check_ticks(const char *name, ULONG total, ULONG ticks)
{
    ULONG ms = total / 1000, slack = ms / 20 + 100;
    if (ticks + slack < ms || ticks > ms + slack) {
        DbgPrint(TAG "%s: tick count %lu ms for %lu ms of the performance counter\n", name, ticks, ms);
        finish("FAIL the tick count does not follow the performance counter");
    }
}

/* Prints a measure: its frames, the time of each, the longest, the frames a
   second, and how the time splits between making the calls and waiting for
   wined3d's thread, with the turns of the wait a frame (to a tenth); then
   the tick count over the same frames, which must follow the performance
   counter (check_ticks). */
static void report(const char *name, ULONG first, ULONG frames, ULONG total, ULONG longest, ULONG calls, ULONG ticks)
{
    ULONG each = total / frames, rate = (ULONG)divide((ULONGLONG)frames * 100000000ULL, total ? total : 1);
    ULONG tenths = turns * 10 / frames;
    DbgPrint(TAG "%s: first %lu ms; %lu frames in %lu ms: %lu.%03lu ms each, the longest %lu.%03lu, %lu.%02lu a second; "
                 "calls %lu ms, wait %lu ms (%lu.%lu turns a frame); tick count %lu ms\n",
             name, first / 1000, frames, total / 1000, each / 1000, each % 1000, longest / 1000, longest % 1000,
             rate / 100, rate % 100, calls / 1000, (total - calls) / 1000, tenths / 10, tenths % 10, ticks);
    check_ticks(name, total, ticks);
}

static void measure(const char *name, IDirect3DDevice9 *device, IDirect3DQuery9 *query, BOOL scene, BOOL present)
{
    ULONGLONG start = now(), calls = 0, mark;
    ULONG first, frames = 0, total = 0, longest = 0, tick;
    frame(device, scene, present);
    wait_frame(query);
    first = micros(now() - start);
    tick = GetTickCount();
    start = now();
    turns = 0;
    do {
        mark = now();
        frame(device, scene, present);
        calls += now() - mark;
        wait_frame(query);
        ++frames;
        mark = now();
        if (micros(mark - start) - total > longest) longest = micros(mark - start) - total;
        total = micros(mark - start);
    } while (frames < MAX_FRAMES && (frames < MIN_FRAMES || total < MEASURE_MS * 1000UL));
    report(name, first, frames, total, longest, micros(calls), GetTickCount() - tick);
    /* Sleep(0) gives the processor to wined3d's thread: a turn of the wait
       lasts about a quantum of that thread, and a frame takes a few turns
       (up to 11 seen under WHPX, 56 under TCG). If it gave nothing, the
       loop would turn until the end of its own quantum: 5805 turns an empty
       frame under WHPX, with a kernel whose Sleep(0) yields nothing. */
    if (shares_the_processor && turns / frames > MAX_TURNS) {
        DbgPrint(TAG "%lu turns of the wait a frame, more than %lu\n", turns / frames, (ULONG)MAX_TURNS);
        finish("FAIL Sleep(0) does not leave the processor to wined3d's thread");
    }
}

/* Nanoseconds a call, of CALLS calls taking `micro` microseconds. */
static ULONG nanos(ULONG micro)
{
    return (ULONG)divide((ULONGLONG)micro * 1000ULL, CALLS);
}

/* What one call costs, before the device: QueryPerformanceCounter (a
   system call), GetTickCount (read from shared memory), and Sleep(0) with
   no thread of the probe's priority ready, which returns at once. In
   wait_frame a turn lasts far longer: Sleep(0) gives the processor to
   wined3d's thread. */
static void measure_calls(void)
{
    LARGE_INTEGER counter;
    ULONGLONG start;
    ULONG i, counter_cost, tick_cost, sleep_cost;
    start = now();
    for (i = 0; i < CALLS; ++i) QueryPerformanceCounter(&counter);
    counter_cost = micros(now() - start);
    start = now();
    for (i = 0; i < CALLS; ++i) GetTickCount();
    tick_cost = micros(now() - start);
    start = now();
    for (i = 0; i < CALLS; ++i) Sleep(0);
    sleep_cost = micros(now() - start);
    DbgPrint(TAG "a call: QueryPerformanceCounter %lu ns, GetTickCount %lu ns, Sleep(0) %lu ns\n",
             nanos(counter_cost), nanos(tick_cost), nanos(sleep_cost));
}

/* StretchDIBits of a whole 800x600 DIB of 32 bits, top-down, 1:1, as the
   ICD copies llvmpipe's buffer (without Direct3D): yellow and blue stripes,
   which the scene then covers. */
static void measure_blit(HWND hwnd)
{
    BITMAPINFO info;
    HDC dc = GetDC(hwnd);
    ULONGLONG start;
    ULONG first, blits = 0, total, tick, ticks;
    int x, y, lines;
    if (!dc) finish("FAIL GetDC");
    for (y = 0; y < HEIGHT; ++y)
        for (x = 0; x < WIDTH; ++x) bits[y * WIDTH + x] = ((x / 40) & 1) ? 0x00FFFF00 : 0x000000FF;
    memset(&info, 0, sizeof(info));
    info.bmiHeader.biSize = sizeof(info.bmiHeader);
    info.bmiHeader.biWidth = WIDTH;
    info.bmiHeader.biHeight = -HEIGHT;
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;
    start = now();
    lines = StretchDIBits(dc, 0, 0, WIDTH, HEIGHT, 0, 0, WIDTH, HEIGHT, bits, &info, DIB_RGB_COLORS, SRCCOPY);
    first = micros(now() - start);
    if (lines != HEIGHT) {
        DbgPrint(TAG "StretchDIBits: %d, error %lu\n", lines, GetLastError());
        finish("FAIL StretchDIBits");
    }
    tick = GetTickCount();
    start = now();
    do {
        StretchDIBits(dc, 0, 0, WIDTH, HEIGHT, 0, 0, WIDTH, HEIGHT, bits, &info, DIB_RGB_COLORS, SRCCOPY);
        ++blits;
        total = micros(now() - start);
    } while (blits < MAX_FRAMES && (blits < MIN_FRAMES || total < MEASURE_MS * 1000UL / 2));
    ticks = GetTickCount() - tick;
    DbgPrint(TAG "StretchDIBits 800x600: first %lu ms; %lu in %lu ms: %lu.%03lu ms each; tick count %lu ms\n",
             first / 1000, blits, total / 1000, total / blits / 1000, total / blits % 1000, ticks);
    check_ticks("StretchDIBits", total, ticks);
    ReleaseDC(hwnd, dc);
}

DWORD WINAPI GuiStartup(void)
{
    WNDCLASSW wc = {0};
    RECT rect = {0, 0, WIDTH, HEIGHT};
    POINT origin = {0, 0};
    LARGE_INTEGER counter_frequency;
    HWND hwnd;
    IDirect3D9 *d3d;
    IDirect3DDevice9 *device = 0;
    IDirect3DQuery9 *query = 0;
    D3DADAPTER_IDENTIFIER9 adapter;
    D3DPRESENT_PARAMETERS pp;
    SYSTEM_INFO system;
    HRESULT hr;

    app_desktop();
    DbgPrint(TAG "the probe starts\n");
    if (!QueryPerformanceFrequency(&counter_frequency) || counter_frequency.QuadPart <= 0)
        finish("FAIL QueryPerformanceFrequency");
    frequency = (ULONGLONG)counter_frequency.QuadPart;
    build_scene();
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleW(0);
    wc.lpszClassName = L"MinoFps";
    wc.hCursor = LoadCursorW(0, (LPCWSTR)IDC_ARROW);
    if (!RegisterClassW(&wc)) finish("FAIL RegisterClass");
    AdjustWindowRectEx(&rect, WS_OVERLAPPEDWINDOW, FALSE, 0);
    hwnd = CreateWindowExW(0, L"MinoFps", L"Mino D3D9 frame rate", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0,
                           rect.right - rect.left, rect.bottom - rect.top, 0, 0, wc.hInstance, 0);
    if (!hwnd) finish("FAIL CreateWindow");
    GetClientRect(hwnd, &rect);
    ClientToScreen(hwnd, &origin);
    DbgPrint(TAG "client area %ldx%ld at (%ld, %ld)\n", rect.right, rect.bottom, origin.x, origin.y);
    if (rect.right != WIDTH || rect.bottom != HEIGHT) finish("FAIL the client area is not 800x600");
    pump();

    measure_blit(hwnd);
    measure_calls();

    d3d = Direct3DCreate9(D3D_SDK_VERSION);
    if (!d3d) finish("FAIL Direct3DCreate9");
    hr = IDirect3D9_GetAdapterIdentifier(d3d, D3DADAPTER_DEFAULT, 0, &adapter);
    if (FAILED(hr)) finish("FAIL GetAdapterIdentifier");
    GetSystemInfo(&system);
    shares_the_processor = system.dwNumberOfProcessors == 1 && !starts_with(adapter.Description, CARD);
    DbgPrint(TAG "adapter: %s, by %s; processors: %lu\n", adapter.Description,
             starts_with(adapter.Description, CARD) ? "the card" : "llvmpipe", system.dwNumberOfProcessors);
    memset(&pp, 0, sizeof(pp));
    pp.Windowed = TRUE;
    pp.SwapEffect = D3DSWAPEFFECT_DISCARD;
    pp.BackBufferWidth = WIDTH;
    pp.BackBufferHeight = HEIGHT;
    pp.BackBufferFormat = D3DFMT_UNKNOWN;
    pp.EnableAutoDepthStencil = TRUE;
    pp.AutoDepthStencilFormat = D3DFMT_D24S8;
    pp.hDeviceWindow = hwnd;
    pp.PresentationInterval = D3DPRESENT_INTERVAL_IMMEDIATE;
    hr = IDirect3D9_CreateDevice(d3d, D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, hwnd, D3DCREATE_SOFTWARE_VERTEXPROCESSING, &pp,
                                 &device);
    DbgPrint(TAG "CreateDevice(HAL): %lx\n", (DWORD)hr);
    if (FAILED(hr) || !device) finish("FAIL CreateDevice");
    IDirect3DDevice9_SetFVF(device, D3DFVF_XYZRHW | D3DFVF_DIFFUSE);
    hr = IDirect3DDevice9_CreateQuery(device, D3DQUERYTYPE_EVENT, &query);
    if (FAILED(hr) || !query) finish("FAIL CreateQuery");

    measure("empty frames", device, query, FALSE, TRUE);
    measure("the scene without Present", device, query, TRUE, FALSE);
    /* The last frame stays on the screen: the device is not released. */
    measure("the scene", device, query, TRUE, TRUE);
    finish("PASS");
    return 0;
}
