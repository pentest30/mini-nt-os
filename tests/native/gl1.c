/* OpenGL draws a triangle, and says which driver drew it (M8, ADR-033,
   docs/compat/m8-carte-3d.md). OpenGL 1.1 only, so that it runs with each of
   the drivers behind the opengl32.dll of the pinned ReactOS:

   - Mesa's `svga`, by the card of the virtual machine (\Device\Svga0):
     by hand, under VirtualBox with 3D;
   - Mesa's llvmpipe, where no card draws (scenario opengl-triangle);
   - the software renderer of opengl32 itself, without an ICD (scenario
     opengl-software). It shows its frames by SetDIBitsToDevice, which win32k
     has not (NtGdiSetDIBitsToDeviceInternal): its SwapBuffers fails, which is
     said, and only what it drew is checked.

   As the initial command, on WinSta0\Default, it starts itself twice:

   1. as is: the driver that the ICD chooses. The triangle of SVGA1.EXE, by
      glBegin, comes back by glReadPixels; each of the 65536 pixels is
      checked, the background exactly, the triangle within 2 of the colours
      interpolated. The same check must fail on the background alone. Then
      SwapBuffers, and points of the window read by GetPixel;
   2. with GALLIUM_DRIVER=llvmpipe, which must keep the ICD off the card: the
      same frame, checked the same way.

   Each also draws 60 frames of different colours, read at once and seen in
   the window: a driver that does not wait for the card gives the frame
   before, which the same triangle again and again would hide. Then 100 frames
   are drawn, shown and timed; the window grows past 2 MiB, where `svga` gives
   a frame its memory another way; and textures are drawn, deleted and made
   again, by the card as many as its memory holds. Each line goes to the debug
   port. */
#include "app_probe.h"
#include <GL/gl.h>

#define TAG "[gl1] "
#define SIZE 256
/* Of the check that none is seen before its time. */
#define FRAMES 60
/* A frame past 2 MiB, on a screen of 1024x768. */
#define WIDE 880
#define HIGH 660
/* Textures of 8 MiB: `\Device\Svga0` gives half of the machine's memory, 248
   MiB in a machine of 512. */
#define TEXTURES 64
#ifndef ROUNDS
#define ROUNDS 3
#endif
/* 0.2, 0.4, 0.8. */
#define RED 51
#define GREEN 102
#define BLUE 204

/* The exit codes of a child: its driver. */
enum { FAILED, OTHER, LLVMPIPE, SVGA };

static const char *name = "?";
static BYTE pixels[WIDE * HIGH * 4];

static void fail(const char *what, DWORD detail)
{
    DbgPrint(TAG "FAIL (%s) %s: %lu, error %lu\n", name, what, detail, GetLastError());
    ExitProcess(FAILED);
}

static void check_gl(const char *what)
{
    GLenum error = glGetError();
    if (error != GL_NO_ERROR) fail(what, error);
}

/* The colour of the triangle at a pixel of the window, y down, by whole
   numbers; FALSE outside of it. No edge goes through the middle of a pixel. */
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

/* The most a colour is off; 255 for a background that is not exact. */
static unsigned int off_at(BOOL triangle, int x, int y, int red, int green, int blue)
{
    int colour[3], found[3] = {red, green, blue}, channel;
    unsigned int most = 0;
    if (!triangle || !colour_at(x, y, colour)) return red == RED && green == GREEN && blue == BLUE ? 0 : 255;
    for (channel = 0; channel < 3; channel++) {
        int off = found[channel] - colour[channel];
        if (off < 0) off = -off;
        if ((unsigned int)off > most) most = off;
    }
    return most;
}

/* The first wrong pixel, and the box that holds them all. */
typedef struct { unsigned int inside, wrong, most; int x, y; DWORD found; RECT box; } CHECK;

/* What was drawn, every pixel: the triangle on its background, or the
   background alone. The rows of OpenGL go up. */
static CHECK check_frame(BOOL triangle)
{
    CHECK check = {0, 0, 0, 0, 0, 0, {SIZE, SIZE, 0, 0}};
    int x, y;
    memset(pixels, 0x5A, SIZE * SIZE * 4);
    glReadPixels(0, 0, SIZE, SIZE, GL_RGBA, GL_UNSIGNED_BYTE, pixels);
    check_gl("glReadPixels");
    for (y = 0; y < SIZE; y++)
        for (x = 0; x < SIZE; x++) {
            const BYTE *pixel = pixels + 4 * ((SIZE - 1 - y) * SIZE + x);
            int colour[3];
            unsigned int off = off_at(triangle, x, y, pixel[0], pixel[1], pixel[2]);
            if (colour_at(x, y, colour)) check.inside++;
            if (off <= 2) {
                if (off > check.most) check.most = off;
                continue;
            }
            if (!check.wrong++) check.x = x, check.y = y, check.found = RGB(pixel[2], pixel[1], pixel[0]);
            if (x < check.box.left) check.box.left = x;
            if (x >= check.box.right) check.box.right = x + 1;
            if (y < check.box.top) check.box.top = y;
            if (y >= check.box.bottom) check.box.bottom = y + 1;
        }
    return check;
}

static void draw(BOOL triangle)
{
    glViewport(0, 0, SIZE, SIZE);
    glClearColor(0.2f, 0.4f, 0.8f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    if (triangle) {
        glBegin(GL_TRIANGLES);
        glColor3f(1.0f, 0.0f, 0.0f);
        glVertex2f(0.0f, 0.5f);
        glColor3f(0.0f, 1.0f, 0.0f);
        glVertex2f(0.5f, -0.5f);
        glColor3f(0.0f, 0.0f, 1.0f);
        glVertex2f(-0.5f, -0.5f);
        glEnd();
    }
    check_gl("the frame");
}

static void must_be_right(BOOL triangle, const char *when)
{
    CHECK check = check_frame(triangle);
    if (check.wrong) {
        DbgPrint(TAG "FAIL (%s) %s: %u wrong pixels in (%ld, %ld)-(%ld, %ld), the first at (%d, %d): %06lx\n", name,
                 when, check.wrong, check.box.left, check.box.top, check.box.right, check.box.bottom, check.x, check.y,
                 check.found);
        ExitProcess(FAILED);
    }
    if (triangle)
        DbgPrint(TAG "%s: the triangle is right %s, %u pixels inside, off by %u at most\n", name, when, check.inside,
                 check.most);
}

/* The same colour, to the rounding of a renderer. */
static BOOL same(COLORREF found, COLORREF wanted)
{
    int shift;
    for (shift = 0; shift < 24; shift += 8) {
        int off = (int)(found >> shift & 255) - (int)(wanted >> shift & 255);
        if (off < -2 || off > 2) return FALSE;
    }
    return TRUE;
}

/* Frames that all differ, each read at once, then seen in the window: neither
   may come before the card has drawn it. */
static void each_frame_is_seen(HDC dc, int width, int height, int frames, BOOL shows)
{
    int frame, pixel;
    glViewport(0, 0, width, height);
    for (frame = 1; frame <= frames; frame++) {
        const int red = frame * 40 % 256, green = 255 - frame;
        const COLORREF wanted = RGB(red, green, 7);
        COLORREF first, last;
        glClearColor(red / 255.0f, green / 255.0f, 7 / 255.0f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        glReadPixels(0, 0, width, height, GL_RGBA, GL_UNSIGNED_BYTE, pixels);
        for (pixel = 0; pixel < width * height; pixel++) {
            const BYTE *found = pixels + 4 * pixel;
            if (same(RGB(found[0], found[1], found[2]), wanted)) continue;
            DbgPrint(TAG "FAIL (%s) frame %d read too early: %06lx for %06lx, in row %d\n", name, frame,
                     RGB(found[0], found[1], found[2]), wanted, pixel / width);
            ExitProcess(FAILED);
        }
        if (!shows) continue;
        if (!SwapBuffers(dc)) fail("SwapBuffers", frame);
        first = GetPixel(dc, 1, 1), last = GetPixel(dc, width - 2, height - 1);
        if (!same(first, wanted) || !same(last, wanted)) {
            DbgPrint(TAG "FAIL (%s) frame %d shown too early: %06lx and %06lx for %06lx\n", name, frame, first, last,
                     wanted);
            ExitProcess(FAILED);
        }
    }
    check_gl("the frames that differ");
    DbgPrint(TAG "%s: %d frames of %dx%d that differ, each %s\n", name, frames, width, height,
             shows ? "read and shown in time" : "read in time");
}

/* The two colours of a texture, one on each half. */
static COLORREF texture_colour(int round, int number, int side)
{
    return side ? RGB(200, round * 60 + number, 255 - number * 4) : RGB(number * 3, 255 - round * 60, 30);
}

/* A new texture; FALSE if there is no memory for it. */
static BOOL make_texture(GLuint texture, int width, int height, DWORD *texels, int round, int number)
{
    GLenum error;
    int texel;
    for (texel = 0; texel < width * height; texel++)
        texels[texel] = texture_colour(round, number, texel % width >= width / 2);
    glBindTexture(GL_TEXTURE_2D, texture);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, width, height, 0, GL_RGBA, GL_UNSIGNED_BYTE, texels);
    error = glGetError();
    if (error == GL_NO_ERROR) return TRUE;
    if (error == GL_OUT_OF_MEMORY) return FALSE;
    fail("glTexImage2D", error);
    return FALSE;
}

/* Rounds, as a game that changes its level: textures are made, all drawn in
   one frame, a cell each, which is read, then all deleted. A round may stop
   where the memory ends (`fills`), and what it deletes must come back at once:
   the next make as many, but for what the driver keeps, 16 MiB of deleted
   surfaces to use again and the last one drawn, 3 of 8 MiB. */
static void textures(int most, int width, int height, BOOL fills)
{
    const DWORD bytes = width * height * 4;
    const int cell = SIZE / 8;
    DWORD *texels = VirtualAlloc(0, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    GLuint names[TEXTURES];
    int round, number, side, count = most, first = most;
    if (!texels) fail("VirtualAlloc", bytes);
    glEnable(GL_TEXTURE_2D);
    glTexEnvi(GL_TEXTURE_ENV, GL_TEXTURE_ENV_MODE, GL_REPLACE);
    for (round = 0; round < ROUNDS; round++) {
        count = most;
        glGenTextures(count, names);
        for (number = 0; number < count; number++) {
            if (make_texture(names[number], width, height, texels, round, number)) continue;
            if (!fills || !number || (round && number < first - 3)) {
                DbgPrint(TAG "FAIL (%s) round %d: no memory for the texture %d of %d\n", name, round, number, first);
                ExitProcess(FAILED);
            }
            glDeleteTextures(count - number, names + number);
            count = number;
        }
        if (!round) first = count;
        for (number = 0; number < count; number++) {
            glViewport(number % 8 * cell, number / 8 * cell, cell, cell);
            glBindTexture(GL_TEXTURE_2D, names[number]);
            glBegin(GL_QUADS);
            glTexCoord2f(0.0f, 0.0f);
            glVertex2f(-1.0f, -1.0f);
            glTexCoord2f(1.0f, 0.0f);
            glVertex2f(1.0f, -1.0f);
            glTexCoord2f(1.0f, 1.0f);
            glVertex2f(1.0f, 1.0f);
            glTexCoord2f(0.0f, 1.0f);
            glVertex2f(-1.0f, 1.0f);
            glEnd();
        }
        glReadPixels(0, 0, SIZE, SIZE, GL_RGBA, GL_UNSIGNED_BYTE, pixels);
        glDeleteTextures(count, names);
        check_gl("the textures");
        for (number = 0; number < count; number++)
            for (side = 0; side < 2; side++) {
                const int x = number % 8 * cell + cell / 4 + side * cell / 2, y = number / 8 * cell + cell / 2;
                const BYTE *found = pixels + 4 * (y * SIZE + x);
                const COLORREF wanted = texture_colour(round, number, side);
                if (same(RGB(found[0], found[1], found[2]), wanted)) continue;
                DbgPrint(TAG "FAIL (%s) round %d, texture %d, half %d: %06lx for %06lx\n", name, round, number, side,
                         RGB(found[0], found[1], found[2]), wanted);
                ExitProcess(FAILED);
            }
    }
    glDisable(GL_TEXTURE_2D);
    VirtualFree(texels, 0, MEM_RELEASE);
    DbgPrint(TAG "%s: %d rounds of textures of %dx%d, drawn and read: %d in the first, %d in the last\n", name, ROUNDS,
             width, height, first, count);
}

static void pump(DWORD ms)
{
    DWORD start = GetTickCount();
    MSG msg;
    do {
        while (PeekMessageW(&msg, 0, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
        Sleep(10);
    } while (GetTickCount() - start < ms);
}

static BOOL starts_with(const char *text, const char *start)
{
    while (*start)
        if (*text++ != *start++) return FALSE;
    return TRUE;
}

static LRESULT CALLBACK procedure(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    return DefWindowProcW(window, message, wparam, lparam);
}

static void child(BOOL forced)
{
    static const PIXELFORMATDESCRIPTOR wanted = {
        .nSize = sizeof(wanted),
        .nVersion = 1,
        .dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER,
        .iPixelType = PFD_TYPE_RGBA,
        .cColorBits = 32,
        .cDepthBits = 24,
    };
    /* In the triangle, near each corner, then outside. */
    static const POINT points[] = {{128, 80}, {180, 186}, {76, 186}, {128, 150}, {20, 20}, {240, 240}};
    WNDCLASSW class = {0};
    LARGE_INTEGER frequency, start, end;
    const char *renderer;
    unsigned int i;
    int format, driver;
    HGLRC context;
    CHECK check;
    HWND window;
    DWORD error;
    BOOL shows;
    HDC dc;

    class.lpfnWndProc = procedure;
    class.hInstance = GetModuleHandleW(0);
    class.lpszClassName = L"MinoGL";
    class.hCursor = LoadCursorW(0, (LPCWSTR)IDC_ARROW);
    class.style = CS_OWNDC;
    if (!RegisterClassW(&class)) fail("RegisterClassW", 0);
    window = CreateWindowExW(0, L"MinoGL", 0, WS_POPUP | WS_VISIBLE, forced ? 400 : 40, 60, SIZE, SIZE, 0, 0,
                             class.hInstance, 0);
    if (!window) fail("CreateWindowExW", 0);
    pump(100);
    dc = GetDC(window);
    format = ChoosePixelFormat(dc, &wanted);
    if (!format || !SetPixelFormat(dc, format, &wanted)) fail("the pixel format", format);
    context = wglCreateContext(dc);
    if (!context) fail("wglCreateContext", 0);
    if (!wglMakeCurrent(dc, context)) fail("wglMakeCurrent", 0);

    renderer = (const char *)glGetString(GL_RENDERER);
    if (!renderer) fail("GL_RENDERER", glGetError());
    driver = starts_with(renderer, "SVGA3D") ? SVGA : starts_with(renderer, "llvmpipe") ? LLVMPIPE : OTHER;
    name = driver == SVGA ? "svga" : driver == LLVMPIPE ? "llvmpipe" : "software";
    DbgPrint(TAG "%s: GL_RENDERER \"%s\"\n", name, renderer);
    DbgPrint(TAG "%s: GL_VERSION \"%s\", pixel format %d\n", name, (const char *)glGetString(GL_VERSION), format);

    draw(FALSE);
    must_be_right(FALSE, "the background alone");
    check = check_frame(TRUE);
    if (check.wrong != check.inside) fail("the check of the triangle passes without one", check.wrong);
    draw(TRUE);
    must_be_right(TRUE, "in the back buffer");

    shows = SwapBuffers(dc);
    error = GetLastError();
    if (!shows && driver != OTHER) fail("SwapBuffers", 0);
    if (!shows) DbgPrint(TAG "%s: BLOCKED: SwapBuffers fails, error %lu\n", name, error);
    glFinish();
    for (i = 0; shows && i < sizeof(points) / sizeof(points[0]); i++) {
        COLORREF shown = GetPixel(dc, points[i].x, points[i].y);
        if (off_at(TRUE, points[i].x, points[i].y, GetRValue(shown), GetGValue(shown), GetBValue(shown)) > 2) {
            DbgPrint(TAG "FAIL (%s) the window at (%ld, %ld): %06lx\n", name, points[i].x, points[i].y, shown);
            ExitProcess(FAILED);
        }
    }
    if (shows) {
        DbgPrint(TAG "%s: SCREEN: the window shows it\n", name);
        pump(1500);
    }

    /* The time below is that of the same frame again and again; a read or a
       window that shows the one before is seen here only. */
    each_frame_is_seen(dc, SIZE, SIZE, FRAMES, shows);

    QueryPerformanceFrequency(&frequency);
    QueryPerformanceCounter(&start);
    for (i = 0; i < 100; i++) {
        draw(TRUE);
        if (!SwapBuffers(dc) && shows) fail("SwapBuffers", i);
    }
    glFinish();
    QueryPerformanceCounter(&end);
    /* The counter is the processor's: past 31 bits a second. */
    DbgPrint(TAG "%s: 100 frames of 256x256 in %d ms\n", name,
             MulDiv((int)((end.QuadPart - start.QuadPart) >> 8), 1000, (int)(frequency.QuadPart >> 8)));
    draw(TRUE);
    must_be_right(TRUE, "after them");

    if (!MoveWindow(window, 0, 0, WIDE, HIGH, TRUE)) fail("MoveWindow", 0);
    pump(100);
    /* The frame takes the size of the window when it is shown, or looked at. */
    glViewport(0, 0, WIDE, HIGH);
    if (!SwapBuffers(dc) && shows) fail("SwapBuffers of the large window", 0);
    each_frame_is_seen(dc, WIDE, HIGH, FRAMES / 6, shows);
    if (driver == SVGA)
        textures(TEXTURES, 2048, 1024, TRUE);
    else
        textures(2, SIZE, SIZE, FALSE);

    if (!wglMakeCurrent(0, 0) || !wglDeleteContext(context)) fail("the end of the context", 0);
    DbgPrint(TAG "%s: ends\n", name);
    ExitProcess(driver);
}

/* Starts itself with `argument`; the driver it had. */
static DWORD start(WCHAR *command)
{
    PROCESS_INFORMATION process = app_start(L"C:\\GL1.EXE", command);
    DWORD driver = FAILED;
    while (WaitForSingleObject(process.hProcess, 50) == WAIT_TIMEOUT) pump(10);
    GetExitCodeProcess(process.hProcess, &driver);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    if (driver < OTHER || driver > SVGA) {
        DbgPrint(TAG "FAIL a child ends with %08lx\n" TAG "done\n", driver);
        Sleep(INFINITE);
    }
    return driver;
}

/* The last word of the command line: 0, 'a' (as is), 'f' (forced). */
static WCHAR role(void)
{
    const WCHAR *line = GetCommandLineW();
    WCHAR found = 0;
    for (; *line; line++)
        if (line[0] == ' ' && line[1] == '/') found = line[2];
    return found;
}

void WINAPI GuiStartup(void)
{
    static WCHAR as_is[] = L"GL1.EXE /as-is", forced[] = L"GL1.EXE /forced";
    WCHAR what = role();
    DWORD first, second;

    if (what == 'a' || what == 'f') child(what == 'f');
    app_desktop();
    first = start(as_is);
    SetEnvironmentVariableW(L"GALLIUM_DRIVER", L"llvmpipe");
    second = start(forced);
    /* Without an ICD the variable changes nothing. */
    if (second != (first == OTHER ? OTHER : LLVMPIPE)) {
        DbgPrint(TAG "FAIL GALLIUM_DRIVER=llvmpipe gives the driver %lu\n" TAG "done\n", second);
        Sleep(INFINITE);
    }
    DbgPrint(TAG "PASS drawn by %s\n" TAG "done\n",
             first == SVGA ? "svga, then by llvmpipe" : first == LLVMPIPE ? "llvmpipe" : "the software renderer");
    Sleep(INFINITE);
}
