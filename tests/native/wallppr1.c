/*
 * The wallpaper (SystemParametersInfo(SPI_SETDESKWALLPAPER,
 * SPI_GETDESKWALLPAPER) and PaintDesktop): a Win32 program (subsystem
 * WINDOWS), compiled with MinGW and linked to ReactOS's user32 and gdi32,
 * which the scenario `wallpaper` puts on the boot disk in the place of
 * winlogon.exe. As the Background page of ReactOS's desk.cpl does once it
 * has converted a picture, it names a bitmap file that the kernel reads, and
 * says in the registry how it lies (HKCU\Control Panel\Desktop,
 * TileWallpaper and WallpaperStyle; HKCU is .DEFAULT here). It writes that
 * file itself: 8 x 4 pixels of 24 bits, each of its own colour, and reads
 * the screen back (GetPixel):
 * 1. no wallpaper: SPI_GETDESKWALLPAPER gives "", the desktop its colour;
 * 2. centred: the 32 pixels in the middle, the desktop's colour around;
 * 3. tiled from the corner;
 * 4. stretched to the whole desktop;
 * 5. fitted: as large as it goes undistorted, two bands of the desktop's
 *    colour;
 * 6. filled: the whole desktop undistorted, the picture's sides cut;
 * 7. its name: read back whole, cut to a small buffer, and in the registry
 *    (SPIF_UPDATEINIFILE);
 * 8. a file that is not there, one that is not a bitmap and one cut short:
 *    FALSE, the wallpaper and its name kept;
 * 9. PaintDesktop in a memory DC: the same picture from its corner;
 * 10. an empty name: the desktop's colour again.
 * Each result goes to the debug port (DbgPrint), where the scenario looks
 * for it.
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
 * -nostdlib, entry point GuiStartup.
 */

typedef unsigned int UINT;
typedef unsigned long DWORD;
typedef int BOOL;
typedef long LONG;
typedef void *HANDLE;
typedef unsigned short WCHAR;
typedef unsigned char BYTE;

#define SPI_SETDESKWALLPAPER 0x0014
#define SPI_GETDESKWALLPAPER 0x0073
#define SPIF_UPDATEINIFILE 0x0001
#define SPIF_SENDCHANGE 0x0002
#define SM_CXSCREEN 0
#define SM_CYSCREEN 1
#define MAXIMUM_ALLOWED 0x02000000
#define GENERIC_WRITE 0x40000000
#define CREATE_ALWAYS 2
#define INVALID_HANDLE ((HANDLE)-1)
#define HKEY_CURRENT_USER ((HANDLE)0x80000001)
#define KEY_ALL_ACCESS 0xF003F
#define REG_SZ 1
#define MAX_PATH 260

__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *format, ...);

__declspec(dllimport) BOOL __stdcall CloseHandle(HANDLE handle);
__declspec(dllimport) HANDLE __stdcall CreateFileW(const WCHAR *name, DWORD access, DWORD share, void *attributes,
                                                   DWORD disposition, DWORD flags, HANDLE from);
__declspec(dllimport) void __stdcall ExitProcess(UINT code);
__declspec(dllimport) DWORD __stdcall GetCurrentProcessId(void);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) void *__stdcall GetProcAddress(HANDLE module, const char *name);
__declspec(dllimport) HANDLE __stdcall LoadLibraryW(const WCHAR *name);
__declspec(dllimport) BOOL __stdcall WriteFile(HANDLE file, const void *data, DWORD size, DWORD *written, void *async);

__declspec(dllimport) HANDLE __stdcall CreateDesktopW(const WCHAR *name, const WCHAR *device, void *mode, DWORD flags,
                                                      DWORD access, void *attributes);
__declspec(dllimport) HANDLE __stdcall CreateWindowStationW(const WCHAR *name, DWORD flags, DWORD access,
                                                            void *attributes);
__declspec(dllimport) HANDLE __stdcall GetDC(HANDLE window);
__declspec(dllimport) int __stdcall GetSystemMetrics(int index);
__declspec(dllimport) BOOL __stdcall PaintDesktop(HANDLE dc);
__declspec(dllimport) BOOL __stdcall RegisterLogonProcess(DWORD process, BOOL logon);
__declspec(dllimport) int __stdcall ReleaseDC(HANDLE window, HANDLE dc);
__declspec(dllimport) BOOL __stdcall SetProcessWindowStation(HANDLE station);
__declspec(dllimport) BOOL __stdcall SetThreadDesktop(HANDLE desktop);
__declspec(dllimport) BOOL __stdcall SwitchDesktop(HANDLE desktop);
__declspec(dllimport) BOOL __stdcall SystemParametersInfoW(UINT action, UINT param, void *pv, UINT win_ini);

__declspec(dllimport) HANDLE __stdcall CreateCompatibleBitmap(HANDLE dc, int width, int height);
__declspec(dllimport) HANDLE __stdcall CreateCompatibleDC(HANDLE dc);
__declspec(dllimport) DWORD __stdcall GetPixel(HANDLE dc, int x, int y);
__declspec(dllimport) HANDLE __stdcall SelectObject(HANDLE dc, HANDLE object);

typedef LONG(__stdcall *REG_CREATE_KEY)(HANDLE key, const WCHAR *name, HANDLE *created);
typedef LONG(__stdcall *REG_SET_VALUE)(HANDLE key, const WCHAR *name, DWORD zero, DWORD type, const void *data,
                                       DWORD size);
typedef LONG(__stdcall *REG_QUERY_VALUE)(HANDLE key, const WCHAR *name, DWORD *zero, DWORD *type, void *data,
                                         DWORD *size);

#define WIDTH 8
#define HEIGHT 4
#define HEADERS 54

static const WCHAR PICTURE[] = L"C:\\WINDOWS\\WALL1.BMP";
static const WCHAR CUT[] = L"C:\\WINDOWS\\WALL2.BMP";
static const WCHAR TEXT[] = L"C:\\WINDOWS\\WALL3.BMP";

static HANDLE desktop_key;
static REG_SET_VALUE set_value;
static REG_QUERY_VALUE query_value;
static int screen_width, screen_height;
static DWORD desktop_colour;

/* Like winlogon: the logon process, WinSta0, a desktop, on it. */
static BOOL take_a_desktop(void)
{
    HANDLE station, desktop;

    if (!RegisterLogonProcess(GetCurrentProcessId(), 1))
        return 0;
    station = CreateWindowStationW(L"WinSta0", 0, MAXIMUM_ALLOWED, 0);
    if (!station || !SetProcessWindowStation(station))
        return 0;
    desktop = CreateDesktopW(L"Default", 0, 0, 0, MAXIMUM_ALLOWED, 0);
    return desktop && SetThreadDesktop(desktop) && SwitchDesktop(desktop);
}

static BOOL open_the_registry(void)
{
    HANDLE advapi32 = LoadLibraryW(L"advapi32.dll");
    REG_CREATE_KEY create_key;

    if (!advapi32)
        return 0;
    create_key = (REG_CREATE_KEY)GetProcAddress(advapi32, "RegCreateKeyW");
    set_value = (REG_SET_VALUE)GetProcAddress(advapi32, "RegSetValueExW");
    query_value = (REG_QUERY_VALUE)GetProcAddress(advapi32, "RegQueryValueExW");
    return create_key && set_value && query_value &&
           create_key(HKEY_CURRENT_USER, L"Control Panel\\Desktop", &desktop_key) == 0;
}

/* The colour of the picture's pixel (x, y), from its top left corner. */
static DWORD colour(int x, int y)
{
    return (DWORD)(0x10 + 0x18 * x) | (DWORD)(0x20 + 0x30 * y) << 8 | 0x7F0000;
}

static BOOL write_file(const WCHAR *name, const BYTE *data, DWORD size)
{
    DWORD written = 0;
    HANDLE file = CreateFileW(name, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);

    if (file == INVALID_HANDLE)
        return 0;
    WriteFile(file, data, size, &written, 0);
    CloseHandle(file);
    return written == size;
}

/* The picture, a bitmap file of 24 bits whose lines go up, a copy without
 * its last line, and a file of the same size that is not a bitmap. */
static BOOL write_the_files(void)
{
    static BYTE file[HEADERS + WIDTH * HEIGHT * 3];
    int x, y;

    file[0] = 'B';
    file[1] = 'M';
    file[2] = sizeof file;
    file[10] = HEADERS;
    file[14] = 40;
    file[18] = WIDTH;
    file[22] = HEIGHT;
    file[26] = 1;
    file[28] = 24;
    for (y = 0; y < HEIGHT; y++) {
        for (x = 0; x < WIDTH; x++) {
            BYTE *pixel = file + HEADERS + ((HEIGHT - 1 - y) * WIDTH + x) * 3;
            pixel[0] = (BYTE)(colour(x, y) >> 16);
            pixel[1] = (BYTE)(colour(x, y) >> 8);
            pixel[2] = (BYTE)colour(x, y);
        }
    }
    if (!write_file(PICTURE, file, sizeof file) || !write_file(CUT, file, sizeof file - 3 * WIDTH))
        return 0;
    file[0] = 'P';
    return write_file(TEXT, file, sizeof file);
}

/* The wallpaper is the picture, tiled ("1") or of the style `style`. */
static BOOL show(const WCHAR *tile, const WCHAR *style, DWORD style_size, UINT win_ini)
{
    set_value(desktop_key, L"TileWallpaper", 0, REG_SZ, tile, 4);
    set_value(desktop_key, L"WallpaperStyle", 0, REG_SZ, style, style_size);
    return SystemParametersInfoW(SPI_SETDESKWALLPAPER, 0, (void *)PICTURE, win_ini);
}

/* The screen has `expected` at (x, y). */
static BOOL seen(int x, int y, DWORD expected)
{
    HANDLE screen = GetDC(0);
    DWORD pixel = GetPixel(screen, x, y);

    ReleaseDC(0, screen);
    if (pixel != expected)
        DbgPrint("[wallpaper] (%d, %d) is %06lx, not %06lx\n", x, y, pixel, expected);
    return pixel == expected;
}

static BOOL same_text(const WCHAR *a, const WCHAR *b)
{
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

DWORD __stdcall GuiStartup(void)
{
    static WCHAR name[MAX_PATH], small[8], stored[MAX_PATH];
    DWORD size, type, error_missing, error_text, error_cut;
    int left, top, band, x, y, right = 1;
    BOOL got, set, missing, text, cut;
    HANDLE screen, memory;

    if (!take_a_desktop() || !open_the_registry() || !write_the_files()) {
        DbgPrint("[wallpaper] no desktop, registry or files: error %lu\n", GetLastError());
        ExitProcess(1);
    }
    screen_width = GetSystemMetrics(SM_CXSCREEN);
    screen_height = GetSystemMetrics(SM_CYSCREEN);
    screen = GetDC(0);
    desktop_colour = GetPixel(screen, 5, 5);
    DbgPrint("[wallpaper] ready: a screen of %dx%d, its desktop %06lx\n", screen_width, screen_height, desktop_colour);

    /* 1. None yet. */
    name[0] = 'x';
    got = SystemParametersInfoW(SPI_GETDESKWALLPAPER, MAX_PATH, name, 0);
    DbgPrint("[wallpaper] step 1: %d, no name %d\n", got, name[0] == 0);

    /* 2. Centred. */
    set = show(L"0", L"0", 4, SPIF_UPDATEINIFILE | SPIF_SENDCHANGE);
    left = screen_width / 2 - WIDTH / 2;
    top = screen_height / 2 - HEIGHT / 2;
    for (y = 0; y < HEIGHT; y++)
        for (x = 0; x < WIDTH; x++)
            right &= seen(left + x, top + y, colour(x, y));
    right &= seen(left - 1, top, desktop_colour) && seen(left + WIDTH, top, desktop_colour) &&
             seen(left, top - 1, desktop_colour) && seen(left, top + HEIGHT, desktop_colour) &&
             seen(0, 0, desktop_colour) && seen(screen_width - 1, screen_height - 1, desktop_colour);
    DbgPrint("[wallpaper] step 2: centred %d, the pixels %d\n", set, right);

    /* 3. Tiled. */
    set = show(L"1", L"0", 4, 0);
    right = 1;
    for (y = 0; y < screen_height; y += 97)
        for (x = 0; x < screen_width; x += 101)
            right &= seen(x, y, colour(x % WIDTH, y % HEIGHT));
    DbgPrint("[wallpaper] step 3: tiled %d, the pixels %d\n", set, right);

    /* 4. Stretched. */
    set = show(L"0", L"2", 4, 0);
    right = 1;
    for (y = 0; y < screen_height; y += 97)
        for (x = 0; x < screen_width; x += 101)
            right &= seen(x, y, colour(x * WIDTH / screen_width, y * HEIGHT / screen_height));
    right &= seen(screen_width - 1, screen_height - 1, colour(WIDTH - 1, HEIGHT - 1));
    DbgPrint("[wallpaper] step 4: stretched %d, the pixels %d\n", set, right);

    /* 5. Fitted: the screen is taller than 2:1, bands above and below. */
    set = show(L"0", L"6", 4, 0);
    band = screen_height / 2 - (HEIGHT * screen_width / WIDTH) / 2;
    right = band > 0 && seen(0, band - 1, desktop_colour) && seen(0, band, colour(0, 0)) &&
            seen(screen_width - 1, screen_height - 1 - band, colour(WIDTH - 1, HEIGHT - 1)) &&
            seen(screen_width - 1, screen_height - band, desktop_colour);
    DbgPrint("[wallpaper] step 5: fitted %d, the pixels %d\n", set, right);

    /* 6. Filled: its sides cut, no band. */
    set = show(L"0", L"10", 6, 0);
    size = (DWORD)(screen_width * HEIGHT / screen_height); /* the columns it keeps */
    left = (WIDTH - (int)size) / 2;
    right = seen(0, 0, colour(left, 0)) &&
            seen(screen_width - 1, screen_height - 1, colour(left + (int)size - 1, HEIGHT - 1));
    DbgPrint("[wallpaper] step 6: filled %d, the pixels %d\n", set, right);

    /* 7. Its name. */
    got = SystemParametersInfoW(SPI_GETDESKWALLPAPER, MAX_PATH, name, 0);
    SystemParametersInfoW(SPI_GETDESKWALLPAPER, 8, small, 0);
    size = sizeof stored;
    query_value(desktop_key, L"Wallpaper", 0, &type, stored, &size);
    DbgPrint("[wallpaper] step 7: %d, the name %d, cut %d, in the registry %d\n", got, same_text(name, PICTURE),
             same_text(small, L"C:\\WIND"), type == REG_SZ && same_text(stored, PICTURE));

    /* 8. Refused: nothing changes. */
    set = show(L"0", L"2", 4, 0);
    missing = SystemParametersInfoW(SPI_SETDESKWALLPAPER, 0, L"C:\\WINDOWS\\NONE.BMP", SPIF_UPDATEINIFILE);
    error_missing = GetLastError();
    text = SystemParametersInfoW(SPI_SETDESKWALLPAPER, 0, (void *)TEXT, SPIF_UPDATEINIFILE);
    error_text = GetLastError();
    cut = SystemParametersInfoW(SPI_SETDESKWALLPAPER, 0, (void *)CUT, SPIF_UPDATEINIFILE);
    error_cut = GetLastError();
    SystemParametersInfoW(SPI_GETDESKWALLPAPER, MAX_PATH, name, 0);
    size = sizeof stored;
    query_value(desktop_key, L"Wallpaper", 0, &type, stored, &size);
    DbgPrint("[wallpaper] step 8: missing %d (%lu), not a bitmap %d (%lu), cut short %d (%lu), kept %d\n", missing,
             error_missing, text, error_text, cut, error_cut,
             set && same_text(name, PICTURE) && same_text(stored, PICTURE) && seen(0, 0, colour(0, 0)));

    /* 9. In a memory DC. */
    memory = CreateCompatibleDC(screen);
    SelectObject(memory, CreateCompatibleBitmap(screen, screen_width / 2, 16));
    got = PaintDesktop(memory);
    x = screen_width / 2 - 1;
    DbgPrint("[wallpaper] step 9: PaintDesktop %d, the pixels %d\n", got,
             GetPixel(memory, 0, 0) == colour(0, 0) && GetPixel(memory, x, 15) == colour(x * WIDTH / screen_width, 0));

    /* 10. None again. */
    set = SystemParametersInfoW(SPI_SETDESKWALLPAPER, 0, L"", SPIF_UPDATEINIFILE);
    SystemParametersInfoW(SPI_GETDESKWALLPAPER, MAX_PATH, name, 0);
    size = sizeof stored;
    query_value(desktop_key, L"Wallpaper", 0, &type, stored, &size);
    DbgPrint("[wallpaper] step 10: %d, no name %d, none in the registry %d, the desktop's colour %d\n", set,
             name[0] == 0, stored[0] == 0,
             seen(0, 0, desktop_colour) && seen(screen_width / 2, screen_height / 2, desktop_colour));

    DbgPrint("[wallpaper] done\n");
    ExitProcess(0);
    return 0;
}
