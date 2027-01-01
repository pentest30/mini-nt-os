/*
 * MINOWIFI.EXE, « Wireless networks »: Mino's program that lists the wireless
 * networks in range, asks for a network's key and connects to it. ReactOS's
 * own tool (wlanconf) is for the command line and knows no WPA2.
 *
 * The window asks a `Station` for everything and polls its status: nothing of
 * the card is in the window. There are two stations today:
 * - none: a PC without a card that Mino can use, which the window says. It is
 *   what the program uses until the driver of the Dell's card
 *   (drivers/net/rtw8852be) can transmit;
 * - simulated, only with the argument /demo: invented networks, to draw and
 *   test the window. The right key of each is « motdepasse », Voisin-5 never
 *   answers, and nothing is saved.
 *
 * The texts are in English, and in French when the user's language is French
 * (/demo:fr and /demo:en choose one).
 *
 * Each change of state goes to the debug port (DbgPrint), where the scenario
 * `wifi-window` looks for it; a key never does.
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
 * -nostdlib, entry point GuiStartup.
 */

#define UNICODE
#define _UNICODE
#define _WIN32_WINNT 0x0501
#define _WIN32_IE 0x0600
#include <windows.h>
#include <commctrl.h>

ULONG __cdecl DbgPrint(const char *format, ...);

/* The manifest (resource type 24, id 1, language neutral), which asks for
 * version 6 of comctl32, whose controls a visual style draws. Written here as
 * a resource directory: the other programs have no resource, and a resource
 * compiler would be one more tool for the build. */
__asm__(".section .rsrc,\"dr\"\n"
        "minowifi_rsrc:\n"
        ".long 0, 0, 0\n .word 0, 1\n .long 24, 0x80000018\n"
        ".long 0, 0, 0\n .word 0, 1\n .long 1, 0x80000030\n"
        ".long 0, 0, 0\n .word 0, 1\n .long 0, 0x48\n"
        ".rva minowifi_manifest\n .long minowifi_manifest_end - minowifi_manifest, 0, 0\n"
        "minowifi_manifest:\n"
        ".ascii \"<assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'>\"\n"
        ".ascii \"<assemblyIdentity type='win32' name='Mino.Wifi' version='1.0.0.0' processorArchitecture='x86'/>\"\n"
        ".ascii \"<dependency><dependentAssembly><assemblyIdentity type='win32' \"\n"
        ".ascii \"name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='x86' \"\n"
        ".ascii \"publicKeyToken='6595b64144ccf1df' language='*'/></dependentAssembly></dependency></assembly>\"\n"
        "minowifi_manifest_end:\n"
        ".balign 4\n"
        ".text\n");

/* ---- The station: what the window knows of the card. ---- */

enum security { SECURITY_OPEN, SECURITY_WPA2, SECURITY_UNSUPPORTED };
enum state { STATE_NO_CARD, STATE_IDLE, STATE_CONNECTING, STATE_CONNECTED };
enum step { STEP_JOIN, STEP_KEY, STEP_ADDRESS, STEPS };
enum failure { FAILURE_NONE, FAILURE_KEY, FAILURE_NO_ANSWER };

#define NAME_MAX 33
#define KEY_MAX 65
#define NETWORKS_MAX 32

struct network {
    WCHAR name[NAME_MAX];
    enum security security;
    int channel;
    int signal; /* dBm */
};

struct status {
    enum state state;
    BOOL scanning;
    UINT scans; /* scans finished: the list is new when it changes */
    enum step step;
    enum failure failure; /* of the last connection */
    WCHAR name[NAME_MAX]; /* of the network joined or being joined */
    WCHAR address[16];
};

struct station {
    void (*status)(struct status *status);
    void (*scan)(void);
    UINT (*networks)(struct network *networks, UINT room);
    void (*connect)(const struct network *network, const WCHAR *key, BOOL at_startup);
    void (*disconnect)(void);
};

void *memset(void *destination, int value, unsigned int count)
{
    volatile BYTE *to = destination;
    while (count--)
        *to++ = (BYTE)value;
    return destination;
}

void *memcpy(void *destination, const void *source, unsigned int count)
{
    volatile BYTE *to = destination;
    const BYTE *from = source;
    while (count--)
        *to++ = *from++;
    return destination;
}

static BOOL same(const WCHAR *a, const WCHAR *b)
{
    while (*a && *a == *b)
        a++, b++;
    return *a == *b;
}

static const WCHAR *find(const WCHAR *text, const WCHAR *what)
{
    for (; *text; text++) {
        int i = 0;
        while (what[i] && text[i] == what[i])
            i++;
        if (!what[i])
            return text;
    }
    return NULL;
}

/* No card. */

static void none_status(struct status *status)
{
    memset(status, 0, sizeof *status);
    status->state = STATE_NO_CARD;
}
static void none_nothing(void) {}
static UINT none_networks(struct network *networks, UINT room)
{
    (void)networks, (void)room;
    return 0;
}
static void none_connect(const struct network *network, const WCHAR *key, BOOL at_startup)
{
    (void)network, (void)key, (void)at_startup;
}
static const struct station NO_CARD = { none_status, none_nothing, none_networks, none_connect, none_nothing };

/* The simulated card. */

#define DEMO_SCAN_MS 1000
#define DEMO_STEP_MS 800

static const struct network DEMO_NETWORKS[] = {
    { L"Atelier", SECURITY_WPA2, 1, -61 },          { L"Voisin-5", SECURITY_WPA2, 6, -81 },
    { L"Maison", SECURITY_WPA2, 7, -48 },           { L"Cafe-du-Port", SECURITY_OPEN, 11, -70 },
    { L"Bureau-3", SECURITY_UNSUPPORTED, 13, -84 },
};

static struct status demo;
static DWORD demo_scan_start, demo_step_start;
static BOOL demo_key_right;

static void demo_status(struct status *status)
{
    DWORD now = GetTickCount();
    if (demo.scanning && now - demo_scan_start >= DEMO_SCAN_MS) {
        demo.scanning = FALSE;
        demo.scans++;
    }
    if (demo.state == STATE_CONNECTING && now - demo_step_start >= DEMO_STEP_MS) {
        demo_step_start = now;
        if (demo.step == STEP_JOIN && same(demo.name, L"Voisin-5")) {
            demo.state = STATE_IDLE;
            demo.failure = FAILURE_NO_ANSWER;
        } else if (demo.step == STEP_KEY && !demo_key_right) {
            demo.state = STATE_IDLE;
            demo.failure = FAILURE_KEY;
        } else if (demo.step == STEP_ADDRESS) {
            demo.state = STATE_CONNECTED;
            lstrcpyW(demo.address, L"192.168.1.24");
        } else {
            demo.step++;
        }
    }
    *status = demo;
}
static void demo_scan(void)
{
    demo.scanning = TRUE;
    demo_scan_start = GetTickCount();
}
static UINT demo_networks(struct network *networks, UINT room)
{
    UINT count = 0;
    for (; count < room && count < ARRAYSIZE(DEMO_NETWORKS); count++)
        networks[count] = DEMO_NETWORKS[count];
    return count;
}
static void demo_connect(const struct network *network, const WCHAR *key, BOOL at_startup)
{
    (void)at_startup;
    demo.state = STATE_CONNECTING;
    demo.failure = FAILURE_NONE;
    demo.step = STEP_JOIN;
    lstrcpyW(demo.name, network->name);
    demo_key_right = network->security == SECURITY_OPEN || same(key, L"motdepasse");
    demo_step_start = GetTickCount();
}
static void demo_disconnect(void)
{
    demo.state = STATE_IDLE;
    demo.failure = FAILURE_NONE;
}
static const struct station DEMO = { demo_status, demo_scan, demo_networks, demo_connect, demo_disconnect };

/* ---- The texts. ---- */

enum text {
    T_TITLE, T_NOT_CONNECTED, T_CONNECTING, T_CONNECTED, T_NO_CARD, T_NO_CARD_MORE, T_SEARCHING, T_CHOSEN, T_CHOOSE,
    T_NOTHING_FOUND, T_ADDRESS, T_IN_RANGE, T_REFRESH, T_NAME, T_SECURITY, T_CHANNEL, T_SIGNAL, T_OPEN, T_UNSUPPORTED,
    T_WEAK, T_FAIR, T_GOOD, T_EXCELLENT, T_KEY, T_SHOW_KEY, T_AT_STARTUP, T_CONNECT, T_DISCONNECT, T_CLOSE, T_CANCEL,
    T_STEP_JOIN, T_STEP_KEY, T_STEP_ADDRESS, T_WRONG_KEY, T_NO_ANSWER, T_OPEN_NOTE, T_UNSUPPORTED_NOTE, T_KEY_SIGNS,
    T_WILL_RECONNECT, T_WILL_NOT_RECONNECT, TEXTS
};

static const WCHAR *const ENGLISH[TEXTS] = {
    [T_TITLE] = L"Wireless networks",
    [T_NOT_CONNECTED] = L"Not connected",
    [T_CONNECTING] = L"Connecting to ",
    [T_CONNECTED] = L"Connected to ",
    [T_NO_CARD] = L"No wireless card",
    [T_NO_CARD_MORE] = L"Mino found no wireless card that it can use.",
    [T_SEARCHING] = L"Looking for networks\x2026",
    [T_CHOSEN] = L"The chosen network is ",
    [T_CHOOSE] = L"Choose a network in the list.",
    [T_NOTHING_FOUND] = L"No network in range.",
    [T_ADDRESS] = L"Address ",
    [T_IN_RANGE] = L"Networks in range:",
    [T_REFRESH] = L"&Refresh",
    [T_NAME] = L"Name",
    [T_SECURITY] = L"Security",
    [T_CHANNEL] = L"Channel",
    [T_SIGNAL] = L"Signal",
    [T_OPEN] = L"Open",
    [T_UNSUPPORTED] = L"Not supported",
    [T_WEAK] = L"Weak",
    [T_FAIR] = L"Fair",
    [T_GOOD] = L"Good",
    [T_EXCELLENT] = L"Excellent",
    [T_KEY] = L"Network &key:",
    [T_SHOW_KEY] = L"&Show the key",
    [T_AT_STARTUP] = L"Connect to this network at s&tartup",
    [T_CONNECT] = L"&Connect",
    [T_DISCONNECT] = L"&Disconnect",
    [T_CLOSE] = L"Close",
    [T_CANCEL] = L"Cancel",
    [T_STEP_JOIN] = L"Joining the network\x2026",
    [T_STEP_KEY] = L"Checking the key\x2026",
    [T_STEP_ADDRESS] = L"Asking for an address\x2026",
    [T_WRONG_KEY] = L"The key is not the right one. Check the capital letters, then type it again.",
    [T_NO_ANSWER] = L"The network does not answer. Move closer to it, then try again.",
    [T_OPEN_NOTE] = L"Open network: anyone in range can read what is not encrypted.",
    [T_UNSUPPORTED_NOTE] = L"This network asks for a security that Mino does not know yet (WPA3 only, WEP or a "
                           L"company account).",
    [T_KEY_SIGNS] = L"A key has 8 to 63 letters, digits and signs, without accents, or 64 digits from 0 to F.",
    [T_WILL_RECONNECT] = L"Mino will connect to this network again at the next startup.",
    [T_WILL_NOT_RECONNECT] = L"Mino will not connect to this network at startup.",
};

static const WCHAR *const FRENCH[TEXTS] = {
    [T_TITLE] = L"Réseaux sans fil",
    [T_NOT_CONNECTED] = L"Non connecté",
    [T_CONNECTING] = L"Connexion à ",
    [T_CONNECTED] = L"Connecté à ",
    [T_NO_CARD] = L"Pas de carte sans fil",
    [T_NO_CARD_MORE] = L"Mino n'a pas trouvé de carte sans fil qu'il sache utiliser.",
    [T_SEARCHING] = L"Recherche des réseaux\x2026",
    [T_CHOSEN] = L"Le réseau choisi est ",
    [T_CHOOSE] = L"Choisissez un réseau dans la liste.",
    [T_NOTHING_FOUND] = L"Aucun réseau à portée.",
    [T_ADDRESS] = L"Adresse ",
    [T_IN_RANGE] = L"Réseaux à portée :",
    [T_REFRESH] = L"Act&ualiser",
    [T_NAME] = L"Nom",
    [T_SECURITY] = L"Sécurité",
    [T_CHANNEL] = L"Canal",
    [T_SIGNAL] = L"Signal",
    [T_OPEN] = L"Ouvert",
    [T_UNSUPPORTED] = L"Non pris en charge",
    [T_WEAK] = L"Faible",
    [T_FAIR] = L"Moyen",
    [T_GOOD] = L"Bon",
    [T_EXCELLENT] = L"Excellent",
    [T_KEY] = L"&Clé du réseau :",
    [T_SHOW_KEY] = L"&Afficher la clé",
    [T_AT_STARTUP] = L"Se connecter à ce réseau au &démarrage",
    [T_CONNECT] = L"&Se connecter",
    [T_DISCONNECT] = L"Déco&nnecter",
    [T_CLOSE] = L"Fermer",
    [T_CANCEL] = L"Annuler",
    [T_STEP_JOIN] = L"Entrée dans le réseau\x2026",
    [T_STEP_KEY] = L"Vérification de la clé\x2026",
    [T_STEP_ADDRESS] = L"Demande d'une adresse\x2026",
    [T_WRONG_KEY] = L"La clé n'est pas la bonne. Vérifiez les majuscules, puis tapez-la de nouveau.",
    [T_NO_ANSWER] = L"Le réseau ne répond pas. Rapprochez-vous, puis essayez de nouveau.",
    [T_OPEN_NOTE] = L"Réseau ouvert : toute personne à portée peut lire ce qui n'est pas chiffré.",
    [T_UNSUPPORTED_NOTE] = L"Ce réseau demande une sécurité que Mino ne connaît pas encore (WPA3 seul, WEP ou compte "
                           L"d'entreprise).",
    [T_KEY_SIGNS] = L"Une clé a 8 à 63 lettres, chiffres et signes, sans accent, ou 64 chiffres de 0 à F.",
    [T_WILL_RECONNECT] = L"Mino se reconnectera à ce réseau au prochain démarrage.",
    [T_WILL_NOT_RECONNECT] = L"Mino ne se reconnectera pas à ce réseau au démarrage.",
};

/* ---- The window. ---- */

/* Connect and Close carry the numbers of Enter and Escape (IsDialogMessage). */
enum { ID_CONNECT = IDOK, ID_CLOSE = IDCANCEL, ID_LIST = 100, ID_KEY_LABEL, ID_KEY, ID_SHOW_KEY, ID_AT_STARTUP,
       ID_REFRESH, ID_DISCONNECT, ID_IN_RANGE, ID_STEP, ID_PROGRESS };

#define CLASS_NAME L"MinoWifi"
#define WIDTH 394
#define HEIGHT 392
#define MARGIN 13
#define INNER (WIDTH - 2 * MARGIN)
#define BANNER 57
#define PANEL 227 /* what depends on the chosen network starts here */
#define POLL_MS 150
#define HIDDEN_SIGN 0x2022 /* a bullet; the black circle is not in ReactOS's Tahoma */

#define BLUE RGB(0x1B, 0x6F, 0xD8)
#define PALE RGB(0xC3, 0xCF, 0xDF)
#define LINE RGB(0xA9, 0xB9, 0xCE)
#define NOTE_FILL RGB(0xE9, 0xF4, 0xFD)
#define NOTE_EDGE RGB(0x9D, 0xB8, 0xD3)
#define BAD_FILL RGB(0xFF, 0xEC, 0xE8)
#define BAD_EDGE RGB(0xD8, 0x3A, 0x22)

static const struct station *station = &NO_CARD;
static const WCHAR *const *text = ENGLISH;
static HWND window;
static HFONT font, title_font;
static struct status now;
static struct network networks[NETWORKS_MAX];
static UINT network_count;
static int chosen = -1;
static BOOL filling;         /* the list is being filled: its notifications say nothing */
static BOOL joined_at_start; /* the box as it was when the connection began */
static const WCHAR *message; /* under the list, or NULL */
static BOOL message_bad;
static RECT message_place;

static HWND item(int id) { return GetDlgItem(window, id); }

static int bars(int signal)
{
    return signal >= -55 ? 4 : signal >= -67 ? 3 : signal >= -75 ? 2 : 1;
}
static const WCHAR *signal_text(int signal) { return text[T_WEAK + bars(signal) - 1]; }

static void fill(HDC dc, int left, int top, int right, int bottom, COLORREF color)
{
    RECT place = { left, top, right, bottom };
    HBRUSH brush = CreateSolidBrush(color);
    FillRect(dc, &place, brush);
    DeleteObject(brush);
}

/* Four bars, `lit` of them in `color`, in a square of `size` at (x, y). */
static void draw_bars(HDC dc, int x, int y, int size, int lit, COLORREF color, COLORREF off)
{
    int step = size / 4, width = step - (size >= 24 ? 2 : 1);
    for (int i = 0; i < 4; i++)
        fill(dc, x + i * step, y + size - (i + 1) * step, x + i * step + width, y + size, i < lit ? color : off);
}

/* The key as WPA2 takes it: 8 to 63 printable ASCII characters, or 64
 * hexadecimal digits. */
enum key_check { KEY_TOO_SHORT, KEY_RIGHT_FORM, KEY_WRONG_FORM };
static enum key_check check_key(const WCHAR *key)
{
    int length = 0;
    BOOL hexadecimal = TRUE;
    for (; key[length]; length++) {
        WCHAR c = key[length];
        if (c < 32 || c > 126)
            return KEY_WRONG_FORM;
        hexadecimal &= (c >= '0' && c <= '9') || ((c | 32) >= 'a' && (c | 32) <= 'f');
    }
    if (length == 64 && !hexadecimal)
        return KEY_WRONG_FORM;
    return length < 8 ? KEY_TOO_SHORT : KEY_RIGHT_FORM;
}

static void place(int id, BOOL shown, int x, int y, int width, int height)
{
    HWND control = item(id);
    if (shown)
        MoveWindow(control, x, y, width, height, TRUE);
    /* A control that disappears or is grayed must not keep the keyboard. */
    else if (GetFocus() == control)
        SetFocus(item(ID_LIST));
    ShowWindow(control, shown ? SW_SHOWNA : SW_HIDE);
}

static void enable(int id, BOOL enabled)
{
    if (!enabled && GetFocus() == item(id))
        SetFocus(item(ID_LIST));
    EnableWindow(item(id), enabled);
}

static BOOL is_joined(int index)
{
    return index >= 0 && now.state == STATE_CONNECTED && same(networks[index].name, now.name);
}

/* Puts every control in the place and state that the station's status, the
 * chosen network and the typed key ask for. */
static void update(void)
{
    BOOL busy = now.state == STATE_CONNECTING, card = now.state != STATE_NO_CARD;
    const struct network *network = chosen >= 0 ? &networks[chosen] : NULL;
    BOOL joinable = network && !busy && !is_joined(chosen) && network->security != SECURITY_UNSUPPORTED;
    BOOL secured = joinable && network->security == SECURITY_WPA2;
    /* During a connection, only Cancel works: it takes the keyboard before the
     * others are hidden or grayed. */
    if (busy)
        SetFocus(item(ID_CLOSE));
    WCHAR key[KEY_MAX];
    GetWindowTextW(item(ID_KEY), key, KEY_MAX);
    enum key_check form = check_key(key);
    memset(key, 0, sizeof key);

    message = NULL;
    message_bad = FALSE;
    if (network && !busy) {
        if (is_joined(chosen))
            message = text[joined_at_start ? T_WILL_RECONNECT : T_WILL_NOT_RECONNECT];
        else if (now.failure != FAILURE_NONE && same(network->name, now.name))
            message = text[now.failure == FAILURE_KEY ? T_WRONG_KEY : T_NO_ANSWER], message_bad = TRUE;
        else if (network->security == SECURITY_UNSUPPORTED)
            message = text[T_UNSUPPORTED_NOTE];
        else if (network->security == SECURITY_OPEN)
            message = text[T_OPEN_NOTE];
        if (secured && form == KEY_WRONG_FORM)
            message = text[T_KEY_SIGNS], message_bad = TRUE;
    }

    int y = PANEL;
    SetRectEmpty(&message_place);
    if (message) {
        RECT lines = { 0, 0, INNER - 18, 0 };
        HDC dc = GetDC(window);
        HGDIOBJ old = SelectObject(dc, font);
        DrawTextW(dc, message, -1, &lines, DT_WORDBREAK | DT_CALCRECT | DT_NOPREFIX);
        SelectObject(dc, old);
        ReleaseDC(window, dc);
        SetRect(&message_place, MARGIN, y, WIDTH - MARGIN, y + lines.bottom + 14);
        y = message_place.bottom + 8;
    }
    place(ID_KEY_LABEL, secured, MARGIN, y + 4, 84, 16);
    place(ID_KEY, secured, MARGIN + 84, y, INNER - 84, 21);
    place(ID_SHOW_KEY, secured, MARGIN, y + 27, INNER, 17);
    if (secured)
        y += 48;
    place(ID_AT_STARTUP, joinable, MARGIN, y, INNER, 17);
    place(ID_STEP, busy, MARGIN, PANEL, INNER, 16);
    place(ID_PROGRESS, busy, MARGIN, PANEL + 22, INNER, 14);
    if (busy) {
        SetWindowTextW(item(ID_STEP), text[T_STEP_JOIN + now.step]);
        SendMessageW(item(ID_PROGRESS), PBM_SETPOS, (now.step + 1) * 100 / (STEPS + 1), 0);
    }
    place(ID_DISCONNECT, now.state == STATE_CONNECTED, WIDTH - MARGIN - 82, 17, 82, 23);

    enable(ID_REFRESH, card && !busy && !now.scanning);
    enable(ID_LIST, card && !busy);
    enable(ID_CONNECT, joinable && (!secured || form == KEY_RIGHT_FORM));
    SetWindowTextW(item(ID_CLOSE), text[busy ? T_CANCEL : T_CLOSE]);
    InvalidateRect(window, NULL, TRUE);
}

static void join(WCHAR *to, const WCHAR *first, const WCHAR *second)
{
    lstrcpyW(to, first);
    lstrcpyW(to + lstrlenW(to), second);
}

static void paint(HDC dc)
{
    WCHAR title[80], more[80];
    int lit = 0;
    lstrcpyW(title, text[T_NOT_CONNECTED]);
    if (now.state == STATE_NO_CARD) {
        lstrcpyW(title, text[T_NO_CARD]);
        lstrcpyW(more, text[T_NO_CARD_MORE]);
    } else if (now.state == STATE_CONNECTING) {
        join(title, text[T_CONNECTING], now.name);
        lstrcpyW(more, text[T_STEP_JOIN + now.step]);
        lit = now.step + 1;
    } else if (now.state == STATE_CONNECTED) {
        join(title, text[T_CONNECTED], now.name);
        join(more, text[T_ADDRESS], now.address);
        lit = 4;
        for (UINT i = 0; i < network_count; i++)
            if (same(networks[i].name, now.name))
                lit = bars(networks[i].signal);
    } else if (now.scanning) {
        lstrcpyW(more, text[T_SEARCHING]);
    } else if (chosen >= 0) {
        join(more, text[T_CHOSEN], networks[chosen].name);
        lstrcpyW(more + lstrlenW(more), L".");
    } else {
        lstrcpyW(more, text[network_count ? T_CHOOSE : T_NOTHING_FOUND]);
    }

    fill(dc, 0, 0, WIDTH, BANNER, GetSysColor(COLOR_WINDOW));
    fill(dc, 0, BANNER, WIDTH, BANNER + 1, LINE);
    draw_bars(dc, MARGIN, 13, 32, lit, BLUE, PALE);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, GetSysColor(COLOR_WINDOWTEXT));
    HGDIOBJ old = SelectObject(dc, title_font);
    RECT line = { MARGIN + 42, 13, WIDTH - MARGIN - (now.state == STATE_CONNECTED ? 90 : 0), 30 };
    DrawTextW(dc, title, -1, &line, DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
    SelectObject(dc, font);
    OffsetRect(&line, 0, 18);
    DrawTextW(dc, more, -1, &line, DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);

    if (message) {
        RECT box = message_place;
        fill(dc, box.left, box.top, box.right, box.bottom, message_bad ? BAD_EDGE : NOTE_EDGE);
        fill(dc, box.left + 1, box.top + 1, box.right - 1, box.bottom - 1, message_bad ? BAD_FILL : NOTE_FILL);
        InflateRect(&box, -9, -7);
        SetTextColor(dc, RGB(0, 0, 0));
        DrawTextW(dc, message, -1, &box, DT_WORDBREAK | DT_NOPREFIX);
    }
    SelectObject(dc, old);
}

/* A network of the list: its bars, then its four columns. */
static void draw_network(const DRAWITEMSTRUCT *draw)
{
    if (draw->itemID >= network_count)
        return;
    const struct network *network = &networks[draw->itemID];
    BOOL selected = (draw->itemState & ODS_SELECTED) != 0, usable = network->security != SECURITY_UNSUPPORTED;
    COLORREF color = GetSysColor(selected ? COLOR_HIGHLIGHTTEXT : usable ? COLOR_WINDOWTEXT : COLOR_GRAYTEXT);
    COLORREF back = GetSysColor(selected ? COLOR_HIGHLIGHT : COLOR_WINDOW);
    WCHAR channel[3] = { (WCHAR)('0' + network->channel / 10), (WCHAR)('0' + network->channel % 10), 0 };
    const WCHAR *columns[] = {
        network->name,
        network->security == SECURITY_WPA2 ? L"WPA2" : text[usable ? T_OPEN : T_UNSUPPORTED],
        network->channel < 10 ? channel + 1 : channel,
        signal_text(network->signal),
    };
    RECT row = draw->rcItem;
    fill(draw->hDC, row.left, row.top, row.right, row.bottom, back);
    draw_bars(draw->hDC, row.left + 5, row.top + 4, 12, bars(network->signal), selected ? color : BLUE,
              selected ? RGB(0x7F, 0xA3, 0xDB) : PALE);
    SetBkMode(draw->hDC, TRANSPARENT);
    SetTextColor(draw->hDC, color);
    for (int i = 0, x = row.left; i < 4; i++) {
        int width = (int)SendMessageW(draw->hwndItem, LVM_GETCOLUMNWIDTH, i, 0);
        RECT cell = { x + (i ? 6 : 24), row.top, x + width - 2, row.bottom };
        DrawTextW(draw->hDC, columns[i], -1, &cell, DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS);
        x += width;
    }
}

/* Takes the station's networks, the strongest first, those that Mino cannot
 * join last; the chosen one stays chosen if it is still there. */
static void take_networks(void)
{
    HWND list = item(ID_LIST);
    WCHAR before[NAME_MAX] = L"";
    if (chosen >= 0)
        lstrcpyW(before, networks[chosen].name);
    network_count = station->networks(networks, NETWORKS_MAX);
    for (UINT i = 1; i < network_count; i++)
        for (UINT j = i; j > 0; j--) {
            struct network *high = &networks[j - 1], *low = &networks[j], swapped;
            BOOL high_out = high->security == SECURITY_UNSUPPORTED, low_out = low->security == SECURITY_UNSUPPORTED;
            if (high_out == low_out ? high->signal >= low->signal : low_out)
                break;
            swapped = *high, *high = *low, *low = swapped;
        }

    filling = TRUE;
    SendMessageW(list, LVM_DELETEALLITEMS, 0, 0);
    chosen = network_count ? 0 : -1;
    for (UINT i = 0; i < network_count; i++) {
        LVITEMW entry = { .mask = LVIF_TEXT, .iItem = (int)i, .pszText = networks[i].name };
        SendMessageW(list, LVM_INSERTITEMW, 0, (LPARAM)&entry);
        if (same(networks[i].name, before))
            chosen = (int)i;
    }
    if (chosen >= 0) {
        LVITEMW entry = { .state = LVIS_SELECTED | LVIS_FOCUSED, .stateMask = LVIS_SELECTED | LVIS_FOCUSED };
        SendMessageW(list, LVM_SETITEMSTATE, chosen, (LPARAM)&entry);
        SendMessageW(list, LVM_ENSUREVISIBLE, chosen, FALSE);
    }
    filling = FALSE;
    /* A scroll bar takes its place from the last column. */
    RECT inside;
    GetClientRect(list, &inside);
    for (int i = 0; i < 3; i++)
        inside.right -= (int)SendMessageW(list, LVM_GETCOLUMNWIDTH, i, 0);
    SendMessageW(list, LVM_SETCOLUMNWIDTH, 3, inside.right);
    DbgPrint("[wifi] networks: %lu, the first %S, chosen %S\n", (ULONG)network_count,
             network_count ? networks[0].name : L"(none)", chosen >= 0 ? networks[chosen].name : L"(none)");
}

/* Reads the station's status; the window follows its changes only. */
static void poll(void)
{
    struct status last = now;
    BOOL ended = now.state == STATE_CONNECTING, key_wrong = FALSE;
    station->status(&now);
    ended &= now.state != STATE_CONNECTING;
    if (now.state == last.state && now.step == last.step && now.scanning == last.scanning && now.scans == last.scans &&
        now.failure == last.failure)
        return;
    if (now.scans != last.scans)
        take_networks();
    if (ended && now.failure == FAILURE_KEY) {
        key_wrong = TRUE;
        SetWindowTextW(item(ID_KEY), L"");
    }
    if (now.state == STATE_CONNECTED && last.state != STATE_CONNECTED)
        SetWindowTextW(item(ID_KEY), L"");
    update();
    if (ended)
        SetFocus(item(now.failure != FAILURE_NONE && IsWindowVisible(item(ID_KEY)) ? ID_KEY : ID_LIST));
    UpdateWindow(window);
    if (now.state != last.state || now.failure != last.failure) {
        if (now.state == STATE_CONNECTED)
            DbgPrint("[wifi] connected to %S, %S\n", now.name, now.address);
        else if (now.failure != FAILURE_NONE)
            DbgPrint("[wifi] failed: %S, %s\n", now.name, key_wrong ? "wrong key" : "no answer");
    }
}

static void choose(int index)
{
    if (filling || index == chosen)
        return;
    /* The key belongs to the network it was typed for. */
    chosen = index;
    SetWindowTextW(item(ID_KEY), L"");
    update();
    UpdateWindow(window);
    DbgPrint("[wifi] chosen: %S\n", networks[index].name);
}

static void connect_chosen(void)
{
    WCHAR key[KEY_MAX];
    if (!IsWindowEnabled(item(ID_CONNECT))) {
        /* Enter in the list, before the key is typed. */
        if (IsWindowVisible(item(ID_KEY)))
            SetFocus(item(ID_KEY));
        return;
    }
    GetWindowTextW(item(ID_KEY), key, KEY_MAX);
    joined_at_start = SendMessageW(item(ID_AT_STARTUP), BM_GETCHECK, 0, 0) == BST_CHECKED;
    DbgPrint("[wifi] connecting to %S, at startup too: %d\n", networks[chosen].name, joined_at_start);
    station->connect(&networks[chosen], key, joined_at_start);
    memset(key, 0, sizeof key);
    poll();
}

static void command(int id, int notification)
{
    switch (id) {
    case ID_CONNECT:
        connect_chosen();
        break;
    case ID_CLOSE:
        if (now.state == STATE_CONNECTING) {
            station->disconnect();
            poll();
            DbgPrint("[wifi] cancelled\n");
        } else {
            DestroyWindow(window);
        }
        break;
    case ID_DISCONNECT:
        station->disconnect();
        poll();
        DbgPrint("[wifi] disconnected\n");
        break;
    case ID_REFRESH:
        station->scan();
        poll();
        break;
    case ID_SHOW_KEY: {
        BOOL shown = SendMessageW(item(ID_SHOW_KEY), BM_GETCHECK, 0, 0) == BST_CHECKED;
        SendMessageW(item(ID_KEY), EM_SETPASSWORDCHAR, shown ? 0 : HIDDEN_SIGN, 0);
        InvalidateRect(item(ID_KEY), NULL, TRUE);
        break;
    }
    case ID_KEY:
        if (notification == EN_CHANGE && now.state != STATE_NO_CARD && item(ID_PROGRESS))
            update();
        break;
    }
}

static HWND create(const WCHAR *class_name, const WCHAR *caption, DWORD style, DWORD extended, int id)
{
    HWND control = CreateWindowExW(extended, class_name, caption, WS_CHILD | style, 0, 0, 10, 10, window,
                                   (HMENU)(INT_PTR)id, GetModuleHandleW(NULL), NULL);
    SendMessageW(control, WM_SETFONT, (WPARAM)font, FALSE);
    return control;
}

/* The controls, in the order of the Tab key. */
static void create_controls(void)
{
    static const int WIDTHS[4] = { 138, 112, 54, 60 };
    create(L"Static", text[T_IN_RANGE], WS_VISIBLE, 0, ID_IN_RANGE);
    HWND list = create(WC_LISTVIEWW, L"",
                       WS_VISIBLE | WS_TABSTOP | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_OWNERDRAWFIXED |
                           LVS_NOSORTHEADER,
                       WS_EX_CLIENTEDGE, ID_LIST);
    create(L"Static", text[T_KEY], 0, 0, ID_KEY_LABEL);
    create(L"Edit", L"", WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD, WS_EX_CLIENTEDGE, ID_KEY);
    create(L"Button", text[T_SHOW_KEY], WS_TABSTOP | BS_AUTOCHECKBOX, 0, ID_SHOW_KEY);
    create(L"Button", text[T_AT_STARTUP], WS_TABSTOP | BS_AUTOCHECKBOX, 0, ID_AT_STARTUP);
    create(L"Static", L"", 0, 0, ID_STEP);
    create(L"Button", text[T_CONNECT], WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON, 0, ID_CONNECT);
    create(L"Button", text[T_CLOSE], WS_VISIBLE | WS_TABSTOP, 0, ID_CLOSE);
    create(L"Button", text[T_REFRESH], WS_VISIBLE | WS_TABSTOP, 0, ID_REFRESH);
    create(L"Button", text[T_DISCONNECT], WS_TABSTOP, 0, ID_DISCONNECT);
    create(PROGRESS_CLASSW, L"", PBS_SMOOTH, 0, ID_PROGRESS);

    MoveWindow(item(ID_IN_RANGE), MARGIN, 72, 200, 16, FALSE);
    MoveWindow(item(ID_REFRESH), WIDTH - MARGIN - 78, 66, 78, 23, FALSE);
    MoveWindow(list, MARGIN, 94, INNER, 126, FALSE);
    MoveWindow(item(ID_CONNECT), WIDTH - MARGIN - 78 - 8 - 86, HEIGHT - 36, 86, 23, FALSE);
    MoveWindow(item(ID_CLOSE), WIDTH - MARGIN - 78, HEIGHT - 36, 78, 23, FALSE);
    SendMessageW(item(ID_KEY), EM_LIMITTEXT, KEY_MAX - 1, 0);
    SendMessageW(item(ID_KEY), EM_SETPASSWORDCHAR, HIDDEN_SIGN, 0);
    SendMessageW(item(ID_AT_STARTUP), BM_SETCHECK, BST_CHECKED, 0);
    SendMessageW(list, LVM_SETEXTENDEDLISTVIEWSTYLE, LVS_EX_FULLROWSELECT, LVS_EX_FULLROWSELECT);
    for (int i = 0; i < 4; i++) {
        LVCOLUMNW column = { .mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM, .cx = WIDTHS[i], .iSubItem = i };
        column.pszText = (WCHAR *)text[T_NAME + i];
        SendMessageW(list, LVM_INSERTCOLUMNW, i, (LPARAM)&column);
    }
}

static LRESULT CALLBACK window_procedure(HWND handle, UINT number, WPARAM wparam, LPARAM lparam)
{
    static HWND had_focus; /* when another window was activated */
    switch (number) {
    case WM_CREATE:
        window = handle;
        create_controls();
        return 0;
    case WM_MEASUREITEM:
        ((MEASUREITEMSTRUCT *)lparam)->itemHeight = 20;
        return TRUE;
    case WM_DRAWITEM:
        draw_network((const DRAWITEMSTRUCT *)lparam);
        return TRUE;
    case WM_NOTIFY: {
        const NMHDR *header = (const NMHDR *)lparam;
        const NMLISTVIEW *change = (const NMLISTVIEW *)lparam;
        if (header->idFrom == ID_LIST && header->code == LVN_ITEMCHANGED && (change->uChanged & LVIF_STATE) &&
            (change->uNewState & LVIS_SELECTED))
            choose(change->iItem);
        else if (header->idFrom == ID_LIST && header->code == NM_DBLCLK)
            connect_chosen();
        return 0;
    }
    case WM_COMMAND:
        command(LOWORD(wparam), HIWORD(wparam));
        return 0;
    case WM_TIMER:
        poll();
        return 0;
    case WM_ACTIVATE:
        /* DefWindowProc gives the keyboard to the window itself. */
        if (LOWORD(wparam) == WA_INACTIVE) {
            had_focus = GetFocus();
        } else if (!HIWORD(wparam)) {
            SetFocus(had_focus && IsWindowVisible(had_focus) && IsWindowEnabled(had_focus) ? had_focus : item(ID_LIST));
            return 0;
        }
        break;
    case DM_GETDEFID: {
        /* Enter presses the button that has the keyboard, Connect otherwise. */
        int focused = GetDlgCtrlID(GetFocus());
        BOOL button = focused == ID_CLOSE || focused == ID_REFRESH || focused == ID_DISCONNECT;
        return MAKELONG(button ? focused : ID_CONNECT, DC_HASDEFID);
    }
    case WM_PAINT: {
        PAINTSTRUCT painting;
        paint(BeginPaint(handle, &painting));
        EndPaint(handle, &painting);
        return 0;
    }
    case WM_DESTROY:
        KillTimer(handle, 1);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(handle, number, wparam, lparam);
}

/* The window's icon: the bars on a white tile, seen on a blue caption as on a
 * gray taskbar. */
static HICON make_icon(int size)
{
    HDC screen = GetDC(NULL), dc = CreateCompatibleDC(screen);
    ICONINFO icon = { .fIcon = TRUE };
    icon.hbmColor = CreateCompatibleBitmap(screen, size, size);
    icon.hbmMask = CreateBitmap(size, size, 1, 1, NULL);
    HGDIOBJ old = SelectObject(dc, icon.hbmMask);
    PatBlt(dc, 0, 0, size, size, BLACKNESS);
    SelectObject(dc, icon.hbmColor);
    fill(dc, 0, 0, size, size, BLUE);
    fill(dc, 1, 1, size - 1, size - 1, RGB(0xFF, 0xFF, 0xFF));
    draw_bars(dc, size / 8 + 1, size / 8, size * 3 / 4, 4, BLUE, PALE);
    SelectObject(dc, old);
    HICON made = CreateIconIndirect(&icon);
    DeleteObject(icon.hbmColor);
    DeleteObject(icon.hbmMask);
    DeleteDC(dc);
    ReleaseDC(NULL, screen);
    return made;
}

void __stdcall GuiStartup(void)
{
    const WCHAR *argument = find(GetCommandLineW(), L"/demo");
    BOOL french = PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_FRENCH;
    if (argument) {
        station = &DEMO;
        demo.state = STATE_IDLE;
        french = find(argument, L":fr") ? TRUE : find(argument, L":en") ? FALSE : french;
    }
    if (french)
        text = FRENCH;

    /* One window: a second start shows the first. */
    HWND already = FindWindowW(CLASS_NAME, NULL);
    if (already) {
        if (IsIconic(already))
            ShowWindow(already, SW_RESTORE);
        SetForegroundWindow(already);
        ExitProcess(0);
    }

    INITCOMMONCONTROLSEX controls = { sizeof controls, ICC_LISTVIEW_CLASSES | ICC_PROGRESS_CLASS };
    InitCommonControlsEx(&controls);
    NONCLIENTMETRICSW metrics = { .cbSize = sizeof metrics };
    SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof metrics, &metrics, 0);
    font = CreateFontIndirectW(&metrics.lfMessageFont);
    metrics.lfMessageFont.lfWeight = FW_BOLD;
    metrics.lfMessageFont.lfHeight = metrics.lfMessageFont.lfHeight * 13 / 11;
    title_font = CreateFontIndirectW(&metrics.lfMessageFont);

    WNDCLASSEXW class_info = { .cbSize = sizeof class_info, .lpfnWndProc = window_procedure };
    class_info.hInstance = GetModuleHandleW(NULL);
    class_info.hCursor = LoadCursorW(NULL, IDC_ARROW);
    class_info.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    class_info.lpszClassName = CLASS_NAME;
    class_info.hIcon = make_icon(32);
    class_info.hIconSm = make_icon(16);
    RegisterClassExW(&class_info);

    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
    RECT outside = { 0, 0, WIDTH, HEIGHT }, work;
    AdjustWindowRectEx(&outside, style, FALSE, 0);
    int width = outside.right - outside.left, height = outside.bottom - outside.top;
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    if (!CreateWindowExW(0, CLASS_NAME, text[T_TITLE], style, (work.left + work.right - width) / 2,
                         (work.top + work.bottom - height) / 2, width, height, NULL, NULL, class_info.hInstance, NULL)) {
        DbgPrint("[wifi] no window: error %lu\n", GetLastError());
        ExitProcess(1);
    }
    station->scan();
    station->status(&now);
    update();
    ShowWindow(window, SW_SHOWNORMAL);
    UpdateWindow(window);
    SetTimer(window, 1, POLL_MS, NULL);
    DbgPrint("[wifi] window shown, %s\n", argument ? "simulated networks" : "no card");

    MSG next;
    while (GetMessageW(&next, NULL, 0, 0) > 0)
        if (!IsDialogMessageW(window, &next)) {
            TranslateMessage(&next);
            DispatchMessageW(&next);
        }
    DbgPrint("[wifi] closed\n");
    ExitProcess(0);
}
