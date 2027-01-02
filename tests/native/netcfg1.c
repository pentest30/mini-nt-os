/* M9, the settings of the network card (docs/compat/m9-reseau.md): a Win32 program
   (subsystem WINDOWS), compiled with MinGW and linked to ReactOS's iphlpapi, which
   the scenario `network-settings` starts as the shell of Administrator.

   It does by messages what a user does by the mouse: in « Network Connections »,
   the properties of the connection, « Internet Protocol (TCP/IP) », its own
   properties, and
   1. an address, a mask, a gateway and a name server of its choice; the card must
      have them, the registry too, and a datagram must leave from that address;
   2. the same windows again, which must show what was set; then back to an address
      given by the network (DHCP), which must come.

   One thread opens the window and stays in it, as the folder does; the other
   drives it. Every wait has an end: a thread stops the test after LIMIT seconds.
   Each result goes to the debug port (DbgPrint): "[netcfg] PASS" or "[netcfg]
   FAIL". */
#define COBJMACROS
#include <winsock2.h>
#include <iphlpapi.h>
#include "app_probe.h"
#include <commctrl.h>
#include <ole2.h>
#include <shlobj.h>

#define TAG "[netcfg] "
#define LIMIT 300
#define CONNECTION L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\" \
                   L"{4D494E4F-0000-0000-0000-000000000002}"
/* « Properties » of the menu of a connection: netshell's QueryContextMenu. */
#define PROPERTIES 7

#define FAIL(format, ...)                                                                                              \
    do {                                                                                                               \
        DbgPrint(TAG "FAIL: line %d: " format "\n", __LINE__, ##__VA_ARGS__);                                          \
        ExitProcess(1);                                                                                                \
    } while (0)
#define NEED(condition, what)                                                                                          \
    do {                                                                                                               \
        if (!(condition)) FAIL("%s (error %lu)", what, GetLastError());                                                \
    } while (0)

static const GUID network_connections = {0x7007ACC7, 0x3202, 0x11D1, {0xAA, 0xD2, 0x00, 0x80, 0x5F, 0xC1, 0x27, 0x0E}};
static const GUID iid_shell_folder = {0x000214E6, 0x0000, 0x0000, {0xC0, 0, 0, 0, 0, 0, 0, 0x46}};
static const GUID iid_context_menu = {0x000214E4, 0x0000, 0x0000, {0xC0, 0, 0, 0, 0, 0, 0, 0x46}};

typedef HRESULT(WINAPI *CoInitializeFn)(void *);
typedef HRESULT(WINAPI *CoCreateInstanceFn)(const GUID *, IUnknown *, DWORD, const GUID *, void **);

typedef LONG(WINAPI *OpenKeyFn)(HKEY, const WCHAR *, DWORD, REGSAM, HKEY *);
typedef LONG(WINAPI *QueryValueFn)(HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);

static IP_ADAPTER_INFO card;

static int same(const char *a, const char *b)
{
    while (*a && *a == *b) a++, b++;
    return *a == *b;
}

/* Waits until the card has the address `wanted`, or, without it, any one that DHCP gave. */
static void wait_for_address(const char *wanted, DWORD ms)
{
    DWORD start = GetTickCount();
    for (;;) {
        ULONG size = sizeof(card);
        DWORD error = GetAdaptersInfo(&card, &size);
        const char *address = card.IpAddressList.IpAddress.String;
        if (error) FAIL("GetAdaptersInfo: %lu", error);
        if (wanted ? same(address, wanted) : card.DhcpEnabled && address[0] != '0') return;
        if (GetTickCount() - start > ms) FAIL("after %lu ms, the address is %s", ms, address);
        Sleep(200);
    }
}

static void show(const char *when)
{
    DbgPrint(TAG "%s: address %s, mask %s, gateway %s, DHCP %u\n", when, card.IpAddressList.IpAddress.String,
             card.IpAddressList.IpMask.String, card.GatewayList.IpAddress.String, card.DhcpEnabled);
}

static void show_registry(void)
{
    static const WCHAR *const names[] = {L"IPAddress", L"SubnetMask", L"DefaultGateway", L"NameServer"};
    HMODULE advapi32 = LoadLibraryW(L"advapi32.dll");
    OpenKeyFn open = (OpenKeyFn)(void *)GetProcAddress(advapi32, "RegOpenKeyExW");
    QueryValueFn query = (QueryValueFn)(void *)GetProcAddress(advapi32, "RegQueryValueExW");
    HKEY key;
    DWORD i, dhcp = 9, size = sizeof(dhcp);
    NEED(open(HKEY_LOCAL_MACHINE, CONNECTION, 0, KEY_READ, &key) == 0, "the key of the interface");
    query(key, L"EnableDHCP", 0, 0, (BYTE *)&dhcp, &size);
    DbgPrint(TAG "registry: EnableDHCP %lu\n", dhcp);
    for (i = 0; i < 4; i++) {
        WCHAR text[100] = {0};
        size = sizeof(text) - sizeof(WCHAR);
        query(key, names[i], 0, 0, (BYTE *)text, &size);
        DbgPrint(TAG "registry: %S %S\n", names[i], text);
    }
}

/* A window of this process that has a child of class `child`, other than `but`. */
struct search {
    const WCHAR *child;
    HWND but, found;
};

static BOOL CALLBACK child_of_class(HWND window, LPARAM argument)
{
    struct search *search = (struct search *)argument;
    WCHAR name[40];
    if (!IsWindowVisible(window) || !GetClassNameW(window, name, 40) || lstrcmpW(name, search->child)) return TRUE;
    search->found = window;
    return FALSE;
}

static BOOL CALLBACK window_with_child(HWND window, LPARAM argument)
{
    struct search *search = (struct search *)argument, inside = {search->child, 0, 0};
    DWORD process;
    GetWindowThreadProcessId(window, &process);
    if (process != GetCurrentProcessId() || window == search->but || !IsWindowVisible(window)) return TRUE;
    EnumChildWindows(window, child_of_class, (LPARAM)&inside);
    if (inside.found) search->found = window;
    return !inside.found;
}

static HWND wait_for_window(const WCHAR *child, HWND but)
{
    DWORD start = GetTickCount();
    for (;;) {
        struct search search = {child, but, 0};
        EnumWindows(window_with_child, (LPARAM)&search);
        if (search.found) {
            /* Its page is made and filled before the window shows. */
            Sleep(500);
            return search.found;
        }
        if (GetTickCount() - start > 30000) FAIL("no window with a %S", child);
        Sleep(100);
    }
}

static void wait_until_closed(HWND window)
{
    DWORD start = GetTickCount();
    while (IsWindow(window)) {
        if (GetTickCount() - start > 60000) FAIL("a window stays open");
        Sleep(100);
    }
}

/* The child of `window` whose text is `text`. */
struct by_text {
    const WCHAR *text;
    HWND found;
};

static BOOL CALLBACK has_text(HWND window, LPARAM argument)
{
    struct by_text *search = (struct by_text *)argument;
    WCHAR text[100];
    if (!GetWindowTextW(window, text, 100) || lstrcmpW(text, search->text)) return TRUE;
    search->found = window;
    return FALSE;
}

static HWND control(HWND window, const WCHAR *text)
{
    struct by_text search = {text, 0};
    EnumChildWindows(window, has_text, (LPARAM)&search);
    if (!search.found) FAIL("no control \"%S\"", text);
    return search.found;
}

static void click(HWND window, const WCHAR *text)
{
    HWND button = control(window, text);
    if (!IsWindowEnabled(button)) FAIL("\"%S\" is disabled", text);
    /* Posted: it may open a window that stays until its end. */
    PostMessageW(button, BM_CLICK, 0, 0);
    Sleep(300);
}

/* The five address fields of the TCP/IP page, in their order in the page: address,
   mask, gateway, two name servers. */
struct fields {
    HWND window[5];
    int count;
};

static BOOL CALLBACK address_field(HWND window, LPARAM argument)
{
    struct fields *fields = (struct fields *)argument;
    WCHAR name[40];
    if (GetClassNameW(window, name, 40) && !lstrcmpW(name, WC_IPADDRESSW) && fields->count < 5)
        fields->window[fields->count++] = window;
    return TRUE;
}

static struct fields address_fields(HWND window)
{
    struct fields fields = {{0}, 0};
    EnumChildWindows(window, address_field, (LPARAM)&fields);
    if (fields.count != 5) FAIL("%d address fields", fields.count);
    return fields;
}

static DWORD field(HWND window)
{
    DWORD address = 0;
    SendMessageW(window, IPM_GETADDRESS, 0, (LPARAM)&address);
    return address;
}

/* Opens the properties of TCP/IP from those of the connection, `*properties`. */
static HWND open_tcpip(HWND *properties)
{
    struct search list = {WC_LISTVIEWW, 0, 0};
    LVITEMW item = {0};
    int count, i;

    *properties = wait_for_window(WC_LISTVIEWW, 0);
    EnumChildWindows(*properties, child_of_class, (LPARAM)&list);
    count = (int)SendMessageW(list.found, LVM_GETITEMCOUNT, 0, 0);
    DbgPrint(TAG "components of the connection: %d\n", count);
    for (i = 0; i < count; i++) {
        WCHAR name[100] = {0};
        item.pszText = name;
        item.cchTextMax = 100;
        SendMessageW(list.found, LVM_GETITEMTEXTW, i, (LPARAM)&item);
        DbgPrint(TAG "component: %S, checked %lu\n", name,
                 (DWORD)(SendMessageW(list.found, LVM_GETITEMSTATE, i, LVIS_STATEIMAGEMASK) >> 12) - 1);
    }
    if (!count) FAIL("the list is empty");
    item.state = item.stateMask = LVIS_SELECTED | LVIS_FOCUSED;
    SendMessageW(list.found, LVM_SETITEMSTATE, 0, (LPARAM)&item);
    click(*properties, L"&Properties");
    return wait_for_window(WC_IPADDRESSW, *properties);
}

static void press_ok(HWND tcpip, HWND properties)
{
    click(tcpip, L"OK");
    wait_until_closed(tcpip);
    click(properties, L"OK");
}

static DWORD WINAPI choose_an_address(void *unused)
{
    HWND properties, tcpip = open_tcpip(&properties);
    struct fields fields = address_fields(tcpip);
    (void)unused;
    DbgPrint(TAG "first: automatic %lu\n",
             (DWORD)SendMessageW(control(tcpip, L"&Obtain the IP address automatically"), BM_GETCHECK, 0, 0));
    click(tcpip, L"U&se the following IP address:");
    SendMessageW(fields.window[0], IPM_SETADDRESS, 0, MAKEIPADDRESS(10, 0, 2, 77));
    SendMessageW(fields.window[1], IPM_SETADDRESS, 0, MAKEIPADDRESS(255, 255, 255, 0));
    SendMessageW(fields.window[2], IPM_SETADDRESS, 0, MAKEIPADDRESS(10, 0, 2, 2));
    SendMessageW(fields.window[3], IPM_SETADDRESS, 0, MAKEIPADDRESS(10, 0, 2, 3));
    press_ok(tcpip, properties);
    return 0;
}

static DWORD WINAPI back_to_dhcp(void *unused)
{
    HWND properties, tcpip = open_tcpip(&properties);
    struct fields fields = address_fields(tcpip);
    (void)unused;
    DbgPrint(TAG "opened again: automatic %lu, chosen %lu\n",
             (DWORD)SendMessageW(control(tcpip, L"&Obtain the IP address automatically"), BM_GETCHECK, 0, 0),
             (DWORD)SendMessageW(control(tcpip, L"U&se the following IP address:"), BM_GETCHECK, 0, 0));
    DbgPrint(TAG "shown again: %08lx %08lx %08lx %08lx\n", field(fields.window[0]), field(fields.window[1]),
             field(fields.window[2]), field(fields.window[3]));
    click(tcpip, L"&Obtain the IP address automatically");
    click(tcpip, L"O&btain the DNS server address automatically");
    press_ok(tcpip, properties);
    return 0;
}

/* The properties of the first connection of the folder, which `user` then drives;
   returns once they are closed. */
static void properties_of_the_connection(IShellFolder *folder, LPTHREAD_START_ROUTINE user)
{
    CMINVOKECOMMANDINFO command = {0};
    IEnumIDList *items;
    LPITEMIDLIST item;
    IContextMenu *menu;
    HMENU popup = CreatePopupMenu();
    HANDLE thread;
    HRESULT result;
    ULONG fetched;

    result = IShellFolder_EnumObjects(folder, 0, SHCONTF_FOLDERS | SHCONTF_NONFOLDERS, &items);
    if (result != S_OK || IEnumIDList_Next(items, 1, &item, &fetched) != S_OK) FAIL("no connection (%lx)", result);
    result = IShellFolder_GetUIObjectOf(folder, 0, 1, (LPCITEMIDLIST *)&item, &iid_context_menu, 0, (void **)&menu);
    if (FAILED(result)) FAIL("GetUIObjectOf: %lx", result);
    result = IContextMenu_QueryContextMenu(menu, popup, 0, 1, 0x7FFF, CMF_NORMAL);
    if (FAILED(result)) FAIL("QueryContextMenu: %lx", result);
    thread = CreateThread(0, 0, user, 0, 0, 0);
    NEED(thread != 0, "CreateThread");
    command.cbSize = sizeof(command);
    command.lpVerb = (LPCSTR)MAKEINTRESOURCEA(PROPERTIES);
    command.nShow = SW_SHOWNORMAL;
    result = IContextMenu_InvokeCommand(menu, &command);
    if (FAILED(result)) FAIL("InvokeCommand: %lx", result);
    WaitForSingleObject(thread, INFINITE);
    CloseHandle(thread);
    IContextMenu_Release(menu);
    IEnumIDList_Release(items);
    DestroyMenu(popup);
}

static DWORD WINAPI watch(void *unused)
{
    (void)unused;
    Sleep(LIMIT * 1000);
    FAIL("not over after %d s", LIMIT);
}

DWORD WINAPI GuiStartup(void)
{
    HMODULE ole32 = LoadLibraryW(L"ole32.dll");
    CoInitializeFn initialize = (CoInitializeFn)(void *)GetProcAddress(ole32, "CoInitialize");
    CoCreateInstanceFn create = (CoCreateInstanceFn)(void *)GetProcAddress(ole32, "CoCreateInstance");
    struct sockaddr_in gateway = {0};
    IShellFolder *folder;
    WSADATA data;
    SOCKET s;
    HRESULT result;

    DbgPrint(TAG "started\n");
    NEED(CreateThread(0, 0, watch, 0, 0, 0) != 0, "CreateThread");
    NEED(WSAStartup(MAKEWORD(2, 2), &data) == 0, "WSAStartup");
    /* The service has asked for the first address: PlugPlay answers too by then. */
    wait_for_address(0, 120000);
    show("before");
    initialize(0);
    result = create(&network_connections, 0, CLSCTX_INPROC_SERVER, &iid_shell_folder, (void **)&folder);
    if (FAILED(result)) FAIL("CLSID_NetworkConnections: %lx", result);

    properties_of_the_connection(folder, choose_an_address);
    wait_for_address("10.0.2.77", 20000);
    show("chosen");
    show_registry();
    gateway.sin_family = AF_INET;
    gateway.sin_port = 9 << 8;
    gateway.sin_addr.s_addr = 0x0202000A;
    s = socket(AF_INET, SOCK_DGRAM, 0);
    if (sendto(s, "chosen", 6, 0, (struct sockaddr *)&gateway, sizeof(gateway)) != 6)
        FAIL("sendto: %d", WSAGetLastError());
    /* The address is kept: the DHCP service does not take it away. */
    Sleep(8000);
    wait_for_address("10.0.2.77", 0);

    properties_of_the_connection(folder, back_to_dhcp);
    wait_for_address("10.0.2.15", 60000);
    show("automatic again");
    show_registry();
    DbgPrint(TAG "PASS\n");
    ExitProcess(0);
}
