/*
 * M9, Winsock: a Win32 program (subsystem WINDOWS), compiled with MinGW and
 * linked to ReactOS's ws2_32, which the scenario `winsock` puts on the boot
 * disk in the place of winlogon.exe. It asks what a network program asks
 * first, one call after the other, so that one run shows how far each goes:
 *
 * - WSAStartup, and the protocols of Winsock's catalog (WSAEnumProtocolsW:
 *   the registry only);
 * - the computer's name, a service's port and a host's address (mswsock, the
 *   provider of names);
 * - a socket of each kind (msafd, which opens \Device\Afd\Endpoint).
 *
 * Each result goes to the debug port (DbgPrint), where the scenario looks
 * for it; the program ends with EXIT_STATUS.
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
 * -nostdlib, entry point GuiStartup.
 */

typedef unsigned short WORD;
typedef unsigned short WCHAR;
typedef unsigned int UINT;
typedef unsigned long DWORD;
typedef unsigned int SOCKET;

#define EXIT_STATUS 0x600D
#define INVALID_SOCKET ((SOCKET)~0)
#define AF_INET 2
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define SOCK_RAW 3
#define IPPROTO_ICMP 1

/* The i386 layouts of winsock2.h. */
typedef struct {
    WORD wVersion;
    WORD wHighVersion;
    char szDescription[257];
    char szSystemStatus[129];
    unsigned short iMaxSockets;
    unsigned short iMaxUdpDg;
    char *lpVendorInfo;
} WSADATA;

typedef struct {
    DWORD flags[5];
    unsigned char provider[16];
    DWORD catalog_entry;
    int chain_length;
    DWORD chain[7];
    int version;
    int address_family;
    int max_address;
    int min_address;
    int socket_type;
    int protocol;
    int max_offset;
    int byte_order;
    int security;
    DWORD message_size;
    DWORD reserved;
    WCHAR name[256];
} WSAPROTOCOL_INFOW;

_Static_assert(sizeof(WSAPROTOCOL_INFOW) == 628, "WSAPROTOCOL_INFOW");
_Static_assert(sizeof(WSADATA) == 400, "WSADATA");

typedef struct {
    char *h_name;
    char **h_aliases;
    short h_addrtype;
    short h_length;
    unsigned char **h_addr_list;
} HOSTENT;

typedef struct {
    char *s_name;
    char **s_aliases;
    short s_port;
    char *s_proto;
} SERVENT;

__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *format, ...);
__declspec(dllimport) void __stdcall ExitProcess(UINT code);
__declspec(dllimport) int __stdcall WSAStartup(WORD version, WSADATA *data);
__declspec(dllimport) int __stdcall WSACleanup(void);
__declspec(dllimport) int __stdcall WSAGetLastError(void);
__declspec(dllimport) int __stdcall WSAEnumProtocolsW(int *protocols, WSAPROTOCOL_INFOW *buffer, DWORD *size);
__declspec(dllimport) int __stdcall gethostname(char *name, int size);
__declspec(dllimport) HOSTENT *__stdcall gethostbyname(const char *name);
__declspec(dllimport) SERVENT *__stdcall getservbyname(const char *name, const char *protocol);
__declspec(dllimport) SOCKET __stdcall socket(int family, int type, int protocol);
__declspec(dllimport) int __stdcall closesocket(SOCKET socket);

static WSADATA data;
static WSAPROTOCOL_INFOW protocols[8];

static void try_socket(const char *kind, int type, int protocol)
{
    SOCKET s = socket(AF_INET, type, protocol);

    if (s == INVALID_SOCKET) {
        DbgPrint("[sock] socket %s: error %d\n", kind, WSAGetLastError());
        return;
    }
    DbgPrint("[sock] socket %s: opened\n", kind);
    DbgPrint("[sock] closesocket %s: %d\n", kind, closesocket(s));
}

static void names(void)
{
    static char name[256];
    HOSTENT *host;
    SERVENT *service;
    int result;

    result = gethostname(name, sizeof(name));
    if (result == 0)
        DbgPrint("[sock] gethostname: %s\n", name);
    else
        DbgPrint("[sock] gethostname: error %d\n", WSAGetLastError());

    service = getservbyname("http", "tcp");
    if (service)
        DbgPrint("[sock] getservbyname http: port %u\n",
                 (unsigned)(((service->s_port & 0xFF) << 8) | ((service->s_port >> 8) & 0xFF)));
    else
        DbgPrint("[sock] getservbyname http: error %d\n", WSAGetLastError());

    host = gethostbyname("localhost");
    if (host && host->h_addr_list[0])
        DbgPrint("[sock] gethostbyname localhost: %u.%u.%u.%u\n", host->h_addr_list[0][0], host->h_addr_list[0][1],
                 host->h_addr_list[0][2], host->h_addr_list[0][3]);
    else
        DbgPrint("[sock] gethostbyname localhost: error %d\n", WSAGetLastError());
}

DWORD __stdcall GuiStartup(void)
{
    DWORD size = sizeof(protocols);
    int result, i;

    DbgPrint("[sock] started\n");
    result = WSAStartup(0x0202, &data);
    DbgPrint("[sock] WSAStartup: %d, version %u.%u of %u.%u\n", result, data.wVersion & 0xFF, data.wVersion >> 8,
             data.wHighVersion & 0xFF, data.wHighVersion >> 8);
    if (result == 0) {
        result = WSAEnumProtocolsW(0, protocols, &size);
        DbgPrint("[sock] WSAEnumProtocolsW: %d, %lu bytes\n", result, size);
        for (i = 0; i < result && i < 8; i++)
            DbgPrint("[sock] protocol %lu: family %d, type %d, protocol %d, %ws\n", protocols[i].catalog_entry,
                     protocols[i].address_family, protocols[i].socket_type, protocols[i].protocol, protocols[i].name);
        try_socket("TCP", SOCK_STREAM, 0);
        try_socket("UDP", SOCK_DGRAM, 0);
        try_socket("ICMP", SOCK_RAW, IPPROTO_ICMP);
        names();
        DbgPrint("[sock] WSACleanup: %d\n", WSACleanup());
    }
    DbgPrint("[sock] done\n");
    ExitProcess(EXIT_STATUS);
    return 0;
}
