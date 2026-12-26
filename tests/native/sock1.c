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
 * - a socket of each kind (msafd, which opens \Device\Afd\Endpoint), the
 *   values that the kernel keeps for it, and its bind;
 * - the extended attributes of NtCreateFile, by which msafd says what socket it
 *   wants: on a file, which takes none, and laid out as they cannot be.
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
#define SOL_SOCKET 0xFFFF
#define SO_SNDBUF 0x1001
#define SO_RCVBUF 0x1002
#define FIONBIO 0x8004667E
#define FIONREAD 0x4004667F
#define GENERIC_READ 0x80000000
#define SYNCHRONIZE 0x00100000
#define OBJ_CASE_INSENSITIVE 0x40
#define FILE_OPEN 1
#define FILE_OPEN_IF 3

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

typedef struct {
    WORD family;
    WORD port;
    DWORD address;
    char zero[8];
} SOCKADDR_IN;

typedef struct {
    WORD length;
    WORD maximum;
    const WCHAR *buffer;
} UNICODE_STRING;

typedef struct {
    DWORD length;
    void *root;
    UNICODE_STRING *name;
    DWORD attributes;
    void *security;
    void *quality;
} OBJECT_ATTRIBUTES;

typedef struct {
    DWORD status;
    DWORD information;
} IO_STATUS_BLOCK;

/* FILE_FULL_EA_INFORMATION with a name of three characters and a value of
   four bytes. */
typedef struct {
    DWORD next;
    unsigned char flags;
    unsigned char name_length;
    WORD value_length;
    char name[4];
    char value[4];
} EA;

_Static_assert(sizeof(EA) == 16, "EA");

__declspec(dllimport) DWORD __stdcall NtCreateFile(void **file, DWORD access, OBJECT_ATTRIBUTES *attributes,
                                                  IO_STATUS_BLOCK *iosb, void *allocation, DWORD file_attributes,
                                                  DWORD share, DWORD disposition, DWORD options, void *ea, DWORD length);
__declspec(dllimport) DWORD __stdcall NtClose(void *handle);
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
__declspec(dllimport) int __stdcall bind(SOCKET socket, const SOCKADDR_IN *address, int length);
__declspec(dllimport) int __stdcall ioctlsocket(SOCKET socket, long command, DWORD *argument);
__declspec(dllimport) int __stdcall getsockopt(SOCKET socket, int level, int option, char *value, int *length);
__declspec(dllimport) int __stdcall setsockopt(SOCKET socket, int level, int option, const char *value, int length);

static WSADATA data;
static WSAPROTOCOL_INFOW protocols[8];

/* 0, or Winsock's error. */
static int error_of(int result)
{
    return result == 0 ? 0 : WSAGetLastError();
}

static int option(SOCKET s, int option)
{
    int value = -1, length = sizeof(value);

    getsockopt(s, SOL_SOCKET, option, (char *)&value, &length);
    return value;
}

/* What the kernel keeps for the socket: its two buffers, what waits to be read,
   whether its calls wait. */
static void values(const char *kind, SOCKET s)
{
    SOCKADDR_IN any = { AF_INET, 0, 0, { 0 } };
    int size = 5000, read, block;
    DWORD waiting = ~0u, on = 1;

    DbgPrint("[sock] %s buffers: %d to receive, %d to send\n", kind, option(s, SO_RCVBUF), option(s, SO_SNDBUF));
    setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&size, sizeof(size));
    DbgPrint("[sock] %s buffer to send: %d\n", kind, option(s, SO_SNDBUF));
    read = error_of(ioctlsocket(s, FIONREAD, &waiting));
    block = error_of(ioctlsocket(s, FIONBIO, &on));
    DbgPrint("[sock] %s FIONREAD: error %d, %lu bytes; FIONBIO: error %d\n", kind, read, waiting, block);
    DbgPrint("[sock] bind %s: error %d\n", kind, error_of(bind(s, &any, sizeof(any))));
}

static void try_socket(const char *kind, int type, int protocol)
{
    SOCKET s = socket(AF_INET, type, protocol);

    if (s == INVALID_SOCKET) {
        DbgPrint("[sock] socket %s: error %d\n", kind, WSAGetLastError());
        return;
    }
    DbgPrint("[sock] socket %s: opened\n", kind);
    values(kind, s);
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

static DWORD open_with(const WCHAR *path, WORD characters, DWORD disposition, void *ea, DWORD length)
{
    UNICODE_STRING name = { characters * 2, characters * 2, path };
    OBJECT_ATTRIBUTES attributes = { sizeof(attributes), 0, &name, OBJ_CASE_INSENSITIVE, 0, 0 };
    IO_STATUS_BLOCK iosb;
    void *file;
    DWORD status = NtCreateFile(&file, GENERIC_READ | SYNCHRONIZE, &attributes, &iosb, 0, 0, 7, disposition, 0, ea, length);

    if (status == 0)
        NtClose(file);
    return status;
}

#define OPEN_WITH(path, disposition, ea, length) \
    open_with(path, sizeof(path) / sizeof(WCHAR) - 1, disposition, ea, length)

static void extended_attributes(void)
{
    static EA ea = { 0, 0, 3, 4, "One", { 1, 2, 3, 4 } };
    static const WCHAR ntdll[] = L"\\SystemRoot\\system32\\ntdll.dll";
    static const WCHAR absent[] = L"\\SystemRoot\\absent.txt";
    static const WCHAR endpoint[] = L"\\Device\\Afd\\Endpoint";

    DbgPrint("[sock] a file with an attribute: %08lx, without: %08lx\n",
             OPEN_WITH(ntdll, FILE_OPEN, &ea, sizeof(ea)), OPEN_WITH(ntdll, FILE_OPEN, 0, sizeof(ea)));
    DbgPrint("[sock] a file to create with an attribute: %08lx, and it is not: %08lx\n",
             OPEN_WITH(absent, FILE_OPEN_IF, &ea, sizeof(ea)), OPEN_WITH(absent, FILE_OPEN, 0, 0));
    DbgPrint("[sock] AFD with an attribute that is not its own: %08lx, without: %08lx\n",
             OPEN_WITH(endpoint, FILE_OPEN_IF, &ea, sizeof(ea)), OPEN_WITH(endpoint, FILE_OPEN_IF, 0, 0));
    ea.next = 4;
    DbgPrint("[sock] an attribute inside another: %08lx\n", OPEN_WITH(endpoint, FILE_OPEN_IF, &ea, sizeof(ea)));
    ea.next = 0;
    DbgPrint("[sock] an attribute cut short: %08lx, out of the process: %08lx\n",
             OPEN_WITH(endpoint, FILE_OPEN_IF, &ea, sizeof(ea) - 1),
             OPEN_WITH(endpoint, FILE_OPEN_IF, (void *)0x80000000, sizeof(ea)));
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
        extended_attributes();
        names();
        DbgPrint("[sock] WSACleanup: %d\n", WSACleanup());
    }
    DbgPrint("[sock] done\n");
    ExitProcess(EXIT_STATUS);
    return 0;
}
