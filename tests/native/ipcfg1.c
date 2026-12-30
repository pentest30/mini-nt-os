/* M9, iphlpapi (docs/compat/m9-reseau.md, step 5): a Win32 program (subsystem
   WINDOWS), compiled with MinGW and linked to ReactOS's iphlpapi and ws2_32, which
   the scenario `iphlpapi` puts on the boot disk in the place of winlogon.exe.

   What the DHCP service and ipconfig ask of iphlpapi, which asks \Device\Tcp, on a
   machine whose card has no address yet:

   - the interfaces, the card and its name, the addresses, the routes;
   - a socket asks everyone for an address, as a DHCP client does, and hears what
     the DHCP server of QEMU offers;
   - the card gets that address, then a gateway: what is told, and what can be
     reached with them, then without them;
   - the machines that answered it, as `arp -a` shows them: the gateway is one before
     anything goes by it;
   - the address taken away and given back, as at each renewal of a lease: a
     connection that was open goes on.

   Every wait has an end: a thread stops the test after LIMIT seconds. Each
   result goes to the debug port (DbgPrint): "[ipcfg] PASS" or "[ipcfg] FAIL". */
#include <winsock2.h>
#include <iphlpapi.h>
#include "app_probe.h"

#define TAG "[ipcfg] "
#define LIMIT 60
#define ECHO 0x0A000264
#define FAR_AWAY 0xC0000201
#define GATEWAY 0x0A000202
#define MASK 0xFFFFFF00

#define FAIL(format, ...)                                                                                              \
    do {                                                                                                               \
        DbgPrint(TAG "FAIL: line %d: " format "\n", __LINE__, ##__VA_ARGS__);                                          \
        ExitProcess(1);                                                                                                \
    } while (0)
#define NEED(condition, what)                                                                                          \
    do {                                                                                                               \
        if (!(condition)) FAIL("%s (error %d)", what, WSAGetLastError());                                              \
    } while (0)

/* The four bytes of an address as the network has it. */
#define QUAD(address) (int)((address) & 255), (int)((address) >> 8 & 255), (int)((address) >> 16 & 255), (int)((address) >> 24)
#define NET(address) __builtin_bswap32(address)

static union {
    char bytes[8192];
    IP_ADAPTER_INFO card;
    MIB_IFTABLE interfaces;
    MIB_IPADDRTABLE addresses;
    MIB_IPFORWARDTABLE routes;
    MIB_IPNETTABLE neighbours;
} told;

static DWORD card;
static unsigned char station[6];

static struct sockaddr_in end_of(unsigned long address, unsigned port)
{
    struct sockaddr_in end = {0};
    end.sin_family = AF_INET;
    end.sin_port = (unsigned short)(port << 8 | (port >> 8 & 0xFF));
    end.sin_addr.s_addr = NET(address);
    return end;
}

/* 0, or Winsock's error. */
static int error_of(int result) { return result == SOCKET_ERROR ? WSAGetLastError() : 0; }

static void interfaces(void)
{
    ULONG size = 0;
    DWORD few = GetIfTable(0, &size, FALSE), all, i;
    all = GetIfTable(&told.interfaces, &size, FALSE);
    DbgPrint(TAG "interfaces: %lu, then %lu: %lu\n", few, all, told.interfaces.dwNumEntries);
    for (i = 0; i < told.interfaces.dwNumEntries; i++) {
        MIB_IFROW *row = &told.interfaces.table[i];
        DbgPrint(TAG "interface %lu: type %lu, mtu %lu, %lu Mbit/s, station of %lu bytes, state %lu, %s\n",
                 row->dwIndex, row->dwType, row->dwMtu, row->dwSpeed / 1000000, row->dwPhysAddrLen,
                 row->dwOperStatus, (char *)row->bDescr);
        if (row->dwType != MIB_IF_TYPE_ETHERNET) continue;
        card = row->dwIndex;
        for (size = 0; size < sizeof(station); size++) station[size] = row->bPhysAddr[size];
    }
}

/* The card as ipconfig shows it. */
static void adapters(const char *when)
{
    ULONG size = sizeof(told);
    DWORD error = GetAdaptersInfo(&told.card, &size);
    if (error) FAIL("GetAdaptersInfo: %lu", error);
    DbgPrint(TAG "%s: card %lu, DHCP %u, address %s, mask %s, gateway %s\n", when, told.card.Index,
             told.card.DhcpEnabled, told.card.IpAddressList.IpAddress.String, told.card.IpAddressList.IpMask.String,
             told.card.GatewayList.IpAddress.String);
    if (told.card.Next) FAIL("a second card");
}

static void routes(const char *when)
{
    ULONG size = sizeof(told);
    DWORD error = GetIpForwardTable(&told.routes, &size, FALSE), i;
    if (error) FAIL("GetIpForwardTable: %lu", error);
    for (i = 0; i < told.routes.dwNumEntries; i++) {
        MIB_IPFORWARDROW *row = &told.routes.table[i];
        DbgPrint(TAG "%s: route %d.%d.%d.%d/%d.%d.%d.%d by %d.%d.%d.%d, interface %lu\n", when, QUAD(row->dwForwardDest),
                 QUAD(row->dwForwardMask), QUAD(row->dwForwardNextHop), row->dwForwardIfIndex);
    }
}

/* The machines that told the card where they are, once the gateway is one. Not to be
   asked before one of them did: iphlpapi would read past its own memory. */
static void neighbours(void)
{
    DWORD error, i, gateway = 0;
    ULONG size;
    while (!gateway) {
        size = sizeof(told);
        error = GetIpNetTable(&told.neighbours, &size, TRUE);
        if (error) FAIL("GetIpNetTable: %lu", error);
        for (i = 0; i < told.neighbours.dwNumEntries; i++)
            if (told.neighbours.table[i].dwAddr == NET(GATEWAY)) gateway = 1;
        if (!gateway) Sleep(20);
    }
    for (i = 0; i < told.neighbours.dwNumEntries; i++) {
        MIB_IPNETROW *row = &told.neighbours.table[i];
        unsigned char *mac = row->bPhysAddr;
        DbgPrint(TAG "neighbour %d.%d.%d.%d: station %02x:%02x:%02x:%02x:%02x:%02x of %lu bytes, type %lu, interface %lu\n",
                 QUAD(row->dwAddr), mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], row->dwPhysAddrLen, row->dwType,
                 row->dwIndex);
    }
}

/* DHCPDISCOVER, then the address that is offered, as the network has it. */
static DWORD discover(void)
{
    static const unsigned char options[] = {0x63, 0x82, 0x53, 0x63, 53, 1, 1, 255};
    static unsigned char packet[300], answer[1500];
    struct sockaddr_in here = end_of(INADDR_ANY, 68), everyone = end_of(INADDR_BROADCAST, 67), from;
    int length = sizeof(from), got, on = 1, i;
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    NEED(s != INVALID_SOCKET, "socket");
    NEED(bind(s, (struct sockaddr *)&here, sizeof(here)) == 0, "bind to 0.0.0.0:68");
    packet[0] = 1; /* a question, */
    packet[1] = 1; /* from an Ethernet station */
    packet[2] = sizeof(station);
    packet[4] = 0x4D;
    for (i = 0; i < (int)sizeof(station); i++) packet[28 + i] = station[i];
    for (i = 0; i < (int)sizeof(options); i++) packet[236 + i] = options[i];
    NEED(setsockopt(s, SOL_SOCKET, SO_BROADCAST, (char *)&on, sizeof(on)) == 0, "SO_BROADCAST");
    got = sendto(s, (char *)packet, sizeof(packet), 0, (struct sockaddr *)&everyone, sizeof(everyone));
    NEED(got == sizeof(packet), "DHCPDISCOVER");
    got = recvfrom(s, (char *)answer, sizeof(answer), 0, (struct sockaddr *)&from, &length);
    NEED(got >= 244, "an answer");
    if (answer[0] != 2 || answer[4] != 0x4D || answer[240] != 53 || answer[242] != 2) FAIL("not a DHCPOFFER");
    closesocket(s);
    DbgPrint(TAG "no address: %d.%d.%d.%d offers %d.%d.%d.%d\n", QUAD(from.sin_addr.s_addr), answer[16], answer[17],
             answer[18], answer[19]);
    return *(DWORD *)&answer[16];
}

static int say(SOCKET s, unsigned long address)
{
    struct sockaddr_in to = end_of(address, 9);
    return error_of(sendto(s, "hello", 5, 0, (struct sockaddr *)&to, sizeof(to)));
}

/* `text` goes to the echo server and comes back. */
static void echo(SOCKET s, const char *text, int length)
{
    char back[32];
    int have = 0, i;
    NEED(send(s, text, length, 0) == length, "send");
    while (have < length) {
        int got = recv(s, back + have, length - have, 0);
        NEED(got > 0, "recv");
        have += got;
    }
    for (i = 0; i < length; i++)
        if (back[i] != text[i]) FAIL("byte %d of the echo", i);
}

static void set_route(DWORD(WINAPI *call)(PMIB_IPFORWARDROW))
{
    static MIB_IPFORWARDROW everywhere;
    everywhere.dwForwardIfIndex = card;
    everywhere.dwForwardNextHop = NET(GATEWAY);
    everywhere.dwForwardType = MIB_IPROUTE_TYPE_INDIRECT;
    everywhere.dwForwardProto = MIB_IPPROTO_NETMGMT;
    everywhere.dwForwardMetric1 = 1;
    NEED(call(&everywhere) == 0, "a default route");
}

static DWORD WINAPI watch(void *unused)
{
    (void)unused;
    Sleep(LIMIT * 1000);
    FAIL("not over after %d s", LIMIT);
}

void WINAPI GuiStartup(void)
{
    WSADATA data;
    struct sockaddr_in server = end_of(ECHO, 7), mine = end_of(INADDR_ANY, 7200);
    ULONG context = 0xEEEE, instance = 0xEEEE, again;
    DWORD offered, error, best;
    SOCKET datagrams, stream;
    int near_by, far_away, twice;

    DbgPrint(TAG "started\n");
    NEED(CreateThread(0, 0, watch, 0, 0, 0) != 0, "CreateThread");
    NEED(WSAStartup(MAKEWORD(2, 2), &data) == 0, "WSAStartup");
    interfaces();
    adapters("no address");
    routes("no address");
    datagrams = socket(AF_INET, SOCK_DGRAM, 0);
    NEED(bind(datagrams, (struct sockaddr *)&mine, sizeof(mine)) == 0, "bind");
    near_by = say(datagrams, ECHO);
    offered = discover();

    error = AddIPAddress(offered, NET(MASK), card, &context, &instance);
    twice = AddIPAddress(offered, NET(MASK), card, &again, &again) != 0;
    DbgPrint(TAG "AddIPAddress: %lu, context %lu; twice, refused: %d; to its network, %d then %d\n", error, context, twice,
             near_by, say(datagrams, ECHO));
    far_away = say(datagrams, FAR_AWAY);
    set_route(CreateIpForwardEntry);
    adapters("an address");
    routes("an address");
    neighbours();
    NEED(GetBestInterface(NET(FAR_AWAY), &best) == 0, "GetBestInterface");
    DbgPrint(TAG "gateway: far away, %d then %d, by the interface %lu\n", far_away, say(datagrams, FAR_AWAY), best);

    stream = socket(AF_INET, SOCK_STREAM, 0);
    mine = end_of(INADDR_ANY, 7201);
    NEED(bind(stream, (struct sockaddr *)&mine, sizeof(mine)) == 0, "bind the connection");
    NEED(connect(stream, (struct sockaddr *)&server, sizeof(server)) == 0, "connect to the echo server");
    echo(stream, "before", 6);
    set_route(DeleteIpForwardEntry);
    far_away = say(datagrams, FAR_AWAY);
    error = DeleteIPAddress(context);
    adapters("taken away");
    routes("taken away");
    near_by = say(datagrams, ECHO);
    if (AddIPAddress(offered, NET(MASK), card, &context, &instance)) FAIL("AddIPAddress, again");
    echo(stream, "and after", 9);
    DbgPrint(TAG "renewal: no gateway, %d; DeleteIPAddress %lu; no address, %d; the connection goes on\n", far_away,
             error, near_by);
    adapters("given back");
    DbgPrint(TAG "PASS\n");
    ExitProcess(0);
}
