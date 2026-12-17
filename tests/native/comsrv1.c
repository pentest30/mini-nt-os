/* A COM server in another process (CLSCTX_LOCAL_SERVER), as Ghost Recon's
   InstallShield 6 starts its engine, IKernel.exe (docs/compat/ghost-recon.md):
   started by userinit as the shell of Administrator (a scenario's
   `session`), after minoinit's registrations, with services.exe and RpcSs.

   The client (the shell) registers a class whose LocalServer32 is this
   program, then CoCreateInstance(CLSCTX_LOCAL_SERVER): combase asks RpcSs
   for the class (rpcss_get_class_object), does not find it, starts the
   server (LocalServer32 and « -Embedding »), and asks again each second.
   The server, this program with -Embedding, registers its class factory
   (CoRegisterClassObject): combase marshals an IServiceProvider of the
   apartment (its local server) and gives it to RpcSs. That needs:
   - RpcSs running: services.exe starts it by TransactNamedPipe
     (FSCTL_PIPE_TRANSCEIVE), which Mino did not have: « Failed to start
     RpcSs service »;
   - the proxy and stub of IServiceProvider, which actxprxy registers
     (syssetup.inf's OleControlDlls) and minoinit did not: « Failed to
     marshal the interface {6d5140c1-...} » (E_NOINTERFACE), and
     CoRegisterClassObject failed.
   The client then creates an object through the factory's proxy
   (IClassFactory::CreateInstance, a call into the server), and asks it for
   its class (IPersist::GetClassID, another call), then lets everything go;
   the server leaves once told to (a named event). Last, the type libraries
   of OLE Automation by their registration (step 4): the engine's own
   interface goes through oleaut32's type library marshaler, and its type
   library imports stdole32, which oleaut32 finds by HKCR\TypeLib; minoinit
   did not register it (syssetup.inf's TypeLibraries), and the marshalling
   failed with TYPE_E_CANTLOADLIBRARY (0x80029c4a).
   Each line goes to the debug port (DbgPrint); a failure says FAIL. */
#include "app_probe.h"
#include <ole2.h>

#define TAG "[comsrv] "
#define SERVER_TAG "[comsrv-server] "

/* {4D494E4F-434F-4D00-8000-4C4F43414C31}: "MINO", "COM", "LOCAL1". */
static const GUID clsid_test = {0x4D494E4F, 0x434F, 0x4D00, {0x80, 0x00, 0x4C, 0x4F, 0x43, 0x41, 0x4C, 0x31}};
static const GUID iid_unknown = {0x00000000, 0x0000, 0x0000, {0xC0, 0, 0, 0, 0, 0, 0, 0x46}};
static const GUID iid_class_factory = {0x00000001, 0x0000, 0x0000, {0xC0, 0, 0, 0, 0, 0, 0, 0x46}};
static const GUID iid_persist = {0x0000010C, 0x0000, 0x0000, {0xC0, 0, 0, 0, 0, 0, 0, 0x46}};

#define CLSID_KEY L"Software\\Classes\\CLSID\\{4D494E4F-434F-4D00-8000-4C4F43414C31}"
#define DONE_EVENT L"MinoComLocalServerDone"

static BOOL same_guid(const GUID *a, const GUID *b)
{
    const BYTE *x = (const BYTE *)a, *y = (const BYTE *)b;
    for (unsigned int i = 0; i < sizeof(GUID); ++i)
        if (x[i] != y[i]) return FALSE;
    return TRUE;
}

/* The word `word` on the command line. */
static BOOL has_switch(const WCHAR *word)
{
    const WCHAR *line = GetCommandLineW();
    for (; *line; ++line) {
        const WCHAR *w = word, *at = line;
        while (*w && *at == *w) ++at, ++w;
        if (!*w) return TRUE;
    }
    return FALSE;
}

/* The server's object: IPersist, whose GetClassID gives the class. Static,
   like the factory: neither is freed. */
static LONG object_references, objects_created, class_ids_given;
static HRESULT STDMETHODCALLTYPE object_query_interface(IPersist *self, REFIID iid, void **out)
{
    if (same_guid(iid, &iid_unknown) || same_guid(iid, &iid_persist)) {
        *out = self;
        InterlockedIncrement(&object_references);
        return S_OK;
    }
    *out = 0;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE object_add_ref(IPersist *self)
{
    (void)self;
    return (ULONG)InterlockedIncrement(&object_references);
}
static ULONG STDMETHODCALLTYPE object_release(IPersist *self)
{
    (void)self;
    return (ULONG)InterlockedDecrement(&object_references);
}
static HRESULT STDMETHODCALLTYPE object_get_class_id(IPersist *self, CLSID *clsid)
{
    (void)self;
    *clsid = clsid_test;
    InterlockedIncrement(&class_ids_given);
    return S_OK;
}
static IPersistVtbl object_vtbl = {object_query_interface, object_add_ref, object_release, object_get_class_id};
static IPersist object = {&object_vtbl};

static LONG factory_references;
static HRESULT STDMETHODCALLTYPE factory_query_interface(IClassFactory *self, REFIID iid, void **out)
{
    if (same_guid(iid, &iid_unknown) || same_guid(iid, &iid_class_factory)) {
        *out = self;
        InterlockedIncrement(&factory_references);
        return S_OK;
    }
    *out = 0;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE factory_add_ref(IClassFactory *self)
{
    (void)self;
    return (ULONG)InterlockedIncrement(&factory_references);
}
static ULONG STDMETHODCALLTYPE factory_release(IClassFactory *self)
{
    (void)self;
    return (ULONG)InterlockedDecrement(&factory_references);
}
static HRESULT STDMETHODCALLTYPE factory_create_instance(IClassFactory *self, IUnknown *outer, REFIID iid,
                                                         void **out)
{
    (void)self;
    *out = 0;
    if (outer) return CLASS_E_NOAGGREGATION;
    InterlockedIncrement(&objects_created);
    return object_query_interface(&object, iid, out);
}
static HRESULT STDMETHODCALLTYPE factory_lock_server(IClassFactory *self, BOOL lock)
{
    (void)self;
    (void)lock;
    return S_OK;
}
static IClassFactoryVtbl factory_vtbl = {factory_query_interface, factory_add_ref, factory_release,
                                         factory_create_instance, factory_lock_server};
static IClassFactory factory = {&factory_vtbl};

/* The server, started by combase with -Embedding: an apartment of its own
   (multithreaded: the calls come on RPC's threads), its factory registered
   until the client says it is done. */
static DWORD serve(void)
{
    DWORD cookie = 0;
    HANDLE done = CreateEventW(0, TRUE, FALSE, DONE_EVENT);
    HRESULT initialized = CoInitializeEx(0, COINIT_MULTITHREADED);
    HRESULT registered =
        CoRegisterClassObject(&clsid_test, (IUnknown *)&factory, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    DbgPrint(SERVER_TAG "started with -Embedding; CoInitializeEx %lx; CoRegisterClassObject %lx\n",
             (DWORD)initialized, (DWORD)registered);
    if (registered != S_OK) {
        DbgPrint(SERVER_TAG "FAIL: CoRegisterClassObject %lx\n", (DWORD)registered);
        ExitProcess(1);
    }
    DWORD waited = WaitForSingleObject(done, 120000);
    HRESULT revoked = CoRevokeClassObject(cookie);
    DbgPrint(SERVER_TAG "told to end: wait %lu; %ld object(s) created, %ld class id(s) given; CoRevokeClassObject %lx\n",
             waited, objects_created, class_ids_given, (DWORD)revoked);
    CoUninitialize();
    return 0;
}

typedef LONG(WINAPI *RegCreateKeyExWFn)(HKEY, const WCHAR *, DWORD, WCHAR *, DWORD, REGSAM, void *, HKEY *,
                                         DWORD *);
typedef LONG(WINAPI *RegSetValueExWFn)(HKEY, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG(WINAPI *RegCloseKeyFn)(HKEY);

/* The class, registered as syssetup registers a server: LocalServer32 is
   this program (advapi32, which the tests do not link, by its exports). */
static void register_class(void)
{
    WCHAR path[MAX_PATH] = {0};
    HKEY key = 0;
    HMODULE advapi32 = LoadLibraryW(L"advapi32.dll");
    RegCreateKeyExWFn create_key = (RegCreateKeyExWFn)(void (*)(void))GetProcAddress(advapi32, "RegCreateKeyExW");
    RegSetValueExWFn set_value = (RegSetValueExWFn)(void (*)(void))GetProcAddress(advapi32, "RegSetValueExW");
    RegCloseKeyFn close_key = (RegCloseKeyFn)(void (*)(void))GetProcAddress(advapi32, "RegCloseKey");
    DWORD length = GetModuleFileNameW(0, path, MAX_PATH);
    LONG created = create_key(HKEY_LOCAL_MACHINE, CLSID_KEY L"\\LocalServer32", 0, 0, 0, KEY_WRITE, 0, &key, 0);
    LONG set = created ? created : set_value(key, 0, 0, REG_SZ, (const BYTE *)path, (length + 1) * sizeof(WCHAR));
    if (key) close_key(key);
    DbgPrint(TAG "step 1: LocalServer32 written: %ld %ld\n", created, set);
    if (created || set) DbgPrint(TAG "FAIL step 1\n");
}

/* The client: the shell of the session. */
static void use_the_server(void)
{
    HANDLE done = CreateEventW(0, TRUE, FALSE, DONE_EVENT);
    HRESULT initialized = CoInitialize(0);
    DbgPrint(TAG "the client starts in the user's session; CoInitialize %lx\n", (DWORD)initialized);
    register_class();

    IClassFactory *remote = 0;
    DWORD started = GetTickCount();
    HRESULT got =
        CoGetClassObject(&clsid_test, CLSCTX_LOCAL_SERVER, 0, &iid_class_factory, (void **)&remote);
    DbgPrint(TAG "step 2: CoGetClassObject(CLSCTX_LOCAL_SERVER) %lx (a proxy: %d), after %lu s\n", (DWORD)got,
             remote && remote != &factory, (GetTickCount() - started) / 1000);
    if (got != S_OK || !remote) {
        DbgPrint(TAG "FAIL step 2: CoGetClassObject %lx\n", (DWORD)got);
        SetEvent(done);
        return;
    }

    IPersist *persist = 0;
    HRESULT created = remote->lpVtbl->CreateInstance(remote, 0, &iid_persist, (void **)&persist);
    CLSID clsid = {0};
    HRESULT asked = persist ? persist->lpVtbl->GetClassID(persist, &clsid) : E_POINTER;
    DbgPrint(TAG "step 3: CreateInstance %lx; GetClassID %lx: the class %s\n", (DWORD)created, (DWORD)asked,
             same_guid(&clsid, &clsid_test) ? "comes back" : "is wrong");
    if (created != S_OK || asked != S_OK || !same_guid(&clsid, &clsid_test)) DbgPrint(TAG "FAIL step 3\n");
    if (persist) persist->lpVtbl->Release(persist);
    remote->lpVtbl->Release(remote);

    SetEvent(done);
    CoUninitialize();
}

/* OLE Automation's type libraries, which another one imports: oleaut32 finds
   stdole32 (1.0) and stdole2 (2.0) by HKCR\TypeLib, which minoinit writes
   from their scripts (syssetup.inf's TypeLibraries), as it resolves the
   import of stdole32 in the type library of InstallShield's engine, whose
   interface it marshals. */
static void type_library(WORD major, const char *what)
{
    static const GUID libid_stdole = {0x00020430, 0x0000, 0x0000, {0xC0, 0, 0, 0, 0, 0, 0, 0x46}};
    BSTR path = 0;
    ITypeLib *library = 0;
    HRESULT found = QueryPathOfRegTypeLib(&libid_stdole, major, 0, 0, &path);
    HRESULT loaded = LoadRegTypeLib(&libid_stdole, major, 0, 0, &library);
    char name[64] = {0};
    unsigned int n = 0;
    if (path) {
        const WCHAR *file = path;
        for (const WCHAR *at = path; *at; ++at)
            if (*at == L'\\') file = at + 1;
        while (file[n] && n + 1 < sizeof name) {
            name[n] = file[n] < 0x80 ? (char)file[n] : '?';
            ++n;
        }
    }
    SysFreeString(path);
    DbgPrint(TAG "step 4: %s: QueryPathOfRegTypeLib %lx (%s), LoadRegTypeLib %lx\n", what, (DWORD)found, name,
             (DWORD)loaded);
    if (found != S_OK || loaded != S_OK) DbgPrint(TAG "FAIL step 4: %s\n", what);
    if (library) library->lpVtbl->Release(library);
}

DWORD WINAPI GuiStartup(void)
{
    if (has_switch(L"-Embedding"))
        ExitProcess(serve());
    use_the_server();
    type_library(1, "OLE Automation 1.0");
    type_library(2, "OLE Automation 2.0");
    DbgPrint(TAG "done\n");
    /* The server's last line comes once it has been told. */
    Sleep(5000);
    ExitProcess(0);
    return 0;
}
