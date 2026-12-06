/* A text put on the clipboard through OLE, as OpenOffice copies: started by
   userinit as the shell of Administrator (a scenario's `session`), after
   minoinit's registrations. OleSetClipboard marshals the data object
   (CoMarshalInterface of IDataObject, for the other processes'
   OleGetClipboard), which needs the proxy and stub of IDataObject: ole32
   registers them (HKCR\Interface\{0000010E-...}\ProxyStubClsid32), and
   syssetup.inf does it before the other COM servers (EarlyRegisterDlls);
   minoinit did not, and OleSetClipboard failed with E_NOINTERFACE after it
   had emptied the clipboard: Writer's Ctrl+C left it empty.
   1. OleInitialize; the proxy and stub of IDataObject (CoGetPSClsid);
   2. OleSetClipboard of a data object that has one text (CF_UNICODETEXT);
   3. the text read back (GetClipboardData: ole32's window renders it,
      by the object's GetData);
   4. OleFlushClipboard: the text stays, the object is let go.
   Each line goes to the debug port (DbgPrint); a failure says FAIL. */
#include "app_probe.h"
#include <ole2.h>

#define TAG "[oleclip] "

static const WCHAR TEXT_PUT[] = L"Mino puts this on the clipboard through OLE";

static const GUID iid_unknown = {0x00000000, 0x0000, 0x0000, {0xC0, 0, 0, 0, 0, 0, 0, 0x46}};
static const GUID iid_data_object = {0x0000010E, 0x0000, 0x0000, {0xC0, 0, 0, 0, 0, 0, 0, 0x46}};
static const GUID iid_enum_formatetc = {0x00000103, 0x0000, 0x0000, {0xC0, 0, 0, 0, 0, 0, 0, 0x46}};

static BOOL same_guid(const GUID *a, const GUID *b)
{
    const BYTE *x = (const BYTE *)a, *y = (const BYTE *)b;
    for (unsigned int i = 0; i < sizeof(GUID); ++i)
        if (x[i] != y[i]) return FALSE;
    return TRUE;
}

/* The formats of the object: one, the text. Its enumerator is static,
   like the object: neither is freed. */
static LONG enum_references;
static ULONG enum_next;
static HRESULT STDMETHODCALLTYPE enum_query_interface(IEnumFORMATETC *self, REFIID iid, void **out)
{
    if (same_guid(iid, &iid_unknown) || same_guid(iid, &iid_enum_formatetc)) {
        *out = self;
        ++enum_references;
        return S_OK;
    }
    *out = 0;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE enum_add_ref(IEnumFORMATETC *self)
{
    (void)self;
    return (ULONG)++enum_references;
}
static ULONG STDMETHODCALLTYPE enum_release(IEnumFORMATETC *self)
{
    (void)self;
    return (ULONG)--enum_references;
}
static HRESULT STDMETHODCALLTYPE enum_next_formats(IEnumFORMATETC *self, ULONG wanted, FORMATETC *formats,
                                                   ULONG *fetched)
{
    (void)self;
    ULONG n = 0;
    if (wanted && enum_next == 0) {
        formats[0].cfFormat = CF_UNICODETEXT;
        formats[0].ptd = 0;
        formats[0].dwAspect = DVASPECT_CONTENT;
        formats[0].lindex = -1;
        formats[0].tymed = TYMED_HGLOBAL;
        enum_next = 1;
        n = 1;
    }
    if (fetched) *fetched = n;
    return n == wanted ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE enum_skip(IEnumFORMATETC *self, ULONG count)
{
    (void)self;
    enum_next += count;
    return enum_next <= 1 ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE enum_reset(IEnumFORMATETC *self)
{
    (void)self;
    enum_next = 0;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE enum_clone(IEnumFORMATETC *self, IEnumFORMATETC **out)
{
    (void)self;
    *out = 0;
    return E_NOTIMPL;
}
static IEnumFORMATETCVtbl enum_vtbl = {enum_query_interface, enum_add_ref, enum_release, enum_next_formats,
                                       enum_skip, enum_reset, enum_clone};
static IEnumFORMATETC enum_object = {&enum_vtbl};

/* The data object: the text, in a new global memory at each GetData. */
static LONG data_references = 1;
static unsigned int data_gets;
static HRESULT STDMETHODCALLTYPE data_query_interface(IDataObject *self, REFIID iid, void **out)
{
    if (same_guid(iid, &iid_unknown) || same_guid(iid, &iid_data_object)) {
        *out = self;
        ++data_references;
        return S_OK;
    }
    *out = 0;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE data_add_ref(IDataObject *self)
{
    (void)self;
    return (ULONG)++data_references;
}
static ULONG STDMETHODCALLTYPE data_release(IDataObject *self)
{
    (void)self;
    return (ULONG)--data_references;
}
static BOOL is_text(const FORMATETC *format)
{
    return format->cfFormat == CF_UNICODETEXT && (format->tymed & TYMED_HGLOBAL);
}
static HRESULT STDMETHODCALLTYPE data_get_data(IDataObject *self, FORMATETC *format, STGMEDIUM *medium)
{
    (void)self;
    if (!is_text(format)) return DV_E_FORMATETC;
    HGLOBAL memory = GlobalAlloc(GMEM_MOVEABLE, sizeof(TEXT_PUT));
    WCHAR *text = memory ? GlobalLock(memory) : 0;
    if (!text) return E_OUTOFMEMORY;
    for (unsigned int i = 0; i < sizeof(TEXT_PUT) / sizeof(WCHAR); ++i) text[i] = TEXT_PUT[i];
    GlobalUnlock(memory);
    medium->tymed = TYMED_HGLOBAL;
    medium->hGlobal = memory;
    medium->pUnkForRelease = 0;
    ++data_gets;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE data_get_data_here(IDataObject *self, FORMATETC *format, STGMEDIUM *medium)
{
    (void)self, (void)format, (void)medium;
    return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE data_query_get_data(IDataObject *self, FORMATETC *format)
{
    (void)self;
    return is_text(format) ? S_OK : DV_E_FORMATETC;
}
static HRESULT STDMETHODCALLTYPE data_canonical(IDataObject *self, FORMATETC *in, FORMATETC *out)
{
    (void)self, (void)in;
    out->ptd = 0;
    return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE data_set_data(IDataObject *self, FORMATETC *format, STGMEDIUM *medium, BOOL release)
{
    (void)self, (void)format, (void)medium, (void)release;
    return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE data_enum_formats(IDataObject *self, DWORD direction, IEnumFORMATETC **out)
{
    (void)self;
    if (direction != DATADIR_GET) {
        *out = 0;
        return E_NOTIMPL;
    }
    enum_next = 0;
    ++enum_references;
    *out = &enum_object;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE data_advise(IDataObject *self, FORMATETC *format, DWORD flags, IAdviseSink *sink,
                                             DWORD *connection)
{
    (void)self, (void)format, (void)flags, (void)sink, (void)connection;
    return OLE_E_ADVISENOTSUPPORTED;
}
static HRESULT STDMETHODCALLTYPE data_unadvise(IDataObject *self, DWORD connection)
{
    (void)self, (void)connection;
    return OLE_E_ADVISENOTSUPPORTED;
}
static HRESULT STDMETHODCALLTYPE data_enum_advise(IDataObject *self, IEnumSTATDATA **out)
{
    (void)self;
    *out = 0;
    return OLE_E_ADVISENOTSUPPORTED;
}
static IDataObjectVtbl data_vtbl = {data_query_interface, data_add_ref,     data_release,
                                    data_get_data,        data_get_data_here, data_query_get_data,
                                    data_canonical,       data_set_data,    data_enum_formats,
                                    data_advise,          data_unadvise,    data_enum_advise};
static IDataObject data_object = {&data_vtbl};

static char narrow_buffer[256];
static const char *narrow(const WCHAR *w)
{
    if (!WideCharToMultiByte(CP_ACP, 0, w, -1, narrow_buffer, sizeof(narrow_buffer), 0, 0)) narrow_buffer[0] = 0;
    return narrow_buffer;
}

/* The text on the clipboard, read as any program reads it. */
static void read_back(const char *step)
{
    WCHAR text[128];
    text[0] = 0;
    if (!OpenClipboard(0)) {
        DbgPrint(TAG "FAIL %s: OpenClipboard (error %lu)\n", step, GetLastError());
        return;
    }
    HANDLE memory = GetClipboardData(CF_UNICODETEXT);
    const WCHAR *got = memory ? GlobalLock(memory) : 0;
    if (got) {
        unsigned int i = 0;
        for (; got[i] && i < 127; ++i) text[i] = got[i];
        text[i] = 0;
        GlobalUnlock(memory);
    } else {
        DbgPrint(TAG "FAIL %s: no CF_UNICODETEXT (error %lu)\n", step, GetLastError());
    }
    CloseClipboard();
    DbgPrint(TAG "%s: GetClipboardData of CF_UNICODETEXT: \"%s\"\n", step, narrow(text));
}

DWORD WINAPI GuiStartup(void)
{
    /* Zero if the lookup fails: CoGetPSClsid then leaves it unwritten. */
    CLSID factory = {0};
    HRESULT initialized = OleInitialize(0);
    HRESULT found = CoGetPSClsid(&iid_data_object, &factory);
    DbgPrint(TAG "step 1: OleInitialize %lx; CoGetPSClsid of IDataObject %lx: "
                 "{%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}\n",
             (DWORD)initialized, (DWORD)found, factory.Data1, factory.Data2, factory.Data3, factory.Data4[0],
             factory.Data4[1], factory.Data4[2], factory.Data4[3], factory.Data4[4], factory.Data4[5],
             factory.Data4[6], factory.Data4[7]);
    HRESULT set = OleSetClipboard(&data_object);
    DbgPrint(TAG "step 2: OleSetClipboard %lx\n", (DWORD)set);
    if (set != S_OK) DbgPrint(TAG "FAIL step 2: OleSetClipboard %lx\n", (DWORD)set);
    read_back("step 3");
    DbgPrint(TAG "step 3: rendered by GetData %u time(s)\n", data_gets);
    HRESULT flushed = OleFlushClipboard();
    DbgPrint(TAG "step 4: OleFlushClipboard %lx; the object's references %ld\n", (DWORD)flushed, data_references);
    read_back("step 4");
    OleUninitialize();
    DbgPrint(TAG "done\n");
    ExitProcess(0);
    return 0;
}
