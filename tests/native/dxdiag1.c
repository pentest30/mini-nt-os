/* What a program is told of DirectX (docs/compat/applications.md, « La
   version de DirectX »): started by userinit as the shell of Administrator (a
   scenario's `session`), after minoinit's registrations.

   Setups that need DirectX 9.0c look for it before they install anything. The
   registry gives 4.09.00.0904, without the letter: they ask DxDiag for it, a
   COM server (dxdiagn.dll). Without its registration a setup finds no version,
   and refuses: « this game requires DirectX 9.0c or higher ».

   1. The class object of each of DirectX's COM servers, by CoGetClassObject:
      COM finds the DLL by what its DllRegisterServer wrote in HKCR\CLSID, and
      loads it. DxDiagProvider's class is in the pinned hive, but with a path
      that nothing expands (%SystemRoot%, in a value of type REG_SZ): only its
      own registration makes it load. WbemLocator is not DirectX's, but DxDiag
      reads the processor's name through it, and gives nothing without it.
   2. DxDiag: Initialize, which gathers everything it knows at once (the
      display, the sound, the filters...) and fails if one part does; then
      DirectX's version in its DxDiag_SystemInfo: 9, 0 and « c ».
      Only with the Mesa ICD on the disk (`requires = icd`). DxDiag makes a
      DirectDraw object and lets it go. Without a 3D driver, wined3d then
      wants a DC for each surface, by D3DKMTCreateDCFromMemory. Mino does not
      have it yet (NtGdiDdDDICreateDCFromMemory answers 0, success, and
      writes nothing): wined3d finds no DC, gives up, and crashes on its own
      error path.
   Each line goes to the debug port (DbgPrint); a failure says FAIL. */
#define COBJMACROS
#define INITGUID
#include "app_probe.h"
#include <ole2.h>
#include <dxdiag.h>

#define TAG "[dxdiag] "

/* The classes of step 1, each with the DLL that serves it. */
static const struct {
    const char *name;
    GUID clsid;
} classes[] = {
    {"DirectDraw (ddraw)", {0xD7B70EE0, 0x4340, 0x11CF, {0xB0, 0x63, 0x00, 0x20, 0xAF, 0xC2, 0xCD, 0x35}}},
    {"SystemDeviceEnum (devenum)", {0x62BE5D10, 0x60EB, 0x11D0, {0xBD, 0x3B, 0x00, 0xA0, 0xC9, 0x11, 0xCE, 0x86}}},
    {"DirectInput (dinput)", {0x25E609E0, 0xB259, 0x11CF, {0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00}}},
    {"DirectInput8 (dinput8)", {0x25E609E4, 0xB259, 0x11CF, {0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00}}},
    {"DirectSound (dsound)", {0x47D4D946, 0x62E8, 0x11CF, {0x93, 0xBC, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00}}},
    {"DxDiagProvider (dxdiagn)", {0xA65B8071, 0x3BFE, 0x4213, {0x9A, 0x5B, 0x49, 0x1D, 0xA4, 0x46, 0x1C, 0xA7}}},
    {"FilterGraph (quartz)", {0xE436EBB3, 0x524F, 0x11CE, {0x9F, 0x53, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70}}},
    {"WbemLocator (wbemprox)", {0x4590F811, 0x1D3A, 0x11D0, {0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}}},
};

static void find_the_classes(void)
{
    for (unsigned int i = 0; i < sizeof classes / sizeof classes[0]; ++i) {
        IClassFactory *class_object = 0;
        HRESULT found =
            CoGetClassObject(&classes[i].clsid, CLSCTX_INPROC_SERVER, 0, &IID_IClassFactory, (void **)&class_object);
        DbgPrint(TAG "%sCoGetClassObject of %s: %lx\n", SUCCEEDED(found) && class_object ? "" : "FAIL ",
                 classes[i].name, (DWORD)found);
        if (class_object) IClassFactory_Release(class_object);
    }
}

/* The number `name` of `container`; ~0 if it is not there, which is said. */
static DWORD number(IDxDiagContainer *container, const WCHAR *name)
{
    VARIANT value;
    HRESULT got;
    VariantInit(&value);
    got = IDxDiagContainer_GetProp(container, name, &value);
    if (SUCCEEDED(got) && value.vt == VT_UI4) return value.ulVal;
    DbgPrint(TAG "FAIL GetProp of a number: %lx, type %lu\n", (DWORD)got, (DWORD)value.vt);
    return ~0u;
}

static void ask_dxdiag(void)
{
    IDxDiagProvider *provider = 0;
    IDxDiagContainer *root = 0, *system = 0;
    DXDIAG_INIT_PARAMS parameters = {sizeof parameters, DXDIAG_DX9_SDK_VERSION, FALSE, 0};
    DWORD start = GetTickCount(), major, minor;
    VARIANT letter;
    char shown = '?';
    HRESULT result = CoCreateInstance(&CLSID_DxDiagProvider, 0, CLSCTX_INPROC_SERVER, &IID_IDxDiagProvider,
                                      (void **)&provider);
    if (SUCCEEDED(result)) result = IDxDiagProvider_Initialize(provider, &parameters);
    DbgPrint(TAG "%sDxDiag: Initialize %lx in %lu ms\n", SUCCEEDED(result) ? "" : "FAIL ", (DWORD)result,
             GetTickCount() - start);
    if (SUCCEEDED(result)) result = IDxDiagProvider_GetRootContainer(provider, &root);
    if (SUCCEEDED(result)) result = IDxDiagContainer_GetChildContainer(root, L"DxDiag_SystemInfo", &system);
    if (FAILED(result)) {
        DbgPrint(TAG "FAIL DxDiag has no DxDiag_SystemInfo: %lx\n", (DWORD)result);
        return;
    }
    major = number(system, L"dwDirectXVersionMajor");
    minor = number(system, L"dwDirectXVersionMinor");
    VariantInit(&letter);
    result = IDxDiagContainer_GetProp(system, L"szDirectXVersionLetter", &letter);
    if (SUCCEEDED(result) && letter.vt == VT_BSTR && letter.bstrVal && letter.bstrVal[0] && !letter.bstrVal[1])
        shown = (char)letter.bstrVal[0];
    DbgPrint(TAG "%sDirectX %lu.%lu%c\n", major == 9 && minor == 0 && shown == 'c' ? "" : "FAIL ", major, minor,
             shown);
    VariantClear(&letter);
    IDxDiagContainer_Release(system);
    IDxDiagContainer_Release(root);
    IDxDiagProvider_Release(provider);
}

/* The Mesa ICD is on this disk (`requires = icd`, ADR-027). */
static BOOL has_the_icd(void)
{
    return GetFileAttributesW(L"C:\\WINDOWS\\SYSTEM32\\MESAICD.DLL") != INVALID_FILE_ATTRIBUTES;
}

DWORD WINAPI GuiStartup(void)
{
    DbgPrint(TAG "started in the user's session; CoInitialize %lx\n", (DWORD)CoInitialize(0));
    find_the_classes();
    if (has_the_icd())
        ask_dxdiag();
    else
        DbgPrint(TAG "no 3D driver on this disk: DxDiag is not asked\n");
    CoUninitialize();
    DbgPrint(TAG "done\n");
    ExitProcess(0);
    return 0;
}
