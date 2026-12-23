# Throwaway: plants one bug, or runs every unit mutation (`units`).
import subprocess, sys
FPU, EXC = 'kernel/ke/src/fpu.rs', 'kernel/ntoskrnl/src/sys/exceptions.rs'
DC, GDI, MOD = 'kernel/win32k/src/gdi/dc.rs', 'kernel/ntoskrnl/src/sys/gdi.rs', 'kernel/ntoskrnl/src/sys/mod.rs'
SIGN = (DC, 'DEVICE_TO_WORLD => (offset.0.wrapping_neg(), offset.1.wrapping_neg())', 'DEVICE_TO_WORLD => offset')
BOOT = {
    'none': None,
    'access-violation': (EXC, 'raise_at(frame, exception.code, exception.address', 'raise_at(frame, STATUS_ACCESS_VIOLATION, exception.address'),
    'address': (EXC, 'raise_at(frame, exception.code, exception.address', 'raise_at(frame, exception.code, exception.address + 1'),
    'no-parameter': (EXC, 'exception.address, exception.parameters());', 'exception.address, &[]);'),
    'no-handler': (MOD, '    (services::NtGdiGetTransform, Handler::Status(gdi::nt_gdi_get_transform)),\n', ''),
    'sign': SIGN,
    'null-pointer': (GDI, 'if xform == 0 {\n        return fail(ERROR_INVALID_PARAMETER, 0);\n    }\n    let Some(dc) = win32k::gdi::dc::lock(hdc) else { return fail(ERROR_INVALID_HANDLE, 0) };\n    let offset', 'let Some(dc) = win32k::gdi::dc::lock(hdc) else { return fail(ERROR_INVALID_HANDLE, 0) };\n    let offset'),
}
UNITS = {
    'mask ignored': ('ke', 'fpu', (FPU, 'area.fsw & !area.fcw & EXCEPTIONS', 'area.fsw & EXCEPTIONS')),
    'address of the trap': ('ke', 'fpu', (FPU, 'if area.fip as u32 != 0 { area.fip as u32 } else { trapped_at }', 'trapped_at')),
    'no fallback address': ('ke', 'fpu', (FPU, 'if area.fip as u32 != 0 { area.fip as u32 } else { trapped_at }', 'area.fip as u32')),
    'masked stack fault': ('ke', 'fpu', (FPU, 'raised & INVALID != 0 && area.fsw & STACK_FAULT != 0', 'area.fsw & STACK_FAULT != 0')),
    'denormal first': ('ke', 'fpu', (FPU, '    (INVALID, STATUS_FLOAT_INVALID_OPERATION),\n    (ZERO_DIVIDE, STATUS_FLOAT_DIVIDE_BY_ZERO),\n    (DENORMAL, STATUS_FLOAT_INVALID_OPERATION),', '    (INVALID, STATUS_FLOAT_INVALID_OPERATION),\n    (DENORMAL, STATUS_FLOAT_INVALID_OPERATION),\n    (ZERO_DIVIDE, STATUS_FLOAT_DIVIDE_BY_ZERO),')),
    'inverse without its sign': ('win32k', 'gdi::dc', SIGN),
}
def plant(change):
    path, old, new = change
    text = open(path, encoding='utf-8').read()
    assert text.count(old) == 1, (path, old, text.count(old))
    open(path, 'w', encoding='utf-8').write(text.replace(old, new))
    return text
def run(crate, tests):
    r = subprocess.run(['cargo', 'test', '-p', crate, '--lib', tests], capture_output=True, text=True)
    failed = [l.split()[1] for l in r.stdout.splitlines() if l.startswith('test ') and l.endswith('FAILED')]
    if r.returncode and not failed: print(r.stderr[-1500:])
    return r.returncode, failed
name = sys.argv[1]
if name == 'check':
    for c in list(BOOT.values()) + [u[2] for u in UNITS.values()]:
        if c:
            before = plant(c)
            open(c[0], 'w', encoding='utf-8').write(before)
elif name == 'units':
    bad = [c for c in (('ke', 'fpu'), ('win32k', 'gdi::dc')) if run(*c)[0]]
    print('no mutation:', 'FAILED ' + str(bad) if bad else 'passes')
    for title, (crate, tests, change) in UNITS.items():
        before = plant(change); code, failed = run(crate, tests); open(change[0], 'w', encoding='utf-8').write(before)
        print(f'{title}: {"caught by " + ", ".join(failed) if failed else "NOT CAUGHT (exit %d)" % code}')
        if not failed: bad.append(title)
    sys.exit(1 if bad else 0)
elif BOOT[name]: plant(BOOT[name])
print('mutation:', name)
