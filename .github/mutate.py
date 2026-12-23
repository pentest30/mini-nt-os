# Throwaway: plants one bug for a boot (`mutate.py NAME`), or runs the unit
# mutations of hal (`units`), or only checks that each one applies (`check`).
import os, subprocess, sys
BM, ATA, PCI = 'kernel/hal/src/ata/bus_master.rs', 'kernel/hal/src/ata.rs', 'kernel/hal/src/pci.rs'
PERSIST = 'tests/boot/persistence/scenario.txt'
NO_START = (BM, 'direction(to_memory) | COMMAND_START', 'direction(to_memory)')
BOOT = {
    'none': [],
    # The fallback for real: no transfer starts. The scenario then asks for
    # the return to PIO, and the same files at the second boot.
    'never-starts': [NO_START,
        (PERSIST, 'expect = [boot] Io: ATA secondary master: DMA\n', 'expect = [boot] Io: ATA secondary master: PIO (a DMA transfer failed)\n'),
        (PERSIST, 'forbid = by PIO\n', 'expect = : timeout (controller 0x\nexpect = these sectors by PIO, and the next ones\n')],
    # The scenario must fail: the disk stays in PIO, everything else passes.
    'no-dma': [(ATA, 'Self::Pio(PioReason::NotOffered)\n        } else {\n            Self::Dma', 'Self::Pio(PioReason::NotOffered)\n        } else {\n            Self::Pio(PioReason::NotOffered)')],
    # The scenario must fail: DMA is given up on the way.
    'one-failure': [NO_START],
}
UNITS = {
    # The table of descriptors.
    'a region crosses 64 KiB': (BM, 'left.min(REGION - at as usize % REGION)', 'left.min(REGION)'),
    'no end of table': (BM, 'if left == 0 { descriptor | END_OF_TABLE } else { descriptor }', 'descriptor'),
    'every region ends the table': (BM, 'if left == 0 { descriptor | END_OF_TABLE } else { descriptor }', 'descriptor | END_OF_TABLE'),
    '64 KiB not written as 0': (BM, 'region as u64 & 0xFFFF', 'region as u64 & 0x1_FFFF'),
    'one region at most': (BM, '.take(DESCRIPTORS)', '.take(1)'),
    'memory above 4 GiB': (BM, 'end <= 1 << 32', 'end <= 1 << 40'),
    'memory not aligned': (BM, 'block.physical.is_multiple_of(align_of::<u64>() as u64)', 'true'),
    'table across two pages': (BM, 'table.physical % TABLE_BOUNDARY + TABLE_BYTES as u64 <= TABLE_BOUNDARY', 'true'),
    'buffer too small': (BM, 'block.bytes >= bytes', 'true'),
    # The transfer.
    'the wrong direction': (BM, 'if to_memory {\n        COMMAND_TO_MEMORY', 'if !to_memory {\n        COMMAND_TO_MEMORY'),
    'never started': NO_START,
    'never stopped': (ATA, '        master.stop();\n', ''),
    'the status not cleared': (BM, 'self.drives | STATUS_ERROR | STATUS_INTERRUPT', 'self.drives'),
    "the drives' bits lost": (BM, 'self.drives = self.status() & STATUS_DRIVES;', 'self.drives = 0;'),
    'not stopped after the firmware': (BM, 'pub(super) fn take_over(&mut self) {\n        self.stop();', 'pub(super) fn take_over(&mut self) {'),
    'the drive looked at first': (BM, 'let controller = self.status();\n        let drive = status();', 'let drive = status();\n        let controller = self.status();'),
    'a busy drive taken for the end': (BM, 'if drive & (super::STATUS_BSY | super::STATUS_DRQ) != 0 {', 'if false {'),
    'an active controller taken for the end': (BM, '(controller & STATUS_ACTIVE == 0).then_some(Ok(()))', 'Some(Ok(()))'),
    'a bus error not seen': (BM, 'if controller & STATUS_ERROR != 0 {', 'if false {'),
    'a drive error not seen': (BM, 'if drive & (super::STATUS_ERR | super::STATUS_DF) != 0 {', 'if false {'),
    'the data of a write not copied': (ATA, '                master.fill(data);\n', ''),
    'the data of a read not copied': (ATA, '            master.take(out);\n', ''),
    # The mode.
    'DMA without a bus master': (ATA, 'if !bus_master {', 'if false {'),
    'word 49 not read': (ATA, 'identity[49] & 1 << 8 == 0 || ', ''),
    'no mode needed': (ATA, ' || ultra | multiword == 0', ''),
    'word 53 not read': (ATA, 'if identity[53] & 1 << 2 != 0 { identity[88] & 0x7F00 } else { 0 }', 'identity[88] & 0x7F00'),
    'multiword DMA ignored': (ATA, 'identity[63] & 0x0700', '0'),
    'never DMA': (ATA, 'let dma = state.modes[slot] == Mode::Dma;', 'let dma = false;'),
    # The fallback.
    'no reset': (ATA, '        self.control(CONTROL_SRST);\n', ''),
    'a reset for every error': (ATA, 'if self.alternate_status() & (STATUS_BSY | STATUS_DRQ) == 0 {\n            return;', 'if false {\n            return;'),
    'the blocks lost in the reset': (ATA, 'if self.wait_not_busy(READY_TIMEOUT_MS).is_ok() {\n            self.set_block(block);', 'if self.wait_not_busy(READY_TIMEOUT_MS).is_ok() {'),
    'DMA tried again after a failure': (ATA, '        state.modes[slot] = Mode::Pio(PioReason::Failed);\n        drop(state);', '        drop(state);'),
    'DMA back at the next identification': (ATA, 'if state.modes[slot] != Mode::Pio(PioReason::Failed) {', 'if true {'),
    'a bad sector ends DMA': (ATA, 'if by_pio && matches!(failure.fault, DmaFault::Drive(..)) {', 'if false {'),
    'not redone by PIO': (ATA, 'self.recover();\n        let result = self.pio(lba, &mut data);', 'self.recover();\n        let result: Result<(), AtaError> = Ok(());'),
    '257 sectors let through': (ATA, '!(1..=MAX_SECTORS).contains(&sectors)', 'sectors == 0'),
    # The commands.
    'refused for the previous error': (ATA, 'self.wait_not_busy(READY_TIMEOUT_MS)?;\n        self.outb(2, count as u8)', 'self.wait_ready()?;\n        self.outb(2, count as u8)'),
    'a flush refused for the previous error': (ATA, 'self.wait_not_busy(READY_TIMEOUT_MS)?;\n        self.issue(COMMAND_FLUSH_CACHE)', 'self.wait_ready()?;\n        self.issue(COMMAND_FLUSH_CACHE)'),
    '400 ns by port reads': (ATA, 'if port::clock().1 > COARSE_CLOCK {', 'if false {'),
    'no 400 ns after a command': (ATA, 'self.outb(7, command);\n        self.settle();', 'self.outb(7, command);'),
    # The PCI function.
    'the class alone': (PCI, 'read(f, CLASS) >> 16 == wanted', 'read(f, CLASS) >> 24 == wanted >> 8'),
    'the I/O ports left off': (PCI, '| bars | COMMAND_BUS_MASTER', '| COMMAND_MEMORY | COMMAND_BUS_MASTER'),
    'a channel in native mode': (BM, '(interface & NATIVE[channel] == 0).then_some(', 'true.then_some('),
    'not a bus master': (BM, 'port != 0 && interface & BUS_MASTER != 0', 'port != 0'),
}

def plant(change):
    path, old, new = change
    text = open(path, encoding='utf-8', newline='').read().replace('\r\n', '\n')
    assert text.count(old) == 1, (path, old, text.count(old))
    open(path, 'w', encoding='utf-8', newline='').write(text.replace(old, new))
    return text

def restore(change, text):
    open(change[0], 'w', encoding='utf-8', newline='').write(text)

def run():
    fast = dict(os.environ, CARGO_PROFILE_RELEASE_OPT_LEVEL='1', CARGO_PROFILE_RELEASE_INCREMENTAL='true',
                CARGO_PROFILE_RELEASE_CODEGEN_UNITS='64', CARGO_PROFILE_RELEASE_LTO='off')
    try:
        r = subprocess.run(['cargo', 'test', '--release', '-p', 'hal', '--lib'], capture_output=True, text=True, env=fast, timeout=300)
    except subprocess.TimeoutExpired:
        return 'timeout', []
    failed = [l.split()[1] for l in r.stdout.splitlines() if l.startswith('test ') and l.endswith('FAILED')]
    if r.returncode and not failed:
        print(r.stderr[-1500:])
    return r.returncode, failed

name = sys.argv[1]
if name == 'check':
    for change in [c for changes in BOOT.values() for c in changes] + list(UNITS.values()):
        restore(change, plant(change))
    print(len(UNITS), 'unit mutations apply')
elif name == 'units':
    code, failed = run()
    print('no mutation:', f'FAILED {failed}' if code else 'passes', flush=True)
    bad = ['no mutation'] if code else []
    for title, change in UNITS.items():
        before = plant(change)
        code, failed = run()
        restore(change, before)
        print(f'{title}: ' + (f'caught by {len(failed)}: ' + ', '.join(f.replace("::tests", "") for f in failed) if failed else f'NOT CAUGHT ({code})'), flush=True)
        if not failed:
            bad.append(title)
    print('not caught:', bad)
    sys.exit(1 if bad else 0)
else:
    for change in BOOT[name]:
        plant(change)
    print('mutation:', name)
