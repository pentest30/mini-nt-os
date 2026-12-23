# Throwaway: plants one bug, or runs every unit mutation (`units`).
import subprocess, sys
FAT, DISK, CACHE, PART = ['kernel/io/src/' + n + '.rs' for n in ('fat', 'disk', 'sector_cache', 'partition')]
ATA = 'kernel/hal/src/ata.rs'
BOOT = {
    'none': None,
    'no-blocks': (ATA, '        self.set_block(block_for(words[47] as u8));\n', '        self.set_block(0);\n'),
    'half-blocks': (ATA, 'self.outb(2, block);\n            self.outb(7, COMMAND_SET_MULTIPLE_MODE)', 'self.outb(2, block / 2);\n            self.outb(7, COMMAND_SET_MULTIPLE_MODE)'),
}
BOX = """    fn write_sector(&self, lba: u64, data: &[u8]) -> Result<(), FatError> {
        (**self).write_sector(lba, data)
    }
    fn write_sectors(&self, lba: u64, data: &[u8]) -> Result<(), FatError> {
        (**self).write_sectors(lba, data)
    }
    fn flush(&self) -> Result<(), FatError> {
        (**self).flush()
    }
}

impl<D: BlockDevice + ?Sized> BlockDevice for &mut D {"""
ONE = 'data.chunks(512).enumerate().try_for_each(|(i, s)| %s.write_sector(%s + i as u64, s))'
UNITS = {
    'a box does not hand the run on': ('io-manager', '', (FAT, BOX, BOX.replace('(**self).write_sectors(lba, data)', ONE % ('(**self)', 'lba')))),
    'the partition does not': ('io-manager', '', (PART, 'self.disk.write_sectors(self.translate_run(lba, data.len())?, data)', '{ let at = self.translate_run(lba, data.len())?; ' + ONE % ('self.disk', 'at') + ' }')),
    'the cache does not': ('io-manager', '', (CACHE, 'let written = self.device.write_sectors(lba, data);', 'let written = ' + ONE % ('self.device', 'lba') + ';')),
    'the disk takes commands of 512 sectors': ('io-manager', '', (DISK, 'data.chunks(COMMAND_SECTORS * 512).enumerate()', 'data.chunks(2 * COMMAND_SECTORS * 512).enumerate()')),
    'the cache keeps a failed run': ('io-manager', '', (CACHE, 'Err(_) => state.forget(lba + i as u64),', 'Err(_) => {}')),
    'the cache keeps the old sectors': ('io-manager', '', (CACHE, 'Ok(()) => state.store(lba + i as u64, sector, self.capacity),', 'Ok(()) => {}')),
    'clusters taken as contiguous': ('io-manager', '', (FAT, 'let take = (run * per_cluster as usize - before).min(whole);', 'let take = (wanted * per_cluster as usize - before).min(whole);')),
    'the wrong cluster remembered': ('io-manager', '', (FAT, 'self.remember(first, index + run as u32 - 1, last);\n                done += take;', 'self.remember(first, index + run as u32 - 1, cluster);\n                done += take;')),
    'blocks larger than 16 sectors': ('hal', 'ata', (ATA, '(1 << most.ilog2()).min(MAX_BLOCK_SECTORS as u8)', '1 << most.ilog2()')),
    'blocks not a power of two': ('hal', 'ata', (ATA, '(1 << most.ilog2()).min(MAX_BLOCK_SECTORS as u8)', 'most.min(MAX_BLOCK_SECTORS as u8)')),
    'a sector alone by MULTIPLE': ('hal', 'ata', (ATA, 'if block > 1 && sectors > 1 {', 'if block > 1 {')),
}
def plant(change):
    path, old, new = change
    text = open(path, encoding='utf-8').read()
    assert text.count(old) == 1, (path, old, text.count(old))
    open(path, 'w', encoding='utf-8').write(text.replace(old, new))
    return text
def run(crate, tests):
    r = subprocess.run(['cargo', 'test', '-p', crate, '--lib'] + [t for t in [tests] if t], capture_output=True, text=True)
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
    bad = [c for c in (('io-manager', ''), ('hal', 'ata')) if run(*c)[0]]
    print('no mutation:', 'FAILED ' + str(bad) if bad else 'passes')
    for title, (crate, tests, change) in UNITS.items():
        before = plant(change); code, failed = run(crate, tests); open(change[0], 'w', encoding='utf-8').write(before)
        print(f'{title}: {"caught by " + ", ".join(failed) if failed else "NOT CAUGHT (exit %d)" % code}')
        if not failed: bad.append(title)
    sys.exit(1 if bad else 0)
elif BOOT[name]: plant(BOOT[name])
print('mutation:', name)
