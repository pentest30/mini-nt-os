import sys
MUTATIONS = {
    'none': None,
    'flag-refused': ('kernel/ntoskrnl/src/sys/memory.rs', 'AllocType::from_bits(arguments[4])', 'AllocType::from_bits(arguments[4]).filter(|t| !t.contains(AllocType::MEM_TOP_DOWN))'),
    'teb-window': ('kernel/mm/src/address_space.rs', 'vad.find_free_gap_top_down(USER_VA_START, limit, PAGE, PAGE)', 'vad.find_free_gap_top_down(limit - 0x1000 * PAGE, limit, PAGE, PAGE)'),
    'no-limit': ('kernel/ntoskrnl/src/sys/memory.rs', 'let limit = USER_VA_END.min(1 << (32 - zero_bits));', 'let limit = USER_VA_END;'),
}
change = MUTATIONS[sys.argv[1]]
if change:
    path, old, new = change
    text = open(path, encoding='utf-8').read()
    assert text.count(old) == 1, (path, text.count(old))
    open(path, 'w', encoding='utf-8').write(text.replace(old, new))
print('mutation:', sys.argv[1])
