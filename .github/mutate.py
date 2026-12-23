import sys
P = 'tests/native/dialog_watch.h'
MUTATIONS = {
    'any-process': (P, ' || !search->ours(pid)) return TRUE;', ') return TRUE;'),
    'no-delay': (P, 'GetTickCount() - watch->since >= milliseconds ?', 'milliseconds ?'),
}
path, old, new = MUTATIONS[sys.argv[1]]
text = open(path, encoding='utf-8').read()
assert text.count(old) == 1, (path, text.count(old))
open(path, 'w', encoding='utf-8').write(text.replace(old, new))
print('mutation:', sys.argv[1])
