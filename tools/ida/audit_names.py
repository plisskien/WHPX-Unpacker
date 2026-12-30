import re, sys, collections
pat = {
    'sub_': r'\bsub_[0-9A-F]+\b', 'nullsub_': r'\bnullsub_\d+\b', 'j_sub_': r'\bj_sub_[0-9A-F]+\b',
    'vN var': r'\bv\d+\b', 'aN arg': r'\ba\d+\b', 'data auto (dword_/byte_/unk_/off_/qword_/word_/stru_/xmmword_/asc_)':
    r'\b(?:dword|byte|unk|off|qword|word|stru|xmmword|asc|flt|dbl)_[0-9A-F]+\b', 'loc_/LABEL_': r'\b(?:loc_[0-9A-F]+|LABEL_\d+)\b',
    'MEMORY[': r'MEMORY\[', 'vmp_ calls': r'\bvmp_[0-9A-F]+\(',
}
for f in sys.argv[1:]:
    t = open(f, encoding='utf8', errors='replace').read()
    code = '\n'.join(l for l in t.splitlines() if not l.lstrip().startswith('//'))
    funcs = len(re.findall(r'^// ==== ', t, re.M))
    print('==', f.split('\\')[-1], 'functions', funcs)
    for k, p in pat.items():
        m = re.findall(p, code)
        print('  %-70s %6d  distinct %5d  e.g. %s' % (k, len(m), len(set(m)), ', '.join(list(dict.fromkeys(m))[:4])))
