# idat script: write the result of a --coverage run into the function comments.
#   idat -A -S"apply_coverage.py <coverage.txt> <calls.txt> <log> <dry|apply> [steps.json]" db.i64
# coverage.txt: "ran\t<rva>\t<name>\t<step>" / "not run\t<rva>\t<name>\t" lines from whpx-unpacker --coverage. The "open" and
#   "block" lines of an EXE or DLL are skipped.
# calls.txt: the run's call log; its "enter ... first run (--coverage)" lines give the position of each first run.
# steps.json (optional): which recreated function holds the work of a step, as [["<regex of the step>", "<name>"], ...],
#   e.g. [["^DriverEntry$", "DriverEntry_recreated"], ["^system thread", "worker_thread_recreated"]].
# "dry" only writes to the log what would change; "apply" writes the comments. Each function keeps one comment, whose
# first line is "COVERAGE: RAN ..." or "COVERAGE: NOT RUN ...". Contradictions with earlier comments are logged.
import os, re, json, idc, ida_nalt, ida_name, ida_funcs, ida_pro, ida_auto
ida_auto.auto_wait()
cov, calls, logp, mode = idc.ARGV[1], idc.ARGV[2], idc.ARGV[3], idc.ARGV[4]
log = open(logp, 'w', encoding='utf8')
base = ida_nalt.get_imagebase()
calls_name = os.path.basename(calls)

STEP_RECREATION = json.load(open(idc.ARGV[5])) if len(idc.ARGV) > 5 and os.path.exists(idc.ARGV[5]) else []
def recreation(step):
    for rx, r in STEP_RECREATION:
        if re.search(rx, step):
            return r
    return None

first_line = {}
for i, l in enumerate(open(calls, encoding='utf8', errors='replace'), 1):
    if 'first run (--coverage)' in l:
        m = re.match(r'enter\tdriver\+0x([0-9a-f]+)', l)
        if m:
            first_line.setdefault(int(m.group(1), 16), i)

ran_names = {}
for l in open(cov, encoding='utf8'):
    p = l.rstrip('\n').split('\t')
    if p[0] == 'ran':
        ran_names[p[2]] = p[3]

ran = notrun = 0
for l in open(cov, encoding='utf8'):
    if l.startswith('#') or not l.strip():
        continue
    p = l.rstrip('\n').split('\t')
    if p[0] not in ('ran', 'not run'):
        continue
    kind, rva, name, step = p[0], int(p[1], 16), p[2], (p[3] if len(p) > 3 else '')
    ea = base + rva
    if ida_funcs.get_func(ea) is None:
        print('no function at', hex(ea), name, file=log); continue
    if kind == 'ran':
        r = recreation(step)
        # an EXE or DLL has the line of the call log as its step, a driver the name of what was running
        m = re.match(r'line (\d+) of the call log$', step)
        where = ('at line %s of %s' % (m.group(1), calls_name) if m
                 else 'during "%s" (line %s of %s)' % (step, first_line.get(rva, '?'), calls_name))
        line = 'COVERAGE: RAN. First run %s.%s' % (where, (' Its work is part of %s.' % r) if r else '')
        ran += 1
    else:
        line = ('COVERAGE: NOT RUN in the coverage run (%s): its first instruction never executed.' % calls_name)
        notrun += 1
    rep = 1 if idc.get_func_cmt(ea, 1) else 0
    old = idc.get_func_cmt(ea, rep) or ''
    lines = [x for x in old.split('\n') if not x.startswith('COVERAGE:')]
    text = '\n'.join(lines)
    # an earlier "cannot tell" note (as a labelling script may have written it) is replaced
    unsure = re.compile(r'NOT SEEN on its own:.*?the logs cannot tell\.', re.S)
    if kind == 'ran':
        text = unsure.sub('Call log: no logged call can be tied to this function by its return address (the kernel calls '
                          'of protected code return into VM code shared by several functions), but the coverage run '
                          'shows that it ran (COVERAGE line).', text)
    else:
        text = unsure.sub('NOT SEEN: it never ran (COVERAGE line).', text)
        behind = name[len('jump_to_'):] if name.startswith('jump_to_') else None
        if behind in ran_names:
            # the stub did not run, but the function behind it did (reached another way)
            line = ('COVERAGE: this jump stub itself never ran; the function behind it (%s) RAN during "%s", '
                    'reached without this stub.' % (behind, ran_names[behind]))
            text = re.sub(r'RAN \(likely, per the earlier static analysis', 'The function behind it RAN (confirmed by the '
                          'coverage run; earlier only likely, per the static analysis', text)
    # contradictions between the earlier evidence and the coverage run
    says_ran = bool(re.search(r'(^|\n)RAN\b', text)) and not line.startswith('COVERAGE: this jump stub')
    says_not = bool(re.search(r'(^|\n)NOT SEEN\b', text)) and kind == 'ran'
    if (kind != 'ran' and says_ran) or says_not:
        print('CONFLICT', name, kind, '|', text[:200].replace('\n', ' / '), file=log)
    new = line + ('\n' + text if text else '')
    if mode == 'dry':
        if (ran + notrun) <= 10:
            print('====', name, kind, '\nOLD:', old[:400], '\nNEW:', new[:500], file=log)
    else:
        # one comment per function (Hex-Rays prints only the regular one when both exist)
        idc.set_func_cmt(ea, new, rep)
        if rep == 1 and idc.get_func_cmt(ea, 0):
            idc.set_func_cmt(ea, '', 0)
print('ran', ran, 'not run', notrun, file=log)
log.close()
ida_pro.qexit(0)
