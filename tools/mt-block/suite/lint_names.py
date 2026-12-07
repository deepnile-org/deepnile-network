# A guard for run_suite.py (plan 01's 01.1, check P13; INV-50): a name the suite binds at module level and a case binds
# again inside its `if want('...'):` block changes it for every case after (round 296: a case's `a = ...` replaced the
# parsed arguments `a`, and the whole suite stopped after V9). Lists each such name with the case and the line.
#   python tools\mt-block\suite\lint_names.py [run_suite.py]      (exit 0 and no output when clean)
import ast, sys
p = sys.argv[1] if len(sys.argv) > 1 else __file__.replace('lint_names.py', 'run_suite.py')
tree = ast.parse(open(p, encoding='utf-8').read(), p)
def bound(node):   # the names a statement binds (assignments, for targets, with, imports), not inside nested functions
    out = []
    for n in ast.walk(node):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)) and n is not node: continue
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store): out.append((n.id, n.lineno))
    return out
def is_case(st):   # `if want('X1'):` at module level
    t = st.test if isinstance(st, ast.If) else None
    return isinstance(t, ast.Call) and isinstance(t.func, ast.Name) and t.func.id == 'want'
module = set(); cases = []
for st in tree.body:
    if is_case(st): cases.append(st)
    elif isinstance(st, (ast.FunctionDef, ast.ClassDef)): module.add(st.name)
    elif not isinstance(st, ast.If): module.update(n for n, _ in bound(st))
# only the names a function of the suite reads as a global (round 296's `a` was read by head() and parse()): a case's
# own temporaries (o, c, x) that nothing else reads are not a danger
def fn_globals(fn):
    local = {a.arg for a in ast.walk(fn) if isinstance(a, ast.arg)} | {n for n, _ in bound(fn)}   # its own and its lambdas' parameters
    for n in ast.walk(fn):
        if isinstance(n, (ast.Global,)): local -= set(n.names)
    return {n.id for n in ast.walk(fn) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id not in local}
read = set()
for st in tree.body:
    if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)): read |= fn_globals(st)
    if isinstance(st, ast.ClassDef):
        for f in st.body:
            if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)): read |= fn_globals(f)
module &= read
bad = []
for st in cases:
    case = st.test.args[0].value if st.test.args and isinstance(st.test.args[0], ast.Constant) else '?'
    for sub in st.body:
        if isinstance(sub, (ast.FunctionDef, ast.ClassDef)): continue
        for name, line in bound(sub):
            if name in module: bad.append((case, name, line))
for case, name, line in sorted(set(bad), key=lambda x: x[2]):
    print('%s:%d: case %s binds %s, a module-level name of the suite' % (p, line, case, name))
sys.exit(1 if bad else 0)
