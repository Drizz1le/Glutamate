#!/usr/bin/env python3
"""
Lightweight C declaration linter for BaseBin.

Catches (without a compiler or SDK):
  1. Multiple extern declarations of the same function with different
     parameter counts across files.
  2. Call sites where argument count doesn't match the extern declaration
     (skips variadic functions).

Run:  python BaseBin/lint_headers.py
Exit: 0 = clean, 1 = issues found
"""

import re, sys, os, collections, pathlib

SCAN_DIR = pathlib.Path(__file__).resolve().parent  # BaseBin/
EXTENSIONS = {".h", ".c", ".m"}
SKIP_DIRS = {".build", "theos", ".git", "node_modules"}

errors = []


def source_files():
    for root, dirs, files in os.walk(SCAN_DIR):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            if pathlib.Path(f).suffix in EXTENSIONS:
                yield pathlib.Path(root) / f


def strip_comments(text):
    text = re.sub(r'/\*.*?\*/', ' ', text, flags=re.DOTALL)
    text = re.sub(r'//[^\n]*', '', text)
    return text


def extract_balanced(text, start_pos):
    """From '(' at start_pos, return contents up to matched ')', or None."""
    if start_pos >= len(text) or text[start_pos] != "(":
        return None
    depth = 0
    i = start_pos
    while i < len(text):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return text[start_pos + 1 : i]
        i += 1
    return None


def count_params(param_str):
    """Count C function parameters. 0 for void/empty, -1 for variadic."""
    s = param_str.strip()
    if not s or s == "void":
        return 0
    if "..." in s:
        return -1  # variadic — can't check call sites
    depth = 0
    count = 1
    for ch in s:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "," and depth == 0:
            count += 1
    return count


def count_call_args(arg_str):
    s = arg_str.strip()
    if not s:
        return 0
    depth = 0
    count = 1
    for ch in s:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "," and depth == 0:
            count += 1
    return count


# ── pass 1: collect extern declarations ─────────────────────────────

EXTERN_RE = re.compile(r'\bextern\s+[\w\s*]+?\b(\w+)\s*\(', re.DOTALL)

# name -> [(relpath, line, param_count)]
extern_decls = collections.defaultdict(list)

for fpath in source_files():
    try:
        raw = fpath.read_text(encoding="utf-8", errors="replace")
    except Exception:
        continue
    text = strip_comments(raw)

    for m in EXTERN_RE.finditer(text):
        fname = m.group(1)
        # skip macro-generated names and __attribute__ etc
        if fname.startswith("__") or fname == "attribute":
            continue
        paren_pos = m.end() - 1
        param_str = extract_balanced(text, paren_pos)
        if param_str is None:
            continue
        line_no = text[:m.start()].count("\n") + 1
        pc = count_params(param_str)
        rel = str(fpath.relative_to(SCAN_DIR))
        extern_decls[fname].append((rel, line_no, pc))


# ── check 1: conflicting declarations ───────────────────────────────

for fname, decls in extern_decls.items():
    # filter out variadic (-1) for comparison
    non_var = [d for d in decls if d[2] >= 0]
    counts = {d[2] for d in non_var}
    if len(counts) > 1:
        locations = "; ".join(f"{d[0]}:{d[1]} ({d[2]} params)" for d in non_var)
        errors.append(
            f"CONFLICTING DECL: '{fname}' declared with different param counts:\n"
            f"      {locations}"
        )


# ── check 2: call-site arg count vs declaration ─────────────────────

# Build lookup: fname -> expected param count (skip variadic)
declared = {}
for fname, decls in extern_decls.items():
    non_var = [d[2] for d in decls if d[2] >= 0]
    if not non_var:
        continue  # all variadic — skip
    # use most common count
    declared[fname] = max(set(non_var), key=non_var.count)

if declared:
    # Build one big regex for all function names
    pat = "|".join(re.escape(n) for n in sorted(declared, key=len, reverse=True))
    CALL_RE = re.compile(rf'(?<!\w)({pat})\s*\(')

    for fpath in source_files():
        if fpath.suffix not in {".c", ".m"}:
            continue
        try:
            raw = fpath.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        text = strip_comments(raw)
        rel = str(fpath.relative_to(SCAN_DIR))

        for m in CALL_RE.finditer(text):
            fname = m.group(1)
            # skip if inside an extern/typedef declaration
            line_start = text.rfind("\n", 0, m.start()) + 1
            line_text = text[line_start : m.start()]
            if "extern" in line_text or "typedef" in line_text:
                continue

            paren_pos = m.end() - 1
            arg_str = extract_balanced(text, paren_pos)
            if arg_str is None:
                continue

            ac = count_call_args(arg_str)
            expected = declared[fname]
            if expected > 0 and ac > 0 and ac != expected:
                line_no = text[:m.start()].count("\n") + 1
                errors.append(
                    f"ARG MISMATCH: '{fname}' declared with {expected} params "
                    f"but called with {ac} args at {rel}:{line_no}"
                )


# ── report ──────────────────────────────────────────────────────────

if errors:
    print(f"\n{'='*60}")
    print(f" BaseBin lint: {len(errors)} issue(s)")
    print(f"{'='*60}\n")
    for i, e in enumerate(errors, 1):
        print(f"  {i}. {e}\n")
    sys.exit(1)
else:
    decl_count = len(extern_decls)
    func_count = len(declared)
    print(f"\nBaseBin lint: all clean ({decl_count} extern decls, {func_count} call-checked)")
    sys.exit(0)
