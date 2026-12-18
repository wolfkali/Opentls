#!/usr/bin/env python3
"""Checks that every compat-openssl `pub (unsafe) extern "C" fn` (macros
included) is entirely wrapped in `ffi::guard` (catch_unwind): no panic
crosses the C boundary (CLAUDE.md §0.3, decisions.md §1.1,
docs/specs/compat-openssl.md §2).

Accepted body: optional comments and `const` items (evaluated at compile
time), then one call `ffi::guard(…)` / `crate::ffi::guard(…)` / `guard(…)`
as the tail expression, with nothing after it. A guard call appearing only
in a comment, after other statements, or followed by more code is
rejected. Otherwise lists the functions and exits with 1.

Usage: scripts/check-ffi-guard.py [root, default crates/compat-openssl/src]
"""
import glob
import re
import sys

# Entry points accepted without a leading guard, with the reason.
EXEMPT = {
    # Builds a constant struct: cannot panic, no distinct failure value.
    "OSSL_PARAM_construct_end": "constant constructor",
}

FN = re.compile(
    r'pub (?:unsafe )?extern "C" fn ([\w$]+)\s*(\((?:[^()]|\([^()]*\))*\))\s*(?:->\s*([^{]+?))?\s*\{'
)
GUARD = re.compile(r"(?:(?:crate::)?ffi::)?guard\s*\(")
CONST = re.compile(r"const\s+\w+\s*:")
OPEN = {"(": ")", "[": "]", "{": "}"}


def skip_literal(src, j):
    """If a string, char literal or comment starts at `j`, index just after
    it; otherwise `j`."""
    if src.startswith("//", j):
        k = src.find("\n", j)
        return len(src) if k < 0 else k + 1
    if src.startswith("/*", j):
        k = src.find("*/", j + 2)
        return len(src) if k < 0 else k + 2
    c = src[j]
    if c == '"':
        # string (c"..." and b"..." included: the prefix is a plain letter)
        k = j + 1
        while src[k] != '"':
            k += 2 if src[k] == "\\" else 1
        return k + 1
    if c == "'":
        m = re.match(r"'(\\.[^']*|[^\\'])'", src[j:j + 12])
        if m:
            return j + m.end()
    return j


def matching(src, i):
    """Index of the bracket closing the one opened at `i` (strings, chars
    and comments skipped)."""
    stack = []
    j = i
    n = len(src)
    while j < n:
        k = skip_literal(src, j)
        if k != j:
            j = k
            continue
        c = src[j]
        if c in OPEN:
            stack.append(OPEN[c])
        elif c in ")]}":
            if not stack or stack.pop() != c:
                raise ValueError(f"unbalanced '{c}' at {j}")
            if not stack:
                return j
        j += 1
    raise ValueError("unclosed bracket")


def skip_trivia(src, j):
    """Skips whitespace and comments from `j`."""
    while j < len(src):
        if src[j].isspace():
            j += 1
            continue
        if src.startswith("//", j) or src.startswith("/*", j):
            j = skip_literal(src, j)
            continue
        break
    return j


def guarded(body):
    """True if `body` is: comments / `const` items, then a guard call as the
    tail expression."""
    j = skip_trivia(body, 0)
    while CONST.match(body, j):
        # `const NAME: T = expr;` (no nested `;` outside brackets).
        k = j
        while k < len(body) and body[k] != ";":
            if body[k] in OPEN:
                k = matching(body, k) + 1
            else:
                nxt = skip_literal(body, k)
                k = nxt if nxt != k else k + 1
        j = skip_trivia(body, k + 1)
    m = GUARD.match(body, j)
    if not m:
        return False
    end = skip_trivia(body, matching(body, m.end() - 1) + 1)
    if body.startswith(";", end):  # `ffi::guard((), …);` for `()` functions
        end = skip_trivia(body, end + 1)
    return end == len(body)


def process(path):
    src = open(path).read()
    missing = []
    for m in FN.finditer(src):
        name = m.group(1)
        open_i = m.end() - 1
        body = src[open_i + 1:matching(src, open_i)]
        if name not in EXEMPT and not guarded(body):
            missing.append(name)
    return missing


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else "crates/compat-openssl/src"
    total = []
    count = 0
    for f in sorted(glob.glob(f"{root}/**/*.rs", recursive=True)):
        count += len(FN.findall(open(f).read()))
        for name in process(f):
            total.append(f"{f}: {name}")
    for t in total:
        print(t)
    if total:
        print(f"{len(total)} of {count} entry point(s) not wrapped in ffi::guard (catch_unwind)",
              file=sys.stderr)
        sys.exit(1)
    if count == 0:
        print(f"no extern \"C\" entry point found under {root}", file=sys.stderr)
        sys.exit(1)


main()
