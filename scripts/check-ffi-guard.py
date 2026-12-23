#!/usr/bin/env python3
"""Checks that every `pub (unsafe) extern "C" fn` of the two C ABIs
(compat-openssl, opentls-ffi; macros included) is entirely wrapped in a
panic guard (catch_unwind): no panic crosses the C boundary (CLAUDE.md
§0.3, decisions.md §1.1, §1.34, docs/specs/compat-openssl.md §2,
docs/specs/opentls-ffi.md §3).

Accepted body: optional comments and `const` items (evaluated at compile
time), then one call `ffi::guard(…)` / `crate::ffi::guard(…)` / `guard(…)`
(opentls-ffi also `ffi::call(…)`, the status-returning guard) as the tail
expression, with nothing after it. A guard call appearing only in a
comment, after other statements, or followed by more code is rejected.

For opentls-ffi, also checks that the exported functions and the
functions declared in `crates/opentls-ffi/include/opentls.h` are the same
set (hand-written header kept in step with the code).

Lists the offending functions and exits with 1 on any failure.

Usage: scripts/check-ffi-guard.py [root…]
  (default: crates/compat-openssl/src and crates/opentls-ffi/src)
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
GUARD = re.compile(r"(?:(?:crate::)?ffi::)?(?:guard|call)\s*\(")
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


HEADER = "crates/opentls-ffi/include/opentls.h"
HEADER_FN = re.compile(r"\b(otls_\w+)\s*\(")
# Entry points declared through a macro: `getter!(/// doc…\n otls_name, …)`.
MACRO_FN = re.compile(r"\w+!\(\s*(?:///[^\n]*\n\s*)*(otls_\w+)\s*,")


def header_functions(path):
    """Functions declared in the C header `path` (comments removed)."""
    src = open(path).read()
    src = re.sub(r"/\*.*?\*/", " ", src, flags=re.S)
    src = re.sub(r"//[^\n]*", " ", src)
    return set(HEADER_FN.findall(src))


def check_root(root):
    """Guard check of one crate; returns (failures, exported names)."""
    failures = []
    names = set()
    count = 0
    for f in sorted(glob.glob(f"{root}/**/*.rs", recursive=True)):
        src = open(f).read()
        found = FN.findall(src)
        count += len(found)
        names.update(n for n, _, _ in found if not n.startswith("$"))
        names.update(MACRO_FN.findall(src))
        for name in process(f):
            failures.append(f"{f}: {name} not wrapped in a panic guard (catch_unwind)")
    if count == 0:
        failures.append(f"no extern \"C\" entry point found under {root}")
    return failures, names


def main():
    roots = sys.argv[1:] or ["crates/compat-openssl/src", "crates/opentls-ffi/src"]
    failures = []
    for root in roots:
        f, names = check_root(root)
        failures += f
        if "opentls-ffi" in root:
            exported = {n for n in names if n.startswith("otls_")}
            declared = header_functions(HEADER)
            for n in sorted(exported - declared):
                failures.append(f"{HEADER}: exported function {n} not declared")
            for n in sorted(declared - exported):
                failures.append(f"{HEADER}: declared function {n} not exported")
            if names != exported:
                for n in sorted(names - exported):
                    failures.append(f"{root}: entry point {n} lacks the otls_ prefix")
    for t in failures:
        print(t)
    if failures:
        print(f"{len(failures)} C boundary check failure(s)", file=sys.stderr)
        sys.exit(1)


main()
