"""Shared helpers: result bookkeeping, OpenTLS oracle, Rust-source parsing."""

import os
import re
import subprocess

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CORE = os.path.join(ROOT, "crates", "crypto-core")


class Report:
    """Counts checks per section; a failure never stops the run."""

    def __init__(self, verbose=False):
        self.verbose = verbose
        self.sections = []  # (name, passed, failed)
        self.failures = []
        self._name = None
        self._ok = self._ko = 0

    def section(self, name):
        self.end()
        self._name, self._ok, self._ko = name, 0, 0

    def end(self):
        if self._name is not None:
            self.sections.append((self._name, self._ok, self._ko))
            print(f"  {'FAIL' if self._ko else 'ok  '} {self._name}: {self._ok} passed, {self._ko} failed", flush=True)
            self._name = None

    def check(self, cond, what):
        if cond:
            self._ok += 1
            if self.verbose:
                print(f"    ok   {what}")
        else:
            self._ko += 1
            self.failures.append(f"[{self._name}] {what}")
            print(f"    FAIL {what}", flush=True)
        return cond

    def equal(self, ours, theirs, what):
        ok = ours == theirs
        if not ok:
            what = f"{what}\n      reference: {short(ours)}\n      OpenTLS  : {short(theirs)}"
        return self.check(ok, what)


class Recorder:
    """Report stand-in for worker processes: records `(section, ok, label)`."""

    def __init__(self):
        self.records = []
        self._name = None

    def section(self, name):
        self._name = name

    def check(self, cond, what):
        self.records.append((self._name, bool(cond), what))
        return cond


def short(v):
    s = str(v)
    return s if len(s) <= 200 else s[:200] + "..."


def h(b):
    """Bytes to oracle hex ('-' = empty)."""
    return b.hex() if b else "-"


def unh(s):
    return b"" if s == "-" else bytes.fromhex(s)


class Oracle:
    """Batch client of `examples/mathref_oracle` (one process per batch)."""

    def __init__(self, path):
        self.path = path
        self.requests = 0

    def batch(self, lines):
        """Sends request lines, returns one list of fields per request
        (`["ERR", msg]` on error)."""
        if not lines:
            return []
        data = "\n".join(lines) + "\n"
        out = subprocess.run([self.path], input=data, capture_output=True, text=True, check=True).stdout
        res = [ln.split(" ", 1) if ln.startswith("ERR ") else ln.split(" ") for ln in out.splitlines()]
        if len(res) != len(lines):
            raise RuntimeError(f"oracle returned {len(res)} lines for {len(lines)} requests")
        self.requests += len(lines)
        return res


def read_source(rel):
    with open(os.path.join(CORE, "src", rel), encoding="utf-8") as f:
        return f.read()


def rust_array(src, name):
    """Integer literals of `const <name>: [...] = [ ... ];` in Rust source."""
    m = re.search(r"const " + re.escape(name) + r"\s*:[^=]*=\s*\[(.*?)\];", src, re.S)
    if not m:
        raise KeyError(name)
    body = re.sub(r"//[^\n]*", "", m.group(1))
    return [int(x.replace("_", ""), 0) for x in re.findall(r"0x[0-9a-fA-F_]+|\d[\d_]*", body)]


def rust_struct_field(src, struct, field):
    """Integer literals of `<field>: [ ... ]` inside `const <struct>: ... = ... { ... };`."""
    m = re.search(r"const " + re.escape(struct) + r"\s*:.*?\{(.*?)\n\};", src, re.S)
    if not m:
        raise KeyError(struct)
    f = re.search(r"\b" + re.escape(field) + r":\s*\[(.*?)\]", m.group(1), re.S)
    if not f:
        raise KeyError(f"{struct}.{field}")
    return [int(x.replace("_", ""), 0) for x in re.findall(r"0x[0-9a-fA-F_]+|\d[\d_]*", f.group(1))]


def rust_scalar(src, name):
    """Value of `const <name>: <int type> = <literal>;` (first occurrence)."""
    m = re.search(r"const " + re.escape(name) + r"\s*:\s*[iu]\d+\s*=\s*(-?[0-9_]+|0x[0-9a-fA-F_]+)\s*;", src)
    if not m:
        raise KeyError(name)
    return int(m.group(1).replace("_", ""), 0)


def limbs_to_int(words, bits=64):
    """Little-endian limbs to an integer."""
    return sum(w << (bits * i) for i, w in enumerate(words))


def load_dump(path):
    """`MATHREF <name> <values>` lines of the Rust dump test."""
    tables = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.startswith("MATHREF "):
                _, name, values = line.rstrip("\n").split(" ", 2)
                tables[name] = values.split(",")
    return tables
