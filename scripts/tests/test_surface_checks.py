"""Unit tests of scripts/check-api-surface.py and scripts/check-abi-surface.py
(frozen public surfaces, decisions.md §1.34).

Run: python3 -I -m unittest discover -s scripts/tests
"""
import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name):
    path = os.path.join(HERE, "..", f"{name}.py")
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


api = load("check-api-surface")
abi = load("check-abi-surface")


def item(ident, name, inner, visibility="public", attrs=(), deprecation=None):
    return {
        "id": ident, "crate_id": 0, "name": name, "visibility": visibility,
        "attrs": list(attrs), "deprecation": deprecation, "inner": inner,
    }


NO_GENERICS = {"params": [], "where_predicates": []}
HEADER_FN = {"is_const": False, "is_unsafe": False, "is_async": False, "abi": "Rust"}


def rustdoc_doc():
    """A small crate: struct Key with `fn len(&self) -> usize`, a
    non-exhaustive enum Mode re-exported at the root from a private module,
    a deprecated alias and `impl Clone for Key`."""
    index = {
        "1": item(1, "demo", {"module": {"is_crate": True, "items": [2, 3, 7, 9], "is_stripped": False}}),
        "2": item(2, "Key", {"struct": {
            "kind": {"plain": {"fields": [], "has_stripped_fields": True}},
            "generics": NO_GENERICS, "impls": [4, 6]}}),
        "3": item(3, "inner", {"module": {"is_crate": False, "items": [8], "is_stripped": False}},
                  visibility="crate"),
        "4": item(4, None, {"impl": {
            "is_unsafe": False, "generics": NO_GENERICS, "provided_trait_methods": [],
            "trait": None, "for": {"resolved_path": {"path": "Key", "id": 2, "args": None}},
            "items": [5], "is_negative": False, "is_synthetic": False, "blanket_impl": None}},
            visibility="default"),
        "5": item(5, "len", {"function": {
            "sig": {"inputs": [["self", {"borrowed_ref": {
                "lifetime": None, "is_mutable": False, "type": {"generic": "Self"}}}]],
                "output": {"primitive": "usize"}, "is_c_variadic": False},
            "generics": NO_GENERICS, "header": HEADER_FN, "has_body": True}}),
        "6": item(6, None, {"impl": {
            "is_unsafe": False, "generics": NO_GENERICS, "provided_trait_methods": [],
            "trait": {"path": "Clone", "id": 100, "args": None},
            "for": {"resolved_path": {"path": "Key", "id": 2, "args": None}},
            "items": [], "is_negative": False, "is_synthetic": False, "blanket_impl": None}},
            visibility="default"),
        "7": item(7, None, {"use": {"source": "inner::Mode", "name": "Mode", "id": 8, "is_glob": False}}),
        "8": item(8, "Mode", {"enum": {
            "generics": NO_GENERICS, "has_stripped_variants": False,
            "variants": [10], "impls": []}}, attrs=["non_exhaustive"]),
        "9": item(9, "OldKey", {"type_alias": {
            "type": {"resolved_path": {"path": "Key", "id": 2, "args": None}},
            "generics": NO_GENERICS}}, deprecation={"since": "0.1.0", "note": None}),
        "10": item(10, "Fast", {"variant": {"kind": "plain", "discriminant": {"expr": "1", "value": "1"}}},
                   visibility="default"),
    }
    paths = {"100": {"crate_id": 2, "path": ["core", "clone", "Clone"], "kind": "trait"}}
    return {
        "root": 1, "format_version": api.FORMAT_VERSION, "index": index, "paths": paths,
        "external_crates": {"2": {"name": "core"}},
    }


class ApiSurface(unittest.TestCase):
    def test_listing(self):
        text, internal = api.listing(rustdoc_doc())
        self.assertEqual(internal, [])
        self.assertEqual(text.splitlines(), [
            "#[deprecated] pub type demo::OldKey = demo::Key",
            "#[non_exhaustive] pub enum demo::Mode",
            "impl clone::Clone for demo::Key",
            "pub demo::Mode::Fast = 1",
            "pub fn demo::Key::len(&self) -> usize",
            "pub mod demo",
            "pub struct demo::Key { .. }",
        ])

    def test_deterministic(self):
        self.assertEqual(api.listing(rustdoc_doc()), api.listing(rustdoc_doc()))

    def test_breaking_change_detected(self):
        old, _ = api.listing(rustdoc_doc())
        doc = rustdoc_doc()
        doc["index"]["5"]["inner"]["function"]["sig"]["output"] = {"primitive": "u32"}
        new, _ = api.listing(doc)
        diff = api.compare(api.HEADER + old, new, "snapshot")
        self.assertIn("-pub fn demo::Key::len(&self) -> usize", diff)
        self.assertIn("+pub fn demo::Key::len(&self) -> u32", diff)

    def test_removal_and_marker_detected(self):
        old, _ = api.listing(rustdoc_doc())
        doc = rustdoc_doc()
        doc["index"]["8"]["attrs"] = []  # #[non_exhaustive] dropped
        doc["index"]["1"]["inner"]["module"]["items"].remove(9)  # alias removed
        new, _ = api.listing(doc)
        diff = api.compare(api.HEADER + old, new, "snapshot")
        self.assertIn("-#[non_exhaustive] pub enum demo::Mode", diff)
        self.assertIn("-#[deprecated] pub type demo::OldKey = demo::Key", diff)

    def test_same_snapshot(self):
        text, _ = api.listing(rustdoc_doc())
        self.assertEqual(api.compare(api.HEADER + text, text, "snapshot"), "")

    def test_private_item_ignored(self):
        doc = rustdoc_doc()
        doc["index"]["5"]["visibility"] = "crate"
        text, _ = api.listing(doc)
        self.assertNotIn("len", text)

    def test_internal_type_flagged(self):
        doc = rustdoc_doc()
        doc["paths"]["200"] = {"crate_id": 3, "path": ["tls_proto", "Conn"], "kind": "struct"}
        doc["index"]["5"]["inner"]["function"]["sig"]["output"] = {
            "resolved_path": {"path": "Conn", "id": 200, "args": None}}
        _, internal = api.listing(doc)
        self.assertEqual(internal, ["tls_proto::Conn"])

    def test_unknown_format_version(self):
        doc = rustdoc_doc()
        doc["format_version"] = api.FORMAT_VERSION + 1
        with self.assertRaises(api.SurfaceError):
            api.listing(doc)

    def test_unknown_type_kind(self):
        doc = rustdoc_doc()
        doc["index"]["5"]["inner"]["function"]["sig"]["output"] = {"novel": 1}
        with self.assertRaises(api.SurfaceError):
            api.listing(doc)


HEADER_SRC = """\
/* demo.h */
#ifndef OPENTLS_H
#define OPENTLS_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
#define OTLS_OK 0
#define OTLS_NEG (-1)  /* negative */
#define OTLS_MAX ((size_t)64 << 20)
typedef int otls_status;
typedef struct otls_buf otls_buf;
typedef void (*otls_cb)(void *user, int code);
enum otls_mode { OTLS_A, OTLS_B = 5, OTLS_C };
/** Doc comment. */
otls_status otls_buf_new(const uint8_t *data, size_t len,
                         otls_buf **out);
void otls_buf_free(otls_buf *buf);
const char *otls_version(void);
#ifdef __cplusplus
}
#endif
#endif /* OPENTLS_H */
"""


class AbiSurface(unittest.TestCase):
    def test_header(self):
        self.assertEqual(sorted(abi.header_lines(HEADER_SRC)), [
            "define OTLS_MAX ((size_t) 64 << 20)",
            "define OTLS_NEG (-1)",
            "define OTLS_OK 0",
            "enum otls_mode::OTLS_A = 0",
            "enum otls_mode::OTLS_B = 5",
            "enum otls_mode::OTLS_C = 6",
            "function otls_buf_free(otls_buf *) -> void",
            "function otls_buf_new(const uint8_t *, size_t, otls_buf **) -> otls_status",
            "function otls_version(void) -> const char *",
            "typedef int otls_status",
            "typedef struct otls_buf otls_buf",
            "typedef void (* otls_cb) (void *, int)",
        ])

    def test_layout_and_names_ignored(self):
        reformatted = HEADER_SRC.replace(
            "otls_status otls_buf_new(const uint8_t *data, size_t len,\n"
            "                         otls_buf **out);",
            "otls_status\notls_buf_new( const uint8_t* bytes,size_t n, otls_buf** result ) ;",
        ).replace("void *user", "void* ctx")
        self.assertEqual(sorted(abi.header_lines(reformatted)), sorted(abi.header_lines(HEADER_SRC)))

    def test_breaking_changes_detected(self):
        old = "".join(line + "\n" for line in sorted(abi.header_lines(HEADER_SRC)))
        changed = (HEADER_SRC.replace("#define OTLS_OK 0", "#define OTLS_OK 1")
                   .replace("size_t len,", "uint32_t len,"))
        new = "".join(line + "\n" for line in sorted(abi.header_lines(changed)))
        diff = abi.compare(abi.HEADER + old, new, "abi.txt")
        self.assertIn("-define OTLS_OK 0", diff)
        self.assertIn("+define OTLS_OK 1", diff)
        self.assertIn(
            "-function otls_buf_new(const uint8_t *, size_t, otls_buf **) -> otls_status", diff)

    def test_unsupported_directive(self):
        with self.assertRaises(abi.AbiError):
            abi.header_lines("#if FOO\nint x;\n#endif\n")

    def test_unterminated_comment(self):
        with self.assertRaises(abi.AbiError):
            abi.header_lines("/* open\nint x;\n")

    def test_dyn_syms_and_soname(self):
        syms = abi.parse_dyn_syms(
            "Symbol table '.dynsym' contains 4 entries:\n"
            "   Num:    Value          Size Type    Bind   Vis      Ndx Name\n"
            "     0: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND \n"
            "     1: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND memcpy@GLIBC_2.14 (2)\n"
            "     2: 0000000000000000     0 OBJECT  GLOBAL DEFAULT  ABS OPENTLS_0\n"
            "     3: 0000000000012340    42 FUNC    GLOBAL DEFAULT   12 otls_version@@OPENTLS_0\n")
        self.assertEqual(syms, ["symbol otls_version@@OPENTLS_0 func"])
        self.assertEqual(abi.parse_soname(
            " 0x000000000000000e (SONAME)             Library soname: [libopentls.so.0]\n"),
            "libopentls.so.0")

    def test_consistency(self):
        lines = abi.header_lines(HEADER_SRC) + [
            "symbol otls_buf_new@@OPENTLS_0 func",
            "symbol otls_version@@OPENTLS_0 func",
            "symbol otls_extra@@OPENTLS_1 func",
        ]
        errors = abi.check_consistency(lines)
        self.assertIn("otls_buf_free: declared in opentls.h but not exported", errors)
        self.assertIn("otls_extra: exported but not declared in opentls.h", errors)
        self.assertIn("otls_extra@@OPENTLS_1: not in the OPENTLS_0 version node", errors)

    def test_real_header_parses(self):
        path = os.path.join(HERE, "..", "..", "crates", "opentls-ffi", "include", "opentls.h")
        with open(path, encoding="utf-8") as f:
            lines = abi.header_lines(f.read())
        self.assertIn("function otls_version(void) -> const char *", lines)
        self.assertIn("define OTLS_OK 0", lines)


if __name__ == "__main__":
    unittest.main()
