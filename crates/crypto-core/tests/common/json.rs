//! Minimal JSON reader for test-vector files (Wycheproof, ACVP), without
//! any dependency: RFC 8259 values, string escapes including `\uXXXX`
//! surrogate pairs, numbers kept as text. Test code only.

#![allow(dead_code, clippy::indexing_slicing)]

/// JSON value.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value {
    Null,
    Bool(bool),
    /// Number, kept as its source text.
    Num(String),
    Str(String),
    Arr(Vec<Value>),
    /// Object, in source order.
    Obj(Vec<(String, Value)>),
}

impl Value {
    /// Member `key` of an object.
    pub(crate) fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Obj(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Member `key`, which must exist.
    pub(crate) fn at(&self, key: &str) -> &Value {
        self.get(key)
            .unwrap_or_else(|| panic!("missing JSON member {key:?}"))
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    /// String member `key`.
    pub(crate) fn str(&self, key: &str) -> &str {
        self.at(key)
            .as_str()
            .unwrap_or_else(|| panic!("JSON member {key:?} is not a string"))
    }

    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Num(n) => n.parse().ok(),
            _ => None,
        }
    }

    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Integer member `key`.
    pub(crate) fn u64(&self, key: &str) -> u64 {
        self.at(key)
            .as_u64()
            .unwrap_or_else(|| panic!("JSON member {key:?} is not an integer"))
    }

    pub(crate) fn as_array(&self) -> &[Value] {
        match self {
            Value::Arr(a) => a,
            _ => &[],
        }
    }

    /// Array member `key` (empty if absent).
    pub(crate) fn arr(&self, key: &str) -> &[Value] {
        self.get(key).map_or(&[], Value::as_array)
    }

    /// Hex string member `key`, decoded (`None` if absent).
    pub(crate) fn hex_opt(&self, key: &str) -> Option<Vec<u8>> {
        self.get(key).and_then(Value::as_str).map(unhex)
    }

    /// Hex string member `key`, decoded.
    pub(crate) fn hex(&self, key: &str) -> Vec<u8> {
        unhex(self.str(key))
    }
}

/// Decodes hexadecimal (either case).
pub(crate) fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// Parses a whole JSON document.
pub(crate) fn parse(text: &str) -> Value {
    let mut p = Parser {
        b: text.as_bytes(),
        i: 0,
    };
    let v = p.value();
    p.ws();
    assert_eq!(p.i, p.b.len(), "trailing data after JSON value");
    v
}

/// Reads and parses a JSON file.
pub(crate) fn load(path: &std::path::Path) -> Value {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    parse(&text)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> u8 {
        *self.b.get(self.i).expect("unexpected end of JSON")
    }

    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) {
        self.ws();
        assert_eq!(self.peek() as char, c as char, "at byte {}", self.i);
        self.i += 1;
    }

    fn lit(&mut self, s: &str, v: Value) -> Value {
        assert!(self.b[self.i..].starts_with(s.as_bytes()), "bad literal");
        self.i += s.len();
        v
    }

    fn value(&mut self) -> Value {
        self.ws();
        match self.peek() {
            b'{' => {
                self.i += 1;
                let mut m = Vec::new();
                self.ws();
                if self.peek() == b'}' {
                    self.i += 1;
                    return Value::Obj(m);
                }
                loop {
                    self.ws();
                    let k = self.string();
                    self.eat(b':');
                    let v = self.value();
                    m.push((k, v));
                    self.ws();
                    match self.peek() {
                        b',' => self.i += 1,
                        b'}' => {
                            self.i += 1;
                            return Value::Obj(m);
                        }
                        c => panic!("unexpected {:?} in object", c as char),
                    }
                }
            }
            b'[' => {
                self.i += 1;
                let mut a = Vec::new();
                self.ws();
                if self.peek() == b']' {
                    self.i += 1;
                    return Value::Arr(a);
                }
                loop {
                    a.push(self.value());
                    self.ws();
                    match self.peek() {
                        b',' => self.i += 1,
                        b']' => {
                            self.i += 1;
                            return Value::Arr(a);
                        }
                        c => panic!("unexpected {:?} in array", c as char),
                    }
                }
            }
            b'"' => Value::Str(self.string()),
            b't' => self.lit("true", Value::Bool(true)),
            b'f' => self.lit("false", Value::Bool(false)),
            b'n' => self.lit("null", Value::Null),
            _ => {
                let start = self.i;
                while self.i < self.b.len()
                    && matches!(
                        self.b[self.i],
                        b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
                    )
                {
                    self.i += 1;
                }
                assert!(self.i > start, "unexpected byte at {start}");
                Value::Num(String::from_utf8(self.b[start..self.i].to_vec()).expect("ascii"))
            }
        }
    }

    fn hex4(&mut self) -> u32 {
        let s = std::str::from_utf8(&self.b[self.i..self.i + 4]).expect("ascii");
        self.i += 4;
        u32::from_str_radix(s, 16).expect("\\u escape")
    }

    fn string(&mut self) -> String {
        assert_eq!(self.peek(), b'"');
        self.i += 1;
        let mut out = String::new();
        loop {
            let start = self.i;
            while self.b[self.i] != b'"' && self.b[self.i] != b'\\' {
                self.i += 1;
            }
            out.push_str(std::str::from_utf8(&self.b[start..self.i]).expect("UTF-8"));
            let c = self.b[self.i];
            self.i += 1;
            if c == b'"' {
                return out;
            }
            let e = self.b[self.i];
            self.i += 1;
            match e {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'b' => out.push('\u{8}'),
                b'f' => out.push('\u{c}'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    let mut cp = self.hex4();
                    if (0xd800..0xdc00).contains(&cp) && self.b[self.i..].starts_with(b"\\u") {
                        self.i += 2;
                        let lo = self.hex4();
                        cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
                    }
                    out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                }
                _ => panic!("bad escape"),
            }
        }
    }
}

#[test]
fn json_reader_self_check() {
    let v = parse(r#"{"a": [1, -2.5e3, true, null], "s": "x\"é😀", "o": {}}"#);
    assert_eq!(v.arr("a").len(), 4);
    assert_eq!(v.arr("a")[0].as_u64(), Some(1));
    assert_eq!(v.str("s"), "x\"\u{e9}\u{1f600}");
    assert_eq!(v.get("o"), Some(&Value::Obj(Vec::new())));
}
