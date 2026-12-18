//! `openssl`-style option parsing: `-name` or `-name value`, in the given
//! order; other arguments are positional.

use crate::CliError;

/// Command-line item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Item {
    /// Option (without the dash) and its value, if any.
    Opt(String, Option<String>),
    /// Positional argument.
    Pos(String),
}

/// Splits `args`; `takes_value(name)` says whether option `-name` exists and
/// takes a value (`None`: unknown option, refused).
///
/// # Errors
///
/// Unknown option, missing value.
///
/// The arguments are consumed: values are moved, never copied, so that a
/// secret (`-hmac`, `-passin pass:…`) has a single copy, wrapped by the
/// command in an [`crate::io::SecretArg`].
pub(crate) fn parse(
    args: Vec<String>,
    takes_value: impl Fn(&str) -> Option<bool>,
) -> Result<Vec<Item>, CliError> {
    let mut out = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.strip_prefix('-') {
            Some(name) if !name.is_empty() => match takes_value(name) {
                Some(true) => {
                    let v = it
                        .next()
                        .ok_or_else(|| CliError::new(format!("missing value for -{name}")))?;
                    out.push(Item::Opt(name.to_owned(), Some(v)));
                }
                Some(false) => out.push(Item::Opt(name.to_owned(), None)),
                None => return Err(CliError::new(format!("unknown option: -{name}"))),
            },
            _ => out.push(Item::Pos(a)),
        }
    }
    Ok(out)
}

/// Input or output format (`-inform`, `-outform`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    /// PEM (default).
    Pem,
    /// DER.
    Der,
}

impl Form {
    /// Parses `PEM` / `DER` (case-insensitive, like OpenSSL).
    ///
    /// # Errors
    ///
    /// Any other value.
    pub(crate) fn parse(v: &str) -> Result<Self, CliError> {
        match v.to_ascii_uppercase().as_str() {
            "PEM" => Ok(Self::Pem),
            "DER" => Ok(Self::Der),
            _ => Err(CliError::new(format!("unknown format: {v} (PEM or DER)"))),
        }
    }
}

/// PBES2 cipher named by an option (`-aes256`, `-aes-256-cbc`…); `None` if
/// the option is not one.
pub(crate) fn cipher_option(name: &str) -> Option<formats_store::pkcs5::Cipher> {
    use formats_store::pkcs5::Cipher;
    match name {
        "aes256" | "aes-256-cbc" => Some(Cipher::Aes256Cbc),
        "aes128" | "aes-128-cbc" => Some(Cipher::Aes128Cbc),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn options_and_positionals() {
        let spec = |n: &str| match n {
            "out" => Some(true),
            "r" => Some(false),
            _ => None,
        };
        let items = parse(s(&["-r", "-out", "f", "a.txt"]), spec).unwrap();
        assert_eq!(
            items,
            vec![
                Item::Opt("r".into(), None),
                Item::Opt("out".into(), Some("f".into())),
                Item::Pos("a.txt".into()),
            ]
        );
        assert!(parse(s(&["-x"]), spec).is_err());
        assert!(parse(s(&["-out"]), spec).is_err());
        assert_eq!(Form::parse("der").unwrap(), Form::Der);
        assert!(Form::parse("txt").is_err());
    }
}
