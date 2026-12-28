use std::collections::BTreeMap;
use std::path::PathBuf;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagKind {
    Switch,
    Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flag {
    pub name: &'static str,
    pub kind: FlagKind,
}

pub const fn switch(name: &'static str) -> Flag {
    Flag {
        name,
        kind: FlagKind::Switch,
    }
}

pub const fn value(name: &'static str) -> Flag {
    Flag {
        name,
        kind: FlagKind::Value,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    Help,
    Flags(Flags),
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Flags {
    given: BTreeMap<&'static str, String>,
}

pub fn parse(arguments: &[String], accepted: &[Flag]) -> Result<Parsed, String> {
    let mut flags = Flags::default();
    let mut remaining = arguments.iter();
    while let Some(argument) = remaining.next() {
        if argument == "-h" || argument == "--help" {
            return Ok(Parsed::Help);
        }
        let (name, attached) = match argument.split_once('=') {
            Some((name, attached)) => (name, Some(attached.to_owned())),
            None => (argument.as_str(), None),
        };
        let flag = accepted
            .iter()
            .find(|flag| flag.name == name)
            .ok_or_else(|| format!("unknown argument: {argument}"))?;
        let given = match (flag.kind, attached) {
            (FlagKind::Switch, None) => String::new(),
            (FlagKind::Switch, Some(_)) => return Err(format!("{name} takes no value")),
            (FlagKind::Value, Some(attached)) => attached,
            (FlagKind::Value, None) => remaining
                .next()
                .filter(|next| !next.starts_with("--"))
                .cloned()
                .unwrap_or_default(),
        };
        if flag.kind == FlagKind::Value && given.is_empty() {
            return Err(format!("{name} needs a value"));
        }
        if flags.given.insert(flag.name, given).is_some() {
            return Err(format!("{name} is given more than once"));
        }
    }
    Ok(Parsed::Flags(flags))
}

impl Flags {
    pub fn has(&self, name: &str) -> bool {
        self.given.contains_key(name)
    }

    pub fn text(&self, name: &str) -> Option<&str> {
        self.given.get(name).map(String::as_str)
    }

    pub fn path(&self, name: &str) -> Option<PathBuf> {
        self.text(name).map(PathBuf::from)
    }

    pub fn required(&self, name: &str) -> Result<&str, String> {
        self.text(name).ok_or_else(|| format!("{name} is required"))
    }

    pub fn number<T: FromStr>(&self, name: &str) -> Result<Option<T>, String> {
        self.text(name)
            .map(|text| {
                text.parse()
                    .map_err(|_| format!("{name} needs a whole number, not {text:?}"))
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::{Flag, Flags, Parsed, parse, switch, value};

    const ACCEPTED: [Flag; 3] = [value("--arch"), value("--ram-gib"), switch("--json")];

    fn run(arguments: &[&str]) -> Result<Parsed, String> {
        let owned: Vec<String> = arguments.iter().map(|text| (*text).to_owned()).collect();
        parse(&owned, &ACCEPTED)
    }

    fn flags(arguments: &[&str]) -> Flags {
        match run(arguments) {
            Ok(Parsed::Flags(flags)) => flags,
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn reads_separate_and_attached_values() {
        for arguments in [
            &["--arch", "arm64", "--json"][..],
            &["--json", "--arch=arm64"],
        ] {
            let parsed = flags(arguments);
            assert_eq!(parsed.text("--arch"), Some("arm64"));
            assert!(parsed.has("--json"));
            assert_eq!(parsed.required("--arch"), Ok("arm64"));
            assert!(parsed.required("--ram-gib").is_err());
        }
    }

    #[test]
    fn help_wins_anywhere() {
        assert_eq!(run(&["--json", "--help"]), Ok(Parsed::Help));
        assert_eq!(run(&["-h"]), Ok(Parsed::Help));
    }

    #[test]
    fn rejects_malformed_arguments() {
        for arguments in [
            &["--nope"][..],
            &["stray"],
            &["--arch"],
            &["--arch", "--json"],
            &["--arch="],
            &["--json=yes"],
            &["--json", "--json"],
            &["--arch", "arm64", "--arch=amd64"],
        ] {
            assert!(run(arguments).is_err(), "{arguments:?}");
        }
    }

    #[test]
    fn numbers_must_be_whole_and_unsigned() {
        assert_eq!(
            flags(&["--ram-gib", "64"]).number::<u64>("--ram-gib"),
            Ok(Some(64))
        );
        assert_eq!(flags(&[]).number::<u64>("--ram-gib"), Ok(None));
        for text in ["-1", "1.5", "64G", "99999999999999999999999"] {
            assert!(
                flags(&["--ram-gib", text])
                    .number::<u64>("--ram-gib")
                    .is_err()
            );
        }
    }
}
