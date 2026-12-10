use std::fmt;
use std::io::{BufRead, BufReader, Read};
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Validator {
    None,
    Json,
    Jsonl,
    Yaml,
    Unknown(String),
}

impl Default for Validator {
    fn default() -> Self {
        Self::Unknown(String::new())
    }
}

impl Validator {
    pub const NAMES: [&'static str; 4] = ["none", "json", "jsonl", "yaml"];

    pub fn as_str(&self) -> &str {
        match self {
            Self::None => "none",
            Self::Json => "json",
            Self::Jsonl => "jsonl",
            Self::Yaml => "yaml",
            Self::Unknown(name) => name,
        }
    }

    pub fn known(&self) -> bool {
        !matches!(self, Self::Unknown(_))
    }

    pub fn validate(&self, reader: impl Read) -> Result<()> {
        match self {
            Self::None => Ok(()),
            Self::Json => {
                serde_json::from_reader::<_, serde_json::Value>(BufReader::new(reader))
                    .context("invalid json")?;
                Ok(())
            }
            Self::Jsonl => {
                let mut records = 0;
                for (i, line) in BufReader::new(reader).split(b'\n').enumerate() {
                    let line = line.context("invalid jsonl")?;
                    if line
                        .iter()
                        .all(|&byte| matches!(byte, b' ' | b'\t' | b'\r'))
                    {
                        continue;
                    }
                    serde_json::from_slice::<serde_json::Value>(&line).with_context(|| {
                        format!(
                            "invalid jsonl: line {} is not a single valid json value",
                            i + 1
                        )
                    })?;
                    records += 1;
                }
                if records == 0 {
                    bail!("invalid jsonl: no json records");
                }
                Ok(())
            }
            Self::Yaml => validate_yaml(reader).context("invalid yaml"),
            Self::Unknown(name) => bail!("unknown validator {name:?}"),
        }
    }
}

fn validate_yaml(mut reader: impl Read) -> Result<()> {
    let mut data = Vec::new();
    reader.read_to_end(&mut data)?;
    // Slice input enables the parser's syntax pre-scan between documents.
    for document in serde_yaml_ng::Deserializer::from_slice(&data) {
        serde_yaml_ng::Value::deserialize(document)?;
    }
    Ok(())
}

impl From<&str> for Validator {
    fn from(name: &str) -> Self {
        match name {
            "none" => Self::None,
            "json" => Self::Json,
            "jsonl" => Self::Jsonl,
            "yaml" => Self::Yaml,
            name => Self::Unknown(name.to_owned()),
        }
    }
}

impl FromStr for Validator {
    type Err = anyhow::Error;

    fn from_str(name: &str) -> Result<Self> {
        let validator = Self::from(name);
        if !validator.known() {
            bail!("unknown validator {name:?}");
        }
        Ok(validator)
    }
}

impl fmt::Display for Validator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Validator {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Validator {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self::from(String::deserialize(deserializer)?.as_str()))
    }
}

pub fn known(name: &str) -> bool {
    Validator::from(name).known()
}

pub fn validate(name: &str, reader: impl Read) -> Result<()> {
    Validator::from(name).validate(reader)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validators_match_document_contracts() {
        for (name, data, valid) in [
            ("none", "anything at all", true),
            ("none", "", true),
            ("yaml", "a: 1\nb: [1,2,3]\n", true),
            ("yaml", "---\na: 1\n---\n- b\n- c\n", true),
            ("yaml", "---\na: 1\n---\nb: [", false),
            ("yaml", "---\na: 1\n...\n---\n@", false),
            ("yaml", "---\na: 1\n---\nb: 1\nb: 2\n", false),
            ("yaml", "'<<': text\n", true),
            (
                "yaml",
                "a: &a {key: first}\nb: &b {key: second}\nc: {<<: [*a, *b]}\n",
                true,
            ),
            ("yaml", "", true),
            ("yaml", "foo: [bar", false),
            ("yaml", "a: 1\na: 2", false),
            ("json", "{\"a\":[1,2,3]}", true),
            ("json", "{}\n", true),
            ("json", "{\"a\":}", false),
            ("json", "", false),
            ("json", "{} {}", false),
            ("json", "1 2", false),
            ("json", "{}garbage", false),
            ("jsonl", "{\"a\":1}\n{\"b\":2}\n", true),
            ("jsonl", "{\"a\":1}", true),
            ("jsonl", "{\"a\":1}\n\n{\"b\":2}", true),
            ("jsonl", " \t\r\n{}\r\n\t\r\ntrue", true),
            ("jsonl", "", false),
            ("jsonl", "   \n", false),
            ("jsonl", "\u{a0}{}\u{a0}\n", false),
            ("jsonl", "{}\n\u{2003}\n", false),
            ("jsonl", "{}\n\x0c\n", false),
            ("jsonl", "{} {}\n", false),
            ("jsonl", "{\n\"a\":1\n}\n", false),
            ("jsonl", "{\n", false),
            ("nope", "x", false),
        ] {
            assert_eq!(
                validate(name, data.as_bytes()).is_ok(),
                valid,
                "{name} {data:?}"
            );
        }
        assert!(known("yaml") && known("jsonl") && !known("nope"));
    }

    #[test]
    fn jsonl_accepts_large_records() {
        let record = format!("\"{}\"\n", "x".repeat(128 * 1024));
        validate("jsonl", record.as_bytes()).unwrap();
    }

    #[test]
    fn json_and_jsonl_share_parser_rules() {
        let nested = format!("{}0{}", "[".repeat(64), "]".repeat(64));
        let too_deep = nested.replace('0', &nested);
        for name in ["json", "jsonl"] {
            for data in [
                b"1e100".as_slice(),
                b"\"\\ud801\\udc00\"",
                nested.as_bytes(),
            ] {
                validate(name, data).unwrap();
            }
            for data in [
                b"1e1000".as_slice(),
                b"\"\\ud800\"",
                b"\"\xff\"",
                b"{\"\xff\":0}",
                too_deep.as_bytes(),
            ] {
                assert!(validate(name, data).is_err(), "{name} {data:?}");
            }
        }
    }

    #[test]
    fn yaml_uses_parser_limits_and_accepts_yaml_collection_keys() {
        let deep = format!("{}0{}", "[".repeat(256), "]".repeat(256));
        assert!(validate("yaml", deep.as_bytes()).is_err());
        validate("yaml", b"? [a, b]\n: value\n".as_slice()).unwrap();
        validate("yaml", b"? {a: b}\n: value\n".as_slice()).unwrap();
        assert!(validate("yaml", b"&a [*a]\n".as_slice()).is_err());
        validate("yaml", b"value: !custom text\n".as_slice()).unwrap();
    }
}
