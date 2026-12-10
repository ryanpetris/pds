use std::fmt;
use std::io::{BufRead, BufReader, Read};
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase", try_from = "String")]
pub enum Validator {
    None,
    Json,
    Jsonl,
    Yaml,
}

impl Validator {
    pub const NAMES: [&'static str; 4] = ["none", "json", "jsonl", "yaml"];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Json => "json",
            Self::Jsonl => "jsonl",
            Self::Yaml => "yaml",
        }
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

impl FromStr for Validator {
    type Err = anyhow::Error;

    fn from_str(name: &str) -> Result<Self> {
        Ok(match name {
            "none" => Self::None,
            "json" => Self::Json,
            "jsonl" => Self::Jsonl,
            "yaml" => Self::Yaml,
            _ => bail!(
                "unknown validator {name:?}, expected one of {}",
                Self::NAMES.join(", ")
            ),
        })
    }
}

impl fmt::Display for Validator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl TryFrom<String> for Validator {
    type Error = anyhow::Error;

    fn try_from(name: String) -> Result<Self> {
        name.parse()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validator_serde_uses_lowercase_strings() {
        for (name, validator) in Validator::NAMES.into_iter().zip([
            Validator::None,
            Validator::Json,
            Validator::Jsonl,
            Validator::Yaml,
        ]) {
            assert_eq!(name.parse::<Validator>().unwrap(), validator);
            let json = serde_json::to_string(name).unwrap();
            assert_eq!(serde_json::to_string(&validator).unwrap(), json);
            assert_eq!(serde_json::from_str::<Validator>(&json).unwrap(), validator);
        }
    }

    #[test]
    fn validators_match_document_contracts() {
        for (validator, data, valid) in [
            (Validator::None, "anything at all", true),
            (Validator::None, "", true),
            (Validator::Yaml, "a: 1\nb: [1,2,3]\n", true),
            (Validator::Yaml, "---\na: 1\n---\n- b\n- c\n", true),
            (Validator::Yaml, "---\na: 1\n---\nb: [", false),
            (Validator::Yaml, "---\na: 1\n...\n---\n@", false),
            (Validator::Yaml, "---\na: 1\n---\nb: 1\nb: 2\n", false),
            (Validator::Yaml, "'<<': text\n", true),
            (
                Validator::Yaml,
                "a: &a {key: first}\nb: &b {key: second}\nc: {<<: [*a, *b]}\n",
                true,
            ),
            (Validator::Yaml, "", true),
            (Validator::Yaml, "foo: [bar", false),
            (Validator::Yaml, "a: 1\na: 2", false),
            (Validator::Json, "{\"a\":[1,2,3]}", true),
            (Validator::Json, "{}\n", true),
            (Validator::Json, "{\"a\":}", false),
            (Validator::Json, "", false),
            (Validator::Json, "{} {}", false),
            (Validator::Json, "1 2", false),
            (Validator::Json, "{}garbage", false),
            (Validator::Jsonl, "{\"a\":1}\n{\"b\":2}\n", true),
            (Validator::Jsonl, "{\"a\":1}", true),
            (Validator::Jsonl, "{\"a\":1}\n\n{\"b\":2}", true),
            (Validator::Jsonl, " \t\r\n{}\r\n\t\r\ntrue", true),
            (Validator::Jsonl, "", false),
            (Validator::Jsonl, "   \n", false),
            (Validator::Jsonl, "\u{a0}{}\u{a0}\n", false),
            (Validator::Jsonl, "{}\n\u{2003}\n", false),
            (Validator::Jsonl, "{}\n\x0c\n", false),
            (Validator::Jsonl, "{} {}\n", false),
            (Validator::Jsonl, "{\n\"a\":1\n}\n", false),
            (Validator::Jsonl, "{\n", false),
        ] {
            assert_eq!(
                validator.validate(data.as_bytes()).is_ok(),
                valid,
                "{validator} {data:?}"
            );
        }
    }

    #[test]
    fn jsonl_accepts_large_records() {
        let record = format!("\"{}\"\n", "x".repeat(128 * 1024));
        Validator::Jsonl.validate(record.as_bytes()).unwrap();
    }

    #[test]
    fn json_and_jsonl_share_parser_rules() {
        let nested = format!("{}0{}", "[".repeat(64), "]".repeat(64));
        let too_deep = nested.replace('0', &nested);
        for validator in [Validator::Json, Validator::Jsonl] {
            for data in [
                b"1e100".as_slice(),
                b"\"\\ud801\\udc00\"",
                nested.as_bytes(),
            ] {
                validator.validate(data).unwrap();
            }
            for data in [
                b"1e1000".as_slice(),
                b"\"\\ud800\"",
                b"\"\xff\"",
                b"{\"\xff\":0}",
                too_deep.as_bytes(),
            ] {
                assert!(validator.validate(data).is_err(), "{validator} {data:?}");
            }
        }
    }

    #[test]
    fn yaml_uses_parser_limits_and_accepts_yaml_collection_keys() {
        let deep = format!("{}0{}", "[".repeat(256), "]".repeat(256));
        assert!(Validator::Yaml.validate(deep.as_bytes()).is_err());
        Validator::Yaml
            .validate(b"? [a, b]\n: value\n".as_slice())
            .unwrap();
        Validator::Yaml
            .validate(b"? {a: b}\n: value\n".as_slice())
            .unwrap();
        assert!(Validator::Yaml.validate(b"&a [*a]\n".as_slice()).is_err());
        Validator::Yaml
            .validate(b"value: !custom text\n".as_slice())
            .unwrap();
    }
}
