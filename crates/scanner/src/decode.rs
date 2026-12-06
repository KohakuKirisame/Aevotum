//! Bounded JSON syntax with duplicate/secret-key rejection before reading values.
use crate::Error;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

pub(crate) struct Limits {
    pub bytes: usize,
    pub nodes: usize,
    pub entries: usize,
}
struct Budget {
    nodes: usize,
    maximum: usize,
    entries: usize,
    failure: Option<&'static str>,
}
impl Budget {
    fn reject<E: de::Error>(&mut self, code: &'static str) -> E {
        self.failure = Some(code);
        E::custom("scanner input rejected")
    }
}
struct Seed<'a> {
    budget: &'a mut Budget,
    depth: usize,
}
impl<'de> DeserializeSeed<'de> for Seed<'_> {
    type Value = Value;
    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        self.budget.nodes += 1;
        if self.depth > 16 || self.budget.nodes > self.budget.maximum {
            return Err(self.budget.reject("JSON_LIMIT"));
        }
        deserializer.deserialize_any(self)
    }
}
fn secret(key: &str) -> bool {
    let normalized: String = key
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | ' '))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    matches!(
        normalized.as_str(),
        "privatekey"
            | "privatekeys"
            | "secretkey"
            | "secretkeys"
            | "secret"
            | "seed"
            | "seedphrase"
            | "masterseed"
            | "mnemonic"
            | "mnemonics"
            | "password"
            | "passphrase"
            | "xprv"
            | "tprv"
            | "yprv"
            | "zprv"
            | "extendedprivatekey"
            | "sk"
            | "privatekeypem"
    )
}
impl<'de> Visitor<'de> for Seed<'_> {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bounded public JSON")
    }
    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }
    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        if value < 0 {
            Err(self.budget.reject("JSON_NUMBER"))
        } else {
            Ok((value as u64).into())
        }
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Value, E> {
        Err(self.budget.reject("JSON_NUMBER"))
    }
    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        if value.len() > 512 {
            return Err(self.budget.reject("JSON_LIMIT"));
        }
        Ok(Value::String(value.into()))
    }
    fn visit_string<E: de::Error>(self, value: String) -> Result<Value, E> {
        self.visit_str(&value)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element_seed(Seed {
            budget: self.budget,
            depth: self.depth + 1,
        })? {
            if values.len() >= self.budget.entries {
                return Err(self.budget.reject("JSON_LIMIT"));
            }
            values.push(value);
        }
        Ok(Value::Array(values))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut values = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if key.len() > 512 || values.len() >= self.budget.entries {
                return Err(self.budget.reject("JSON_LIMIT"));
            }
            if secret(&key) {
                return Err(self.budget.reject("SECRET_FIELD"));
            }
            if values.contains_key(&key) {
                return Err(self.budget.reject("DUPLICATE_FIELD"));
            }
            self.budget.nodes += 1;
            if self.budget.nodes > self.budget.maximum {
                return Err(self.budget.reject("JSON_LIMIT"));
            }
            let value = map.next_value_seed(Seed {
                budget: self.budget,
                depth: self.depth + 1,
            })?;
            values.insert(key, value);
        }
        Ok(Value::Object(values))
    }
}
pub(crate) fn parse(bytes: &[u8], limits: Limits) -> Result<Value, Error> {
    if bytes.len() > limits.bytes {
        return Err(Error::new("INPUT_LIMIT", "/"));
    }
    let mut budget = Budget {
        nodes: 0,
        maximum: limits.nodes,
        entries: limits.entries,
        failure: None,
    };
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    let result = Seed {
        budget: &mut budget,
        depth: 1,
    }
    .deserialize(&mut decoder);
    match result.and_then(|v| decoder.end().map(|()| v)) {
        Ok(value) => Ok(value),
        Err(error) => Err(Error::new(
            budget.failure.unwrap_or("JSON_INVALID"),
            format!("line:{}:column:{}", error.line(), error.column()),
        )),
    }
}
