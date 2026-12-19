//! Order-preserving JSON values for rewriting MCP client configs in place.
//!
//! `serde_json::Map` is a BTreeMap in this workspace (enabling `preserve_order` would change
//! receipt canonicalization through feature unification), so client configs are round-tripped
//! through this small type instead. Untouched keys keep their position.

use std::fmt;

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Debug, Clone, PartialEq)]
pub enum OJson {
    Null,
    Bool(bool),
    Number(serde_json::Number),
    String(String),
    Array(Vec<OJson>),
    Object(Vec<(String, OJson)>),
}

impl OJson {
    pub fn get(&self, key: &str) -> Option<&OJson> {
        match self {
            OJson::Object(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut OJson> {
        match self {
            OJson::Object(entries) => entries.iter_mut().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Insert or replace `key`, keeping its existing position when present.
    pub fn set(&mut self, key: &str, value: OJson) {
        if let OJson::Object(entries) = self {
            if let Some(slot) = entries.iter_mut().find(|(k, _)| k == key) {
                slot.1 = value;
            } else {
                entries.push((key.to_string(), value));
            }
        }
    }

    pub fn remove(&mut self, key: &str) -> Option<OJson> {
        if let OJson::Object(entries) = self {
            if let Some(pos) = entries.iter().position(|(k, _)| k == key) {
                return Some(entries.remove(pos).1);
            }
        }
        None
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            OJson::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn str_array(&self) -> Option<Vec<String>> {
        match self {
            OJson::Array(items) => items.iter().map(|i| i.as_str().map(str::to_string)).collect(),
            _ => None,
        }
    }

    pub fn string_map(&self) -> Option<Vec<(String, String)>> {
        match self {
            OJson::Object(entries) => entries
                .iter()
                .map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect(),
            _ => None,
        }
    }

    pub fn from_strs<I: IntoIterator<Item = S>, S: Into<String>>(items: I) -> OJson {
        OJson::Array(items.into_iter().map(|s| OJson::String(s.into())).collect())
    }

    pub fn to_pretty(&self) -> String {
        let mut s = serde_json::to_string_pretty(self).expect("ojson serialization is infallible");
        s.push('\n');
        s
    }
}

impl Serialize for OJson {
    fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        match self {
            OJson::Null => ser.serialize_unit(),
            OJson::Bool(b) => ser.serialize_bool(*b),
            OJson::Number(n) => n.serialize(ser),
            OJson::String(s) => ser.serialize_str(s),
            OJson::Array(items) => {
                let mut seq = ser.serialize_seq(Some(items.len()))?;
                for i in items {
                    seq.serialize_element(i)?;
                }
                seq.end()
            }
            OJson::Object(entries) => {
                let mut map = ser.serialize_map(Some(entries.len()))?;
                for (k, v) in entries {
                    map.serialize_entry(k, v)?;
                }
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for OJson {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = OJson;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_unit<E: de::Error>(self) -> Result<OJson, E> {
                Ok(OJson::Null)
            }
            fn visit_none<E: de::Error>(self) -> Result<OJson, E> {
                Ok(OJson::Null)
            }
            fn visit_bool<E: de::Error>(self, b: bool) -> Result<OJson, E> {
                Ok(OJson::Bool(b))
            }
            fn visit_i64<E: de::Error>(self, n: i64) -> Result<OJson, E> {
                Ok(OJson::Number(n.into()))
            }
            fn visit_u64<E: de::Error>(self, n: u64) -> Result<OJson, E> {
                Ok(OJson::Number(n.into()))
            }
            fn visit_f64<E: de::Error>(self, n: f64) -> Result<OJson, E> {
                Ok(serde_json::Number::from_f64(n).map(OJson::Number).unwrap_or(OJson::Null))
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<OJson, E> {
                Ok(OJson::String(s.to_string()))
            }
            fn visit_string<E: de::Error>(self, s: String) -> Result<OJson, E> {
                Ok(OJson::String(s))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<OJson, A::Error> {
                let mut items = Vec::new();
                while let Some(v) = seq.next_element()? {
                    items.push(v);
                }
                Ok(OJson::Array(items))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<OJson, A::Error> {
                let mut entries = Vec::new();
                while let Some((k, v)) = map.next_entry::<String, OJson>()? {
                    entries.push((k, v));
                }
                Ok(OJson::Object(entries))
            }
        }
        de.deserialize_any(V)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_order() {
        let text = r#"{"zeta":1,"alpha":{"b":true,"a":[1,2.5,"x",null]},"mid":"m"}"#;
        let mut v: OJson = serde_json::from_str(text).unwrap();
        assert_eq!(serde_json::to_string(&v).unwrap(), text);
        v.get_mut("alpha").unwrap().set("b", OJson::Bool(false));
        v.set("new", OJson::Null);
        assert_eq!(
            serde_json::to_string(&v).unwrap(),
            r#"{"zeta":1,"alpha":{"b":false,"a":[1,2.5,"x",null]},"mid":"m","new":null}"#
        );
    }
}
