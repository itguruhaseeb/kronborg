//! Reads YAML straight into a JSON value.
//!
//! Real definitions use things JSON has no room for: numeric mapping keys, tags, and
//! integers past 64 bits (`maximum: 18446744073709552000`), which become floats here.

use serde::de::{Deserialize, Deserializer, EnumAccess, Error, MapAccess, SeqAccess, VariantAccess, Visitor};
use serde_json::{Map, Number, Value};

pub struct Json(pub Value);

struct V;

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(V)
    }
}

fn float<E>(f: f64) -> Result<Json, E> {
    Ok(Json(Number::from_f64(f).map_or(Value::Null, Value::Number)))
}

impl<'de> Visitor<'de> for V {
    type Value = Json;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a YAML value")
    }
    fn visit_unit<E>(self) -> Result<Json, E> {
        Ok(Json(Value::Null))
    }
    fn visit_none<E>(self) -> Result<Json, E> {
        Ok(Json(Value::Null))
    }
    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Json, D::Error> {
        d.deserialize_any(V)
    }
    fn visit_bool<E>(self, v: bool) -> Result<Json, E> {
        Ok(Json(v.into()))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Json, E> {
        Ok(Json(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Json, E> {
        Ok(Json(v.into()))
    }
    fn visit_i128<E>(self, v: i128) -> Result<Json, E> {
        float(v as f64)
    }
    fn visit_u128<E>(self, v: u128) -> Result<Json, E> {
        float(v as f64)
    }
    fn visit_f64<E>(self, v: f64) -> Result<Json, E> {
        float(v)
    }
    fn visit_str<E>(self, v: &str) -> Result<Json, E> {
        Ok(Json(v.into()))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Json, A::Error> {
        let mut out = vec![];
        while let Some(Json(v)) = a.next_element()? {
            out.push(v);
        }
        Ok(Json(Value::Array(out)))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Json, A::Error> {
        let mut out = Map::new();
        while let Some((Json(k), Json(v))) = a.next_entry()? {
            let k = match k {
                Value::String(s) => s,
                Value::Array(_) | Value::Object(_) => return Err(A::Error::custom("a mapping has a non-scalar key")),
                scalar => scalar.to_string(),
            };
            out.insert(k, v);
        }
        Ok(Json(Value::Object(out)))
    }
    fn visit_enum<A: EnumAccess<'de>>(self, a: A) -> Result<Json, A::Error> {
        // A tagged value. The tag has no meaning in an API definition.
        let (_, v) = a.variant::<String>()?;
        v.newtype_variant()
    }
}
