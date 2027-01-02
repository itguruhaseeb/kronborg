//! Masks sensitive values in tool results before a model sees them.

use kronborg_compiler::DataClass;
use kronborg_compiler::analyze::classify;
use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

static PATTERNS: LazyLock<Vec<(DataClass, Regex)>> = LazyLock::new(|| {
    use DataClass::*;
    [
        (Credential, r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        (Credential, r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b"),
        (Credential, r"\b(?:sk|rk|pk)[-_](?:live|test|proj|ant)[-_][A-Za-z0-9_-]{16,}"),
        (Credential, r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}"),
        (Credential, r"\bkb[ok]_[A-Za-z0-9_-]{43}\b"),
        (Credential, r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        (Credential, r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"),
        (Financial, r"\b(?:\d[ -]?){12,18}\d\b"),
        (Personal, r"\b\d{3}-\d{2}-\d{4}\b"),
        (Personal, r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ]
    .into_iter()
    .map(|(c, p)| (c, Regex::new(p).expect("static pattern")))
    .collect()
});

/// An identifier in the form that RFC 9562 gives: 32 hexadecimal digits in five groups.
static UUID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b").expect("static pattern"));

pub fn class_name(c: DataClass) -> &'static str {
    match c {
        DataClass::Credential => "credential",
        DataClass::Financial => "financial",
        DataClass::Personal => "personal",
    }
}

fn mask(c: DataClass) -> String {
    format!("[redacted:{}]", class_name(c))
}

/// Card numbers carry a check digit, which separates them from order numbers and timestamps.
fn luhn(s: &str) -> bool {
    let digits: Vec<u32> = s.chars().filter_map(|c| c.to_digit(10)).collect();
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, d)| {
            if i % 2 == 1 {
                let x = d * 2;
                if x > 9 { x - 9 } else { x }
            } else {
                *d
            }
        })
        .sum();
    digits.iter().any(|d| *d != 0) && sum.is_multiple_of(10)
}

/// Whether a bare number is a payment card number: its length, its first digits and its check digit.
///
/// A number has no context around it, and timestamps and identifiers are numbers of this size too.
/// One in ten of them has a valid check digit by chance, so the first digits must also be ones that
/// card networks issue: 3, 4, 5 or 6, or 2221 to 2720.
fn card_number(digits: &str) -> bool {
    let issued = matches!(digits.as_bytes().first(), Some(b'3'..=b'6')) || digits.get(..4).is_some_and(|p| ("2221"..="2720").contains(&p));
    (15..=19).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit()) && issued && luhn(digits)
}

/// The digits of a bare number that is a whole number, however it is written.
///
/// `4111111111111111`, `4111111111111111.0` and `4.111111111111111e15` are one number, and some
/// systems write every number in the second way. Every card number of up to 16 digits is exact as
/// a decimal number. A longer one is not: what arrives is then already another number, and that
/// one is what is looked at. The sign is left out, since it is no part of the digits.
fn whole_digits(n: &serde_json::Number) -> Option<String> {
    if let Some(u) = n.as_u64() {
        return Some(u.to_string());
    }
    if let Some(i) = n.as_i64() {
        return Some(i.unsigned_abs().to_string());
    }
    let f = n.as_f64()?.abs();
    (f.fract() == 0.0 && f < 1e19).then(|| format!("{f:.0}"))
}

/// How deep text that is itself JSON is followed into text that is JSON again.
const JSON_IN_TEXT: u8 = 3;

pub struct Redactor<'a> {
    pub classes: &'a [DataClass],
    pub hits: Vec<DataClass>,
    inside: u8,
}

impl<'a> Redactor<'a> {
    pub fn new(classes: &'a [DataClass]) -> Self {
        Self { classes, hits: vec![], inside: 0 }
    }

    /// Masks a piece of text that may itself be JSON. That is read as what it is, so that the
    /// name of a field counts there too and a number is seen as a number.
    pub fn string(&mut self, s: &str) -> String {
        let t = s.trim_start();
        if self.inside < JSON_IN_TEXT
            && (t.starts_with('{') || t.starts_with('['))
            && let Ok(mut v) = serde_json::from_str::<Value>(s)
        {
            let before = self.hits.len();
            self.inside += 1;
            self.walk(&mut v, None);
            self.inside -= 1;
            return if self.hits.len() > before { v.to_string() } else { s.to_string() };
        }
        self.text(s)
    }

    /// Masks one content block of a result: everything in it that a model or a person may read.
    ///
    /// The fields of a block are the protocol's, so their names say nothing about the data, but a
    /// field the protocol does not know can have a name that is data. Only the encoded bytes of an
    /// image or a sound are left as they are, because masking could only damage them.
    pub fn block(&mut self, c: &mut Value) {
        let Some(block) = c.as_object_mut() else {
            // Not a block. A client may show it all the same, so it is read like any other value.
            return self.walk(c, None);
        };
        let media = matches!(block.get("type").and_then(Value::as_str), Some("image" | "audio"));
        let mut clean = serde_json::Map::new();
        for (k, mut x) in std::mem::take(block) {
            match &mut x {
                Value::String(_) if media && k == "data" => {}
                _ => self.walk(&mut x, None),
            }
            let name = self.text(&k);
            let mut unique = name.clone();
            let mut n = 2;
            while clean.contains_key(&unique) {
                unique = format!("{name} {n}");
                n += 1;
            }
            clean.insert(unique, x);
        }
        *block = clean;
    }

    pub fn text(&mut self, s: &str) -> String {
        let mut out = std::borrow::Cow::Borrowed(s);
        for (class, re) in PATTERNS.iter().filter(|(c, _)| self.classes.contains(c)) {
            let hits = &mut self.hits;
            // Digits inside a UUID are part of an identifier. Its groups are the length of a card
            // number's, and one UUID in some ten thousand has digits there that pass the check
            // digit, so without this a user's id is masked now and then, and never the same one.
            let ids: Vec<std::ops::Range<usize>> =
                if *class == DataClass::Financial { UUID.find_iter(&out).map(|m| m.range()).collect() } else { vec![] };
            let next = re.replace_all(&out, |m: &regex::Captures| {
                let at = m.get(0).expect("the whole match").range();
                let in_an_id = ids.iter().any(|id| id.start <= at.start && at.end <= id.end);
                if *class == DataClass::Financial && (in_an_id || !luhn(&m[0])) {
                    return m[0].to_string();
                }
                hits.push(*class);
                mask(*class)
            });
            if let std::borrow::Cow::Owned(o) = next {
                out = o.into();
            }
        }
        out.into_owned()
    }

    pub fn value(&mut self, v: &mut Value) {
        self.walk(v, None);
    }

    fn walk(&mut self, v: &mut Value, forced: Option<DataClass>) {
        match v {
            Value::Object(m) => {
                for (k, x) in m.iter_mut() {
                    let own = classify(k).filter(|c| self.classes.contains(c));
                    self.walk(x, forced.or(own));
                }
                // A name can be data too, as in a map from email address to something.
                let before = self.hits.len();
                let names: Vec<String> = m.keys().map(|k| self.text(k)).collect();
                if self.hits.len() > before {
                    let mut clean = serde_json::Map::new();
                    for ((_, x), name) in std::mem::take(m).into_iter().zip(names) {
                        // Two names can become the same mask. A number keeps their values apart.
                        let mut unique = name.clone();
                        let mut n = 2;
                        while clean.contains_key(&unique) {
                            unique = format!("{name} {n}");
                            n += 1;
                        }
                        clean.insert(unique, x);
                    }
                    *m = clean;
                }
            }
            Value::Array(a) => a.iter_mut().for_each(|x| self.walk(x, forced)),
            Value::String(_) | Value::Number(_) if forced.is_some() => {
                let c = forced.expect("checked above");
                self.hits.push(c);
                *v = mask(c).into();
            }
            Value::String(s) => {
                let t = self.string(s);
                if t != *s {
                    *s = t;
                }
            }
            Value::Number(n) if self.classes.contains(&DataClass::Financial) && whole_digits(n).is_some_and(|d| card_number(&d)) => {
                self.hits.push(DataClass::Financial);
                *v = mask(DataClass::Financial).into();
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn masks_by_name_and_by_pattern_but_only_enabled_classes() {
        let mut v = json!({
            "api_key": "abc", "secret": { "value": "x", "active": true }, "next_page_token": "p2",
            "note": "card 4111 1111 1111 1111 and order 4111 1111 1111 1112", "email": "a@b.co", "id": 7,
        });
        let mut r = Redactor::new(&[DataClass::Credential, DataClass::Financial]);
        r.value(&mut v);
        assert_eq!(
            v,
            json!({
                "api_key": "[redacted:credential]", "secret": { "value": "[redacted:credential]", "active": true },
                "next_page_token": "p2",
                "note": "card [redacted:financial] and order 4111 1111 1111 1112", "email": "a@b.co", "id": 7,
            })
        );
        assert_eq!(r.hits.len(), 3);
    }

    #[test]
    fn masks_names_and_bare_card_numbers() {
        let mut v = json!({
            "jo@x.org": 1, "al@x.org": 2, "plain": 3,
            "card": 4111111111111111u64, "amex": 378282246310005u64, "mastercard2": 2223000048400011u64,
            // Valid check digits, and still not cards: a time in milliseconds, one in microseconds, an identifier.
            "ms": 1798777742424u64, "micros": 1798777742424002u64, "id": 9000000000000001u64, "short": 42,
        });
        let mut r = Redactor::new(&[DataClass::Financial, DataClass::Personal]);
        r.value(&mut v);
        assert_eq!(
            v,
            json!({
                "[redacted:personal]": 1, "[redacted:personal] 2": 2, "plain": 3,
                "card": "[redacted:financial]", "amex": "[redacted:financial]", "mastercard2": "[redacted:financial]",
                "ms": 1798777742424u64, "micros": 1798777742424002u64, "id": 9000000000000001u64, "short": 42,
            })
        );
        assert_eq!(r.hits.len(), 5);
        assert!(luhn("1798777742424002") && luhn("9000000000000001"), "the examples must pass the check digit to mean anything");
    }

    /// A UUID is an identifier, whatever its digits add up to.
    #[test]
    fn digits_inside_a_uuid_are_not_a_card_number() {
        let mut r = Redactor::new(&[DataClass::Financial, DataClass::Personal]);
        // The first three groups are sixteen digits that pass the check digit. A user's id at an
        // identity provider looked like this once, and the API's answer about that user was masked.
        let id = "31217312-2597-4037-b4de-b27d86936432";
        assert!(luhn("3121731225974037"), "the example must pass the check digit to mean anything");
        assert_eq!(r.text(&format!("subject {id}.")), format!("subject {id}."));
        // Digits only, in capitals, and two in one text.
        let digits = "41111111-1111-1111-1111-111111111111";
        assert_eq!(r.text(digits), digits);
        assert_eq!(r.text(&id.to_uppercase()), id.to_uppercase());
        assert_eq!(r.text(&format!("{id},{digits}")), format!("{id},{digits}"));
        // As a value and as a name in JSON, and in JSON that is text.
        let mut v = json!({ "subject": id, id: 1, "body": format!(r#"{{"sub":"{id}"}}"#) });
        let before = v.clone();
        r.value(&mut v);
        assert_eq!(v, before);
        assert!(r.hits.is_empty(), "{:?}", r.hits);
        // The same digits are a card number wherever they are not inside a UUID: alone, in a
        // text that stops short of one, and beside one.
        assert_eq!(r.text("31217312-2597-4037"), "[redacted:financial]");
        assert_eq!(r.text("31217312-2597-4037-b4de"), "[redacted:financial]-b4de");
        assert_eq!(r.text(&format!("4111 1111 1111 1111 {id}")), format!("[redacted:financial] {id}"));
        assert_eq!(r.text(&format!("{id} 4111-1111-1111-1111")), format!("{id} [redacted:financial]"));
        // Another class is masked inside an identifier as before: only the card number rule reads digits like this.
        assert_eq!(r.text("a@b.co 31217312-2597-4037-b4de-b27d86936432"), format!("[redacted:personal] {id}"));
    }

    /// A whole number is the same number however it is written.
    #[test]
    fn a_card_number_written_as_a_decimal_number_is_one_too() {
        let written = r#"{
            "decimal": 4111111111111111.0, "exponent": 4.111111111111111e15, "capital": 4111111111111111E0,
            "amex": 378282246310005.00, "negative": -4111111111111111, "negative_decimal": -4111111111111111.0,
            "price": 4111111111111111.5, "ms": 1798777742424.0, "micros": 1798777742424002.0, "wrong_digit": 4111111111111112.0,
            "small": 0.25, "huge": 4.1e300
        }"#;
        let mut v: Value = serde_json::from_str(written).unwrap();
        let mut r = Redactor::new(&[DataClass::Financial]);
        r.value(&mut v);
        let masked: Vec<&str> =
            v.as_object().unwrap().iter().filter(|(_, x)| *x == "[redacted:financial]").map(|(k, _)| k.as_str()).collect();
        assert_eq!(masked, ["decimal", "exponent", "capital", "amex", "negative", "negative_decimal"]);
        assert_eq!(v["price"], json!(4111111111111111.5), "a number with a fraction is not a card number");
        assert_eq!((v["ms"].clone(), v["wrong_digit"].clone()), (json!(1798777742424.0), json!(4111111111111112.0)));
        assert!(!v.to_string().contains("4111111111111111,") && !v.to_string().contains("4.111111111111111e15"), "{v}");
    }

    /// Text that is JSON is read as JSON wherever it stands, so a number in it is seen as one.
    #[test]
    fn json_inside_text_is_read_as_json() {
        let inner = r#"{"ref": 4.111111111111111e15, "password": "hunter2", "n": 1}"#;
        let mut v =
            json!({ "body": inner, "list": [format!(" [{inner}]")], "plain": "{not json 4.111111111111111e15", "same": r#"{"n": 1}"# });
        let mut r = Redactor::new(&[DataClass::Financial, DataClass::Credential]);
        r.value(&mut v);
        let out = v.to_string();
        assert!(!out.contains("hunter2") && !v["list"].to_string().contains("e15"), "{out}");
        assert_eq!(v["plain"], "{not json 4.111111111111111e15", "text that is not JSON is masked as text, where this is no card number");
        assert_eq!(v["body"], r#"{"ref":"[redacted:financial]","password":"[redacted:credential]","n":1}"#);
        assert_eq!(v["same"], r#"{"n": 1}"#, "text with nothing to mask stays as it was written");
        // Followed a few levels down, and no further: deeper text is still masked as text.
        let mut deep = json!("4111 1111 1111 1111");
        for _ in 0..6 {
            deep = json!(json!([deep]).to_string());
        }
        let mut r = Redactor::new(&[DataClass::Financial]);
        r.value(&mut deep);
        assert!(!deep.to_string().contains("1111 1111"), "{deep}");
    }

    /// Every part of a content block is read, and only encoded media is left alone.
    #[test]
    fn a_content_block_has_no_unread_field() {
        let key = "AKIAIOSFODNN7EXAMPLE";
        let mut blocks = json!([
            { "type": "text", "text": "a", "data": key, "mimeType": key },
            { "type": "text", "text": { "nested": key } },
            { "type": key, "text": "a" },
            { "type": "text", "text": "a", "jo@x.org": 1 },
            key,
            [key],
            { "type": "image", "data": "QUtJQUlPU0ZPRE5ON0VYQU1QTEU=", "mimeType": "image/png" },
            { "type": "image", "data": { "hidden": key }, "mimeType": key },
            { "type": "audio", "data": "4111111111111111", "mimeType": "audio/wav" },
        ]);
        let mut r = Redactor::new(&[DataClass::Credential, DataClass::Personal, DataClass::Financial]);
        blocks.as_array_mut().unwrap().iter_mut().for_each(|b| r.block(b));
        let out = blocks.to_string();
        assert!(!out.contains(key) && !out.contains("jo@x.org"), "{out}");
        assert_eq!(blocks[6], json!({ "type": "image", "data": "QUtJQUlPU0ZPRE5ON0VYQU1QTEU=", "mimeType": "image/png" }));
        assert_eq!(blocks[8], json!({ "type": "audio", "data": "4111111111111111", "mimeType": "audio/wav" }));
    }

    #[test]
    fn finds_secrets_in_plain_text() {
        let mut r = Redactor::new(&[DataClass::Credential, DataClass::Personal]);
        let s = r.text("key AKIAIOSFODNN7EXAMPLE for jo@x.org, ssn 123-45-6789");
        assert_eq!(s, "key [redacted:credential] for [redacted:personal], ssn [redacted:personal]");
    }
}
