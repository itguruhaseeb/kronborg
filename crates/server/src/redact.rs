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

pub struct Redactor<'a> {
    pub classes: &'a [DataClass],
    pub hits: Vec<DataClass>,
}

impl<'a> Redactor<'a> {
    pub fn new(classes: &'a [DataClass]) -> Self {
        Self { classes, hits: vec![] }
    }

    pub fn text(&mut self, s: &str) -> String {
        let mut out = std::borrow::Cow::Borrowed(s);
        for (class, re) in PATTERNS.iter().filter(|(c, _)| self.classes.contains(c)) {
            let hits = &mut self.hits;
            let next = re.replace_all(&out, |m: &regex::Captures| {
                if *class == DataClass::Financial && !luhn(&m[0]) {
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
                let t = self.text(s);
                if t != *s {
                    *s = t;
                }
            }
            Value::Number(n) if self.classes.contains(&DataClass::Financial) && card_number(&n.to_string()) => {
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

    #[test]
    fn finds_secrets_in_plain_text() {
        let mut r = Redactor::new(&[DataClass::Credential, DataClass::Personal]);
        let s = r.text("key AKIAIOSFODNN7EXAMPLE for jo@x.org, ssn 123-45-6789");
        assert_eq!(s, "key [redacted:credential] for [redacted:personal], ssn [redacted:personal]");
    }
}
