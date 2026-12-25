//! Masks sensitive values in tool results before a model sees them.

use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;
use toolgantry_compiler::DataClass;
use toolgantry_compiler::analyze::classify;

static PATTERNS: LazyLock<Vec<(DataClass, Regex)>> = LazyLock::new(|| {
    use DataClass::*;
    [
        (Credential, r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        (Credential, r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b"),
        (Credential, r"\b(?:sk|rk|pk)[-_](?:live|test|proj|ant)[-_][A-Za-z0-9_-]{16,}"),
        (Credential, r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}"),
        (Credential, r"\btg[ok]_[A-Za-z0-9_-]{43}\b"),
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
    fn finds_secrets_in_plain_text() {
        let mut r = Redactor::new(&[DataClass::Credential, DataClass::Personal]);
        let s = r.text("key AKIAIOSFODNN7EXAMPLE for jo@x.org, ssn 123-45-6789");
        assert_eq!(s, "key [redacted:credential] for [redacted:personal], ssn [redacted:personal]");
    }
}
