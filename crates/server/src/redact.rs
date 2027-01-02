//! Masks sensitive values in tool results before a model sees them.

use kronborg_compiler::DataClass;
use kronborg_compiler::analyze::classify;
use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

/// What is looked for in text, in this order. `None` stands for the rule for payment card
/// numbers, which is no single pattern (`card_numbers`).
static PATTERNS: LazyLock<Vec<(DataClass, Option<Regex>)>> = LazyLock::new(|| {
    use DataClass::*;
    const CARD_NUMBERS: &str = "";
    [
        (Credential, r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        (Credential, r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b"),
        (Credential, r"\b(?:sk|rk|pk)[-_](?:live|test|proj|ant)[-_][A-Za-z0-9_-]{16,}"),
        (Credential, r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}"),
        (Credential, r"\bkb[ok]_[A-Za-z0-9_-]{43}\b"),
        (Credential, r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        (Credential, r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"),
        (Financial, CARD_NUMBERS),
        (Personal, r"\b\d{3}-\d{2}-\d{4}\b"),
        (Personal, r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ]
    .into_iter()
    .map(|(c, p)| (c, (!p.is_empty()).then(|| Regex::new(p).expect("static pattern"))))
    .collect()
});

/// Digits with single spaces or dashes between them, as long as they go: a card number is
/// written as one such stretch or as a part of one.
static DIGITS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b\d(?:[ -]?\d)*\b").expect("static pattern"));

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
    (15..=19).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit()) && issued(digits) && luhn(digits)
}

/// Whether a number begins as the numbers of the large card networks do: with 3, 4, 5 or 6, or with 2221 to 2720.
fn issued(digits: &str) -> bool {
    matches!(digits.as_bytes().first(), Some(b'3'..=b'6')) || digits.get(..4).is_some_and(|p| ("2221"..="2720").contains(&p))
}

/// The fewest and the most digits of a card number in text.
const CARD_DIGITS: std::ops::RangeInclusive<usize> = 13..=19;

/// The payment card numbers in a text, as the parts of it to mask, in order and apart.
///
/// A card number is written in groups of digits with single spaces or dashes between them, or in
/// one piece, and it has a check digit. Other digits can stand in front of it in the same way: a
/// date, a quantity, an order number. So a stretch of digits is read group by group, and two
/// kinds of part of it count when their check digit holds:
///
/// - the part that begins where the stretch begins and is as long as a card number can be, and
///   after it the next such part, whatever digits it begins with and however it is grouped;
/// - any part of 13 to 19 digits that begins at a group with the first digits of a card network
///   and is written as card numbers are written (`written_as_a_card`).
///
/// The second kind is held to those writings because it is tried at every group. Without that,
/// a list of plain numbers loses a part to the mask about twice as often (17 of 100 lists of
/// random numbers against 8), for writings that a card number does not come in.
///
/// Where two parts that count overlap, everything from the first digit of the one to the last of
/// the other is masked, so that no end of a card number stays beside a mask. Digits that lie
/// wholly inside a UUID are part of an identifier and never count.
fn card_numbers(text: &str) -> Vec<std::ops::Range<usize>> {
    /// Whether groups of these lengths are a way in which a card number is written: in one
    /// piece, in fours with a shorter group or a fourth four at the end, or as 4-6-5 and 4-6-4,
    /// which is how cards of fifteen and fourteen digits are printed.
    fn written_as_a_card(groups: &[std::ops::Range<usize>]) -> bool {
        let lengths: Vec<usize> = groups.iter().map(|group| group.len()).collect();
        match lengths.as_slice() {
            [] => false,
            [_] | [4, 6, 5] | [4, 6, 4] => true,
            [fours @ .., last] => fours.iter().all(|length| *length == 4) && (1..=4).contains(last),
        }
    }

    let bytes = text.as_bytes();
    // Its groups are the length of a card number's, and one UUID in some ten thousand has digits
    // there that pass the check digit. Without this a user's id is masked now and then.
    let ids: Vec<std::ops::Range<usize>> = UUID.find_iter(text).map(|m| m.range()).collect();
    let in_an_id = |part: &std::ops::Range<usize>| {
        // The identifiers are in order and apart, so the only one that can hold the part is the last that begins at or before it.
        let after = ids.partition_point(|id| id.start <= part.start);
        after > 0 && part.end <= ids[after - 1].end
    };
    let mut found: Vec<std::ops::Range<usize>> = vec![];
    for stretch in DIGITS.find_iter(text) {
        let mut groups: Vec<std::ops::Range<usize>> = vec![];
        let mut begun = None;
        for at in stretch.range() {
            match (bytes[at].is_ascii_digit(), begun) {
                (true, None) => begun = Some(at),
                (false, Some(from)) => {
                    groups.push(from..at);
                    begun = None;
                }
                _ => {}
            }
        }
        groups.extend(begun.map(|from| from..stretch.end()));
        let mut counts: Vec<std::ops::Range<usize>> = vec![];
        // The group at which the next part begins that counts whatever its first digits are.
        let mut next_whole = 0;
        for first in 0..groups.len() {
            let mut digits = String::with_capacity(*CARD_DIGITS.end());
            let mut last = first;
            while last < groups.len() && digits.len() + groups[last].len() <= *CARD_DIGITS.end() {
                digits.push_str(&text[groups[last].clone()]);
                last += 1;
            }
            // `digits` are the groups from `first` up to and without `last`: the longest part from here.
            let whole = first == next_whole && CARD_DIGITS.contains(&digits.len());
            if first == next_whole {
                next_whole = if whole { last } else { first + 1 };
            }
            let begins_as_a_card = issued(&digits);
            if !whole && !begins_as_a_card {
                continue;
            }
            // The longest part first, then each shorter one that ends with a group.
            let mut end = last;
            while end > first && CARD_DIGITS.contains(&digits.len()) {
                let part = groups[first].start..groups[end - 1].end;
                let as_a_card = begins_as_a_card && written_as_a_card(&groups[first..end]);
                if (as_a_card || (whole && end == last)) && luhn(&digits) && !in_an_id(&part) {
                    counts.push(part);
                }
                digits.truncate(digits.len() - groups[end - 1].len());
                end -= 1;
            }
        }
        // They come ordered by where they begin. Those that overlap become one.
        counts.sort_by_key(|part| (part.start, part.end));
        for part in counts {
            match found.last_mut() {
                Some(before) if part.start < before.end => before.end = before.end.max(part.end),
                _ => found.push(part),
            }
        }
    }
    found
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
            let Some(re) = re else {
                let parts = card_numbers(&out);
                if parts.is_empty() {
                    continue;
                }
                let mut masked = String::with_capacity(out.len());
                let mut from = 0;
                for part in parts {
                    masked.push_str(&out[from..part.start]);
                    masked.push_str(&mask(*class));
                    hits.push(*class);
                    from = part.end;
                }
                masked.push_str(&out[from..]);
                out = masked.into();
                continue;
            };
            let next = re.replace_all(&out, |_: &regex::Captures| {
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

    /// A card number is found where other digits stand in front of it or behind it.
    #[test]
    fn card_numbers_in_a_stretch_of_digits() {
        let mut r = Redactor::new(&[DataClass::Financial]);
        let m = "[redacted:financial]";
        for (text, masked) in [
            // An order number, a date and a quantity in front.
            ("order 1234 4111 1111 1111 1111", format!("order 1234 {m}")),
            ("2027-01-02 4111 1111 1111 1111", format!("2027-01-02 {m}")),
            ("qty 2 4111111111111111", format!("qty 2 {m}")),
            ("paid 2027-01-02 with 12 4111-1111-1111-1111.", format!("paid 2027-01-02 with 12 {m}.")),
            // Behind an identifier whose last group is digits only.
            ("0b8f1e5a-7c3d-4e2f-9a1b-123456789012 4111 1111 1111 1111", format!("0b8f1e5a-7c3d-4e2f-9a1b-123456789012 {m}")),
            // In groups of other sizes, with digits in front.
            ("7 3782 822463 10005", format!("7 {m}")),
            ("ref 99 5555555555554444 ok", format!("ref 99 {m} ok")),
            ("2 2223 0000 4840 0011", format!("2 {m}")),
            // Digits behind it, and on both sides.
            ("4111 1111 1111 1111 2027", format!("{m} 2027")),
            ("4111 1111 1111 1111 12", format!("{m} 12")),
            ("ref 20270102 4111111111111111", format!("ref 20270102 {m}")),
            ("17 4111 1111 1111 1111 2027-01-02", format!("17 {m} 2027-01-02")),
            // Two card numbers in one stretch are two.
            ("4111 1111 1111 1111 5555 5555 5555 4444", format!("{m} {m}")),
            ("1 4111111111111111 5555555555554444 2", format!("1 {m} {m} 2")),
        ] {
            assert_eq!(r.text(text), masked, "{text}");
        }
        // The digits in front in those rows do not make a part of their own that passes the check digit.
        for digits in ["1234411111111111", "2027010241111111", "24111111111111111", "1234567890124111", "73782822463", "0102411111111111"] {
            assert!(!luhn(digits) || digits.len() < 13, "{digits} would be masked as a part of its own");
        }
        // Where a part that begins in front of a card number passes the check digit too, both are one mask:
        // no end of the card number stays beside it.
        assert!(luhn("3034411111111111") && luhn("4111111111111111"));
        assert_eq!(r.text("lot 3034 4111 1111 1111 1111"), format!("lot {m}"));
        // No card number: a wrong check digit, too few digits, and numbers that only look alike.
        for text in [
            "order 1234 4111 1111 1111 1112",
            "2027-01-02 4111 1111 1111",
            "ids 1001 1002 1003 1004 1005 1006",
            "from 2027-01-02 to 2027-03-04, 12 items, 3 left",
            "tel 0049 30 1234 5678 90",
            "1798777742424 1798777742425",
            // Sixteen digits in fours with a valid check digit, behind other digits, that begin as no card number does.
            "12 1000 0000 0000 0008",
        ] {
            assert_eq!(r.text(text), text);
        }
        assert!(luhn("1000000000000008") && !luhn("121000000000000008"));
        // Not found: a card number with a letter or an underscore right in front of it, and one that
        // stands behind other digits and is grouped as no card number is written.
        for text in ["id_4111111111111111", "12 41 11 11 11 11 11 11 11", "12 411111 1111111111", "12 4111-11111111-1111"] {
            assert_eq!(r.text(text), text);
        }
        // Where a stretch begins with it and ends with it, the grouping does not matter.
        for text in ["41 11 11 11 11 11 11 11", "411111 1111111111", "4111-11111111-1111"] {
            assert_eq!(r.text(text), m, "{text}");
        }
    }

    /// The rule as it was before a stretch of digits was read group by group: the longest stretch
    /// of 13 to 19 digits from where it begins, its check digit, and nothing inside a UUID.
    fn masked_before(text: &str) -> Vec<std::ops::Range<usize>> {
        static STRETCH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:\d[ -]?){12,18}\d\b").unwrap());
        let ids: Vec<std::ops::Range<usize>> = UUID.find_iter(text).map(|m| m.range()).collect();
        STRETCH
            .find_iter(text)
            .filter(|m| luhn(m.as_str()) && !ids.iter().any(|id| id.start <= m.start() && m.end() <= id.end))
            .map(|m| m.range())
            .collect()
    }

    /// Whatever was masked before is masked now, in texts made of digits, card numbers,
    /// identifiers and what stands between them.
    #[test]
    fn nothing_that_was_masked_before_is_left_out() {
        // A small generator of its own, so that a failure names a text that can be tried again.
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move |below: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % below
        };
        let cards = ["4111111111111111", "5555555555554444", "378282246310005", "2223000048400011", "6011111111111117", "30569309025904"];
        let between = [" ", " ", "-", "-", "", "  ", ", ", " x", "_", ". ", "\n", " é "];
        let (mut differ, mut masked) = (0, 0);
        for _ in 0..50_000 {
            let mut text = String::new();
            for _ in 0..next(7) + 1 {
                match next(10) {
                    // A card number, whole or in groups of four with a space or a dash.
                    0 | 1 => {
                        let card = cards[next(cards.len() as u64) as usize];
                        let with = ["", " ", "-"][next(3) as usize];
                        let groups: Vec<&str> = card.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap()).collect();
                        text.push_str(&groups.join(with));
                    }
                    2 => text.push_str("31217312-2597-4037-b4de-b27d86936432"),
                    3 => text.push_str("0b8f1e5a-7c3d-4e2f-9a1b-123456789012"),
                    // A group of digits of any length up to 20.
                    _ => {
                        let most = if next(8) == 0 { 20 } else { 6 };
                        for _ in 0..next(most) + 1 {
                            text.push(char::from(b'0' + next(10) as u8));
                        }
                    }
                }
                text.push_str(between[next(between.len() as u64) as usize]);
            }
            let (before, now) = (masked_before(&text), card_numbers(&text));
            for was in &before {
                assert!(now.iter().any(|is| is.start <= was.start && was.end <= is.end), "{text:?}: {was:?} was masked, and now {now:?}");
            }
            assert!(now.windows(2).all(|w| w[0].end < w[1].start), "{text:?}: the parts {now:?} are not in order and apart");
            masked += usize::from(!now.is_empty());
            differ += usize::from(before != now);
        }
        // The texts must be ones where the rules have something to find, and where they differ, or this says nothing.
        assert!(masked > 20_000 && differ > 5_000, "{masked} texts with a card number, {differ} where the two rules differ");
    }

    /// A list of numbers that has no group of four digits and no long one in it is read as before:
    /// reading at every group is for the writings of a card number only.
    #[test]
    fn a_list_of_other_numbers_is_read_as_before() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |below: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % below
        };
        let lengths = [1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12];
        let mut masked = 0;
        for _ in 0..20_000 {
            let mut text = String::new();
            for group in 0..next(7) + 2 {
                if group > 0 {
                    text.push([' ', '-'][next(2) as usize]);
                }
                for _ in 0..lengths[next(lengths.len() as u64) as usize] {
                    text.push(char::from(b'0' + next(10) as u8));
                }
            }
            let (before, now) = (masked_before(&text), card_numbers(&text));
            assert_eq!(before, now, "{text:?}");
            masked += usize::from(!now.is_empty());
        }
        // One text in ten or so has a part that passes the check digit by chance. Without any, this says nothing.
        assert!(masked > 1_000, "{masked} of the lists have a part that is masked");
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
