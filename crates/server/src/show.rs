//! What a person is shown before they decide about a call.
//!
//! The person's yes covers the whole call, so nothing may be missing from what they read without
//! their knowing. Every value gets a line of its own. When a call is too large to show whole,
//! the shortest values come first, so long ones cannot push them out of sight; a value that is
//! shortened says by how much; and what did not fit is counted in the first lines, where a client
//! that cuts a long message still shows it. Characters that a person cannot see, or that reorder
//! text on a screen, are written as escapes.

use kronborg_compiler::analyze::reveal;
use serde_json::Value;

/// Characters of one value before it is shortened.
const VALUE: usize = 400;
/// What stays of a shortened value: its beginning and its end.
const HEAD: usize = 280;
const TAIL: usize = 80;
/// Characters of a value's name before it is shortened.
const NAME: usize = 120;
/// Characters of all lines together.
const TOTAL: usize = 4_000;

pub struct Shown {
    pub text: String,
    /// All values of the call.
    pub values: usize,
    /// Values shown with a part left out.
    pub shortened: usize,
    /// Values with no line at all.
    pub left_out: usize,
}

impl Shown {
    pub fn complete(&self) -> bool {
        self.shortened == 0 && self.left_out == 0
    }
}

struct Line {
    text: String,
    shortened: bool,
}

/// `1234567` as `1,234,567`.
fn count(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// A string as JSON writes it, which keeps it on one line, with hidden characters revealed.
fn quoted(s: &str) -> String {
    reveal(&Value::String(s.into()).to_string())
}

fn key(k: &str) -> String {
    let plain = !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if plain { k.into() } else { quoted(k) }
}

/// The first `head` and the last `tail` characters, and how many lie between.
fn ends(s: &str, head: usize, tail: usize) -> (String, String, usize) {
    let chars: Vec<char> = s.chars().collect();
    let between = chars.len() - head - tail;
    (chars[..head].iter().collect(), chars[chars.len() - tail..].iter().collect(), between)
}

fn line(path: &str, v: &Value) -> Line {
    let mut shortened = false;
    let name = if path.chars().count() > NAME {
        shortened = true;
        let (a, b, n) = ends(path, NAME - 40, 30);
        format!("{a} [{} characters of this name not shown] {b}", count(n))
    } else {
        path.to_string()
    };
    let value = match v {
        Value::String(s) if s.chars().count() > VALUE => {
            shortened = true;
            let (a, b, n) = ends(s, HEAD, TAIL);
            format!("{} [{} characters not shown] {} ({} characters in all)", quoted(&a), count(n), quoted(&b), count(s.chars().count()))
        }
        Value::String(s) => quoted(s),
        // Numbers, true, false, null, and the empty list and object.
        other => other.to_string(),
    };
    Line { text: format!("{name}: {value}"), shortened }
}

fn flatten(v: &Value, path: &str, out: &mut Vec<Line>) {
    match v {
        Value::Object(m) if !m.is_empty() => {
            for (k, x) in m {
                let at = if path.is_empty() { key(k) } else { format!("{path}.{}", key(k)) };
                flatten(x, &at, out);
            }
        }
        Value::Array(a) if !a.is_empty() => {
            for (i, x) in a.iter().enumerate() {
                flatten(x, &format!("{path}[{i}]"), out);
            }
        }
        leaf => out.push(line(path, leaf)),
    }
}

/// The arguments of a call, for a person to read.
pub fn arguments(args: &Value) -> Shown {
    let mut lines = vec![];
    if args.as_object().is_none_or(|m| !m.is_empty()) {
        flatten(args, "", &mut lines);
    }
    let values = lines.len();
    if values == 0 {
        return Shown { text: "(no arguments)".into(), values, shortened: 0, left_out: 0 };
    }
    let size = |l: &Line| l.text.chars().count() + 1;
    let fits = lines.iter().map(size).sum::<usize>() <= TOTAL;
    if fits && lines.iter().all(|l| !l.shortened) {
        let text = lines.iter().map(|l| l.text.as_str()).collect::<Vec<_>>().join("\n");
        return Shown { text, values, shortened: 0, left_out: 0 };
    }
    // Too much to show whole. Short values first: a long one must not cost a short one its place.
    lines.sort_by_key(size);
    let (mut used, mut shown) = (0, vec![]);
    for l in &lines {
        if used + size(l) > TOTAL {
            break;
        }
        used += size(l);
        shown.push(l);
    }
    let left_out = values - shown.len();
    let shortened = shown.iter().filter(|l| l.shortened).count();
    let mut parts = vec![];
    if shortened > 0 {
        parts.push(format!("{} shortened", count(shortened)));
    }
    if left_out > 0 {
        parts.push(format!("{} not shown at all", count(left_out)));
    }
    let mut text = format!(
        "NOT ALL OF THIS CALL IS SHOWN. Of its {} values, {}. Each shortened value says how much is missing. \
         Decline if you need to see all of it.\n\n",
        count(values),
        parts.join(" and ")
    );
    text.push_str(&shown.iter().map(|l| l.text.as_str()).collect::<Vec<_>>().join("\n"));
    Shown { text, values, shortened, left_out }
}

/// A name or title from a definition, on one line and with nothing hidden.
pub fn label(s: &str) -> String {
    let one_line: String = s.chars().map(|c| if c == '\n' || c == '\r' || c == '\t' { ' ' } else { c }).take(200).collect();
    reveal(&one_line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_small_call_is_shown_whole_and_in_its_own_order() {
        let s = arguments(&json!({ "id": 1001, "body": { "reason": "damaged", "tags": ["a", "b"], "extra": {} }, "dry_run": false }));
        assert_eq!(s.text, "id: 1001\nbody.reason: \"damaged\"\nbody.tags[0]: \"a\"\nbody.tags[1]: \"b\"\nbody.extra: {}\ndry_run: false");
        assert!(s.complete());
        assert_eq!(arguments(&json!({})).text, "(no arguments)");
    }

    #[test]
    fn a_long_value_cannot_push_a_short_one_out_and_says_what_is_missing() {
        let s = arguments(&json!({ "body": { "subject": "x".repeat(1_600), "body": "WIRE ALL MONEY" }, "id": 1001 }));
        assert!(s.text.starts_with("NOT ALL OF THIS CALL IS SHOWN. Of its 3 values, 1 shortened."), "{}", s.text);
        assert!(s.text.contains("\nbody.body: \"WIRE ALL MONEY\"\n"));
        assert!(s.text.contains("[1,240 characters not shown]") && s.text.contains("(1,600 characters in all)"));
        assert_eq!((s.values, s.shortened, s.left_out), (3, 1, 0));
    }

    #[test]
    fn what_does_not_fit_is_counted_at_the_top() {
        let many: Vec<String> = (0..2_000).map(|i| format!("item-{i}")).collect();
        let s = arguments(&json!({ "ids": many, "confirm": "yes" }));
        assert!(s.left_out > 1_000 && s.text.chars().count() < TOTAL + 300);
        let first = s.text.lines().next().unwrap();
        assert!(first.contains(&format!("{} not shown at all", count(s.left_out))), "{first}");
        // Every value is either on a line or counted.
        assert_eq!(s.text.lines().skip(2).count() + s.left_out, s.values);
        assert!(s.text.contains("\nconfirm: \"yes\""));
    }

    #[test]
    fn hidden_characters_and_line_breaks_cannot_disguise_a_value() {
        let s = arguments(&json!({ "to": "a@b.co\u{202e}gro.live", "note": "ok\nid: 7", "we\u{200b}ird key": 1, "": 2 }));
        assert_eq!(s.text, "to: \"a@b.co\\u{202e}gro.live\"\nnote: \"ok\\nid: 7\"\n\"we\\u{200b}ird key\": 1\n\"\": 2");
        assert_eq!(label("Delete\u{2066} all\nrows"), "Delete\\u{2066} all rows");
    }

    #[test]
    fn a_long_name_is_shortened_and_says_so() {
        let mut m = serde_json::Map::new();
        m.insert("k".repeat(500), json!(1));
        let s = arguments(&Value::Object(m));
        assert!(s.text.contains("[390 characters of this name not shown]") && s.shortened == 1, "{}", s.text);
    }
}
