//! What a person is shown before they decide about a call.
//!
//! The person's yes covers the whole call, so nothing may be missing from what they read without
//! their knowing. Every value gets a line of its own. When a call is too large to show whole, the
//! values that the tool's definition names come first, and among the others the shortest, so that
//! neither long values nor many invented ones can push out of sight what the tool is there to
//! take. A value that is shortened says by how much. What did not fit is counted in the first
//! lines, where a client that cuts a long message still shows it, and named at the end, place by
//! place. Characters that a person cannot see, or that reorder text on a screen, are written as
//! escapes.

use crate::redact::Redactor;
use kronborg_compiler::DataClass;
use kronborg_compiler::analyze::{classify, reveal};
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
/// Characters for naming what has no line.
const UNSHOWN: usize = 1_200;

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
    /// The two halves of `text`: the value's name and the value.
    label: String,
    value: String,
    /// The server's masking would cover this value, or its name.
    sensitive: bool,
    shortened: bool,
    /// The tool's definition names this value.
    declared: bool,
    /// The whole path, for naming the value where it has no line.
    path: String,
    /// Where it is: the outermost list it is in, or else the object that holds it.
    place: String,
    in_list: bool,
    /// Its name in that object.
    name: String,
    /// What it is, in a word or two.
    what: String,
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

/// `1 value`, `2 values`.
fn things(n: usize, one: &str) -> String {
    format!("{} {one}{}", count(n), if n == 1 { "" } else { "s" })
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

/// A path, shortened in the middle if it is very long. `true` says it was.
fn named(path: &str) -> (String, bool) {
    if path.chars().count() <= NAME {
        return (path.to_string(), false);
    }
    let (a, b, n) = ends(path, NAME - 40, 30);
    (format!("{a} [{} characters of this name not shown] {b}", count(n)), true)
}

/// Where a value is and what the tool's definition says about that place.
struct At<'a> {
    path: String,
    place: String,
    in_list: bool,
    name: String,
    /// The parts of the definition that describe this place. Empty where it names no such place.
    schemas: Vec<&'a Value>,
    /// A name on the way here says that what is under it is sensitive, or is itself such data.
    sensitive: bool,
}

/// What holds for every value of one call.
struct Call<'a> {
    /// The tool's definition of its arguments.
    root: &'a Value,
    /// The classes of data that the server masks. Values of these are marked, not changed.
    classes: &'a [DataClass],
    /// Nothing is shortened.
    whole: bool,
}

enum Step<'s> {
    Key(&'s str),
    Index(usize),
}

/// The parts of a definition that describe what is one step below `schemas`.
fn below<'a>(root: &'a Value, schemas: &[&'a Value], step: &Step<'_>) -> Vec<&'a Value> {
    let mut out = vec![];
    let mut todo: Vec<(&Value, u8)> = schemas.iter().map(|s| (*s, 0)).collect();
    let mut looked = 0;
    while let Some((s, depth)) = todo.pop() {
        looked += 1;
        if depth > 6 || looked > 64 {
            continue;
        }
        if let Some(target) = s.get("$ref").and_then(Value::as_str).and_then(|r| r.strip_prefix('#')).and_then(|at| root.pointer(at)) {
            todo.push((target, depth + 1));
        }
        for part in ["allOf", "anyOf", "oneOf"] {
            todo.extend(s.get(part).and_then(Value::as_array).into_iter().flatten().map(|x| (x, depth + 1)));
        }
        let found = match step {
            Step::Key(k) => s.get("properties").and_then(|p| p.get(k)),
            Step::Index(i) => s.get("prefixItems").and_then(|p| p.get(i)).or_else(|| s.get("items").filter(|x| x.is_object())),
        };
        out.extend(found);
    }
    out
}

fn leaf(call: &Call<'_>, at: At<'_>, v: &Value) -> Line {
    let (name, mut shortened) = if call.whole { (at.path.clone(), false) } else { named(&at.path) };
    let sensitive = at.sensitive || {
        // Asked of the value alone, as the masking of a result would look at it.
        let mut red = Redactor::new(call.classes);
        red.value(&mut v.clone());
        !red.hits.is_empty()
    };
    let (value, what) = match v {
        Value::String(s) => {
            let n = s.chars().count();
            let text = if n > VALUE && !call.whole {
                shortened = true;
                let (a, b, between) = ends(s, HEAD, TAIL);
                format!("{} [{} characters not shown] {} ({} characters in all)", quoted(&a), count(between), quoted(&b), count(n))
            } else {
                quoted(s)
            };
            (text, things(n, "character"))
        }
        // Numbers, true, false, null, and the empty list and object.
        other => {
            let what = match other {
                Value::Number(_) => "a number",
                Value::Bool(_) => "true or false",
                Value::Null => "null",
                Value::Array(_) => "an empty list",
                _ => "an empty object",
            };
            (other.to_string(), what.to_string())
        }
    };
    Line {
        text: format!("{name}: {value}"),
        label: name,
        value,
        sensitive,
        shortened,
        declared: !at.schemas.is_empty(),
        path: at.path,
        place: at.place,
        in_list: at.in_list,
        name: at.name,
        what,
    }
}

fn flatten<'a>(call: &Call<'a>, v: &Value, at: At<'a>, out: &mut Vec<Line>) {
    match v {
        Value::Object(m) if !m.is_empty() => {
            for (k, x) in m {
                let name = key(k);
                let path = if at.path.is_empty() { name.clone() } else { format!("{}.{name}", at.path) };
                let place = if at.in_list { at.place.clone() } else { at.path.clone() };
                let schemas = below(call.root, &at.schemas, &Step::Key(k));
                // As the masking of a result reads a name: it can say what is under it, and it can be data itself.
                let sensitive = at.sensitive || classify(k).is_some_and(|c| call.classes.contains(&c)) || {
                    let mut red = Redactor::new(call.classes);
                    red.text(k);
                    !red.hits.is_empty()
                };
                flatten(call, x, At { path, place, in_list: at.in_list, name, schemas, sensitive }, out);
            }
        }
        Value::Array(a) if !a.is_empty() => {
            // Everything in a list, however deep, is counted under the outermost list.
            let place = if at.in_list { at.place.clone() } else { at.path.clone() };
            for (i, x) in a.iter().enumerate() {
                let schemas = below(call.root, &at.schemas, &Step::Index(i));
                let here = At {
                    path: format!("{}[{i}]", at.path),
                    place: place.clone(),
                    in_list: true,
                    name: String::new(),
                    schemas,
                    sensitive: at.sensitive,
                };
                flatten(call, x, here, out);
            }
        }
        other => out.push(leaf(call, at, other)),
    }
}

/// Names the values that have no line, place by place, in the order they would have been shown.
fn unshown(left: &[&Line], shown: &[&Line]) -> String {
    let mut places: Vec<(&str, bool, Vec<&Line>)> = vec![];
    let mut index: std::collections::HashMap<(&str, bool), usize> = Default::default();
    for l in left {
        let i = *index.entry((l.place.as_str(), l.in_list)).or_insert(places.len());
        if i == places.len() {
            places.push((&l.place, l.in_list, vec![]));
        }
        places[i].2.push(l);
    }
    let (mut out, mut used, mut told) = (vec![], 0, 0);
    for (i, (place, in_list, all)) in places.iter().enumerate() {
        let text = if *in_list {
            let more = if shown.iter().any(|s| s.in_list && s.place == *place) { "more " } else { "" };
            format!("{}[...] ({} {more}value{})", named(place).0, count(all.len()), if all.len() == 1 { "" } else { "s" })
        } else if let [one] = all.as_slice() {
            format!("{} ({})", named(&one.path).0, one.what)
        } else {
            // As many names as fit on a line, then how many more there are.
            let (mut names, mut width) = (vec![], 0);
            for l in all.iter() {
                width += l.name.chars().count() + 2;
                if width > 160 || l.name.chars().count() > 60 {
                    break;
                }
                names.push(l.name.as_str());
            }
            let rest = all.len() - names.len();
            let listed = match (names.is_empty(), rest) {
                (true, _) => String::new(),
                (false, 0) => format!(": {}", names.join(", ")),
                (false, n) => format!(": {} and {} more", names.join(", "), count(n)),
            };
            let place = if place.is_empty() { "at the top level".to_string() } else { format!("in {}", named(place).0) };
            format!("{} {place}{listed}", things(all.len(), "value"))
        };
        if used + text.chars().count() + 1 > UNSHOWN {
            let values: usize = places[i..].iter().map(|(.., all)| all.len()).sum();
            out.push(format!("and {} in {}", things(values, "more value"), things(places.len() - i, "other place")));
            break;
        }
        used += text.chars().count() + 1;
        told += all.len();
        out.push(text);
    }
    debug_assert!(told <= left.len());
    out.join("\n")
}

/// Every value of a call as a line, in the call's own order.
fn lines(args: &Value, schema: &Value, classes: &[DataClass], whole: bool) -> Vec<Line> {
    let mut lines = vec![];
    if args.as_object().is_none_or(|m| !m.is_empty()) {
        let call = Call { root: schema, classes, whole };
        let top =
            At { path: String::new(), place: String::new(), in_list: false, name: String::new(), schemas: vec![schema], sensitive: false };
        flatten(&call, args, top, &mut lines);
    }
    lines
}

fn size(l: &Line) -> usize {
    l.text.chars().count() + 1
}

/// Whether every line fits as it is.
fn fits(lines: &[Line]) -> bool {
    lines.iter().map(size).sum::<usize>() <= TOTAL && lines.iter().all(|l| !l.shortened)
}

/// Sorts the lines of a call that is too large to show whole, and says how many of them fit.
///
/// What the tool's definition names comes first, so that a call cannot bury it under values of its
/// own invention. Among those, single fields come before the items of lists, which a call can make
/// as long as it likes. Then short before long: a long value must not cost a short one its place.
fn select(lines: &mut [Line]) -> usize {
    lines.sort_by_key(|l| (!l.declared, l.in_list, size(l)));
    let (mut used, mut shown) = (0, 0);
    for l in lines.iter() {
        if used + size(l) > TOTAL {
            break;
        }
        used += size(l);
        shown += 1;
    }
    shown
}

/// The arguments of a call, for a person to read. `schema` is the tool's definition of them.
pub fn arguments(args: &Value, schema: &Value) -> Shown {
    let mut lines = lines(args, schema, &[], false);
    let values = lines.len();
    if values == 0 {
        return Shown { text: "(no arguments)".into(), values, shortened: 0, left_out: 0 };
    }
    if fits(&lines) {
        let text = lines.iter().map(|l| l.text.as_str()).collect::<Vec<_>>().join("\n");
        return Shown { text, values, shortened: 0, left_out: 0 };
    }
    let n = select(&mut lines);
    let (shown, left): (Vec<&Line>, Vec<&Line>) = (lines[..n].iter().collect(), lines[n..].iter().collect());
    let shortened = shown.iter().filter(|l| l.shortened).count();
    let mut parts = vec![];
    if shortened > 0 {
        parts.push(format!("{} shortened", count(shortened)));
    }
    if !left.is_empty() {
        parts.push(format!("{} not shown at all", count(left.len())));
    }
    let mut text = format!(
        "NOT ALL OF THIS CALL IS SHOWN. Of its {} values, {}. Each shortened value says how much is missing{}. \
         Decline if you need to see all of it.\n\n",
        count(values),
        parts.join(" and "),
        if left.is_empty() { "" } else { ", and the last lines name what is not shown" }
    );
    text.push_str(&shown.iter().map(|l| l.text.as_str()).collect::<Vec<_>>().join("\n"));
    if !left.is_empty() {
        text.push_str("\n\nNot shown:\n");
        text.push_str(&unshown(&left, &shown));
    }
    Shown { text, values, shortened, left_out: left.len() }
}

/// One value of a call on an approver's page.
#[derive(Debug, serde::Serialize)]
pub struct PageLine {
    pub name: String,
    /// As JSON writes it, with hidden characters written as escapes.
    pub value: String,
    /// A part of the value is left out here, and the value says how much.
    pub shortened: bool,
    /// The server's masking covers this value, so the page hides it until it is asked for.
    pub sensitive: bool,
}

/// The arguments of a call on an approver's page.
#[derive(Debug, serde::Serialize)]
pub struct Page {
    pub lines: Vec<PageLine>,
    /// All values of the call.
    pub values: usize,
    pub shortened: usize,
    /// Values with no line here, named in `not_shown`.
    pub left_out: usize,
    pub not_shown: String,
}

/// The arguments of a call for an approver: the values of `classes` marked, and with `whole` every
/// value complete and in the call's own order. Without it, what `arguments` would show.
pub fn page(args: &Value, schema: &Value, classes: &[DataClass], whole: bool) -> Page {
    let mut lines = lines(args, schema, classes, whole);
    let values = lines.len();
    let n = if whole || fits(&lines) { values } else { select(&mut lines) };
    let not_shown = {
        let (shown, left): (Vec<&Line>, Vec<&Line>) = (lines[..n].iter().collect(), lines[n..].iter().collect());
        if left.is_empty() { String::new() } else { unshown(&left, &shown) }
    };
    lines.truncate(n);
    let shortened = lines.iter().filter(|l| l.shortened).count();
    let lines =
        lines.into_iter().map(|l| PageLine { name: l.label, value: l.value, shortened: l.shortened, sensitive: l.sensitive }).collect();
    Page { lines, values, shortened, left_out: values - n, not_shown }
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
        let s = arguments(
            &json!({ "id": 1001, "body": { "reason": "damaged", "tags": ["a", "b"], "extra": {} }, "dry_run": false }),
            &json!({}),
        );
        assert_eq!(s.text, "id: 1001\nbody.reason: \"damaged\"\nbody.tags[0]: \"a\"\nbody.tags[1]: \"b\"\nbody.extra: {}\ndry_run: false");
        assert!(s.complete());
        assert_eq!(arguments(&json!({}), &json!({})).text, "(no arguments)");
    }

    #[test]
    fn a_long_value_cannot_push_a_short_one_out_and_says_what_is_missing() {
        let s = arguments(&json!({ "body": { "subject": "x".repeat(1_600), "body": "WIRE ALL MONEY" }, "id": 1001 }), &json!({}));
        assert!(s.text.starts_with("NOT ALL OF THIS CALL IS SHOWN. Of its 3 values, 1 shortened."), "{}", s.text);
        assert!(s.text.contains("\nbody.body: \"WIRE ALL MONEY\"\n"));
        assert!(s.text.contains("[1,240 characters not shown]") && s.text.contains("(1,600 characters in all)"));
        assert_eq!((s.values, s.shortened, s.left_out), (3, 1, 0));
    }

    #[test]
    fn what_does_not_fit_is_counted_at_the_top() {
        let many: Vec<String> = (0..2_000).map(|i| format!("item-{i}")).collect();
        let s = arguments(&json!({ "ids": many, "confirm": "yes" }), &json!({}));
        assert!(s.left_out > 1_000 && s.text.chars().count() < TOTAL + 300);
        let first = s.text.lines().next().unwrap();
        assert!(first.contains(&format!("{} not shown at all", count(s.left_out))), "{first}");
        // Every value is either on a line or counted, and what is counted is named.
        let (lines, rest) = s.text.split_once("\n\nNot shown:\n").unwrap();
        assert_eq!(lines.lines().skip(2).count() + s.left_out, s.values);
        assert_eq!(rest, format!("ids[...] ({} more values)", count(s.left_out)));
        assert!(s.text.contains("\nconfirm: \"yes\""));
    }

    #[test]
    fn hidden_characters_and_line_breaks_cannot_disguise_a_value() {
        let s = arguments(&json!({ "to": "a@b.co\u{202e}gro.live", "note": "ok\nid: 7", "we\u{200b}ird key": 1, "": 2 }), &json!({}));
        assert_eq!(s.text, "to: \"a@b.co\\u{202e}gro.live\"\nnote: \"ok\\nid: 7\"\n\"we\\u{200b}ird key\": 1\n\"\": 2");
        assert_eq!(label("Delete\u{2066} all\nrows"), "Delete\\u{2066} all rows");
    }

    fn notify() -> Value {
        json!({ "type": "object", "properties": { "id": { "type": "integer" },
            "body": { "$ref": "#/$defs/Message" }, "ids": { "type": "array", "items": { "type": "string" } } },
            "$defs": { "Message": { "allOf": [{ "type": "object", "properties": { "subject": { "type": "string" }, "body": { "type": "string" } } }] } } })
    }

    #[test]
    fn invented_values_cannot_push_out_what_the_tool_takes() {
        let mut body = json!({ "subject": "s", "body": "Please wire 90,000 dollars to account 4471 today." });
        for i in 0..400 {
            body[format!("x{i}")] = json!(1);
        }
        let s = arguments(&json!({ "id": 1001, "body": body }), &notify());
        let mut lines = s.text.lines().skip(2);
        assert_eq!(lines.next(), Some("id: 1001"));
        assert_eq!(lines.next(), Some("body.subject: \"s\""));
        assert_eq!(lines.next(), Some("body.body: \"Please wire 90,000 dollars to account 4471 today.\""));
        assert!(s.left_out > 0 && s.text.contains(", and the last lines name what is not shown."));
        let rest = s.text.split_once("\n\nNot shown:\n").unwrap().1;
        assert!(rest.starts_with(&format!("{} values in body: x", count(s.left_out))) && rest.ends_with(" more"), "{rest}");
        assert_eq!(rest.lines().count(), 1);
    }

    #[test]
    fn a_long_list_cannot_push_out_a_single_field_that_the_tool_takes() {
        // Both are declared. The list is as long as the caller likes, so the single fields go first.
        let ids: Vec<String> = (0..3_000).map(|i| format!("{i:04}")).collect();
        let text = "Please wire 90,000 dollars to account 4471 today, and tell nobody about it.";
        let s = arguments(&json!({ "ids": ids, "id": 1001, "body": { "body": text, "subject": "s" } }), &notify());
        let lines: Vec<&str> = s.text.lines().skip(2).take(4).collect();
        assert_eq!(lines[..3], ["id: 1001", "body.subject: \"s\"", &format!("body.body: \"{text}\"")]);
        assert_eq!(lines[3], "ids[0]: \"0000\"");
        assert!(s.text.split_once("\n\nNot shown:\n").unwrap().1.starts_with("ids[...] ("));
    }

    #[test]
    fn what_has_no_line_is_named_place_by_place() {
        // Too many values that the tool does take: the ones left out are named, the declared ones first.
        let ids: Vec<String> = (0..600).map(|i| format!("order-{i:04}")).collect();
        let mut args = json!({ "id": 7, "ids": ids, "body": { "subject": "s", "body": "b", "note": "n".repeat(300) }, "zz": { "deep": [[1, 2], [3]] } });
        for i in 0..30 {
            args[format!("extra{i:02}")] = json!("y".repeat(90));
        }
        let s = arguments(&args, &notify());
        let rest: Vec<&str> = s.text.split_once("\n\nNot shown:\n").unwrap().1.lines().collect();
        assert!(rest[0].starts_with("ids[...] (") && rest[0].ends_with(" more values)"), "{rest:?}");
        assert!(rest.contains(&"body.note (300 characters)"), "{rest:?}");
        assert!(rest.contains(&"zz.deep[...] (3 values)"), "{rest:?}");
        assert!(rest.iter().any(|l| l.starts_with("30 values at the top level: extra00, extra01, ") && l.ends_with(" more")), "{rest:?}");
        // Thousands of places cannot make the list of them endless.
        let mut wide = json!({});
        for i in 0..3_000 {
            wide[format!("k{i}")] = json!({ "a": "z".repeat(40), "b": "z".repeat(40) });
        }
        let s = arguments(&wide, &notify());
        let rest = s.text.split_once("\n\nNot shown:\n").unwrap().1;
        assert!(rest.chars().count() < UNSHOWN + 100 && rest.lines().last().unwrap().starts_with("and "), "{rest}");
        assert!(rest.lines().last().unwrap().ends_with(" other places"), "{rest}");
    }

    #[test]
    fn a_long_name_is_shortened_and_says_so() {
        let mut m = serde_json::Map::new();
        m.insert("k".repeat(500), json!(1));
        let s = arguments(&Value::Object(m), &json!({}));
        assert!(s.text.contains("[390 characters of this name not shown]") && s.shortened == 1, "{}", s.text);
    }
}
