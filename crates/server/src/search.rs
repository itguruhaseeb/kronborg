//! Finds tools by what they do, for servers in search mode.
//!
//! BM25 over two fields, with two additions that suit API operations: the everyday verbs people use
//! map onto the few verbs that APIs use, and a tool whose whole name is explained by the query beats
//! one that merely mentions the same words.

use crate::state::Exposed;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use toolgantry_compiler::Tool;
use toolgantry_compiler::analyze::words;

/// Word counts of one tool, computed once when it is published.
pub struct Index {
    name: HashSet<String>,
    counts: HashMap<String, f64>,
    length: f64,
}

/// A word in the name or title is worth this many in the description.
const HEAD_WEIGHT: f64 = 3.0;
const SYNONYM_WEIGHT: f64 = 0.5;

const STOP: &[&str] = &[
    "a", "an", "and", "are", "as", "at", "be", "by", "can", "do", "does", "for", "from", "has", "have", "how", "i", "in", "is", "it",
    "its", "me", "my", "of", "on", "or", "please", "so", "some", "someone", "that", "the", "their", "them", "there", "these", "this", "to",
    "want", "was", "what", "when", "where", "which", "who", "will", "with", "you", "your",
];

/// Each row is an API verb and the words people use for it.
const VERBS: &[&[&str]] = &[
    &["create", "add", "open", "new", "make", "post", "publish", "start", "insert", "register", "write", "store", "submit"],
    &["delete", "remove", "drop", "erase", "destroy", "clear", "revoke"],
    &["get", "read", "show", "view", "fetch", "retrieve", "see", "look", "check", "download", "info"],
    &["list", "all", "every", "browse", "enumerate"],
    &["update", "edit", "change", "modify", "set", "rename", "replace", "patch", "close"],
    &["search", "find", "lookup", "query"],
    &["send", "post", "message", "deliver"],
];

/// A light stemmer: enough to match `releases`, `merged` and `running` with their verbs and nouns.
fn stem(w: &str) -> String {
    let strip = |s: &str| w.strip_suffix(s).filter(|r| r.len() > 2).map(String::from);
    let mut r = if let Some(r) = strip("ies") {
        return r + "y";
    } else if let Some(r) = strip("ing").or_else(|| strip("ed")).or_else(|| strip("es")) {
        r
    } else if let Some(r) = strip("s").filter(|r| !r.ends_with('s')) {
        r
    } else {
        w.to_string()
    };
    if r.len() > 3 && r.ends_with('e') {
        r.pop();
    }
    let b = r.as_bytes();
    if r.len() > 3 && b[b.len() - 1] == b[b.len() - 2] && !matches!(b[b.len() - 1], b'l' | b's') {
        r.pop();
    }
    r
}

fn tokens(s: &str) -> impl Iterator<Item = String> {
    words(s).into_iter().filter(|w| !STOP.contains(&w.as_str())).map(|w| stem(&w))
}

impl Index {
    /// The service prefix is left out, because it is the same for every tool of a service.
    pub fn new(tool: &Tool) -> Self {
        let name: HashSet<String> = tokens(&tool.name).collect();
        let mut counts: HashMap<String, f64> = HashMap::new();
        for t in name.iter().cloned().chain(tokens(&tool.title)) {
            *counts.entry(t).or_default() += HEAD_WEIGHT;
        }
        for t in tokens(&tool.description).chain(tool.tags.iter().flat_map(|t| tokens(t))) {
            *counts.entry(t).or_default() += 1.0;
        }
        let length = counts.values().sum();
        Self { name, counts, length }
    }
}

/// The best matches first. Tools that share no word with the query are left out.
pub fn rank<'a>(tools: &[&'a Arc<Exposed>], query: &str, limit: usize) -> Vec<&'a Arc<Exposed>> {
    let asked: HashSet<String> = tokens(query).collect();
    let mut terms: Vec<(String, f64)> = asked.iter().map(|t| (t.clone(), 1.0)).collect();
    for row in VERBS {
        let row: Vec<String> = row.iter().map(|w| stem(w)).collect();
        if row.iter().any(|w| asked.contains(w)) {
            for w in row {
                if !terms.iter().any(|(t, _)| *t == w) {
                    terms.push((w, SYNONYM_WEIGHT));
                }
            }
        }
    }
    let n = tools.len() as f64;
    let average = tools.iter().map(|t| t.index.length).sum::<f64>() / n.max(1.0);
    let idf: HashMap<&str, f64> = terms
        .iter()
        .map(|(t, _)| {
            let df = tools.iter().filter(|x| x.index.counts.contains_key(t)).count() as f64;
            (t.as_str(), (1.0 + (n - df + 0.5) / (df + 0.5)).ln())
        })
        .collect();
    let mut scored: Vec<(f64, &Arc<Exposed>)> = tools
        .iter()
        .filter_map(|t| {
            let length = 1.2 * (0.5 + 0.5 * t.index.length / average.max(1.0));
            let score: f64 = terms
                .iter()
                .filter_map(|(w, weight)| t.index.counts.get(w).map(|f| weight * idf[w.as_str()] * f * 2.2 / (f + length)))
                .sum();
            let explained = t.index.name.iter().filter(|w| idf.contains_key(w.as_str())).count() as f64;
            (score > 0.0).then(|| (score * (0.5 + explained / t.index.name.len().max(1) as f64), *t))
        })
        .collect();
    scored.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.name.cmp(&b.1.name)));
    scored.into_iter().take(limit).map(|(_, t)| t).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stems() {
        for (a, b) in
            [("releases", "release"), ("merged", "merge"), ("running", "run"), ("repositories", "repository"), ("issues", "issue")]
        {
            assert_eq!(stem(a), stem(b), "{a}");
        }
        assert_ne!(stem("status"), stem("state"));
    }
}
