//! Evidence packs: a period of the audit log and the settings at export, as files that can be
//! checked without the gateway.
//!
//! The audit log's own integrity is an HMAC under the master key, which nobody can check without
//! that key. A pack therefore carries something else: the gateway verifies its chains when it
//! exports, writes what it found into the pack, and signs the list of the pack's files with a key
//! whose public part anyone may have. What that shows is that the files are what this gateway
//! exported. It does not show that the log was never altered by someone who holds the master key
//! and the database: that person can make a log and a pack that both verify.
//!
//! The signed file is `SHA256SUMS`, in the form `sha256sum` reads, so a pack is checked with
//! `openssl` and `sha256sum` alone. This module's own check adds what those cannot see: that the
//! records of each chain are numbered without a gap, and that a pack follows the one before it.

use anyhow::{Context, anyhow, bail};
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use kronborg_compiler::hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

pub const FORMAT: &str = "kronborg-evidence-pack/1";
pub const SUMS: &str = "SHA256SUMS";
pub const SIGNATURE: &str = "SHA256SUMS.sig";
pub const MANIFEST: &str = "manifest.json";
pub const RECORDS: &str = "records.jsonl";
pub const PUBLIC_KEY: &str = "evidence-key.pem";

/// What comes before the 32 bytes of an Ed25519 public key in the form `openssl` reads.
const SPKI: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

pub fn sha256(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// The key that signs packs. Its private part is kept sealed under the master key.
pub struct Key {
    pair: Ed25519KeyPair,
}

impl Key {
    /// A new key, and its private part in the form `open` takes.
    pub fn generate() -> anyhow::Result<(Self, Vec<u8>)> {
        let doc = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).map_err(|_| anyhow!("cannot make a key"))?;
        Ok((Self::open(doc.as_ref())?, doc.as_ref().to_vec()))
    }

    pub fn open(pkcs8: &[u8]) -> anyhow::Result<Self> {
        Ok(Self { pair: Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| anyhow!("the evidence key cannot be read"))? })
    }

    pub fn public(&self) -> Public {
        Public(self.pair.public_key().as_ref().try_into().expect("an Ed25519 public key is 32 bytes"))
    }

    fn sign(&self, data: &[u8]) -> Vec<u8> {
        self.pair.sign(data).as_ref().to_vec()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Public([u8; 32]);

impl Public {
    /// SHA-256 of the key's 32 bytes, as hex. What a person compares.
    pub fn fingerprint(&self) -> String {
        sha256(&self.0)
    }

    pub fn pem(&self) -> String {
        format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", STANDARD.encode([&SPKI[..], &self.0].concat()))
    }

    pub fn from_pem(pem: &str) -> anyhow::Result<Self> {
        let inner: String = pem.lines().map(str::trim).filter(|l| !l.starts_with("-----") && !l.is_empty()).collect();
        let der = STANDARD.decode(inner).context("the key file is not a PEM public key")?;
        match der.strip_prefix(&SPKI[..]).map(<[u8; 32]>::try_from) {
            Some(Ok(key)) => Ok(Self(key)),
            _ => bail!("the key file does not hold an Ed25519 public key"),
        }
    }

    fn verifies(&self, data: &[u8], signature: &[u8]) -> bool {
        UnparsedPublicKey::new(&ED25519, &self.0).verify(data, signature).is_ok()
    }
}

/// The records of one chain that a pack holds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Span {
    pub first: i64,
    pub last: i64,
    /// How many of the chain's oldest records retention had removed when the pack was made.
    #[serde(default)]
    pub removed: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Before {
    /// SHA-256 of the earlier pack's `SHA256SUMS`.
    pub pack: String,
    pub to: String,
}

/// What a pack says about itself. One of the signed files.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Manifest {
    pub format: String,
    pub gateway: String,
    pub version: String,
    /// Records from this time on, and before `to`.
    pub from: String,
    pub to: String,
    pub made: String,
    pub by: String,
    /// Fingerprint of the key the pack is signed with.
    pub key: String,
    pub previous: Option<Before>,
    pub chains: BTreeMap<String, Span>,
    pub counts: BTreeMap<String, i64>,
}

/// Writes a pack into `dir`, which must be empty or absent. Returns the pack's hash: SHA-256 of `SHA256SUMS`.
pub fn write(dir: &Path, manifest: &Manifest, files: &BTreeMap<String, Vec<u8>>, key: &Key) -> anyhow::Result<String> {
    if dir.exists() && std::fs::read_dir(dir)?.next().is_some() {
        bail!("{} is not empty; a pack is written into a directory of its own", dir.display());
    }
    std::fs::create_dir_all(dir)?;
    let mut all = files.clone();
    all.insert(MANIFEST.into(), format!("{}\n", serde_json::to_string_pretty(manifest)?).into_bytes());
    all.insert(PUBLIC_KEY.into(), key.public().pem().into_bytes());
    let sums: String = all.iter().map(|(name, data)| format!("{}  {name}\n", sha256(data))).collect();
    for (name, data) in &all {
        std::fs::write(dir.join(name), data)?;
    }
    std::fs::write(dir.join(SUMS), &sums)?;
    std::fs::write(dir.join(SIGNATURE), key.sign(sums.as_bytes()))?;
    Ok(sha256(sums.as_bytes()))
}

/// What a check of a pack found. `problems` empty means everything that was checked holds.
#[derive(Debug, Default, Serialize)]
pub struct Checked {
    pub pack: String,
    pub key: String,
    /// Whether the key came from outside the pack. A pack's own copy of the key proves little:
    /// whoever replaces the files can replace it too.
    pub key_from_outside: bool,
    pub files: usize,
    pub records: i64,
    pub problems: Vec<String>,
    pub manifest: Option<Manifest>,
}

impl Checked {
    pub fn text(&self) -> String {
        let mut out = format!("Pack {}\n", self.pack);
        if let Some(m) = &self.manifest {
            out += &format!("From {} to {}, made {} by {} at {}\n", m.from, m.to, m.made, m.by, m.gateway);
        }
        out += &format!("{} files, {} records\nKey {}", self.files, self.records, self.key);
        out += if self.key_from_outside {
            "\n"
        } else {
            ", taken from the pack itself. That shows that the files fit each other, not who made them: \
             get the key from the gateway by another way and give it with --key.\n"
        };
        if self.problems.is_empty() {
            out += "Holds: the signature, every file, the numbering of the records.\n";
        } else {
            out += &format!("DOES NOT HOLD, {} found:\n", self.problems.len());
            self.problems.iter().for_each(|p| out += &format!("  {p}\n"));
        }
        out
    }
}

fn names_ok(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_') && !name.starts_with('.')
}

/// Checks a pack without a gateway: the signature over the list of files, every file against the
/// list, nothing beside the list, and the numbering of the records. `key` is the public key from
/// another way than the pack; without it the pack's own copy is used and the result says so.
/// `previous` is the pack before this one, if the caller has it.
pub fn check(dir: &Path, key: Option<&Path>, previous: Option<&Path>) -> anyhow::Result<Checked> {
    let mut out = Checked::default();
    let sums = std::fs::read(dir.join(SUMS)).with_context(|| format!("{} has no {SUMS}: not a pack", dir.display()))?;
    out.pack = sha256(&sums);
    let key_file = key.map(Path::to_path_buf).unwrap_or_else(|| dir.join(PUBLIC_KEY));
    out.key_from_outside = key.is_some();
    let public =
        Public::from_pem(&std::fs::read_to_string(&key_file).with_context(|| format!("cannot read the key {}", key_file.display()))?)?;
    out.key = public.fingerprint();
    match std::fs::read(dir.join(SIGNATURE)) {
        Ok(sig) if public.verifies(&sums, &sig) => {}
        Ok(_) => out.problems.push(format!(
            "the signature does not fit {SUMS} under the key {}: the list of files was changed, or another key signed it",
            out.key
        )),
        Err(_) => out.problems.push(format!("{SIGNATURE} is missing")),
    }
    let mut listed = BTreeMap::new();
    for line in String::from_utf8_lossy(&sums).lines() {
        match line.split_once("  ") {
            Some((hash, name)) if names_ok(name) => {
                listed.insert(name.to_string(), hash.to_string());
            }
            _ => out.problems.push(format!("{SUMS} has a line that is not a hash and a file name: {line:?}")),
        }
    }
    out.files = listed.len();
    let mut read = BTreeMap::new();
    for (name, hash) in &listed {
        match std::fs::read(dir.join(name)) {
            Ok(data) if sha256(&data) == *hash => {
                read.insert(name.clone(), data);
            }
            Ok(_) => out.problems.push(format!("{name} is not the file that was signed: its SHA-256 differs from the list")),
            Err(_) => out.problems.push(format!("{name} is in the list and not in the pack")),
        }
    }
    for entry in std::fs::read_dir(dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if name != SUMS && name != SIGNATURE && !listed.contains_key(&name) {
            out.problems.push(format!("{name} is in the pack and not in the signed list"));
        }
    }
    let Some(manifest) = read.get(MANIFEST).and_then(|m| serde_json::from_slice::<Manifest>(m).ok()) else {
        if listed.contains_key(MANIFEST) && read.contains_key(MANIFEST) {
            out.problems.push(format!("{MANIFEST} cannot be read"));
        } else if !listed.contains_key(MANIFEST) {
            out.problems.push(format!("{MANIFEST} is not in the signed list"));
        }
        return Ok(out);
    };
    if manifest.format != FORMAT {
        out.problems.push(format!("the pack's format is {:?}; this program reads {FORMAT:?}", manifest.format));
    }
    if manifest.key != out.key {
        out.problems.push(format!("the pack says it was signed with the key {}, and the key used here is {}", manifest.key, out.key));
    }
    if let Some(records) = read.get(RECORDS) {
        numbering(records, &manifest, &mut out);
    } else if !listed.contains_key(RECORDS) {
        out.problems.push(format!("{RECORDS} is not in the signed list"));
    }
    if let Some(before) = previous {
        follows(before, &manifest, &mut out)?;
    }
    out.manifest = Some(manifest);
    Ok(out)
}

/// Every chain's records are there from its first to its last number as the manifest has them.
fn numbering(records: &[u8], manifest: &Manifest, out: &mut Checked) {
    #[derive(Deserialize)]
    struct Numbered {
        chain: String,
        seq: i64,
    }
    let mut seen: BTreeMap<String, (i64, i64)> = BTreeMap::new();
    let mut said = std::collections::BTreeSet::new();
    for (n, line) in String::from_utf8_lossy(records).lines().enumerate() {
        let Ok(r) = serde_json::from_str::<Numbered>(line) else {
            out.problems.push(format!("{RECORDS} line {} is not a record", n + 1));
            continue;
        };
        out.records += 1;
        match seen.get_mut(&r.chain) {
            None => {
                seen.insert(r.chain, (r.seq, r.seq));
            }
            Some((_, last)) => {
                if r.seq != *last + 1 && said.insert(r.chain.clone()) {
                    let what = if r.seq > *last + 1 {
                        format!("records {} to {} are missing", *last + 1, r.seq - 1)
                    } else {
                        format!("record {} comes after record {last}", r.seq)
                    };
                    out.problems.push(format!("{RECORDS}: in chain {} {what}", r.chain));
                }
                *last = r.seq;
            }
        }
    }
    for (chain, span) in &manifest.chains {
        match seen.remove(chain) {
            Some((first, last)) if first == span.first && last == span.last => {}
            Some((first, last)) => out.problems.push(format!(
                "{RECORDS}: chain {chain} has records {first} to {last}, and the manifest says {} to {}",
                span.first, span.last
            )),
            None => out.problems.push(format!("{RECORDS}: chain {chain} is in the manifest and has no record")),
        }
    }
    for chain in seen.keys() {
        out.problems.push(format!("{RECORDS}: chain {chain} has records and is not in the manifest"));
    }
}

/// This pack names the pack in `before`, begins where it ends, and no record lies between them.
fn follows(before: &Path, manifest: &Manifest, out: &mut Checked) -> anyhow::Result<()> {
    let sums = std::fs::read(before.join(SUMS)).with_context(|| format!("{} has no {SUMS}: not a pack", before.display()))?;
    let earlier: Manifest =
        serde_json::from_slice(&std::fs::read(before.join(MANIFEST))?).context("the earlier pack's manifest cannot be read")?;
    match &manifest.previous {
        Some(p) if p.pack == sha256(&sums) => {}
        Some(p) => out.problems.push(format!(
            "this pack names the pack {} before it, and {} is the pack {}",
            p.pack,
            before.display(),
            sha256(&sums)
        )),
        None => out.problems.push("this pack names no pack before it".into()),
    }
    if earlier.to != manifest.from {
        out.problems.push(format!("the earlier pack ends at {} and this one begins at {}", earlier.to, manifest.from));
    }
    for (chain, span) in &manifest.chains {
        let after = earlier.chains.get(chain).map_or(0, |e| e.last);
        // Records that retention removed before this pack was made are said to be missing by the pack itself.
        let expected = after.max(span.removed) + 1;
        if span.first > expected {
            out.problems.push(format!("between the two packs records {expected} to {} of chain {chain} are in neither", span.first - 1));
        } else if span.first <= after {
            out.problems.push(format!("record {} of chain {chain} is in both packs", span.first));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(chain: &str, seq: i64) -> String {
        format!("{}\n", serde_json::json!({"chain": chain, "seq": seq, "at": "2027-01-02T00:00:00Z", "action": "x"}))
    }

    fn pack(dir: &Path, key: &Key, chains: &[(&str, i64, i64)], from: &str, to: &str, previous: Option<Before>) -> String {
        let mut records = String::new();
        let mut spans = BTreeMap::new();
        for (chain, first, last) in chains {
            (*first..=*last).for_each(|seq| records.push_str(&record(chain, seq)));
            spans.insert(chain.to_string(), Span { first: *first, last: *last, removed: 0 });
        }
        let manifest = Manifest {
            format: FORMAT.into(),
            gateway: "https://gateway.example".into(),
            version: "0".into(),
            from: from.into(),
            to: to.into(),
            made: to.into(),
            by: "operator:a".into(),
            key: key.public().fingerprint(),
            previous,
            chains: spans,
            counts: BTreeMap::new(),
        };
        let files = BTreeMap::from([(RECORDS.to_string(), records.into_bytes()), ("state.json".to_string(), b"{}\n".to_vec())]);
        write(dir, &manifest, &files, key).unwrap()
    }

    fn problems(dir: &Path, key: &Path) -> Vec<String> {
        check(dir, Some(key), None).unwrap().problems
    }

    #[test]
    fn a_pack_verifies_and_each_kind_of_change_is_found_and_named() {
        let tmp = tempfile::tempdir().unwrap();
        let (key, private) = Key::generate().unwrap();
        assert_eq!(Key::open(&private).unwrap().public(), key.public());
        let key_file = tmp.path().join("key.pem");
        std::fs::write(&key_file, key.public().pem()).unwrap();
        assert_eq!(Public::from_pem(&key.public().pem()).unwrap(), key.public());
        let dir = tmp.path().join("a");
        let hash = pack(&dir, &key, &[("c1", 1, 5), ("c2", 3, 4)], "t0", "t1", None);
        let fine = check(&dir, Some(&key_file), None).unwrap();
        assert_eq!((fine.problems.len(), fine.records, fine.pack.as_str(), fine.key_from_outside), (0, 7, hash.as_str(), true));
        assert!(!check(&dir, None, None).unwrap().key_from_outside);

        // One changed byte in a file.
        let original = std::fs::read(dir.join("state.json")).unwrap();
        std::fs::write(dir.join("state.json"), b"{ }\n").unwrap();
        assert_eq!(problems(&dir, &key_file), ["state.json is not the file that was signed: its SHA-256 differs from the list"]);
        std::fs::write(dir.join("state.json"), &original).unwrap();

        // A removed record, with the list of files brought up to date by whoever removed it: the signature no longer fits.
        let records = std::fs::read_to_string(dir.join(RECORDS)).unwrap();
        let without: String = records.lines().filter(|l| !l.contains("\"seq\":3") || !l.contains("c1")).map(|l| format!("{l}\n")).collect();
        std::fs::write(dir.join(RECORDS), &without).unwrap();
        let found = problems(&dir, &key_file);
        assert!(found.iter().any(|p| p.starts_with("records.jsonl is not the file that was signed")), "{found:?}");
        let sums = std::fs::read_to_string(dir.join(SUMS)).unwrap();
        let forged: String = sums
            .lines()
            .map(|l| if l.ends_with(RECORDS) { format!("{}  {RECORDS}\n", sha256(without.as_bytes())) } else { format!("{l}\n") })
            .collect();
        std::fs::write(dir.join(SUMS), &forged).unwrap();
        let found = problems(&dir, &key_file);
        assert!(found[0].starts_with("the signature does not fit SHA256SUMS"), "{found:?}");
        assert!(found.contains(&"records.jsonl: in chain c1 records 3 to 3 are missing".to_string()), "{found:?}");
        std::fs::write(dir.join(SUMS), &sums).unwrap();
        std::fs::write(dir.join(RECORDS), &records).unwrap();
        assert!(problems(&dir, &key_file).is_empty());

        // A file swapped for the same file of another pack, a file too many, a file missing.
        let other = tmp.path().join("b");
        pack(&other, &key, &[("c1", 1, 2)], "t0", "t1", None);
        std::fs::copy(other.join(RECORDS), dir.join(RECORDS)).unwrap();
        assert!(problems(&dir, &key_file)[0].starts_with("records.jsonl is not the file that was signed"));
        std::fs::write(dir.join(RECORDS), &records).unwrap();
        std::fs::write(dir.join("extra.txt"), "x").unwrap();
        assert_eq!(problems(&dir, &key_file), ["extra.txt is in the pack and not in the signed list"]);
        std::fs::remove_file(dir.join("extra.txt")).unwrap();
        std::fs::remove_file(dir.join("state.json")).unwrap();
        assert_eq!(problems(&dir, &key_file), ["state.json is in the list and not in the pack"]);
        std::fs::write(dir.join("state.json"), &original).unwrap();

        // A whole pack signed with another key: found with the key from outside, and only then.
        let (forger, _) = Key::generate().unwrap();
        let forged = tmp.path().join("forged");
        pack(&forged, &forger, &[("c1", 1, 5)], "t0", "t1", None);
        assert!(check(&forged, None, None).unwrap().problems.is_empty());
        let found = problems(&forged, &key_file);
        assert!(
            found[0].starts_with("the signature does not fit SHA256SUMS")
                && found[1].starts_with("the pack says it was signed with the key"),
            "{found:?}"
        );
    }

    #[test]
    fn a_pack_follows_the_one_before_it_or_the_gap_is_found() {
        let tmp = tempfile::tempdir().unwrap();
        let (key, _) = Key::generate().unwrap();
        let (one, two, three) = (tmp.path().join("1"), tmp.path().join("2"), tmp.path().join("3"));
        let first = pack(&one, &key, &[("c1", 1, 5)], "t0", "t1", None);
        let before = |pack: &str, to: &str| Some(Before { pack: pack.into(), to: to.into() });
        pack(&two, &key, &[("c1", 6, 9), ("c2", 1, 2)], "t1", "t2", before(&first, "t1"));
        assert!(check(&two, None, Some(&one)).unwrap().problems.is_empty());
        // Records 6 and 7 in neither, a chain that begins at 4, another period, and another pack named.
        pack(&three, &key, &[("c1", 8, 9), ("c2", 4, 4)], "t1b", "t2", before("other", "t1"));
        let found = check(&three, None, Some(&one)).unwrap().problems;
        assert_eq!(found.len(), 4, "{found:?}");
        assert!(found[0].starts_with("this pack names the pack other before it"));
        assert_eq!(found[1], "the earlier pack ends at t1 and this one begins at t1b");
        assert_eq!(found[2], "between the two packs records 6 to 7 of chain c1 are in neither");
        assert_eq!(found[3], "between the two packs records 1 to 3 of chain c2 are in neither");
        assert_eq!(check(&one, None, Some(&two)).unwrap().problems.last().unwrap(), "record 1 of chain c1 is in both packs");
    }
}
