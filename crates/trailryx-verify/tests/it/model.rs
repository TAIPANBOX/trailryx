//! The verifier against a reference model of what a pack may say.
//!
//! The tests beside this one each plant a fault somebody thought of. This one
//! draws a random history, writes it into a pack with a writer of its own, breaks
//! it in random ways, re-derives a random part of the roots the way somebody
//! covering a fault would, and then asks the model which checks must fire. The
//! verifier has to name exactly those checks, and a pack the rules allow has to
//! verify.
//!
//! The model is written from the rules (`src/pack.rs`, `src/verify.rs` and the
//! record's writing order in `trailryx-journal`), and not by calling the code it
//! judges: it builds its Merkle roots from a stack of finished subtrees rather
//! than by splitting, and it never parses, because it knows what it wrote. The
//! one thing the two share is SHA-384, which the published vectors hold.
//!
//! Signatures, witnesses and anchors are not modelled. They have tests of their
//! own, and an unsigned pack is only ever weaker for it, never broken.

use std::collections::BTreeSet;
use std::process::Command;

use trailryx_verify::Level;
use trailryx_verify::record::fields;
use trailryx_verify::sha384::{Hash, Sha384};
use trailryx_verify::verify;

// ---------------------------------------------------------------------------
// Randomness, seeded, so a failure names the case that made it
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }

    /// Small, middling and extreme numbers, because a varint has a length.
    fn number(&mut self) -> u64 {
        match self.below(4) {
            0 => self.next() % 4,
            1 => self.next() % 100_000,
            2 => u64::MAX - self.next() % 3,
            _ => self.next(),
        }
    }

    fn hash(&mut self) -> Hash {
        let mut out = [0u8; 48];
        for b in &mut out {
            *b = self.next() as u8;
        }
        out
    }
}

// ---------------------------------------------------------------------------
// The record, as the journal writes it
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct Known {
    id: u128,
    recorded_at: u64,
    agent_id: String,
    run_id: String,
    event_type: u8,
    seq: u64,
}

/// One record's bytes, and what they mean when they mean anything.
#[derive(Debug, Clone)]
struct Body {
    bytes: Vec<u8>,
    /// `None` when these are not bytes a journal writes.
    known: Option<Known>,
}

/// Writes a record and remembers where each kind of field landed, so a fault can
/// be planted in a flag or in a number rather than in a random byte.
#[derive(Default)]
struct RecordWriter {
    out: Vec<u8>,
    flags: Vec<usize>,
    numbers: Vec<(usize, usize)>,
    texts: Vec<usize>,
    /// Where a body of the first version ends. Cut exactly there, a body of the
    /// second version is a whole one of the first.
    first_version: usize,
}

impl RecordWriter {
    fn number(&mut self, mut v: u64) {
        let from = self.out.len();
        while v > 0x7f {
            self.out.push((v as u8 & 0x7f) | 0x80);
            v >>= 7;
        }
        self.out.push(v as u8);
        self.numbers.push((from, self.out.len()));
    }

    fn text(&mut self, s: &str) {
        self.number(s.len() as u64);
        if !s.is_empty() {
            self.texts.push(self.out.len());
        }
        self.out.extend_from_slice(s.as_bytes());
    }

    /// Whether the field is there. The caller writes it when it is.
    fn flag(&mut self, rng: &mut Rng) -> bool {
        self.flags.push(self.out.len());
        let present = rng.chance(2);
        self.out.push(u8::from(present));
        present
    }

    fn raw(&mut self, rng: &mut Rng, n: usize) {
        for _ in 0..n {
            self.out.push(rng.next() as u8);
        }
    }

    fn texts(&mut self, rng: &mut Rng) {
        let n = rng.below(3);
        self.number(n as u64);
        for i in 0..n {
            self.text(&"x".repeat(i * 5));
        }
    }
}

fn record(rng: &mut Rng, known: Known) -> (Body, RecordWriter) {
    let mut w = RecordWriter::default();
    w.out.extend_from_slice(&known.id.to_be_bytes());
    w.text("acme");
    w.number(rng.next() % 65_536); // shard
    // The agent and the run are read, so a fault in their text is a fault in the
    // record. The rest are walked past by length.
    let read_from = w.texts.len();
    w.text(&known.agent_id);
    w.text(&known.run_id);
    let read_texts = w.texts[read_from..].to_vec();
    if w.flag(rng) {
        w.text("run-parent");
    }
    w.texts(rng); // on behalf of

    let occurred = rng.number();
    w.number(occurred);
    if w.flag(rng) {
        let v = rng.number();
        w.number(v); // decided at
    }
    w.number(known.recorded_at);
    for _ in 0..2 {
        // knowledge as of, clock skew
        if w.flag(rng) {
            let v = rng.number();
            w.number(v);
        }
    }
    w.out.push(known.event_type);
    w.out.push(1); // severity

    if w.flag(rng) {
        w.text("policy-7");
    }
    if w.flag(rng) {
        let v = rng.number();
        w.number(v); // budget remaining, zigzag
    }
    if w.flag(rng) {
        w.raw(rng, 48); // memory ref
    }
    if w.flag(rng) {
        w.text("claude-haiku-5-5");
    }
    for _ in 0..2 {
        // temperature, max tokens
        if w.flag(rng) {
            let v = rng.next() % 65_536;
            w.number(v);
        }
    }
    if w.flag(rng) {
        w.raw(rng, 48); // prompt hash
    }
    w.texts(rng); // tool manifest
    w.texts(rng); // identity chain
    let causes = rng.below(3);
    w.number(causes as u64);
    w.raw(rng, 16 * causes);

    for _ in 0..2 {
        // verdict, error
        if w.flag(rng) {
            w.out.push(1);
        }
    }
    for _ in 0..4 {
        // latency, tokens in, tokens out, cost
        if w.flag(rng) {
            let v = rng.next() % 1_000_000;
            w.number(v);
        }
    }
    if w.flag(rng) {
        w.raw(rng, 48); // payload hash
        let v = rng.number();
        w.number(v);
        w.out.push(1);
        w.raw(rng, 48); // key id
    }

    w.number(known.seq);
    w.raw(rng, 48); // prev hash
    w.number(1); // segment id
    w.out.extend_from_slice(&[1, 1, 1]);
    w.number(1); // mapper
    w.first_version = w.out.len();
    // The second body version appends one optional field, and the first has
    // nothing there. Both are in packs.
    if rng.chance(2) && w.flag(rng) {
        w.text("jti-1");
        w.text("thumbprint");
        w.text("https://issuer.example");
        let v = rng.number();
        w.number(v);
    }

    w.texts = read_texts;
    let body = Body {
        bytes: w.out.clone(),
        known: Some(known),
    };
    (body, w)
}

/// Bytes no journal writes, made from bytes one did.
///
/// Every one of these used to be a way to put two spellings of one record, or
/// bytes nobody reads, under a chain that verifies.
const RECORD_FAULTS: usize = 6;

fn malformed(rng: &mut Rng, w: &RecordWriter, which: usize) -> Vec<u8> {
    let mut b = w.out.clone();
    match which {
        // Bytes after the last field.
        0 => {
            let n = 1 + rng.below(40);
            for _ in 0..n {
                b.push(1 + rng.next() as u8 % 255);
            }
        }
        // A presence byte that is neither yes nor no. Only a "no" is moved, so
        // the rest of the record still lines up for a reader that takes it as one.
        1 => {
            let absent: Vec<usize> = w.flags.iter().copied().filter(|at| b[*at] == 0).collect();
            match absent.as_slice() {
                [] => b[w.flags[0]] = 2,
                some => b[some[rng.below(some.len())]] = 2 + rng.next() as u8 % 254,
            }
        }
        // The same number, written longer than it needs to be.
        2 => {
            let (_, end) = w.numbers[rng.below(w.numbers.len())];
            b[end - 1] |= 0x80;
            b.insert(end, 0);
        }
        // A number wider than 64 bits, whose top bits a reader could drop.
        3 => match w.numbers.iter().find(|(from, end)| end - from == 10) {
            Some((_, end)) => b[end - 1] |= 0x02 << rng.below(5),
            None => b.push(1),
        },
        // Cut short.
        4 => b.truncate(rng.below(w.first_version)),
        // The agent or the run is not text.
        _ => b[w.texts[rng.below(w.texts.len())]] = 0xff,
    }
    b
}

fn known(rng: &mut Rng, seq: u64) -> Known {
    Known {
        id: (u128::from(rng.next()) << 64) | u128::from(rng.next()),
        recorded_at: rng.number(),
        agent_id: format!("agent://acme.example/{}", rng.below(3)),
        run_id: format!("run-{}", rng.below(3)),
        event_type: 1 + rng.below(9) as u8,
        seq,
    }
}

// ---------------------------------------------------------------------------
// The hashes, from the format
// ---------------------------------------------------------------------------

fn sha(parts: &[&[u8]]) -> Hash {
    let mut h = Sha384::new();
    for p in parts {
        h.update(p);
    }
    h.finish()
}

/// RFC 6962, by keeping the finished subtrees rather than by splitting.
fn tree(leaves: &[Hash]) -> Hash {
    let mut done: Vec<(usize, Hash)> = Vec::new();
    for leaf in leaves {
        let mut right = (1, *leaf);
        while let Some((size, left)) = done.pop_if(|(size, _)| *size == right.0) {
            right = (size * 2, sha(&[&[1], &left, &right.1]));
        }
        done.push(right);
    }
    let Some((_, mut root)) = done.pop() else {
        return sha(&[]);
    };
    while let Some((_, left)) = done.pop() {
        root = sha(&[&[1], &left, &root]);
    }
    root
}

fn leaf(data: &[u8]) -> Hash {
    sha(&[&[0], data])
}

fn link(prev: &Hash, seq: u64, bytes: &[u8]) -> Hash {
    sha(&[
        b"trailryx/chain/v1\0",
        prev,
        &seq.to_be_bytes(),
        &(bytes.len() as u64).to_be_bytes(),
        bytes,
    ])
}

fn index_key(dimension: &str, k: &Known) -> Option<Vec<u8>> {
    match dimension {
        "id" => Some(k.id.to_be_bytes().to_vec()),
        "recorded_at" => Some(k.recorded_at.to_be_bytes().to_vec()),
        "agent_id" => Some(k.agent_id.clone().into_bytes()),
        "run_id" => Some(k.run_id.clone().into_bytes()),
        "event_type" => Some(vec![k.event_type]),
        _ => None,
    }
}

/// The root of one index, or `None` when two entries want one place.
fn index_root(dimension: &str, records: &[(&Known, Hash)]) -> Option<Hash> {
    let mut entries: Vec<(Vec<u8>, u64, Hash)> = records
        .iter()
        .map(|(k, l)| {
            (
                index_key(dimension, k).expect("a known dimension"),
                k.seq,
                *l,
            )
        })
        .collect();
    entries.sort();
    let places: BTreeSet<(&[u8], u64)> = entries.iter().map(|e| (e.0.as_slice(), e.1)).collect();
    if places.len() != entries.len() {
        return None;
    }
    let leaves: Vec<Hash> = entries
        .iter()
        .map(|(key, seq, l)| {
            sha(&[
                &[0],
                &(key.len() as u64).to_be_bytes(),
                key,
                &seq.to_be_bytes(),
                l,
            ])
        })
        .collect();
    Some(tree(&leaves))
}

// ---------------------------------------------------------------------------
// The pack
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Segment {
    shard: u16,
    id: u64,
    count: u64,
    history: Hash,
    before: Hash,
    after: Hash,
    indexes: Vec<(String, Hash)>,
    first: u64,
    last: u64,
    algorithms: [u8; 3],
}

#[derive(Debug, Clone)]
struct Set {
    shard: u16,
    segment: u64,
    bodies: Vec<Body>,
}

#[derive(Debug, Clone)]
struct Shard {
    shard: u16,
    segments: u32,
    root: Hash,
}

#[derive(Debug, Clone)]
struct Pack {
    version: u8,
    store_root: Hash,
    shard_count: u32,
    shards: Vec<Shard>,
    segments: Vec<Segment>,
    sets: Vec<Set>,
    /// Sections that are there twice, or are nothing this version knows.
    extra: Vec<Vec<u8>>,
    after_end: Vec<u8>,
    /// Set by a fault that makes the file unreadable as a pack.
    unreadable: bool,
}

struct SegmentFacts {
    links: Vec<Hash>,
    after: Hash,
    history: Hash,
    first: u64,
    last: u64,
}

fn facts(before: Hash, records: &[&Known], bodies: &[Body]) -> SegmentFacts {
    let mut at = before;
    let links: Vec<Hash> = records
        .iter()
        .zip(bodies)
        .map(|(k, b)| {
            at = link(&at, k.seq, &b.bytes);
            at
        })
        .collect();
    SegmentFacts {
        after: at,
        history: tree(&links.iter().map(|l| leaf(l)).collect::<Vec<_>>()),
        first: records.iter().map(|k| k.recorded_at).min().unwrap_or(0),
        last: records.iter().map(|k| k.recorded_at).max().unwrap_or(0),
        links,
    }
}

impl Segment {
    fn manifest(&self) -> Hash {
        let mut names = Vec::new();
        for (name, root) in &self.indexes {
            names.extend_from_slice(&(name.len() as u64).to_be_bytes());
            names.extend_from_slice(name.as_bytes());
            names.extend_from_slice(root);
        }
        leaf(&sha(&[
            b"trailryx/segment-manifest/v1\0",
            &7u16.to_be_bytes(),
            &self.id.to_be_bytes(),
            &self.shard.to_be_bytes(),
            &self.count.to_be_bytes(),
            &self.history,
            &self.before,
            &self.after,
            &(self.indexes.len() as u64).to_be_bytes(),
            &names,
            &self.first.to_be_bytes(),
            &self.last.to_be_bytes(),
            &self.algorithms,
        ]))
    }
}

impl Pack {
    fn set(&self, shard: u16, segment: u64) -> Option<&Set> {
        self.sets
            .iter()
            .find(|s| s.shard == shard && s.segment == segment)
    }

    fn of_shard(&self, shard: u16) -> Vec<&Segment> {
        let mut found: Vec<&Segment> = self.segments.iter().filter(|s| s.shard == shard).collect();
        found.sort_by_key(|s| s.id);
        found
    }

    fn shard_root(&self, shard: u16) -> Hash {
        tree(
            &self
                .of_shard(shard)
                .iter()
                .map(|s| s.manifest())
                .collect::<Vec<_>>(),
        )
    }

    fn derived_store_root(&self) -> Hash {
        tree(
            &self
                .shards
                .iter()
                .map(|s| {
                    leaf(&sha(&[
                        b"trailryx/store-leaf/v1\0",
                        &s.shard.to_be_bytes(),
                        &u64::from(s.segments).to_be_bytes(),
                        &s.root,
                    ]))
                })
                .collect::<Vec<_>>(),
        )
    }

    /// Make every segment say what its own records say, where they can be read.
    fn reseal_segments(&mut self) {
        for i in 0..self.segments.len() {
            let segment = &self.segments[i];
            let Some(set) = self.set(segment.shard, segment.id) else {
                continue;
            };
            let Some(known) = set
                .bodies
                .iter()
                .map(|b| b.known.as_ref())
                .collect::<Option<Vec<&Known>>>()
            else {
                continue;
            };
            let f = facts(segment.before, &known, &set.bodies);
            let records: Vec<(&Known, Hash)> =
                known.iter().copied().zip(f.links.iter().copied()).collect();
            let indexes: Vec<(String, Hash)> = segment
                .indexes
                .iter()
                .map(|(name, root)| {
                    let new = index_key(name, &Known::default())
                        .and_then(|_| index_root(name, &records))
                        .unwrap_or(*root);
                    (name.clone(), new)
                })
                .collect();
            let count = set.bodies.len() as u64;
            let segment = &mut self.segments[i];
            segment.count = count;
            segment.after = f.after;
            segment.history = f.history;
            segment.first = f.first;
            segment.last = f.last;
            segment.indexes = indexes;
        }
    }

    /// Make every segment start where the one before it ended, then reseal.
    fn relink(&mut self) {
        let shards: Vec<u16> = self.shards.iter().map(|s| s.shard).collect();
        for shard in shards {
            let ids: Vec<u64> = self.of_shard(shard).iter().map(|s| s.id).collect();
            for pair in ids.windows(2) {
                self.reseal_segments();
                let after = self
                    .segments
                    .iter()
                    .find(|s| s.shard == shard && s.id == pair[0])
                    .map(|s| s.after);
                if let (Some(after), Some(next)) = (
                    after,
                    self.segments
                        .iter_mut()
                        .find(|s| s.shard == shard && s.id == pair[1]),
                ) {
                    next.before = after;
                }
            }
        }
        self.reseal_segments();
    }

    fn reseal_shards(&mut self) {
        for i in 0..self.shards.len() {
            let shard = self.shards[i].shard;
            self.shards[i].segments = self.of_shard(shard).len() as u32;
            self.shards[i].root = self.shard_root(shard);
        }
        self.shard_count = self.shards.len() as u32;
    }

    fn write(&self, rng: &mut Rng) -> Vec<u8> {
        let mut sections: Vec<Vec<u8>> = Vec::new();
        let mut section = |kind: u8, body: Vec<u8>| {
            let mut s = vec![kind];
            s.extend_from_slice(&(body.len() as u64).to_be_bytes());
            s.extend_from_slice(&body);
            sections.push(s);
        };
        section(1, header_body(self));
        for s in &self.shards {
            let mut b = s.shard.to_be_bytes().to_vec();
            b.extend_from_slice(&s.segments.to_be_bytes());
            b.extend_from_slice(&s.root);
            section(2, b);
        }
        for s in &self.segments {
            section(3, segment_body(s));
        }
        for s in &self.sets {
            section(4, set_body(s));
        }
        // The order of the sections says nothing, except that the shards keep
        // theirs: the store root is built over it.
        if rng.chance(2) {
            for _ in 0..sections.len() {
                let (a, b) = (rng.below(sections.len()), rng.below(sections.len()));
                if sections[a][0] != 2 && sections[b][0] != 2 {
                    sections.swap(a, b);
                }
            }
        }
        for extra in &self.extra {
            let at = rng.below(sections.len() + 1);
            sections.insert(at, extra.clone());
        }
        let mut out = b"TRXEVID".to_vec();
        out.push(self.version);
        for s in sections {
            out.extend_from_slice(&s);
        }
        out.push(0);
        out.extend_from_slice(&self.after_end);
        out
    }
}

impl Default for Known {
    fn default() -> Self {
        Self {
            id: 0,
            recorded_at: 0,
            agent_id: String::new(),
            run_id: String::new(),
            event_type: 1,
            seq: 1,
        }
    }
}

fn header_body(p: &Pack) -> Vec<u8> {
    let mut b = 4u32.to_be_bytes().to_vec();
    b.extend_from_slice(b"acme");
    b.extend_from_slice(&1_700_000_000_000_000_000u64.to_be_bytes());
    b.extend_from_slice(&p.store_root);
    b.extend_from_slice(&p.shard_count.to_be_bytes());
    b.extend_from_slice(&[1, 1, 1]);
    b
}

fn segment_body(s: &Segment) -> Vec<u8> {
    let mut b = 7u16.to_be_bytes().to_vec();
    b.extend_from_slice(&s.id.to_be_bytes());
    b.extend_from_slice(&s.shard.to_be_bytes());
    b.extend_from_slice(&s.count.to_be_bytes());
    b.extend_from_slice(&s.history);
    b.extend_from_slice(&s.before);
    b.extend_from_slice(&s.after);
    b.extend_from_slice(&(s.indexes.len() as u64).to_be_bytes());
    for (name, root) in &s.indexes {
        b.extend_from_slice(&(name.len() as u32).to_be_bytes());
        b.extend_from_slice(name.as_bytes());
        b.extend_from_slice(root);
    }
    b.extend_from_slice(&s.first.to_be_bytes());
    b.extend_from_slice(&s.last.to_be_bytes());
    b.extend_from_slice(&s.algorithms);
    b
}

fn set_body(s: &Set) -> Vec<u8> {
    let mut b = s.shard.to_be_bytes().to_vec();
    b.extend_from_slice(&s.segment.to_be_bytes());
    b.extend_from_slice(&(s.bodies.len() as u64).to_be_bytes());
    for r in &s.bodies {
        b.extend_from_slice(&(r.bytes.len() as u32).to_be_bytes());
        b.extend_from_slice(&r.bytes);
    }
    b
}

fn honest(rng: &mut Rng) -> Pack {
    let mut pack = Pack {
        version: 2 + rng.below(2) as u8,
        store_root: [0; 48],
        shard_count: 0,
        shards: Vec::new(),
        segments: Vec::new(),
        sets: Vec::new(),
        extra: Vec::new(),
        after_end: Vec::new(),
        unreadable: false,
    };
    let first = rng.below(1000) as u16;
    for s in 0..1 + rng.below(3) as u16 {
        let shard = first + s * 7;
        pack.shards.push(Shard {
            shard,
            segments: 0,
            root: [0; 48],
        });
        for id in 1..=1 + rng.below(3) as u64 {
            pack.segments.push(Segment {
                shard,
                id,
                count: 0,
                history: [0; 48],
                before: rng.hash(),
                after: [0; 48],
                indexes: ["id", "recorded_at", "agent_id", "run_id", "event_type"]
                    .map(|n| (n.to_owned(), [0; 48]))
                    .to_vec(),
                first: 0,
                last: 0,
                algorithms: [1, 1, 1],
            });
            let bodies = (0..rng.below(5) as u64)
                .map(|i| {
                    let k = known(rng, i + 1);
                    record(rng, k).0
                })
                .collect();
            pack.sets.push(Set {
                shard,
                segment: id,
                bodies,
            });
        }
    }
    pack.relink();
    pack.reseal_shards();
    pack.store_root = pack.derived_store_root();
    pack
}

// ---------------------------------------------------------------------------
// The rules
// ---------------------------------------------------------------------------

/// Which checks must fire, and how many records can be read. `None` when the
/// file is not a pack at all.
fn expected(p: &Pack) -> Option<(BTreeSet<&'static str>, u64)> {
    let distinct = |mut keys: Vec<(u16, u64)>| {
        let n = keys.len();
        keys.sort_unstable();
        keys.dedup();
        keys.len() == n
    };
    if p.unreadable
        || !p.extra.is_empty()
        || !p.after_end.is_empty()
        || !distinct(p.shards.iter().map(|s| (s.shard, 0)).collect())
        || !distinct(p.segments.iter().map(|s| (s.shard, s.id)).collect())
        || !distinct(p.sets.iter().map(|s| (s.shard, s.segment)).collect())
    {
        return None;
    }

    let mut out = BTreeSet::new();
    let mut read = 0;
    let mut rule = |name: &'static str, holds: bool| {
        if !holds {
            out.insert(name);
        }
    };

    rule("shard-count", p.shard_count as usize == p.shards.len());
    rule("store-root", p.store_root == p.derived_store_root());
    let listed = |shard: u16| p.shards.iter().any(|s| s.shard == shard);
    rule("orphan-segment", p.segments.iter().all(|s| listed(s.shard)));
    rule(
        "orphan-records",
        p.sets.iter().all(|r| {
            listed(r.shard)
                && p.segments
                    .iter()
                    .any(|s| s.shard == r.shard && s.id == r.segment)
        }),
    );

    for shard in &p.shards {
        let segments = p.of_shard(shard.shard);
        rule("segment-count", shard.segments as usize == segments.len());
        rule("shard-root", shard.root == p.shard_root(shard.shard));
        rule(
            "segment-numbering",
            segments.iter().map(|s| s.id).eq(1..=segments.len() as u64),
        );
        rule(
            "first-segment-start",
            segments.first().is_none_or(|s| s.before != [0; 48]),
        );
        rule(
            "chain-across-segments",
            segments.windows(2).all(|w| w[0].after == w[1].before),
        );

        for s in segments {
            let Some(set) = p.set(s.shard, s.id) else {
                rule("records-present", false);
                continue;
            };
            rule("record-count", s.count == set.bodies.len() as u64);
            let Some(known) = set
                .bodies
                .iter()
                .map(|b| b.known.as_ref())
                .collect::<Option<Vec<&Known>>>()
            else {
                rule("record-decodes", false);
                continue;
            };
            read += known.len() as u64;
            let f = facts(s.before, &known, &set.bodies);
            rule(
                "sequence-contiguous",
                known.iter().map(|k| k.seq).eq(1..=known.len() as u64),
            );
            rule("chain-within-segment", s.after == f.after);
            rule("history-root", s.history == f.history);
            rule("time-span", (s.first, s.last) == (f.first, f.last));
            let records: Vec<(&Known, Hash)> =
                known.iter().copied().zip(f.links.iter().copied()).collect();
            for (name, root) in &s.indexes {
                if index_key(name, &Known::default()).is_none() && !records.is_empty() {
                    continue; // Reported as unread, never as broken.
                }
                if records.is_empty() {
                    rule("index-root", *root == tree(&[]));
                    continue;
                }
                match index_root(name, &records) {
                    None => rule("index-strictly-sorted", false),
                    Some(derived) => rule("index-root", *root == derived),
                }
            }
        }
    }
    Some((out, read))
}

// ---------------------------------------------------------------------------
// The faults
// ---------------------------------------------------------------------------

const FAULTS: usize = 31;

/// One change to a pack. Some are harmless, and the model is what says so.
fn tamper(rng: &mut Rng, p: &mut Pack, which: usize) {
    if p.segments.is_empty() || p.sets.is_empty() || p.shards.is_empty() {
        return;
    }
    let g = rng.below(p.segments.len());
    let r = rng.below(p.sets.len());
    let h = rng.below(p.shards.len());
    let n = p.sets[r].bodies.len();
    match which {
        0 => p.store_root = rng.hash(),
        1 => p.shard_count = p.shard_count.wrapping_add(1 + rng.below(3) as u32),
        2 => p.shards[h].segments += 1,
        3 => p.shards[h].root = rng.hash(),
        4 => p.segments[g].count += 1,
        5 => p.segments[g].history = rng.hash(),
        6 => p.segments[g].before = rng.hash(),
        7 => p.segments[g].before = [0; 48],
        8 => p.segments[g].after = rng.hash(),
        9 => p.segments[g].first = rng.number(),
        10 => p.segments[g].last = rng.number(),
        11 => p.segments[g].algorithms[1] = 4,
        12 => {
            let i = rng.below(5);
            if let Some(index) = p.segments[g].indexes.get_mut(i) {
                index.1 = rng.hash();
            }
        }
        // An index this verifier has no key for.
        13 => p.segments[g].indexes.push(("colour".to_owned(), tree(&[]))),
        14 => {
            p.segments[g].indexes.pop();
        }
        // Gone whole: a segment with its records, or either half.
        15 => {
            let s = p.segments.remove(g);
            p.sets.retain(|x| (x.shard, x.segment) != (s.shard, s.id));
        }
        16 => {
            p.segments.remove(g);
        }
        17 => {
            p.sets.remove(r);
        }
        18 => {
            p.shards.remove(h);
        }
        // The list of shards in another order. The root is built over the order.
        19 => p.shards.reverse(),
        20 if n > 0 => {
            let at = rng.below(n);
            p.sets[r].bodies.remove(at);
        }
        21 if n > 1 => p.sets[r].bodies.swap(0, n - 1),
        // The same record twice in one segment.
        22 if n > 0 => {
            let b = p.sets[r].bodies[rng.below(n)].clone();
            p.sets[r].bodies.push(b);
        }
        // A record that says something else, with a number of its own.
        23 if n > 0 => {
            let seq = if rng.chance(2) {
                n as u64
            } else {
                rng.number()
            };
            let k = known(rng, seq);
            p.sets[r].bodies[n - 1] = record(rng, k).0;
        }
        // Records under a segment nobody described.
        24 => {
            let k = known(rng, 1);
            let body = record(rng, k).0;
            p.sets.push(Set {
                shard: p.sets[r].shard,
                segment: 1000 + rng.next() % 9,
                bodies: vec![body],
            });
        }
        // A section written twice. The first copy used to be dropped in silence.
        25 => {
            let mut other = p.clone();
            if rng.chance(2) {
                other.store_root = rng.hash();
            }
            p.extra.push(framed(1, &header_body(&other)));
        }
        26 => match rng.below(4) {
            3 => {
                // A signature this build cannot check is only weak. Two are not a pack.
                let body = [&4u32.to_be_bytes()[..], b"none", &[0; 8]].concat();
                p.extra.push(framed(5, &body));
                p.extra.push(framed(5, &body));
            }
            0 => p.extra.push(framed(3, &segment_body(&p.segments[g]))),
            1 => p.extra.push(framed(4, &set_body(&p.sets[r]))),
            _ => p.extra.push(framed(8 + rng.below(200) as u8, &[])),
        },
        // Bytes after the end of the pack.
        27 => p.after_end = b"nobody reads this".to_vec(),
        28 => {
            p.unreadable = true;
            p.version = [0, 1, 4, 99][rng.below(4)];
        }
        // Records nobody writes, in a place that still counts.
        _ if n > 0 => {
            let at = rng.below(n);
            let k = known(rng, at as u64 + 1);
            let (_, w) = record(rng, k);
            let fault = rng.below(RECORD_FAULTS);
            p.sets[r].bodies[at] = Body {
                bytes: malformed(rng, &w, fault),
                known: None,
            };
        }
        _ => {}
    }
}

fn framed(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut s = vec![kind];
    s.extend_from_slice(&(body.len() as u64).to_be_bytes());
    s.extend_from_slice(body);
    s
}

/// Cover the fault, from one level up to the whole pack.
fn cover(rng: &mut Rng, p: &mut Pack) {
    let level = rng.below(5);
    if level >= 4 {
        p.relink();
    } else if level >= 3 {
        p.reseal_segments();
    }
    if level >= 2 {
        p.reseal_shards();
    }
    if level >= 1 {
        p.store_root = p.derived_store_root();
    }
}

fn case(seed: u64) -> (Vec<usize>, Pack, Vec<u8>) {
    let mut rng = Rng(seed);
    let mut pack = honest(&mut rng);
    let mut planted = Vec::new();
    for _ in 0..[0, 1, 1, 2, 3][rng.below(5)] {
        let which = rng.below(FAULTS);
        tamper(&mut rng, &mut pack, which);
        planted.push(which);
    }
    if !planted.is_empty() {
        cover(&mut rng, &mut pack);
    }
    let bytes = pack.write(&mut rng);
    (planted, pack, bytes)
}

// ---------------------------------------------------------------------------
// The tests
// ---------------------------------------------------------------------------

#[test]
fn the_verifier_names_exactly_the_checks_the_rules_say() {
    let mut alone: BTreeSet<&'static str> = BTreeSet::new();
    let (mut good, mut refused, mut wrong) = (0, 0, Vec::new());
    for seed in 0..2_000 {
        let (planted, pack, bytes) = case(seed);
        let want = expected(&pack);
        let got = verify(&bytes).ok().map(|r| {
            let broken: BTreeSet<&'static str> = r
                .findings
                .iter()
                .filter(|f| f.level == Level::Broken)
                .map(|f| f.check)
                .collect();
            assert_eq!(broken.is_empty(), r.verified(), "seed {seed}");
            (broken, r.records_checked)
        });
        match &want {
            None => refused += 1,
            Some((checks, _)) if checks.is_empty() => good += 1,
            Some((checks, _)) if checks.len() == 1 => alone.extend(checks),
            Some(_) => {}
        }
        if got != want {
            wrong.push(format!(
                "seed {seed}, faults {planted:?}: the verifier says {got:?} and the rules say {want:?}"
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of 2000 packs are judged differently; the first ten:\n{}",
        wrong.len(),
        wrong[..wrong.len().min(10)].join("\n")
    );
    // A run that never met a case did not check it.
    assert!(
        good > 200 && refused > 100,
        "{good} good, {refused} refused"
    );
    // Each of these has to have been the ONLY thing wrong with some pack, or a
    // verifier that lost it would still look right.
    for check in [
        "chain-across-segments",
        "first-segment-start",
        "record-decodes",
        "segment-numbering",
        "shard-count",
        "shard-root",
        "store-root",
        "time-span",
        "history-root",
        "index-root",
        "record-count",
        "records-present",
        "orphan-records",
        "sequence-contiguous",
        "segment-count",
        "chain-within-segment",
    ] {
        assert!(alone.contains(check), "{check} was never the only fault");
    }
}

#[test]
fn a_record_is_read_whole_or_not_at_all() {
    let mut rng = Rng(7);
    let mut accepted = [0usize; RECORD_FAULTS];
    for _ in 0..3_000 {
        let seq = rng.number();
        let want = known(&mut rng, seq);
        let (body, w) = record(&mut rng, want.clone());
        let got = fields(&body.bytes).expect("a record the journal writes is read");
        assert_eq!(
            (
                got.id,
                got.recorded_at,
                got.agent_id,
                got.run_id,
                got.event_type,
                got.seq
            ),
            (
                want.id,
                want.recorded_at,
                want.agent_id,
                want.run_id,
                want.event_type,
                want.seq
            ),
        );
        for (fault, count) in accepted.iter_mut().enumerate() {
            *count += usize::from(fields(&malformed(&mut rng, &w, fault)).is_ok());
        }
    }
    assert_eq!(
        accepted, [0; RECORD_FAULTS],
        "bytes no journal writes were read as a record: trailing bytes, a presence byte that is \
         neither, a padded number, a number past 64 bits, a cut record, text that is not text"
    );
}

/// The second verifier is the second opinion, so it is held to the same rules.
/// Only its verdict: it words and groups its findings its own way.
#[test]
fn the_python_verifier_reaches_the_same_verdict() {
    let python = Command::new("python3")
        .args(["-c", "import hashlib; hashlib.sha384()"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !python {
        println!("skipped: no python3 with hashlib, so the second verifier did not run");
        return;
    }
    let dir = std::env::temp_dir().join(format!("trailryx-verify-model-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let seeds = 0..600u64;
    for seed in seeds.clone() {
        std::fs::write(dir.join(format!("{seed}")), case(seed).2).unwrap();
    }
    // One process for all of them: starting Python costs more than the check.
    let script = "import sys, io, contextlib\n\
                  sys.path.insert(0, sys.argv[1])\n\
                  import trailryx_verify as v\n\
                  for i in range(int(sys.argv[3])):\n\
                  \x20   out = io.StringIO()\n\
                  \x20   with contextlib.redirect_stdout(out):\n\
                  \x20       try:\n\
                  \x20           code = v.main(['v', f'{sys.argv[2]}/{i}'])\n\
                  \x20       except Exception as e:\n\
                  \x20           print(type(e).__name__)\n\
                  \x20           code = 'crashed'\n\
                  \x20   print(i, code, out.getvalue().split()[-1])\n";
    let out = Command::new("python3")
        .args(["-B", "-c", script])
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/../../verifier-py"))
        .arg(&dir)
        .arg(seeds.end.to_string())
        .output()
        .expect("the second verifier should run");
    let _ = std::fs::remove_dir_all(&dir);
    let said = String::from_utf8_lossy(&out.stdout);
    let verdicts: Vec<&str> = said.lines().collect();
    assert_eq!(
        verdicts.len() as u64,
        seeds.end,
        "the second verifier stopped early: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut wrong = Vec::new();
    for seed in seeds {
        let (planted, pack, _) = case(seed);
        let want = expected(&pack);
        let line = if want.as_ref().is_some_and(|(checks, _)| checks.is_empty()) {
            format!("{seed} 0 VERIFIED")
        } else {
            format!("{seed} 1 BROKEN")
        };
        if verdicts[seed as usize] != line {
            wrong.push(format!(
                "faults {planted:?}: it says {:?} and the rules say {want:?}",
                verdicts[seed as usize]
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of 600 packs get another verdict from the second verifier; the first ten:\n{}",
        wrong.len(),
        wrong[..wrong.len().min(10)].join("\n")
    );
}
