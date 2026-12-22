#!/usr/bin/env python3
"""The verifiers' model and proofs, and the tests of whoever writes a record again,
held to be able to fail (CLAUDE.md invariants 58 and 59).

Each fault below is planted alone in the verifier (or in the Python one, in the code a
proof is about, or in the code that writes a record again), and the check named with it has to go red. A fault nothing
notices is a rule nothing holds. The text to break must be there exactly once, a
fault that does not build proves nothing, and the tree is put back after each.

    scripts/verify-mutants.py           the model against the planted faults
    scripts/verify-mutants.py proofs    the proofs against theirs (needs Kani)
    scripts/verify-mutants.py writers   the pack, the cold tier and replication
"""

import subprocess
import sys

RECORD = "crates/trailryx-verify/src/record.rs"
PACK = "crates/trailryx-verify/src/pack.rs"
VERIFY = "crates/trailryx-verify/src/verify.rs"
MERKLE = "crates/trailryx-verify/src/merkle.rs"
PYTHON = "verifier-py/trailryx_verify.py"
WIRE = "crates/trailryx-journal/src/wire.rs"
EVIDENCE = "crates/trailryx-store/src/evidence.rs"
TIER = "crates/trailryx-store/src/tier.rs"
REPLICATION = "crates/trailryx-federation/src/replication.rs"

WIDE = (RECORD, "if shift == 63 && byte > 1 {", "if shift == 63 && byte > 0x7f {")
PADDED = (RECORD, "if byte == 0 && shift > 0 {", "if false && byte == 0 {")
PRESENCE = (RECORD, "            0 => Ok(()),\n", "            0 | 2.. => Ok(()),\n")


def off(path, condition):
    """The check stays in the file and never fires."""
    return (path, f"if {condition} {{", f"if false && ({condition}) {{")


MODEL = [
    WIDE,
    PADDED,
    PRESENCE,
    (RECORD, 'return Err(PackError::Unread("a record"));', 'let _ = PackError::Unread("a record");'),
    (RECORD, "    let prev_hash = c.hash()?;\n", "    let prev_hash = [0u8; 48];\n"),
    (RECORD, "    if c.pos < bytes.len() {\n        c.opt(", "    if false {\n        c.opt("),
    (VERIFY, "if f.shard != u64::from(segment.shard) ||", "if"),
    (VERIFY, "if f.shard != u64::from(segment.shard) ||", "if f.shard as u16 != segment.shard ||"),
    (VERIFY, "|| f.segment_id != segment.segment {", "{"),
    off(VERIFY, "f.prev_hash != link"),
    off(VERIFY, "foreign > 0"),
    off(VERIFY, "anchor.root != pack.header.store_root"),
    off(PACK, "!s.is_empty()"),
    (PACK, 'return Err(PackError::Unread("the pack"));', 'let _ = PackError::Unread("the pack");'),
    (PACK, 'return Err(PackError::Repeated("the header"));', 'let _ = PackError::Repeated("");'),
    (PACK, 'return Err(PackError::Repeated("the signature"));', 'let _ = PackError::Repeated("");'),
    off(VERIFY, "pack.shards.len() != pack.header.shard_count as usize"),
    off(VERIFY, "segments.len() != shard.segment_count as usize"),
    (VERIFY, "let expected = at as u64 + 1;", "let expected = segments[0].segment + at as u64;"),
    off(VERIFY, "first.chain_before == [0u8; HASH_BYTES]"),
    (VERIFY, "&& previous != segment.chain_before", "&& previous != previous"),
    off(VERIFY, "derived != shard.root"),
    off(VERIFY, "derived_store != pack.header.store_root"),
    off(VERIFY, "!pack.shards.iter().any(|sh| sh.shard == segment.shard)"),
    off(VERIFY, "!visited.contains(&(set.shard, set.segment))"),
    (
        VERIFY,
        'report.broken(\n            "records-present",',
        'report.weak(\n            "records-present",',
    ),
    off(VERIFY, "set.records.len() as u64 != segment.records"),
    (VERIFY, "let expected = i as u64 + 1;", "let expected = (i as u64).wrapping_add(parsed[0].seq);"),
    (VERIFY, "if link != segment.chain_after {", "if !parsed.is_empty() && link != segment.chain_after {"),
    off(VERIFY, "history != segment.history_root"),
    (VERIFY, "if first != segment.first_recorded_at || last", "if last"),
    (
        VERIFY,
        "|| last != segment.last_recorded_at {",
        "&& last != segment.last_recorded_at {",
    ),
    off(VERIFY, "(pair[0].0.as_slice(), pair[0].1) >= (pair[1].0.as_slice(), pair[1].1)"),
    off(VERIFY, "derived != *declared"),
    (VERIFY, ".then(a.1.cmp(&b.1))", ".then(b.1.cmp(&a.1))"),
    (MERKLE, "while k << 1 < n {", "while k << 1 < n - 1 {"),
    (PYTHON, 'raise Broken("the pack goes on after its end")', "pass"),
    (PYTHON, 'raise Broken("a record goes on after its end")', "pass"),
    (PYTHON, "if present > 1:", "if False:"),
    (PYTHON, "if b == 0 and shift > 0:", "if False:"),
    (PYTHON, "if value >= 1 << 64 or shift > 63:", "if shift > 63:"),
    (PYTHON, 'raise Broken(f"two of {what}")', "pass"),
    (PYTHON, "if (min(times), max(times)) != (", "if False and (min(times), max(times)) != ("),
    (PYTHON, "if shard not in listed or (shard, segment) not in claimed:", "if False:"),
    (PYTHON, 'if [s["segment"] for s in segments] != list(range(1, len(segments) + 1)):', "if False:"),
    (PYTHON, 'if segments and segments[0]["chain_before"] == bytes(HASH_BYTES):', "if False:"),
    (PYTHON, 'if (f["shard"], f["segment_id"]) != (segment["shard"], segment["segment"]):', "if False:"),
    (PYTHON, 'if f["prev_hash"] != link:', "if False:"),
    (PYTHON, "    if foreign:", "    if False:"),
    (PYTHON, 'if anchor["root"] != header["store_root"]:', "if False:"),
    (PYTHON, "        if not s.done():", "        if False:"),
    (PYTHON, "len(named).to_bytes", "len(name).to_bytes"),
    (PYTHON, "except UnicodeDecodeError as exc:\n            raise Broken(\"a record field", "except ZeroDivisionError as exc:\n            raise Broken(\"a record field"),
    (PYTHON, "if bodies is None:", "if bodies is None and report.add(WEAK, '', ''):"),
    (PYTHON, 'for shard in pack["shards"]:\n', 'for shard in sorted(pack["shards"], key=lambda s: s["shard"]):\n'),
]

PROOFS = [
    (WIDE, "bytes_that_read_as_a_number_are_its_one_spelling"),
    (PADDED, "bytes_that_read_as_a_number_are_its_one_spelling"),
    (
        (RECORD, "if shift == 63 && byte > 1 {", "if shift == 63 && byte > 0 {"),
        "every_number_the_journal_writes_is_read_back",
    ),
    (PRESENCE, "a_presence_byte_is_yes_or_no"),
]

AGAIN = "a_record_is_written_again_in_the_bytes_its_link_covers"
UNHELD = "a_record_its_version_cannot_hold_is_not_encoded"
PACKED = "both_verifiers_accept_a_history_an_older_build_began"
OLDER_RUN = "a_run_an_older_build_wrote_is_accepted"
SETTLED = "the_next_run_settles_the_version_the_last_one_ended_in"

WRITERS = [
    ((WIRE, "    if version >= 2 {\n        w.opt(", "    if version >= 1 {\n        w.opt("), "journal", AGAIN),
    ((WIRE, "(known && fits)", "known"), "journal", UNHELD),
    ((WIRE, "(known && fits)", "fits"), "journal", UNHELD),
    ((WIRE, ".find(|body| digests_equal(&chain_step(prev, rec.seq, body), &link))", ".next()"), "journal", AGAIN),
    ((EVIDENCE, "body.unwrap_or_else(|| encode_record(record))", "body.map_or_else(|| encode_record(record), |_| encode_record(record))"), "store", PACKED),
    ((EVIDENCE, "            prev = link;\n", "            prev = record.prev_hash;\n"), "store", PACKED),
    ((TIER, ".map(|(_, body)| body)", ".map(|(r, _)| Some(trailryx_journal::wire::encode_record(r)))"), "store", "a_segment_an_older_build_chained_comes_back_from_the_store"),
    ((TIER, ".map(|(_, body)| body)", ".map(|(r, body)| body.or_else(|| Some(trailryx_journal::wire::encode_record(r))))"), "store", "a_segment_that_could_not_be_read_back_is_not_published"),
    ((REPLICATION, "heads = (OLDEST_FRAME_VERSION..=FRAME_VERSION)", "heads = (OLDEST_FRAME_VERSION + 1..=FRAME_VERSION)"), "federation", OLDER_RUN),
    ((REPLICATION, "        before = version;\n", "        let _ = version;\n"), "federation", OLDER_RUN),
    ((REPLICATION, "vec![(FRAME_VERSION, records[0].prev_hash)]", "vec![(OLDEST_FRAME_VERSION, records[0].prev_hash)]"), "federation", "a_record_only_one_version_can_hold_leaves_one_head"),
    ((REPLICATION, "other_head: heads.get(1).map(|(_, head)| *head)", "other_head: None"), "federation", SETTLED),
    ((REPLICATION, "&other) => other,", "&other) => self.head,"), "federation", SETTLED),
    ((REPLICATION, ".find(|(_, head)| digests_equal(&record.prev_hash, head))", ".next()"), "federation", OLDER_RUN),
    ((REPLICATION, ".find(|(_, head)| digests_equal(&record.prev_hash, head))", ".map(|(v, _)| (v, record.prev_hash)).next()"), "federation", "an_older_run_altered_or_continued_from_elsewhere_is_still_refused"),
]

TEST = ["cargo", "test", "-q", "-p", "trailryx-verify", "--test", "it"]


def run(cmd):
    done = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return done.returncode, done.stdout


def planted(fault, check):
    path, old, new = fault
    source = open(path).read()
    if source.count(old) != 1:
        return f"STALE: the text is there {source.count(old)} times"
    try:
        open(path, "w").write(source.replace(old, new))
        return check()
    finally:
        open(path, "w").write(source)


def model():
    code, out = run(TEST + ["--no-run"])
    if code:
        return "DOES NOT BUILD\n" + out[-1500:]
    code, out = run(TEST + ["--", "model::"])
    if code == 0:
        return "SURVIVED"
    return None if "judged differently" in out or "another verdict" in out else "WRONG REASON\n" + out[-1500:]


def proof(name):
    code, out = run(["cargo", "kani", "-p", "trailryx-verify", "--harness", name])
    if code == 0:
        return "SURVIVED"
    return None if "VERIFICATION:- FAILED" in out else "WRONG REASON\n" + out[-1500:]


def writer(crate, name):
    test = ["cargo", "test", "-q", "-p", f"trailryx-{crate}"]
    code, out = run(test + ["--no-run"])
    if code:
        return "DOES NOT BUILD\n" + out[-1500:]
    code, out = run(test + ["--", name])
    if code == 0:
        return "SURVIVED"
    return None if f"{name}' (" in out or f"{name}' panicked" in out else "WRONG REASON\n" + out[-1500:]


def main():
    if sys.argv[1:] == ["writers"]:
        for crate, name in sorted({(crate, name) for _, crate, name in WRITERS}):
            code, out = run(["cargo", "test", "-q", "-p", f"trailryx-{crate}", "--", name])
            if code or "test result: ok. 1 passed" not in out:
                print(f"{name} is not one green test on the tree as it is\n" + out[-3000:])
                return 1
        cases = [(fault, lambda crate=crate, name=name: writer(crate, name)) for fault, crate, name in WRITERS]
    elif sys.argv[1:] == ["proofs"]:
        cases = [(fault, lambda name=name: proof(name)) for fault, name in PROOFS]
    else:
        code, out = run(TEST + ["--", "model::"])
        if code:
            print("the model is red on the tree as it is, so no fault would prove anything\n" + out[-3000:])
            return 1
        cases = [(fault, model) for fault in MODEL]
    bad = 0
    for fault, check in cases:
        why = planted(fault, check)
        print(f"{'caught' if why is None else why}: {fault[0].rsplit('/', 1)[-1]}: {fault[1].strip()[:70]!r} -> {fault[2].strip()[:70]!r}", flush=True)
        bad += why is not None
    print(f"{len(cases) - bad} of {len(cases)} planted faults caught")
    return 1 if bad or not cases else 0


if __name__ == "__main__":
    sys.exit(main())
