# Design and what comes next

Part of the [Trailryx README](../README.md).

## A shard is one chain, across as many files as it takes

A test called `segments_chain_to_one_another` sealed a single journal file twice
under two different chain starts and asserted the roots differed. It proved
something real, that the incoming head is committed to the manifest root, while
claiming a property the implementation did not have: **a shard's segments did not
chain across files.** Every journal started at a genesis derived from its own
header, so deleting a whole segment file left every remaining file internally
valid and the shard's history quietly shorter. The manifest had carried
`chain_before` and `chain_after` for exactly this since stage 3, and nothing
implemented them.

Now a continuing segment starts literally at the head the one before it ended on.
The first segment of a shard still starts at its own header-derived genesis, so a
file cannot be adopted as a different shard's, and a continuing file cannot be
re-pointed either: reopening it under another predecessor makes its very first
record fail to verify and the bytes are discarded.

The verifier gained the other half. Dropping a segment from the middle of a shard
breaks a pair; dropping the oldest or the newest does not, so the numbering is
checked as well. And it now says out loud what it cannot check: a shard's first
segment begins at a head derived from a journal header the pack does not carry, so
that one value is asserted rather than proved.

No on-disk format changed to do this.

## The missing half of the write path

Both ends of it were built and tested before the middle was: a source produces an
ingest unit, the journal takes a record, and nothing joined them. For one commit
the join lived in the demo binary, which is the wrong home for a missing half of a
product. `trailryx-assemble` is that half, and moving it out of the demo closed
three defects a demo could tolerate and a store cannot.

**Identities were a counter.** A counter restarts at one when the process does, so
the first record after a restart claims an identity a record already has, the
journal reports a duplicate, and the record is dropped: silent loss, from the one
field that must not collide. They are ULIDs now, whose high bits are the record's
own `recorded_at`, which is also what makes the record-id index answer a time range
and not only a point lookup. A clock that steps backwards does not take the ids
with it.

**Every source name it had ever seen was remembered.** A demo exits in a second; a
receiver runs for months. The window is bounded, and a parent that has fallen out
of it yields no edge rather than a guess, because a false edge in a causal graph is
worse than an absent one: an absent edge costs a reconstruction its completeness
and the reconstruction says so.

**The sealing order was the caller's problem.** It had to ask what the next id
would be, seal a payload against it, and hand the reference back. Two steps that
had to agree, in two places. Now the id is minted first and the sealing happens
behind one call.

It decides three things and refuses to decide anything else. The sequence number,
the previous chain head and the segment are left at values nobody could mistake for
real, because the journal stamps them on append and a plausible number there would
be a lie that survives into a record.

## Design

| Decision | Choice |
|---|---|
| Language | Rust: the deterministic-simulation ecosystem exists here, and an off-the-shelf query engine can be embedded |
| Correctness | DST first, before the first line of the journal; injectable interfaces cannot be retrofitted |
| Concurrency | shared-nothing thread-per-core; each shard single-threaded and deterministic, no locks in the core |
| Truth | the journal; columnar projections are derived and rebuildable |
| Proofs | Merkle history tree (RFC 6962) plus a sorted Merkle index per segment per dimension |
| Composition | one recursion for record → segment → shard → store → federation |
| Crypto | hybrid X25519 + ML-KEM-768 key wrapping, because crypto-erasure lasts only as long as its KEM. Combined by the `UniversalCombiner` of draft-irtf-cfrg-hybrid-kems, not by joining two secrets |
| Licence | Apache-2.0 |

**This row was a decision described as a property for three weeks, and the correction
is kept here rather than tidied away.** It read "hybrid X25519 + ML-KEM-768 key
wrapping from day one", in the present tense, until 7 August 2026. What was true then:
the record format has carried the identifier `x25519-ml-kem-768` since it was frozen,
and `trailryx-crypto-aws` had the ML-KEM-768 half. What was not: there was no X25519
anywhere in the workspace's Rust, every occurrence of the name being an enum variant, a
wire discriminant, a protobuf value, a schema string or a doc comment; and neither half
was reached by the path that wraps a payload key, because `KeyProvider::wrap` performed
no key exchange and every implementation of it was a fake. A design table is exactly
where somebody decides whether to trust an erasure claim, which is why this is written
out. Both halves are here now, they are joined by a published combiner, and
`HybridKeyProvider` is the first implementation of that seam that is not a fake.

The two documents worth reading are in English and are referenced from the code
that implements them: the durability contract is
[`docs/durability.md`](durability.md), and what erasure cannot reach is
[`docs/identifiers.md`](identifiers.md).

[`docs/planning/`](planning/) is the project's own working record, in
English (translated from Ukrainian on 2026-10-13), and nothing here depends on reading it. It is kept in the open rather
than tidied away because it is where each stage says what it did **not** do, and
where the six review findings still unverified are written down. A repository whose
history only records its successes is a repository whose claims cannot be checked.

## What is ours and what is borrowed

Ours: journal, authenticated index, proofs, sharding, bitemporal resolution,
causality traversal, crypto-erasure mechanics, the simulator, the offline
verifier.

Borrowed on purpose, from stage 7 onwards: cryptographic primitives (a
FIPS-validated module beats anything hand-rolled, and that validation is part of
what is being sold), the SQL engine, and the interchange formats.

Turn off SQL, Parquet and the external KMS, and the database still writes,
proves and erases. That is the test of whose engine it is.

## What has actually been measured

[`VALIDATION.md`](../VALIDATION.md) holds every number this project quotes, each with the
command that produced it and the date it was run, split into the ones the gate
re-measures on every push and the ones somebody has to run.

Two headlines from it, and they only mean anything together.

**A hundred and twenty processes killed with `SIGKILL` mid-write, forty each on
apfs, ext4 and xfs, and not one acked record lost.** That is the sentence the whole
design is built on, tested by something other than the simulator that was written to
believe it. The limit is named in the same place as the number: a `SIGKILL` is a
process dying, not a machine, so the page cache survives it.

**Pointed at real object stores, the S3 adapter failed three ways, and every test
here was green.** It sent two `Host` headers, which RFC 9112 requires a server to
refuse. It could not read a response from a peer that closes TLS without
`close_notify`, which Google does, so every request to GCS failed while the complete
answer sat in the buffer. And it sent `x-amz-` headers to Google, which refuses that
with `400 ExcessHeaderValues`, so it could read a GCS bucket and never publish to
one, which is the operation the whole design rests on.

All three are the same defect: the fakes were written from the same reading of the
same documentation as the client, so they agreed with its mistakes. All three are
fixed, and so is the class: the fake now refuses what a compliant server refuses, and
putting the first bug back fails the new tests. The suite then runs against
AWS and Google for real, over TLS, and both refuse a second conditional write.

**Eight hundred million shard ticks across 400,000 seeded runs, roughly twelve million
crashes, zero durability violations.** On its own that number is worth very little,
because a check that cannot fail reports zero forever. So the same sweep is run again
with the disk allowed to lie about `fsync`, and **17,869 of 20,000 seeds fail**. The
first number is only evidence because the second one exists.

## Next

Federation as a service. The completeness rule and its wire both exist: composing
an answer across environments is decided and tested, and `trailryx-federation-grpc`
carries it over gRPC with mutual TLS, naming a peer by its certificate. What is
missing is a way to use it: no shipped binary exposes a federation query, only the
library and the `fed-probe` dev tool.

The SQL facade shipped: the Postgres wire protocol over a `TableProvider` that pushes
predicates on the provable dimensions into the authenticated index, so an answer
either carries its completeness proof or says which predicate did not fall on a
provable dimension.

Object storage shipped too, and this paragraph was the last place still saying
otherwise. It named four things left to do and every one of them had landed by the
time somebody read it again: hot and cold tiering (`trailryx-store`'s `tier.rs` and
`cold.rs`), the GCS adapter (the same client, four names apart), Azure (its own
signer, for the reasons [`sql.md`](sql.md) gives), and TLS on the outbound client
(`--features tls`, on the same `aws-lc-rs` backend the cipher uses). What stayed true
is what a publication is: atomic, over a hand-written SigV4 and the workspace's own
HTTP client, the body first and the manifest as the commit point, with the store's
conditional-write behaviour measured rather than assumed.

That first sentence used to read "the provable query language that replaces the SQL facade",
which contradicted `docs/planning/trailryx-architecture.md` §3.1 and §3.2 in both
halves: SQL **is** the first-class interface, and nothing replaces it. Provability is
not a different language, it is where the predicate is evaluated.

Four things are deliberately unfinished behind us. Stage 6 has no OTLP/gRPC ingest
transport, because gRPC is HTTP/2, which is HPACK and frames and flow control; the
federation transport is gRPC and does exist, in its own crate. (This
paragraph claimed there was no HTTP transport either, for as long as it took to
notice that the crate table in [`components.md`](components.md) lists the OTLP/HTTP server. It then
went on claiming there was no authentication for one commit after the gate landed.
A status sentence outlives the work it described unless somebody sweeps for it,
which is what this note is.) The OTLP file source (`trailryx-otlp`, the
`jsonl` path) has no persisted checkpoint, so a restart re-reads from the last
acknowledged line and the assembler mints a fresh identity, which is why it
declares at-least-once delivery; it does not follow a rotation, and it refuses a
gzipped, zstd-compressed or length-prefixed export by naming the collector setting
that produced it rather than half-reading it. Stage 7 has a real cipher behind its seam
now, AES-256-GCM from AWS-LC, which answers validated only in the build linking the
FIPS 140-3 module; what it still has no adapter for is a cloud KMS, though its key
seam already models a real custodian's scheduling window, and its hostile erasure
suite tries every
recovery path that exists: caches, projections, exports and backups each arrive
with their own attempt, or they arrive unchecked. Stage 8 is done: the RFC 3161 anchor, the
compliance mapping, and reproducible builds with a published seed corpus. Stage 9 has real Parquet lists now; what
is left there is storage tiering, which is object storage and belongs with stage 11.

Two debts the core review named are closed, and the interesting part is that neither
needed the record schema opened after all. Both descriptions above said they did,
which was my reading and not a fact, and checking beat believing.

The journal's acked watermark now lives in a twelve-byte file beside the journal,
written after the journal's own fsync and never before, so a crash between the two
leaves the watermark behind rather than ahead: under-promising is safe, the other
order would promise records the journal does not hold. A torn or unreadable watermark
promises nothing rather than a plausible number, which is what the checksum is for.
`promised` is now the greater of what this process said and what a previous one wrote
down, so the sentence "every sequence number reported as acked survives any crash"
can finally be checked across the crash it is about.

A lost causal edge is now a record rather than a counter, which is what makes it
reachable. `reconstruct` could only ever downgrade a proof for an edge that was
*present* and unresolvable, so an edge that was never created produced no hop and the
closure reported itself complete. The assembler writes a `StoreEvent` carrying the
affected run's **own** identifier, and because `run_id` is one of the five provable
dimensions, the query a reconstruction of that run already runs finds it: no new
field, no new index, no format version. The downgrade is then backed by a chained,
committed record instead of by a number in memory, which is strictly better than the
field I was going to add.

One deliberate availability trade-off, also from that review. A journal whose
middle was corrupted or edited now refuses to open rather than repairing itself by
truncation, so the store does not start until an operator looks at it. For an
audit store that is the right way round: the previous behaviour started cleanly
and had deleted the evidence.

Two known costs, both deferred deliberately. A range answer currently carries an
inclusion proof per entry, and each proof is rebuilt from the leaves, so a full
range is O(n²) hashing; the fix is a
multiproof over the contiguous range, and it waits for a benchmark to measure it
against. And index sortedness is assumed rather than proved; the offline
verifier discharges it once per segment, and segments are immutable, so one
audit lasts forever.
