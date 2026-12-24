# What review found

Part of the [Trailryx README](../README.md).

## What an adversarial review found in it

The counts in this part describe the review as it was run. No record of that review is
kept in this repository, so they cannot be re-derived here.

Six independent lenses over this crate, every finding handed to three skeptics
told to refute it, ninety-six agents and eleven million tokens. Twelve findings
survived, and they are eight distinct defects. The two worst:

**The in-flight body budget charged the compressed length.** A gzip request
reserved what it declared, then inflated to the 16 MiB cap and held that while it
waited on the ingest lock. Two hundred and fifty-six connections of fifteen
kilobytes each could hold four gigabytes against a sixty-four megabyte ceiling
that had counted four megabytes. A compressed request is now charged the worst
case it can inflate to, and the default ceiling says out loud that dividing it by
`max_body` gives the number of concurrent gzip requests allowed.

**The ratio cap could not fire.** It opened after 32 KiB of *consumed input*, and
a 16 MiB bomb is 16 KiB of input. Measured: 16 MiB of zeros was returned as `Ok`,
and the ratio check did not fire. The absolute output cap still bound,
so nothing was unbounded, but the check whose entire purpose is to make an
attacker's cost proportional was decoration with a comment claiming otherwise,
which is worse than no check. It gates on produced *output* now, and the test
asserts it at the settings the server actually ships rather than at settings
chosen to make it pass.

Then: spans the decoder threw away at its own limits were reported to the client
as full success, because `submit` read two counters and there are three. An idle
kept-alive connection was answered with an unsolicited 408 for a request that had
never begun, and the client's real request was then swallowed by the drain; 408 is
not retryable, and the default read timeout is five seconds, which is also an OTel
exporter's default batch delay, so it was the most ordinary case there is. The
queue-full check ran in a different lock acquisition from the push. An incomplete
Huffman code was accepted, so a stream every zlib-based decoder rejects produced a
body we handed to the store. The gzip trailer was read from the last eight bytes
whatever came before them, so a legal multi-member stream was refused as
corruption and bytes hidden before the trailer were ignored. And the fixed
Huffman tables were rebuilt per block, so 16 MiB of empty blocks burned
twenty-one seconds with every cap silent.

All eight are fixed, each with a regression test. Fixing the incomplete-code one
broke every stream in the corpus first, which is how the code learned to tell the
specification's own fixed distance code, incomplete by arithmetic and legal by
definition, apart from an incomplete code read off the wire.

A single reviewer had looked at this crate before and found four things, none of
them these.

## What the same review found in the core

The counts in this part describe the review as it was run, and no record of it is kept in
this repository. The transport got that treatment because it was the newest and most exposed code.
The core had never had it: nine lenses this time, one per claim the store makes
out loud, every finding handed to three skeptics told to refute it. A hundred and
forty agents, sixteen million tokens, forty-seven candidates, twenty-five refuted.
Sixteen survived. Five were critical, and each of the five had a comment beside it
promising the opposite.

**One flipped bit in a twenty-byte header deleted an entire journal.** Recovery
treated a header that failed its CRC the same as one cut short by a crash, and then
truncated the file to zero. Measured: five acked records, one bit flipped in the
last CRC byte, and the file was cut down to a stub while the report said
`records: 0, discarded_bytes: 0, durability_violation: None` and
`is_suspicious()` was false. Nothing said a record had ever existed. Fifteen of the
twenty header bytes did it. The distinction the code was missing is that a crash
keeps a *prefix*, so a header that never finished landing has nothing behind it: a
file longer than a header cannot have got that way by crashing. It now refuses and
leaves the bytes for an operator. The same reasoning closed a second one: a bad
checksum in an early frame used to take every valid record after it, reported as
the routine `TornTail`. A frame that still parses past the stopping point proves
this was not a tail, so recovery stops rather than deleting evidence.

**A completeness proof declaring zero entries could carry any number of them.**
Pinning the empty root closed half of this attack a stage earlier and left the
other half: every check below the branch is skipped for `size == 0`, so entries
copied out of another segment were compared against nothing, and `matched()`
counted them. The route to using it is ordinary operations, not a compromise: seal
one empty segment per shard before the root is signed and witnessed (an idle shard
is normal; the sealer calls it `NothingDurable`), then attach fabricated records to
that slot in any later query. The offline verifier saw nothing either, because a
zero-record segment passes record-count, history-root and chain-across-segments
cleanly. This is the seventh hole in the same function, and the file's own rule
names it: a verifier must never learn the shape of an answer from the answer.

**The erasure record published the subject's key, which relinked a forgotten
person to their records from metadata alone.** A manifest entry is a hash of the
subject key and a destroyed key id; the destroyed key id is `payload.key_id`,
cleartext on every record. Putting the subject key in `basis.memory_ref`, also
cleartext, made both inputs public, so a for-loop over the store read off exactly
which records had been that person's. The comment above the entry function said
that was the thing it prevented. Worse, a payload sealed when the subject was
already known went under the *subject's* key, so `payload.key_id` was identical
across all of them and the store grouped by subject without the manifest at all.
Now every payload is sealed under a per-record key, and the record carries a
one-way tag over the subject key rather than the key: a handle holder still
verifies their own erasure, and nobody else can compute a single entry. The demo
asserts it, over the real store.

**`forget` dropped the subject's ledger row before destroying any key.** The
ledger's own doc comment forbids that order in those words. One `Unavailable` from
a KMS partway through the loop and the row was already gone, so the retry every
erasure job performs found nothing, recorded `NotApplicable` ("we hold nothing
about this person"), and three of four payloads stayed readable with no key id left
anywhere to say they had to die. Destroy first, drop the row only when every
destroy succeeded; `destroy` is already idempotent, which is what makes the retry
correct rather than merely possible.

That reasoning had to be widened once more, on 30 July 2026, and the second time it
was not a bug in the code but a shape the contract could not have. **No real key
custodian destroys a key when asked.** AWS KMS `ScheduleKeyDeletion` waits 7 to 30
days, GCP Cloud KMS 30 by default, and both let an operator cancel throughout the
window; the key is unusable meanwhile, and the material is still there. Both read
from the providers' own documentation.

So `Destroyed` had exactly two answers and both meant "gone", which no production
deployment could honour. There is now a third: **the custodian promised**. The store
refuses to report that as an erasure. `Forgotten::is_complete()` is false, the
erasure record's verdict is `Held` rather than `Allowed` (a word the record
vocabulary already had, so nothing about the frozen format changed), the subject's
ledger row is kept because it is the only thing that will make a follow-up look
again, and a controller learns both the date and whether anyone can still undo it.

The test that makes this concrete does not argue it: it cancels the schedule and the
payload comes back. Reporting the window as an erasure would have told a data
subject their data was gone while it was one API call from returning, for up to a
month, which is precisely "erased" quietly meaning "hidden".

**A segment naming a shard the pack did not list was verified by nothing.** The
verifier walks down from `pack.shards`, and nothing asserted that every section
parsed had been reached, so appending two sections to a *signed* pack put a whole
fabricated shard inside it and the report came back byte-identical, signature and
all: the signature covers the store root, and the store root is derived from the
shard list alone. An intermediary who cannot forge a root could still add shards of
exculpatory records to one. The traversal is now complete in both directions, and
duplicate sections are refused at the parser, because `records_for` returned the
first match and a second record set for a real segment was never decoded at all.

Then, in the same pack: a segment claiming zero records was never made to declare
`chain_after == chain_before`, so every segment slot was a free splice point and
three records could be excised from the middle of a shard with every root
recomputing. The sequence was checked for increase and not for contiguity, so
deleting the seq-2 record of a three-record segment left no finding. Witness names
are arbitrary UTF-8 chosen by the audited party and were printed raw, one finding
per line, so a name holding newlines wrote extra findings into the auditor's
report, including a `root-signature` note naming a key on a pack that had no
signature; the signer now refuses anything but a bounded token and the verifier
escapes what it prints. And the publisher could be its own witness: independence
was compared between witnesses and never against the signing key, so the same key
id printed twice with nothing said, while the "nothing independent saw this root"
finding was silenced by a witness list that was merely non-empty.

Outside the store: the correlation window's stated premise was backwards for the
only source that exists. "A parent arrives before its child by construction" is
false for OpenTelemetry, where a span is exported when it *ends* and a child ends
inside its parent, so a batch arrives children first and resolution in arrival
order found nothing. Measured through the real wire path: one parent, one child,
one batch, and both records came out with no edges. The causal graph was empty for
every OTLP-sourced trace. `adopt_batch` mints every id and remembers every name
before resolving any of them. An all-zero span id, which OTLP defines as invalid
and emitters write out anyway, was accepted as a real name, so unrelated roots were
given a parent they never claimed and reclassified as delegations; that is now
absent, exactly as an all-zero trace id already was, and the mapper version moved
to 2 to say so. An unresolvable parent is counted now rather than dropped in
silence.

All sixteen are fixed, each with a regression test. Two fixes made the store
*stricter about itself* and broke fixtures that had encoded the old behaviour: a
hand-built segment numbering its records 4 and 5, which no journal produces, and a
test asserting that a re-pointed journal file was emptied rather than refused.

## What a review found

An adversarial architecture review, run after stage 3, found the proof system
accepting answers it should have refused. Six critical, each reproduced with a
runnable test before being fixed:

- a proof declaring `size: 0` verified against **any** root, so a store-wide
  answer of zero records verified for any query;
- a shard could contribute an empty segment list, because the loop simply never
  ran;
- the history leaf hashed the sequence number, so two segments differing in
  verdict, cost, tenant and payload reference produced **identical roots**;
- a segment could be skipped on time bounds the sealer wrote itself, and the
  sealer is the party being audited;
- inclusion and consistency proofs took their own sizes, so a signed head for a
  five-leaf log could be paired with a proof claiming sizes 8 and 16;
- the journal ignored its argument when a record was already going to disk and
  returned "written" for the previous one.

They shared one root cause, which is now the rule at the top of this file. Four
of the six were counts a proof was allowed to state about itself; the fifth
version of that mistake is the one I got right, which is why the other four went
unnoticed.

The review also confirmed the parts that were least certain: SHA-384 matches
FIPS 180-4, the Merkle algorithms match RFC 6962 rather than merely matching
each other, and the plane boundary holds end to end.
