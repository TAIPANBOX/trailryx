# Proofs and verification

Part of the [Trailryx README](../README.md).

## A forgotten node is the easiest way to shrink an answer

Agents run in AWS, in Google Cloud and on somebody's own hardware, and the question
is always the same: show me everything this agent did in March, everywhere. Fanning
the query out and merging the rows is the easy half.

The half that matters is what the merged answer may claim, because **forgetting one
node produces a smaller answer that looks exactly like a complete one**. A federation
that says "here is everything" while a node was left out turns a proof into a
decoration.

So the rule is one sentence: a federated answer is complete **if and only if** the
peer set itself is attested, every peer in that set answered, and every one of those
answers was itself complete.

The first clause is the one that gets skipped. Without a signed list of who the peers
are, "everybody answered" only means "everybody I happened to ask", which is not a
statement about the world. A registry is therefore versioned and signed, or it is
marked unattested and can never yield a full proof, and the answer carries the
registry version so a reader can ask later which set it was complete for.

Two smaller cases are named rather than swallowed. A peer that **errors** is silent
rather than empty, because treating a failure as an empty answer is how a broken
environment becomes an environment with no records. And a peer that answers **without
being in the registry** is reported, because rows from an unlisted node make an answer
that may be bigger than complete, which is not something anybody can act on.

None of this is new machinery. It is the composition already used between shards
inside one node, one level up: records into a segment, segments into a shard, shards
into a store, stores into a federation, each step asking whether the set it combined
is the set that exists.

## Two verifiers, so the format is what is proved

`verifier-py/trailryx_verify.py` reads the same pack in Python, standard library
only, sharing no code with the Rust one. `docs/planning/trailryx-plan.md` asks for it
under R6 with one sentence: **two implementations that agree prove the format, not the
author.** The gate runs both on the same packs, good and tampered, and requires the
same verdict and the same record count.

It has already paid for itself. The Python's sequence check compared each record to
the one before it, which is weaker than the Rust one in a way that matters: a segment
missing its **first** record would have passed. The Rust verifier had been
strengthened past that after an adversarial review; the Python had not, and running
the two against each other is what surfaced it.

What it does not prove is stated in its own README first rather than last: it was
written by reading the Rust, so it would not catch the same misunderstanding made
twice, and it checks no signatures.

## The export has to be readable without us

A proprietary format is a trust debt: an auditor would have to believe our reader.
`docs/planning/trailryx-plan.md` §6.3 settles that debt with one obligation, a
guaranteed lossless export to Parquet and JSON that is verifiable on its own, and
calls it a sales argument rather than a concession.

So the Parquet writer is hand-written to keep the zero-dependency property, and its
correctness is **not argued here**. The test suite writes a file and has **pyarrow**
read every cell back. The four repeated fields are real Parquet lists in the
canonical three-level form, not comma-joined strings, and the oracle insists the
reader hands back a *list* rather than text that renders the same: a column that
needs local knowledge to read carries the trust debt the export was meant to settle.

The hazard lists exist to get wrong is the empty one. It writes a level pair and
**no value**, and getting that wrong shifts every later row by one and produces a
file that parses cleanly and says something else. So there is a case with empty lists
at the start, in the middle and at the end, two list columns in a row and a scalar
beside them, and both of the likeliest encoding mistakes were introduced on purpose
to check that pyarrow catches them. It does.

## What a proof actually does

<div align="center">

<img src="assets/completeness.svg" alt="A sorted index of nine entries: four answered the query and each carries an inclusion proof, and the entry immediately either side of them is carried too, with a key that must fall outside the range" width="1022">

<sub>The two dashed entries are what makes the answer complete rather than merely true. Without them, a store could hand over four real records and keep a fifth.</sub>

</div>

A range answer carries the matching entries with an inclusion proof each,
evidence that their positions are **contiguous** from a stated start, and the
entries immediately before and after the range, whose keys must fall outside it.
In a sorted list that leaves nowhere for an omitted record to hide: every index
between the two boundaries is accounted for.

The tests are written from the attacker's side. Each of these is refused:

- hiding a record in the middle of a range, or at either end;
- hiding one and moving the boundary onto it, which is the version that actually
  tests the property, because the boundary is then a genuine entry with a
  genuine inclusion proof;
- inventing an entry, reordering the answer, reusing a proof for a wider range
  or a different dimension or another segment's root;
- forgetting a segment, forgetting **every** segment of a shard, or forgetting a
  shard;
- skipping a segment that does overlap, or skipping one on a dimension whose
  extent nothing commits to;
- declaring `size: 0` so there is nothing to check.

Completeness is provable only for predicates on a sorted dimension. There are
five. Everything else is answered honestly as a filter **without** a proof, and
every answer carries a status saying which it is. An answer that quietly mixes
proved rows with filtered ones is worse than an openly unproved one, because it
looks like the first kind.
