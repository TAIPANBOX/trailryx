# Working on Trailryx

**Before writing a line of code, read [`docs/planning/trailryx-architecture.md`](docs/planning/trailryx-architecture.md) and [`docs/planning/trailryx-plan.md`](docs/planning/trailryx-plan.md) in full.** They are the approved decisions; this file is only their enforceable summary, and where the two disagree, those two win. [`docs/planning/trailryx-roadmap.md`](docs/planning/trailryx-roadmap.md) is the single source of what order things happen in.

Every invariant below is a rule, not a description. Its text says what holds it today:

- `(gate: <path>)` a check that refuses the push, written once in `scripts/` and called by both `.githooks/pre-push` and CI.
- `(test: <name>)` a test, and nothing else.
- `(not checked)` this line is the only thing holding it. Treat those as the fragile ones.

---

## Invariants

**The text of invariant N is `docs/invariants/N.md`.** Below are only the titles. A title is not the rule: before changing
code, open every invariant the change can touch. Find them by the function, setting or file you are about to change, then
by area below:

```sh
grep -lF 'session.id' docs/invariants/*.md
```

A new rule gets its own file, a line below and a gate or test wherever it can be checked, in the same session (how:
`docs/invariants/README.md`). Long text does not come back into this file: `scripts/invariants-are-indexed.sh` holds its size.
Invariants 9, 10, 15, 17 and 27 are held by nothing but their own sentence; what else is held only in part is
`docs/invariants/without-a-gate.md`.

### The core and its dependencies

- 1 Never write `unsafe`.
- 2 Never add a third-party dependency to the core or to `trailryx-verify`.
- 3 The core must build and pass its tests with every adapter absent.
- 4 Never read a clock, a random number, a disk or a socket directly from the core.
- 12 Records arrive only through a `Source`.
- 14 Every adapter passes the conformance suite before it enters a build.
- 15 Never fix the shard count by counting cores, and never re-split it.
- 16 If two places need the same value, export it from one and import it in both.
- 49 The P-256 verifier depends on nothing, and each of its three checks is held by a test that goes red when the check is removed.

### Planes, fields and vocabularies

- 5 Never put free text in the metadata plane.
- 6 A mapper that does not know where an attribute belongs puts it in the encrypted plane.
- 7 Never redefine a field in place.
- 10 Never compile a compliance framework's vocabulary into the format or the core.
- 34 A plane that will not keep something writes that down as a record, in the run it belongs to.
- 35 A trust domain is the operator's at every door, and a door that takes the identifier whole has to say so out loud.
- 36 A value in a closed vocabulary is appended, never renumbered, and the same number is appended everywhere that byte is written.

### Cryptography, keys and seals

- 8 Do not add a post-quantum signature in v1.
- 9 Never remove an algorithm from the verifier.
- 38 A hybrid KEM's shared secret is derived by a published combiner over everything both halves produced, and never by joining two secrets.
- 39 A custodian's destruction is durable before it is reported, and every other failure it can have points at refusing rather than at opening.
- 40 The stored form of a key pair holds every part that cannot be recomputed, and the test that says which is which is pinned against the library.
- 46 A sealed root is signed under the store's key by Keyryx, or the pack says it is not, and a root signed late is signed under the time it was sealed.
- 52 @decided 2026-10-19: the secure default is the product's default, so the seal keeps only a Keyryx signature it has checked itself, under the one key it is pinned to, and does not start with Keyryx configured and no pin.
- 55 Every TLS endpoint prefers the hybrid post-quantum key exchange, and the groups are pinned in code, never left to feature flags.

### Segments, chains and evidence packs

- 13 An answer whose predicates do not all land on the provable dimensions must say so.
- 25 A peer's chain is recomputed before its records are adopted, and a run that does not continue a head this receiver holds is refused.
- 33 A segment is sealed if and only if its manifest is beside it, and a reader rebuilds a segment rather than trusting either half.
- 58 Nothing in an evidence pack goes unread under the word VERIFIED, and both offline verifiers answer to one reference model.
- 59 Whoever writes a record out again writes the bytes its chain link covers, in whichever body version it was written.

### Doors, readers and peers

- 21 A peer's name comes from its certificate, never from anything it sent.
- 22 A federated stream that ended without its trailer is not an answer.
- 23 An identifier arriving from a peer is parsed at the strictness of the ingest door, not of the journal.
- 26 A reader is never told about somebody else's answer.
- 27 The SQL read surface admits or refuses a connection, and never filters a row.
- 44 A readiness probe answers whether this process will ever accept another record again, never whether it is busy right now.
- 47 At the agent-token door a record is written under the name of the agent whose own token carried it, and under no other.
- 48 An agent's token and proof are held to the estate's rules, and the estate's table is what says which rules those are.

### Agents, runs and events

- 50 @decided 2026-10-17: the agent-event reader accepts `taipanbox.dev/agent-event/v1.0`, and a claimed subject is refused under every accepted version.
- 54 A span that names no agent takes the one agent its trace names, within the same service and caller, before it falls back to `service.name`.
- 56 An agent has one canonical id, and a usable `session.id` qualifies the run without replacing the trace.
- 57 Spans of one invocation stay one run when only some carry the session, a split that cannot be avoided is counted, an agent path has no dot segments, and a framework's grouping span is neither a record nor a loss.

### Commands that run on a timer

- 37 A command that can be put on a timer remembers where it stopped, and it commits that memory after the evidence rather than before.
- 42 A position is committed past a refused line only when a later run could not have made it a record.

### Claims and compatibility

- 11 Never claim compliance in anything this repository emits.
- 28 A declared limit is read by the code it bounds, and what it does is held by a test. A limit that is neither is deleted, not documented.
- 43 The surface `compat/1.0.json` promises is present in the code, and `COMPATIBILITY.md` is rendered from it, never typed.

### Tests, gates and CI

- 17 A check with any logic or parameters of its own goes in `scripts/`, and both the hook and CI call it.
- 18 Never let a test wait without a bound.
- 19 Never report "nothing found" without a run where the same check does find something.
- 20 A fake must refuse what a compliant server refuses.
- 24 A silenced advisory carries a reason, and the reason is re-derived on every run.
- 29 A test's scratch directory carries the process id, always, and not only when a collision has been seen.
- 30 The hook that runs is the one the pushed commit carries.
- 31 A scratch path is removed by the file that made it, and this is the debt invariant 29 took on rather than a separate idea.
- 32 A gate skips only on positive evidence that there is nothing to check, and it says so when it skips.
- 41 Every check the gate runs is proven able to fail, by planting its fault and requiring the failure.
- 45 A crate's integration tests link into one binary, `tests/it`, and a file that needs a process of its own says why on an allow-list.
- 51 Every scenario in `features/*.feature` is bound to a named test, and every binding names a test that exists.
- 53 A check says what the text holds, not which of a writer and its reader finished first.
- 60 CI runs the suite as parts, and together they are the whole of it.
- 61 `CLAUDE.md` carries every invariant by number and title, and the text lives in one file per invariant.


## Standing rule

**An approved architectural decision is not finished until it is two things: a numbered invariant in `docs/invariants/`, listed above, and a gate in `scripts/` if it can be checked structurally.** Until then it is a document, and documents do not stop code. When you make or implement a decision, the last step is to come back here and add the line, or to add the check and then the line.

The corollary is the reason this file exists at all: a decision recorded only in `docs/planning/` is read once, by whoever wrote it.

## Coverage floor

Total test coverage measured in CI may not fall below the number in `.coverage-floor`, and that number may only rise: it was set to the first CI measurement minus one point, and is raised when coverage rises. The goal is 90% (the `# target:` line in that file); the floor is raised towards it, and the job summary prints the total, the slack above the floor and the gap to the target. *(gate: `scripts/coverage-floor.sh check` and `ratchet` in CI; teeth cases in `scripts/gates-have-teeth.sh`)*

## Mutation testing

A weekly run (`.github/workflows/mutation.yml`, Sundays, also by hand with `workflow_dispatch`) breaks the product code one fault at a time with cargo-mutants 27.1.0, split into 8 shards with a time budget each, and puts the count of caught and missed mutants on the run page. Measured, not gated: no score is required yet.
