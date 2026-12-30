<div align="center">

# Trailryx

**A record of what your AI agents did that nobody can quietly change or shorten.**

![Stage](https://img.shields.io/badge/stage-13%20of%2013-blue.svg)
![Core](https://img.shields.io/badge/core-frozen-success.svg)
![Rust](https://img.shields.io/badge/rust-1.88%2B%2C%20SQL%20facade%201.89%2B-orange.svg)
![Tests](https://img.shields.io/badge/tests-1507-success.svg)
![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)
![Dependencies](https://img.shields.io/badge/deps-0%20in%20the%20verifier-success.svg)
![Unsafe](https://img.shields.io/badge/unsafe-forbidden-success.svg)

</div>
<div align="center">

<img src="docs/architecture.png" alt="trailryx architecture: OTLP traces and the shared agent-event bus go in, records are chained per shard and sealed with the one before them, an auditor's four questions each have an arithmetic answer, and the estate seals nightly" width="960">

<sub>The same plane as its room on <a href="https://it-rat.com/services/trailryx.html">it-rat.com</a> draws it.</sub>

</div>


An agent is partway through a customer's request when it runs into its spending
limit, and refuses. Months later somebody asks why: the customer, an auditor, a
regulator, or the engineer on call.

Today the answer is logs, and the honest thing to say about logs is that anyone with
access could have edited them, and that nobody can tell whether the lines you were
shown are all the lines there were.

Trailryx is a database built for that moment. It keeps what agents did, and it can
prove four things about what it hands back.

**Nobody edited it.** Each record is sealed together with the one before it, so the
records form a chain. Change a single field, or quietly drop a record from the
middle, and every seal after it stops matching. The check is arithmetic on the data
itself, so it does not depend on trusting whoever runs the database, and it can be
run by somebody who does not.

**Nobody hid part of it.** Any database can show you five records. Showing that five
is all there ever was is a different and much harder claim, and it is the one an
auditor actually needs. So every answer arrives with a completeness proof: a short
receipt, checkable on its own, saying these are all the records that match. It holds
for the five ways you can ask: by time, by agent, by run, by kind of event, and by
the record's own id.

**The reasons are there, not only the outcome.** A decision is not a single event.
The record of one carries what led to it: which policy version was in force, what the
budget was at each step, which model and settings, the prompt by its hash, which
tools were within reach, what was retrieved. Ask why the request was refused and you
get the chain that produced it. The demo below prints exactly that, next to what an
ordinary tracing SDK would have kept instead.

**One person can still be erased.** People have the right to have their data deleted,
so a store that can never delete anything cannot hold anything about people in
Europe, whatever else it proves. Here each payload is encrypted under its own key,
and erasing a person destroys their keys. The content becomes unrecoverable, every
earlier proof still verifies, and the record itself shows that an erasure happened
and when. Gone, and still provable that nothing else quietly went with it.

Two sentences carry the whole design.

> Every sequence number reported as acked survives any crash.

> A verifier must never learn the shape of an answer from the answer.

<div align="center">

<img src="assets/flow.svg" alt="One span arrives and the mapper splits it into typed metadata and an encrypted payload; the metadata becomes a link in a hash chain, the chain is sealed into a Merkle tree, the root is signed and witnessed and checked by a verifier with no dependencies, and then the payload key is destroyed while the verdict still stands" width="1022">

<sub>One record, start to finish: it arrives, it splits, it chains, it seals, it gets signed and checked, and then its payload key is destroyed and the tick still stands. The animation loops every sixteen seconds.</sub>

</div>

---

## Install it

Nothing here needs a Rust toolchain, a clone, or a build.

**The receiver**, as an image:

```bash
docker pull ghcr.io/taipanbox/trailryx:v1.10.0
```

That word used to be "the server", and it was doing work no reader could check.
What is in the image is `trailryx-ingest`: it accepts OTLP over HTTP, refuses
what it should refuse, and hands what arrives to whatever embeds it. **It stores
nothing.** Its drain thread counts records and lets them go, which was right for
a receiver and wrong for a page that called it the server. The process that
stores is `trailryx-node`, and it has an image of its own, one section below.
Not the same image: this one is `FROM scratch` and spends that on an argument
about what is underneath a receiver, and the store's needs a shell to be useful
to a scheduler.

An immutable tag, never `latest`, so a pod that restarts comes back as the same
program. `FROM scratch` with one statically linked file inside it: `trailryx-ingest`
has no third-party crates, so there is no base distribution under it to patch or to
explain.

**It will not start without a secret, and that is the point.** A port reachable
from the network with no authentication is refused before the socket opens, so
`docker run` with no arguments beyond the defaults stops and says so. Give it one:

```bash
printf 'a-long-random-shared-secret\n' > token
docker run -p 4318:4318 -v "$PWD/token:/token:ro" \
  ghcr.io/taipanbox/trailryx:v1.10.0 --bind 0.0.0.0:4318 --token-file /token
```

That answers `401` without the secret and accepts OTLP with it. The one path that
needs no secret is `GET /healthz`, described in [`docs/ingest.md`](docs/ingest.md). There is **no TLS
in this image**, so the secret is readable on the wire and the process says so at
startup: terminate TLS in front of it. To try it without any of that, keep the port
private with `--bind 127.0.0.1:4318` and no token, which is refused by nothing
because it is reachable by nobody.

**The verifier**, as a plain file, because its whole purpose is that somebody who
does not trust us can check a pack with it:

```bash
curl -LO https://github.com/TAIPANBOX/trailryx/releases/latest/download/trailryx-verify-x86_64-unknown-linux-musl
curl -LO https://github.com/TAIPANBOX/trailryx/releases/latest/download/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
chmod +x trailryx-verify-x86_64-unknown-linux-musl
./trailryx-verify-x86_64-unknown-linux-musl --help
```

Built for `x86_64` and `aarch64`, Linux and macOS. The Linux builds are musl and
static, so they run on whatever the operator already has.

The image and the release page carry the **same bytes**: the image is assembled from
the artifacts the release serves rather than from a second build, so one checksum
answers for both. And `scripts/reproduce.sh` builds the verifier twice from two
directories of different lengths and refuses if a byte differs, which is what makes
that checksum worth checking rather than worth reading.

## Run it as a store

The receiver above stores nothing. The process that stores is `trailryx-node`,
with its own image:

```bash
docker pull ghcr.io/taipanbox/trailryx-node:v1.10.0
```

Or from source, which needs nothing but a toolchain:

```bash
cargo build --release --bin trailryx-node
./target/release/trailryx-node run --data ./trailryx-data --bind 127.0.0.1:4318
```

Reading is a separate command and deliberately a separate process, because a
reader that could repair what it was auditing would be repairing the evidence:

```bash
trailryx-node read --data ./trailryx-data --all --pack incident.trxevid
trailryx-verify incident.trxevid
```

How it seals, how it reads an event file on a timer, and what this process does
not do are in [`docs/store.md`](docs/store.md).

## Verify a download

Every release from the tag after v0.1.2 is signed keyless with Sigstore and carries
a build-provenance attestation and an SBOM, for the checksums and for both images.
With `cosign` and `gh` installed:

```bash
tag=<tag>
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/TAIPANBOX/trailryx/.github/workflows/release.yml@refs/tags/${tag}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
sha256sum -c SHA256SUMS
gh attestation verify trailryx-verify-x86_64-unknown-linux-musl -R TAIPANBOX/trailryx
```

The receiver image and the record-plane image, each checked the same way:

```bash
cosign verify ghcr.io/taipanbox/trailryx:<tag> \
  --certificate-identity-regexp '^https://github.com/TAIPANBOX/trailryx/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/taipanbox/trailryx:<tag> -R TAIPANBOX/trailryx

cosign verify ghcr.io/taipanbox/trailryx-node:<tag> \
  --certificate-identity-regexp '^https://github.com/TAIPANBOX/trailryx/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/taipanbox/trailryx-node:<tag> -R TAIPANBOX/trailryx
```

Releases up to and including v0.1.2 have none of this; the tag after it does.

## Build it instead

If you would rather build than download, that is fast and it is worth saying why,
because the number people expect is wrong. A cold release build of both shipped
binaries, from an empty target and build directory, takes **about 3 seconds**
(three runs, 2.9 to 3.3 seconds, measured 2026-10-13; see VALIDATION.md): every
crate that reaches a binary here has zero third-party dependencies.

```bash
cargo build --release --locked --bin trailryx-verify --bin trailryx-ingest
```

**No `protoc` for this**, despite what the next section says about the test suite:
neither shipped binary reaches the federation transport, so nothing on this path
compiles a `.proto`.

The long build is `cargo test --workspace`, which also builds `trailryx-sql` and the
dependency tree counted in [`docs/components.md`](docs/components.md). That is the SQL facade, it is in no
binary, and it reaches no user. The count is stated once, where it is measured, and
not repeated here: a number written twice is a number that will disagree with itself.

## Try it

```bash
cargo test                                    # 1507 tests
cargo run --bin trailryx-sim-run -- --help
```

The toolchain floor is Rust 1.88 for every crate except `trailryx-sql`, which needs
**1.89** because its dependencies do (pgwire and datafusion-postgres declare it), so
`cargo test --workspace` needs 1.89 too. Both shipped binaries build on 1.88: neither
reaches the facade.

One build prerequisite beyond a Rust toolchain: **`protoc`**, because the
federation transport generates its wire types from `proto/federation.proto` at
build time rather than keeping a checked-in copy that can silently disagree with
it. `apt-get install protobuf-compiler`, or `brew install protobuf`. Without it
the build stops in that crate's `build.rs` and says so.

One seed reproduces a run exactly, on any machine:

```bash
cargo run --release --bin trailryx-sim-run -- \
  --seed 777 --steps 20000 --shards 4 --crash-ppm 5000 --hostile --honest-disk
```

```
seed=777 steps=20000 digest=42c29db84fa0d604 lines=37394 crashes=95 violations=0
```

And sixteen of them are published with their digests, so you can check that claim
rather than take it:

```bash
cargo run --release --bin trailryx-sim-run -- --corpus sim/corpus.tsv
./scripts/reproduce.sh          # and the verifier binary, built twice from two paths
```

`sim/corpus.tsv` says what it proves and what it does not, in its own header: it
proves this build reproduces those runs byte for byte, and **a wrong implementation
is perfectly reproducible too**. Two of its rows record a nonzero count of lost
acked records, on purpose. Both are the fault set where the simulated disk lies
about flushing, which `docs/durability.md` has always said no software can defend
against. What was missing was the number, and a change in it now fails the gate. The
reader also refuses a corpus that records a loss where the disk does **not** lie,
because the tempting response to a new failure is to paste the new number in.

`docs/reproducing.md` has the recipe, the digest, and the sentence that makes a
digest worth anything: it is only meaningful published next to a toolchain version
and a target triple.

## See it do all of it

```bash
cargo run --release --bin trailryx-demo -- --runs 2
```

Eight steps, twice in a row, from an empty directory. Nothing in it is narrated:
each step does the thing and fails the run if it did not.

An agent spends its budget and is refused, and six records carry the grounds:
policy version, budget at each point, the model and its parameters, the prompt by
hash, the tools in scope. Then the same incident as a stock OpenTelemetry SDK
would have left it, posted over a real socket, gzipped as a Collector sends it,
so the difference is visible rather than argued:

```
 3. model_call       -   policy=v-7 budget=900000 model=gpt-4o-mini prompt=hashed tools=2
    POST http://127.0.0.1:56518/v1/traces  Content-Encoding: gzip  ->  HTTP 200
 7. model_call       -   model=gpt-4o-mini
    ^ no policy version, no budget, no memory reference
```

Then the chain is unrolled, a query comes back with a completeness proof that is
verified against the segment's own declared root, an evidence pack is signed and
witnessed and written to a file, and the offline verifier reads it. Then the
person is forgotten, and the same pack verifies again, byte for byte, while every
payload has become unreachable.

One payload arrived with no idea whose it was, which is the normal case: an agent
rarely knows whose data is in a prompt when it sends one. Attribution catches up
later, nothing is re-encrypted, and the erasure still reaches it.

**Writing this found four real defects**, which is what an end-to-end run is for.
The worst was quiet: a journal's chain starts at a genesis derived from its file
header, not at zero, and `seal_segment` took any `Hash` a caller offered. Passing
`Hash::ZERO` compiled, sealed, built a pack, and failed only at the offline
verifier, four stages downstream. Every existing seal test passed the same wrong
value and passed. `seal_segment` no longer takes the chain start at all: the
journal knows where its own chain began, so it is asked, and the mistake is
unspellable.

Behind that was something worse than a bug, and the fix is in
[`docs/design.md`](docs/design.md).

## What an auditor asks, and what answers it

| Question | What answers it |
|---|---|
| Was this record altered? | hash chain, Merkle segments |
| Is this **all** the matching records? | **proof of completeness** |
| What did the system *know* when it decided? | `basis`: policy version, budget state, memory reference, tool manifest |
| What led to this decision? | causal DAG, provable hop by hop |
| What did we know in March, before we knew better? | `as_of` on the time dimension |
| Delete this person, keep the audit valid | crypto-erasure; the erasure is itself a record |

Obligations under EU AI Act Article 12 were due on 2 August 2026, and the Digital
Omnibus on AI moved them to 2 December 2027 for stand-alone Annex III systems. The
harmonised standards that would say *how* are still not cited in the Official Journal.

## Feed it, query it, protect it

- **Events in.** It takes OTLP over HTTP and the estate's NDJSON agent events.
  Both paths, including how to point an agent at it, are in
  [`docs/ingest.md`](docs/ingest.md).
- **Queries.** SQL over the provable dimensions either carries a completeness
  proof or says which predicate did not fall on one: [`docs/sql.md`](docs/sql.md).
  Past the connection decision every client reads every record in every segment
  that server registered, so run one server per scope: two tenants means two
  servers.
- **Secrets.** A receiver port reachable from the network will not start without a
  token, and there is no TLS in the image, so terminate it in front. The key
  custodian refuses to open without a 32-byte root key it did not generate:
  [`docs/crypto.md`](docs/crypto.md).
- **Reporting a problem.** See [`SECURITY.md`](SECURITY.md).

## Documentation

| File | What is in it |
|---|---|
| [`docs/store.md`](docs/store.md) | `trailryx-node`: running it, reading it, importing event files, what it does not do |
| [`docs/ingest.md`](docs/ingest.md) | reading a collector's file, writing to it without changing the agent, the network door |
| [`docs/sql.md`](docs/sql.md) | the SQL facade, object stores, the Postgres port |
| [`docs/components.md`](docs/components.md) | where it sits in the stack, the crates and their tests, what each capability is checked by |
| [`docs/crypto.md`](docs/crypto.md) | the cipher, the post-quantum hybrid, the key files |
| [`docs/proofs.md`](docs/proofs.md) | what a completeness proof does, the two verifiers, the export |
| [`docs/audit.md`](docs/audit.md) | erasing a person, handing an auditor a pack, history, compliance |
| [`docs/design.md`](docs/design.md) | chains and segments, design, what has been measured, what is next |
| [`docs/review.md`](docs/review.md) | what review found and what was done about it |
| [`docs/working.md`](docs/working.md) | the gate, fuzzing, working on the code |
| [`docs/durability.md`](docs/durability.md), [`docs/identifiers.md`](docs/identifiers.md) | the durability contract and the identifier rules |
| [`docs/reproducing.md`](docs/reproducing.md), [`docs/compliance.md`](docs/compliance.md) | reproducing a run, and the compliance mapping |
| [`VALIDATION.md`](VALIDATION.md), [`SECURITY.md`](SECURITY.md) | every measured number, and reporting a vulnerability |

## Status

- [x] Chain per shard, sealed segments, packs verified before a run exits 0
- [x] The offline verifier: a separate binary, zero dependencies, unsafe forbidden
- [x] Reads the shared agent-event bus, and names the types it refuses
- [x] A run that maps nothing does not advance its cursor
- [x] Installed by `stack-up`, by `stack-single` and by the Kubernetes profile
- [x] A panel in the console: the genaryx console's Record tab (genaryx v0.1.0), read-only, with Verify on request
- [ ] One box with several trust domains cannot be sealed in a single pass

Releases and their notes are on the
[Releases page](https://github.com/TAIPANBOX/trailryx/releases).

## Licence

Apache-2.0, like the rest of the stack. See [LICENSE](./LICENSE).
