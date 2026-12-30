# Components

Part of the [Trailryx README](../README.md).

## Where this fits in the stack

Trailryx is the record plane. It reads the same agent-event bus the other planes
write, maps what it can and names what it refuses, and seals the result into a
chain an auditor can verify without trusting the operator.

```mermaid
flowchart TB
  Agent["AI agent (any framework)"] -->|"LLM call (base-URL swap)"| TF["TokenFuse proxy: spend + enforcement"]
  TF -->|"POST /v1/decide (PEP)"| WX["Wardryx: policy PDP"]
  WX -.->|"allow / deny / hold"| TF
  TF -->|"cheapest model, budget OK"| LLM[("LLM provider")]
  TF -->|"CallRecords"| CL["TokenFuse Cloud: control plane, incidents, replay, evidence, kill-switch"]
  VCX["Vouchryx: delegation proved, and endable"] -->|"short-lived token: act + cnf"| TF
  TF -.->|"polls /v1/revocations"| VCX
  VCX ==>|"delegation_issued / denied / revoked"| BUS
  TF ==>|"agent-event NDJSON"| BUS{{"agent-event bus + Agent Passport"}}
  WX ==> BUS
  Agent -->|"web fetch: MCP tools/call"| BRK["TokenFuse MCP broker: the scopyx key from its vault, the run labelled from the act"]
  BRK -->|"last hop"| SCX["Scopyx: governed web egress"]
  BRK -->|"observed act"| TF
  Agent -.->|"or direct, key in a header"| SCX
  SCX -->|"POST /v1/decide"| WX
  SCX ==>|"web_fetch / web_blocked"| BUS
  ENG["Engram: memory"] -->|"reflect via base_url"| TF
  ENG ==> BUS
  BUS ==> IDX["Idryx: identity graph, detectors, Agent-BOM"]
  IDX ==>|"identity_finding / agent_risk"| BUS
  BUS ==> QX["Qryx: crypto / PQC, passport + hash-chain scan"]
  QX ==>|"crypto events"| BUS
  BUS ==> VX["Verdryx: quality / drift"]
  VX ==>|"quality events"| BUS
  VX ==>|"slo_burn: a policy can hold the agent"| WX
  TF -->|"outcome-tagged traces"| VX
  MX["Mockryx: pre-prod safety rehearsal"] -->|"hostile scenarios"| TF
  MX ==>|"sim events"| BUS
  BILL[("cloud, SaaS and model bills")] --> CC["CostCrew: the bill, worked by a crew of agents"]
  CC ==>|"spend_spike / budget_threshold / crew moves"| BUS
  BUS ==> TRX["Trailryx: the record plane, sealed and packed"]
  BUS ==> HX["reads the log, mails you (heraldyx)"]
  HX -->|"one mail, a view and never an action"| OPS["your mailbox"]
  HX ==>|"alert_sent"| HJ[("heraldyx's own hash-chained journal, not this bus")]
  YOU(["you, in a browser over your own tunnel"]) --> GX[["Genaryx: the console over all of it"]]
  GX -->|"commands: the kill, an approval, a policy"| CL
  GX -->|"signed commands"| WX
  GX ==>|"console_command"| BUS
  GX -.->|"reads it"| IDX
  GX -.->|"reads it"| QX
  GX -.->|"reads it"| VX
  GX -.->|"reads it"| MX
  GX -.->|"reads it"| ENG
  GX -.->|"reads it"| SCX
  GX -.->|"reads it"| CC
  TFP["terraform-provider-taipan"] -->|"budgets + passports as code"| CL
  ASG[["agent-stack-go: shared Go contract"]] -.->|imported by| IDX
  ASG -.->|imported by| WX
  ASG -.->|imported by| MX
  ASG -.->|imported by| TFP
  ASG -.->|imported by| HX
  ASG -.->|imported by| QX
  SPEC[["agent-passport: the spec"]] -.->|governs| BUS
```

`stack-up` runs the seal at 06:57 by default, `stack-single` runs it once a day
from its `record` profile (`RECORD_SEAL_INTERVAL`, 86400 seconds by default), and
the Kubernetes install has a nightly job that packs the ledger and verifies the
pack before it exits. What is sealed is also read in a browser: the genaryx
console's Record tab (genaryx v0.1.0) shows the segments, the last segment and
the store root, and runs `trailryx-verify` on a pack on request.

## What exists

<div align="center">

<img src="../assets/diagram.svg" alt="Two OTLP transports feed one mapper, which splits every event into typed metadata and an encrypted payload; the journal chains records, the segment commits to them in a Merkle history and five sorted indexes, and an evidence pack hands an auditor a signed root a verifier with no dependencies recomputes" width="1022">

<sub>The same thing as a still map, for reading rather than watching: two ways in, one mapper, one plane boundary, and the chain of commitments above them.</sub>

</div>


Stages 0 to 12 closed, and 13 under way. The core is **frozen**: the journal format,
the index structures and the proof shapes do not change without a version and a
migration. What stage 13 still wants is measured absence rather than a guess, and
[`VALIDATION.md`](../VALIDATION.md) lists it.

| Crate | What it is | Tests |
|---|---|---|
| `trailryx-sim` | injectable clock, rng, io and bus; a crash model and fault injection | 18 |
| `trailryx-record` | the canonical record, its schema, and the plane boundary | 31 |
| `trailryx-crypto` | SHA-384 and the hash chain | 22 |
| `trailryx-core` | the simulated store the determinism criterion runs against | 25 |
| `trailryx-contracts` | eight adapter traits and a conformance suite | 27 |
| `trailryx-journal` | wire format, append-only write path, recovery | 38 |
| `trailryx-index` | Merkle history tree, completeness proofs, segment composition | 58 |
| `trailryx-store` | sealing, the read surface, causal reconstruction, hot and cold tiering | 94 |
| `trailryx-json` | a strict bounded RFC 8259 reader and a JSON Lines framer. Depends on nothing | 121 |
| `trailryx-otlp` | two OTLP transports, one mapper: protobuf and JSON, the GenAI semconv, the file source | 193 |
| `trailryx-assemble` | what a source handed over, made into records | 29 |
| `trailryx-erasure` | payload envelopes, the key hierarchy, erasure | 49 |
| `trailryx-verify` | the offline verifier, including its own ECDSA and an RFC 3161 token reader, and the P-256 the ingest door checks agent tokens with. Depends on nothing | 58 |
| `trailryx-projection` | Thrift, a Parquet writer with real lists, and columnar projections | 19 |
| `trailryx-sign` | what gets signed, and what a witness attests to | 4 |
| `trailryx-http` | the workspace's one HTTP/1.1 client. TLS behind a feature, offering the post-quantum hybrid first; no redirects, no reuse | 14 |
| `trailryx-s3` | SigV4, S3 and Google Cloud Storage over that client. No cloud SDK | 44 |
| `trailryx-azure` | Azure Blob Storage: Shared Key signing, and the four operations | 25 |
| `trailryx-federation` | composing an answer across environments, refusing to call it complete when it is not, and verifying a peer's chain before adopting its records | 22 |
| `trailryx-federation-grpc` | that composition over the wire: gRPC with mutual TLS, and a peer named by its certificate rather than by what it sent | 34 |
| `trailryx-fuzz` | every hand-written parser, fed bytes it did not expect, from a seed | 6 |
| `trailryx-publish` | atomic publication of a sealed segment, and the fault model for it | 11 |
| `trailryx-crypto-aws` | the validated cipher, the hybrid X25519 + ML-KEM-768 exchange, and the two custodians that wrap a payload key with it: one that keeps its keys in memory and one that keeps them on a disk an operator holds the root key for. The one adapter with a dependency | 50 |
| `trailryx-asn1` | a bounded DER reader, enough for RFC 3161 and nothing more. Depends on nothing | 30 |
| `trailryx-anchor` | RFC 3161 timestamping: TSP, the CMS subset, and RSA over Montgomery arithmetic | 52 |
| `trailryx-ingest` | the OTLP/HTTP server: HTTP/1.1, gzip, bearer auth and the agent-token door, all hand-written | 179 |
| `trailryx-compliance` | a versioned map from what is proved to what a framework asks, and what it does not | 12 |
| `trailryx-sql` | the SQL facade: DataFusion and the Postgres wire protocol, predicates pushed into the index, statements gated, reads authorised, connections bounded, four dialect extensions | 64 |
| `trailryx-agentevent` | the estate's shared agent-event envelope, mapped into records: the same `agent://` grammar, the same run and delegation chain | 82 |
| `trailryx-node` | the record plane as one process: ingest, journal, sealing on a schedule, a reader that rebuilds a segment from the journal, and a cursor that moves with every seal so an import is safe to repeat, and a root signed by Keyryx when configured, under the one key it is pinned to, with each signature checked before it is kept and the root queued while it cannot sign | 74 |
| `trailryx-demo` | the eight acceptance steps, and a reader for a collector's file | 22 |

**The verifier and the core have no third-party dependencies.** `unsafe` forbidden
at the workspace level. Adapters and facades take what they need, deliberately, and
the gate holds the line by name rather than by intention.

This project used to claim zero dependencies workspace-wide, and that claim died in
stages. The standing decision since 30 July 2026 is plainer: **take the best
available implementation of a thing, and write our own only where writing it is the
point.** The whole argument was never about a count. It was about the one artefact an
auditor reads, and that artefact still has none.

What writing our own is still the point for: the record format, the proofs, the
journal, the index, the erasure machinery, and the offline verifier. What it is not
the point for: a validated cipher, a post-quantum key exchange, a TLS stack, a SQL
engine. Nobody buys an audit store because its author implemented AES.

The first exception is `trailryx-sql`, the SQL facade, which took DataFusion and the
Postgres wire protocol on 30 July 2026 and brings **294 third-party crates** with it
on Linux, and **297** on macOS (`cargo tree -p trailryx-sql`, counting distinct
names). That number is here rather than buried: it is what the decision cost.

It comes with its command and its platform because every reading of the same tree
differs, and each difference is real. The three macOS crates are platform-specific
and never compile elsewhere. 279 of the 297 are what actually ships (`-e normal`); the
rest arrive to build it and to test it. Count a crate present at two versions twice
and it is 293. Resolve for every target rather than this host and it is 341.

Both wrong answers this line has given are worth keeping. An audit replaced 297 with
279 and declared 297 unreproducible, which was false. The gate check written to stop
that then failed in CI, because it compared a Linux tree against a number measured on
a Mac: a check for stale numbers, stale on the second machine it ran on. It now
expects the figure for the host it runs on, and this page states both. The gate
enforces the boundary in two checks that are worth more than the old single one:
every other crate still has zero, and **the core builds and passes its tests with
the facade absent**.

`docs/planning/trailryx-architecture.md` §3.1 argues the trade from the lesson that
made VictoriaMetrics, that compatibility wins rather than speed: the Postgres wire
protocol means Grafana, Metabase, Superset, DBeaver, psql, pandas and every ORM work
on the day of release. The same document rejects the alternative by name, in the
section that turns down Zig: the risk of our own SQL engine exceeds the gain.

What did not change is the part that carried the argument. `trailryx-verify` still
has none, and that was never a property of the workspace: it is a property of the
thing an auditor reads.

## What it does, and where each part is proved

| Capability | What it means in this store | Where it is checked |
|---|---|---|
| **Proof of completeness** | An answer carries the entry immediately either side of it, whose keys fall outside the range, so a record that was left out has nowhere to hide. Not inclusion, not consistency: a proof that these are *all* of them | `read --run`, `--agent`, `--all`, each reporting `proof Full` or naming what it could not prove |
| **Tamper evidence** | Every record is hash-chained and sealed into Merkle segments with a signed root | `trailryx-verify` on an evidence pack, and the rebuild in `read` that refuses a segment that does not reproduce its own manifest |
| **Crypto-erasure** | A record commits to four fields about a payload it does not hold, so destroying the key removes the person while every chain, root and proof stays exactly as it was. The object interface has no delete method at all | The acceptance demo's steps 6 and 7: the same pack verifies byte for byte after the erasure, and the erasure is sealed as its own record |
| **Decision context** | `basis` carries the policy version, the budget state at each step, the model and its parameters, the prompt hash and the tools in scope: what the system knew, not only what it did | Records written by the mapper from the estate's own envelope, and by the OTLP receiver |
| **Bitemporal reading** | `as_of` answers what was believed at a time, not only what a row was | The SQL facade and `read`, both marking an answer full, partial with a reason, or none |
| **A verifier anybody can read** | Its own SHA-384, its own ECDSA P-384, its own reader, about 6,500 lines including tests and zero third-party dependencies | `trailryx-verify`, a static binary that needs no config, no network and no state |

### It is the estate's record, not only its own

Every governance plane in this stack writes the same agent-event envelope: the money
plane when a budget is checked, a breaker trips, or a call's money is held until a
person releases it, the policy plane when it allows,
denies or holds, the egress plane when a fetch is decided, the memory plane when
something is written or forgotten, the identity plane when a detector speaks, the
notifier when a person is told. They share one `agent://` identifier, one run, one
delegation chain.

This store reads that stream and turns it into a record with the properties above.
So a question like *what did this agent do, what was refused, who was told, and is
that all of it* is answered once, over every plane at the same time, from bytes that
were sealed as they happened. That is the part the planes cannot each do alone, and
it is why the record plane is a plane rather than a feature inside one of them.

A mapping is deliberately narrow: an event becomes a typed record only where the
record vocabulary has a true home for it, and everything else is refused by name and
counted. A wrong event type is worse than a missing record, because it is believed.
