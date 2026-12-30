# Running the record store

## Run it as a store

As an image, since v0.1.2:

```bash
docker pull ghcr.io/taipanbox/trailryx-node:v1.10.0
```

It carries `trailryx-node` and `trailryx-verify` on busybox, and it has no
default command: a job that is told what to do cannot open a port because
somebody forgot an argument. The binaries in it are the same bytes the release
page serves, for the reason the receiver's image gives.

Or from source, which needs nothing but a toolchain:

```bash
cargo build --release --bin trailryx-node
./target/release/trailryx-node run --data ./trailryx-data --bind 127.0.0.1:4318
```

One process. It accepts OTLP over HTTP on that port, assembles what arrives into
records, writes every one of them to the journal, syncs on a policy and **seals a
segment on a schedule**, at `--seal-records` records or `--seal-seconds` seconds,
whichever comes first. A sealed segment's manifest is written beside its journal
file, and that write is the commit point: a segment is sealed if and only if its
manifest is there, which is the same rule publication to an object store follows,
in the local spelling.

Reading is a separate command and deliberately a separate process, because a
reader that could repair what it was auditing would be repairing the evidence:

```bash
trailryx-node read --data ./trailryx-data --all --pack incident.trxevid
trailryx-verify incident.trxevid
```

`read` rebuilds every sealed segment from the journal's own bytes, recomputes
every chain link, and compares the manifest that falls out with the manifest that
was published. A byte altered anywhere in a segment produces a different manifest
and the read is **refused rather than answered**. What comes back carries a
completeness proof, and `--pack` writes an evidence pack the offline verifier
reads, which is the one check on this path that shares no code with the store.

The estate's other products already emit events in a shared NDJSON envelope, and
a third command takes a file of them:

```bash
trailryx-node events --file traces.ndjson --data ./trailryx-data
```

One run takes one file. Idryx writes its findings and its per-agent risk levels
(`agent_risk`, from Idryx 1.6.0, `idryx serve` with `IDRYX_RISK_EVENTS`) to two
different journals, so give it each of them; the second is named
`idryx-risk.ndjson`.

**It is safe to put on a timer.** The command remembers where it stopped in each
file, so running it again on an unchanged file reads nothing, writes nothing and
says where it is standing:

```text
sent.ndjson: nothing new. The cursor is at byte 1947 of 1947 (5 line(s), 5 record(s) so far)
```

A file that has grown gives up only its new lines. A file that was truncated or
replaced under the same name is read from the beginning, and the run says which
of those happened rather than resuming into a stream that is not the one it
remembers: the position is committed together with the hash of exactly the bytes
it covers, so resuming needs that prefix to still be there. A last line whose
terminator has not arrived is left for the next run and counted out loud, because
a collector that flushes on a timer has not finished writing it.

The position is written **after** the segment holding its records is sealed. That
ordering is the guarantee: a crash can leave the position behind the evidence,
which reads lines twice and reports doing so, and can never leave it ahead, which
would skip lines nobody stored and say nothing.

How far behind is the sealing schedule's answer, and it is the same
`--seal-records` the store above uses. The position is committed **once per sealed
segment**, so a run killed between two seals costs a re-import of the records it
had written and not sealed, and of nothing before them. Measured in
[`VALIDATION.md`](../VALIDATION.md), twenty kills over a two-thousand-line journal:
no line is ever missing in either reading, and sealing every hundred records took
the store from 13,971 records for those two thousand lines, one line of them held
sixteen times, to 2,600 with no line held more than twice. What the smaller number
costs is seals, and a seal is an `fsync`: the same import took 90 ms at one segment
and 870 ms at twenty-three.

### What this process does not do, and why each one is absent rather than stubbed

Stated here because an adopter meets it here, and printed by `run` at startup so
that nobody has to have read this page.

- **No payload plane.** A payload is sealed under a key a custodian holds, and
  **this process wires none**. That used to be a stronger sentence, and the
  correction matters more than the tidiness: until 7 August 2026 every
  `KeyProvider` in the workspace was a fake, so there was nothing to wire. There
  are two real ones now, `HybridKeyProvider` and `PersistedKeyProvider`, and this
  process still takes neither, because a node cannot choose an operator's custody
  arrangement for them and the wrong choice here is a node that seals prompts
  under keys it generated itself and forgets on exit, offering an erasure it
  cannot perform. So payload parts are **declined and counted**, and the count
  becomes a record in the run it belongs to, where a reconstruction of that run
  finds it. The metadata plane, which is the provable one, is kept in full,
  `prompt_hash` included.
- **No object-store publication.** `trailryx-store`'s tier, the S3, GCS and Azure
  adapters and the publication protocol all exist and are tested; nothing in this
  binary calls them. Sealed segments live in the data directory.
- **No SQL port.** The facade is in no binary, as
  [`components.md`](components.md) already says. A query here goes through `read`.
- **No TLS**, on the same terms as the receiver: terminate it in front.
- **One shard per process.** The plane is single-writer by construction, which is
  what the journal's sequence requires; more shards means more processes.

A segment that has been sealed is never re-read into memory by `run`, so the
process holds one open journal and nothing else.

Two throughput figures were measured. The agent-event importer, on 2026-08-25,
ran 50,000 records in 1.63 s, with the commands and the limits in
[`VALIDATION.md`](../VALIDATION.md), and the limits are the half worth reading. On
8 August 2026 `./scripts/append-rate.sh` measured the APPEND rate across five `sync_every`
policies, which is a different question from the importer's end-to-end figure
above: this one is the field between "durable before the next record is
written" and "durable in batches". The figures live in
[`VALIDATION.md`](../VALIDATION.md) and only there, with the machine they were
taken on and what they exclude, for the same reason the gate's own timing does:
the answer is a property of the disk underneath, so a copy here would be a
second owner of a number nothing re-derives. What is worth knowing before you
go looking is the shape: the two ends of that field are three orders of
magnitude apart, and what a batch buys is paid for in time rather than in
records.
