# Querying with SQL

Part of the [Trailryx README](../README.md).

## SQL that either proves or says it did not

```sql
SELECT * FROM records WHERE run_id = 'run-b';        -- proof: full
SELECT * FROM records WHERE severity = 'error';      -- proof: partial, and it says why
```

`docs/planning/trailryx-architecture.md` §3.2 is one sentence: SQL does not become a
hole in the proof model, because it either proves or honestly says it did not. A
predicate on one of the five provable dimensions becomes the sorted dimension of an
authenticated index range and the answer carries a completeness proof. Anything else
is still applied, so the rows are right, and the answer is marked **partial with the
reason named**.

<div align="center">

<img src="assets/sql-proof.svg" alt="A predicate on one of the five provable dimensions becomes an authenticated index range and the answer carries a full completeness proof; a predicate off them is still applied so the rows are right, but the answer is marked partial with the reason named; an INSERT is planned but refused at execution, so no write completes" width="960">

<sub>Both traps at the bottom were found by tests rather than by reading, and each one had the store reporting a proof it did not have.</sub>

</div>

The classification lives in a module that **knows nothing about DataFusion**, because
it is the part that decides whether an answer is provable: it has to be testable with
no async runtime, no session and no planner, and it has to survive the engine changing
its expression type.

Two things the tests found, both of which would have been quiet lies:

**A facade must never answer `Unsupported` to `supports_filters_pushdown`.**
DataFusion does not hand an unsupported filter to the scan at all, so the facade never
learns the predicate existed and reports a **full** proof for a query it saw only part
of. `severity = 'error'` came back marked fully provable until a test asked. Everything
we cannot prove exactly is now `Inexact`: the engine re-checks it, which costs a
redundant comparison and buys the ability to tell the truth.

**Two bounds on the same column are one range, not two rivals.** DataFusion rewrites
`BETWEEN` into `>= AND <=`, and reading the second as a competing dimension made the
most ordinary time-range query report partial. A `partial` that fires on ordinary
queries teaches a reader that partial means nothing in particular, which is worse than
no proof at all.

`INSERT` is not on offer, and the test asserts the property that matters: no write
**completes**. DataFusion plans the statement happily; the refusal comes at execution.
An earlier version of that test checked only that planning failed and was itself
wrong.

### The dialect extensions are table functions, and that is a deviation

`docs/planning/trailryx-architecture.md` §3.3 illustrates three extensions. The third
parses with the engine's own parser; **the first two do not**, and that was checked
rather than assumed:

| the architecture's spelling | parses | what is served instead |
|---|---|---|
| `... AS OF TIMESTAMP '...'` | no | `SELECT * FROM records_as_of('...')` |
| `... WITH PROOF` | no | `SELECT * FROM trailryx_proof()` |
| `causal_closure('4471')` | yes | unchanged |

Getting the illustrated syntax exactly would need forking the parser or preprocessing
the text, and both mean **two readers of one string** which is the defect the statement
gate exists to remove. Adding it back one module later would be incoherent. So the
capability is the same and the spelling is not, which is a decision worth writing down
rather than a syntax quietly missing. If the spelling matters more later, the way to
get it is to teach `sqlparser` upstream, not to read the string twice here.

`records_as_of` answers **transaction time**: what the store had recorded by then, not
what was true then. Valid-time travel needs facts that supersede one another and this
store holds events, so the name says which of the two is on offer.

`trailryx_proof()` reports "none" before any query has been answered, not "full". A
session that has proved nothing must not report the strongest value for the absence of
an answer.

**And it answers about your session, which over the Postgres port means your
connection.** That was not true until 5 August 2026: one session, one DataFusion
context and one proof slot served every connection in the process, so a client that
ran a query the index could not prove and then asked for its proof could be handed a
stranger's `full`. A reader who believed it would take an unproved answer as proved,
through the one function whose whole purpose is to stop that. Each accepted socket now
gets a session of its own over the same sealed segments, which costs a pointer rather
than a copy of the trail, and two tests in `crates/trailryx-sql/tests/it/wire.rs` drive
two real connections and hold it. Both failed against the code that shared the slot,
each reporting `full` where the answer was `partial` and `none`.

What is left is one session's own race and it is stated rather than fixed: a second
statement between the query and the `trailryx_proof()` that asks about it overwrites
the slot. Reading the proof immediately after the answer is what makes it true, and
`WITH PROOF` is the shape that would make the two atomic.

### S3 without an SDK: one HTTP client and a signature

`aws-sdk-s3` brings a runtime, an HTTP stack, a TLS stack and several hundred crates
to say that the S3 API is HTTP plus a signature. This workspace already had the HTTP
client, written for RFC 3161, and both hash functions the signature is made of. So
`trailryx-s3` has **no third-party dependencies**, and the storage adapter stays the
size of the rest of the store. Not out of principle: the pieces already existed, so
taking a cloud SDK would have added several hundred crates to avoid writing a
signature that takes five HMAC operations: four chained to derive the signing key,
and one to sign.

That trade is only defensible if the signature is right, and a signature checked
against itself is one that gets rejected in production with `SignatureDoesNotMatch`
and no clue which stage was wrong. So it is checked against **the AWS CLI**: the tests
drive it, read the canonical request, string to sign and signature out of its debug
log, and require the same bytes for the same inputs, including a key containing a
space, a plus and a tilde, and a request with query parameters. AWS's own documented
worked example is a separate test.

Three rules in SigV4 are the ones that bite, and each has its own test:

- **`UriEncode` is not the platform's.** AWS says so in its own documentation. Hex is
  uppercase, a space is `%20` and never `+`, and a slash is encoded in a query value
  but left alone in a path.
- **The query string is sorted after encoding**, not before. `a+` encodes to `a%2B`,
  and `%` sorts before `b`: sorting first puts the pair in the other order.
- **The signing key starts from `"AWS4" + secret`**, not the secret. Getting that
  wrong produces a valid-looking signature that is simply refused.

**TLS is a feature of the HTTP client, off by default.** Without it the client speaks
`http://` and refuses `https://` by name, which suits a store on a private network and
keeps the default build at no dependencies at all. With `--features tls` it takes
`rustls` on the same `aws-lc-rs` backend the cryptographic provider uses, so a
deployment links one implementation of AES rather than two.

This is the one place transport security could not be left to a terminator in front,
which is how ingest and the SQL port handle it: nothing sits in front of a client
reaching somebody else's object store. Signing a request protects it from being
altered in flight and does not hide the object, so a public endpoint over plain HTTP
was never a deployment anybody should run.

Certificates are verified against the Mozilla root set compiled into the binary rather
than the host's store. That is deliberate in both directions: the same binary trusts
the same roots everywhere, which is what makes a reproducible build mean something,
and a corporate root installed on one machine is not picked up silently. A deployment
with its own certificate authority, which in a bank is most of them, supplies it
explicitly.

### A successful publication that nobody was told about

Publishing a sealed segment is two writes: the body at a key containing its own
digest, then the manifest under a conditional write. The manifest is the commit
point, so a segment is published if and only if its manifest is there. A body
without a manifest is invisible and a lifecycle rule sweeps it up; a manifest
without a body would be a commitment to bytes nobody can read. Thanos writes
`meta.json` last, Iceberg swaps a metadata pointer, Delta writes one log entry.
All three converged on this because it is what an object store can promise.

The failure that shapes the code is the **lost acknowledgement**: the write reaches
the store and the answer does not. The publisher retries, and the conditional write
refuses it against an object written by nobody but itself. A publisher that read
that as "a rival got here first" would report a conflict with itself, and if it
responded by publishing under a different name it would split one segment in two.

Every system that gets this right carries an idempotency token: Kafka's producer id,
Stripe's idempotency key, Delta's transaction identifiers. Here the token is the
manifest, because it is a deterministic function of what was sealed. On a refusal the
stored manifest is read back and compared: the same bytes mean this segment is
published, and different bytes mean two publishers sealed different records under one
segment number, which is reported and never resolved quietly.

One consequence is worth stating because it broke a test: **under a lost
acknowledgement a segment can be published without anybody being told they wrote
it.** Both publishers correctly report "already published", the manifest is in place,
and no `Committed` is ever returned. The test that demanded one was wrong, and it was
wrong about the exact behaviour the protocol exists to get right.

All of it runs against a seeded fault model, 200 seeds per property: one publisher
converging, two that agree, two that disagree.

### Google Cloud Storage is the same adapter, four names apart

Google's XML API **is** the S3 API: the same verbs, the same signature, the same XML.
So the adapter reaches both rather than existing twice, and exactly four things
differ, each in one place: the header that makes a write conditional
(`x-goog-if-generation-match: 0` rather than `If-None-Match: *`), the response header
that names the version (`x-goog-generation`), the query parameter that asks for one
(`generation`), and how a listing pages.

That last one is the trap. Google's XML API is the original marker-based listing, and
it returns `NextMarker` **only when a delimiter was used**. Without one the client is
expected to continue from the last key it received, so a lister written against the
documented happy path pages correctly right up until somebody stops using a
delimiter, and then silently stops after one page. Both cases are handled and the fake
in the tests deliberately withholds the marker.

Reaching Google this way needs an **interoperability HMAC key**, which an operator
creates deliberately and some organisations disable. That is a deployment
prerequisite rather than something this code can arrange, and it is the honest cost
of not writing a second adapter with OAuth and JWT signing inside it.

### Azure needed a second signer, and says so

Google's XML API is this API. Azure is not: its own string to sign, its own
canonicalisation, its own key encoding, its own header. Pretending otherwise would
have produced one signer with two shapes inside it and a suite that tested neither.

Three rules bite, and each has a test pinned to Microsoft's own worked examples:

- **`Content-Length` is an empty line when it is zero**, not `0`. It was `0` until
  version 2015-02-21, and Microsoft prints both strings side by side, which says how
  many implementations it caught.
- **The `Date` line is empty when `x-ms-date` is used.** The date is still signed,
  through the canonicalised headers, and putting it in both places signs nothing
  anybody accepts.
- **Query parameters are decoded, lowercased, sorted, and a repeated name becomes
  one line with its values sorted and comma-joined.** That last case is the one
  nobody writes until the request that needs it fails.

Atomic publication is `If-None-Match: *` on a Put Blob, the same spelling as S3 and a
different one from Google, which is exactly why each cloud names it in one place
rather than in a comment.

### The dangerous store is the one that says yes

A segment is published atomically by a conditional write, which is what removes the
coordinator: no etcd, no Consul, no lock service. On S3 that is `If-None-Match: *`,
answered `200` when the key was free and `412` when somebody else got there first.

Three facts from AWS's documentation shape the adapter, and each is a test:

- **`412` is a lost race, not a failure.** Two nodes sealing the same segment is
  normal, and the loser reads the winner's bytes.
- **`409 Conflict` happens and is retryable**, when a delete lands between the check
  and the write. It maps to unavailable, not to a lost race.
- **In a versioned bucket the write succeeds if the current version is a delete
  marker.** So a conditional write does not mean the key never existed: an
  administrator who deletes a segment re-opens its name. That is why a published
  object is read back **by version**.

The failure that matters is quieter than any of them. **Not every S3-compatible store
implements conditional writes, and one that ignores the header answers `200` and
overwrites.** Nothing in the response distinguishes that from a legitimate first
write, so two nodes would publish different bytes under one name and every proof
built on that segment would depend on which copy you happened to read.

Rust's `object_store` treats the mechanism as a declared per-backend setting rather
than an assumption, and this adapter does the same. It adds the step a setting cannot
give you: `verify_conditional_writes` **measures** the endpoint by writing the same
key twice and requiring the second to be refused. A store that accepts both is
rejected by name. A health check that changes nothing cannot detect this class of
store, so this one deliberately writes.

### WORM protects a version, not a key, and that changes the design

The architecture says object-store immutability means "even an administrator with
rights cannot overwrite the segment". Read against what S3 Object Lock actually
documents, that is true in one retention mode and only if the reader asks for a
version:

> Retention periods and legal holds **don't prevent new versions of the object from
> being created**, or delete markers to be added on top of the object.

So an actor with credentials can always `PUT` a new version over the key, and every
reader that asks for the key alone gets their bytes. A plain `DELETE` is worse: it
returns **200 OK**, inserts a delete marker, and the object vanishes from an ordinary
read while the locked version sits underneath, intact and unreachable to anybody who
does not know to ask for it.

That is not a documentation nitpick, it is the difference between Object Lock
protecting something and protecting nobody: the actor it exists to stop is the one with
credentials. So `ObjectStore::put_if_absent` now returns **what the store called the
object**, and `get_version` reads that one back regardless of what has been written
over it since. A store with no versioning returns no token and refuses a version read,
so a deployment learns it does not have the protection rather than assuming it does.
"We enabled Object Lock" is a sentence that ends up in a compliance document.

The two retention modes are also not interchangeable, and only one supports the
architecture's sentence. In **governance** mode a user holding
`s3:BypassGovernanceRetention` deletes the object, and the AWS console sends that
header by default. Only **compliance** mode refuses everybody including the root
account.

`crates/trailryx-contracts/tests/it/object_lock.rs` runs the attack rather than describing
it, against a fake that models S3's documented behaviour: the conditional write refuses
a second publisher, an administrator writes a new version anyway, a plain read returns
the forgery, and the published version still reads back by token.

### The raw journal, shaped the way PostgreSQL shaped the same problem

§3.3 wants raw truth past the projections; §3.2a says the facade never touches the
live journal. Both hold at once, and the shape that makes them hold is not one this
repository invented.

PostgreSQL faced exactly this and shipped `pg_walinspect` in version 15: expose the
write-ahead log through SQL without letting the query executor near the write path.
All four of its decisions apply here and all four are copied rather than re-derived:

| `pg_walinspect` | here | why |
|---|---|---|
| a table function taking a range | `journal(from_seq, to_seq)` | there is no `SELECT * FROM wal`, because a client that could ask for all of a log could ask the server to read all of it |
| errors when the start is unavailable | errors when the sequence is in no **sealed** segment | a silent empty answer is indistinguishable from "that range is empty", and the two mean very different things in forensics |
| permissive about the upper bound | the same | erroring would make "everything from here" a moving target |
| a **different privilege** from ordinary SQL | a build-time flag on the server, **not** a per-principal grant | reading past the proofs is a stronger permission than querying, which is the opposite of how the names read |

Three of the four are copied. The fourth is copied halfway and the honest version is
the one in the table: `Session::with_raw_access(segments, raw)` is decided once, by
whoever builds the server, for every client that will ever connect to it. Nothing asks
the deployment's `AuthProvider` about it. The only authorisation on this surface is a
single `Action::Query` at connect time, and a grep for `.authorize(` across this
workspace finds eleven call sites, of which the only ones carrying `ReadMetadata` are
in the contracts crate's own conformance suite, where the point is to check that a
provider tells the actions apart. So raw journal access is a property of the server,
and a deployment
that wants it for one auditor and not for everybody else runs a second server for that
auditor. Making it a real grant means a second `authorize` call somewhere the
principal is actually known, which is not where the flag is: the catalog is fixed when
the session is built and the principal arrives later.

What the shape does buy, and this is the half that is copied: a session without raw
access does not get the function **registered at all**, so it does not have it rather
than being refused when it reaches for it. The catalog a session can see is what it
may use.

### What the read surface does not do: filter rows

Stated here because a deployer meets it here and nowhere else. Authorisation on the
SQL port is one decision, at connect time, about one scope fixed when the server was
built. **Past it there is no row filtering of any kind.** Every authenticated client
reads every record in every segment that server registered, whatever the `tenant`
field on those records says. Nothing on the read path takes a principal or a tenant:
not the table provider's scan, not the pushdown planner, not `records_as_of`,
`causal_closure` or `journal`. A `WHERE tenant = ...` is a predicate the client chose
and can leave out.

**So the deployment model is one server per scope.** Separating two tenants means two
servers, two ports and two sets of segments. This is not a multi-tenant read surface,
and the unit tests that show two gates with different scopes refusing each other's
principals are two servers in one test rather than one server keeping two tenants
apart. Per-principal row filtering is a design decision with its own questions, and it
is scheduled rather than built.

And the answer carries no proof and says so, rather than reporting the strongest value
for a scan that deliberately went round the thing that proves.

### A Postgres client connects, and two defaults had to be refused first

```bash
psql "host=127.0.0.1 port=5432 user=auditor password=... dbname=trailryx"
```

That is the plan's exit criterion for the facade: a Postgres client connects as it
would to Postgres. The test uses `tokio-postgres`, the driver and the protocol Grafana
speaks, and it connects, authenticates, queries, and is refused on both the simple and
the prepared-statement paths.

`datafusion_postgres::serve` is **not** used, for two reasons measured against the
library rather than assumed:

- **It does no authentication.** `HandlerFactory::new` installs a startup handler
  whose own doc comment says "does no authentication", and the auth manager seeds a
  `postgres` superuser with an empty password and every permission. Anything that
  reaches the port is in, as a superuser.
- **It forwards arbitrary SQL**, which is the file read below.

Neither is a criticism of the library: a general-purpose adapter that made those
decisions for you would be worse. They are the decisions a store serving an audit
trail has to make itself.

So the startup handler is ours and it consults the deployment's `AuthProvider`, asking
**`Action::Query` by name**: the contract splits `ReadMetadata`, `ReadPayload` and
`Query` because they are different permissions, and permission to write records is
not permission to read them. Loopback is the default, a routable bind with no provider
**refuses to start**, and a poisoned provider denies for ever rather than falling open.

Two things about writing that handler are worth passing on, because the symptom of
getting either wrong is identical and says nothing: every client reports "connection
closed". The handshake needs `protocol_negotiation`, and it needs the connection state
set to `AuthenticationInProgress`, without which pgwire never routes the password
message to the handler at all.

### A Postgres port that forwards SQL is arbitrary file read

Measured before anything was built on top of it. A plain DataFusion session accepts
this, plans it, runs it, and returns the file:

```sql
CREATE EXTERNAL TABLE leak (a INT, b VARCHAR) STORED AS CSV LOCATION '/etc/passwd';
SELECT * FROM leak;
```

So a facade that hands arbitrary SQL to a session is **arbitrary local file read on
the host running the store**, and following the wiring without thinking about
statement kinds ships exactly that. For a store whose whole value is being believed
by somebody who does not trust the operator, that is worse than anything the write
surface could do: ingest can only add a record, and this exfiltrates everything else
on the machine.

The gate decides on the **parsed statement**, using the engine's own parser, because
prefix matching on text is defeated by a comment, by whitespace, by case and by a
semicolon. Two parsers disagreeing about where a statement ends is the same defect
class as request smuggling, and using the engine's own removes it. Two statements in
one request are refused rather than split, since a gate that checks the first and runs
the rest is the shape of every SQL injection ever written.

It is an **allowlist**: queries, `EXPLAIN`, and the session chatter every client sends
on connect. A denylist would be a list somebody has to keep complete as `sqlparser`
grows a variant, and the update would be somebody remembering.

And the gate cannot be forgotten, because there is no way round it: `Session` owns the
context, does not expose it, and gates before the engine is asked. A server author
reaching for `SessionContext::sql` would reintroduce the hole with no warning, so that
door is not there.
