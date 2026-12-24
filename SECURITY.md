# Security Policy

Trailryx exists to be believed by somebody who does not trust the operator running
it. A defect that lets a record be altered without the chain moving, an answer be
shortened without the proof noticing, or a person's data survive an erasure they
asked for, is not a bug in a database: it is the product being false about the one
thing it sells. Those are the reports we most want.

## Reporting a vulnerability

Please report privately, not in a public issue or pull request:

- Open a **GitHub private security advisory**:
  <https://github.com/TAIPANBOX/trailryx/security/advisories/new>

Include the affected commit, what the store claimed, and what you measured instead.
A failing test is the most useful form a report can take, and this repository has
about seven hundred of them to copy the shape from. We aim to acknowledge within a few
days and to fix anything that breaks a stated guarantee before disclosing it. There
is no bug-bounty programme; reporters are credited in the advisory unless they
prefer otherwise.

## What counts as a vulnerability here

The guarantees are stated out loud, so a report can name the one it breaks:

- **`docs/durability.md`**: every sequence number reported as acked survives any
  crash. A case where an acked record does not come back is a report.
- **Completeness**: a verifier must never learn the shape of an answer from the
  answer. A proof that verifies while a matching record was withheld is a report,
  and six such holes have been found and closed this way already.
- **The plane boundary**: content belongs in the encrypted payload and never in
  metadata. An input that lands prompt text, a name or any personal data in a
  typed metadata field is a report, and `crates/trailryx-record/src/schema.rs`
  is the table it would breach.
- **Erasure**: after a **completed** `forget`, no path recovers the payload. A path
  that does is a report, and the hostile suite in `crates/trailryx-erasure/tests/`
  is where a new one belongs.

  "Completed" is load-bearing and was added on 30 July 2026. Every real key
  custodian schedules destruction rather than performing it: AWS KMS waits 7 to 30
  days and GCP Cloud KMS 30 by default, and both let an operator cancel throughout.
  So `Forgotten::is_complete()` can be false, the erasure record says `Held` rather
  than `Allowed`, and during that window the payload is **unreadable and not
  erased**. A `forget` that reported a scheduled destruction as a finished one would
  be a report; so would a path that reads a payload whose key the custodian has
  already shredded.
- **The key custodian's own files**: `trailryx_crypto_aws::PersistedKeyProvider` keeps
  one file per key-encryption key in a directory, and that directory is the whole
  secret. Each file is sealed with AES-256-GCM under a key derived from an
  operator-supplied 32-byte root by HKDF-SHA-384 and bound to the key id. A way to
  recover a payload key from those files **without the root key** is a report, and so
  is a way to make a destroyed key open again: a destroyed id must never be reissued,
  and a file that will not read back must never be read as an absent one, because
  absent is the only state that mints a fresh key pair.

  Two things about this are deliberate and are not findings. **The root key is in the
  process's memory while it runs**, so an attacker who has the process has every key
  that process can read; moving custody into an HSM or a key management service is
  what changes that, and this repository has no such adapter. And **a rename unlinks
  an inode rather than overwriting blocks**, so destroying a key does not sanitise the
  medium; what makes that survivable is that the blocks hold ciphertext under a key
  that was never written down. Set the directory to `0700` and the files to `0600`;
  the custodian asks for that and cannot enforce it.
- **The anchor**: a timestamp token in a pack must be about that pack's root. A
  token whose imprint is a different root and which the verifier does not report as
  BROKEN is a report, because the pack would then be describing its own evidence.
- **The offline verifier**: a pack it reports as VERIFIED must be internally
  consistent in every part it carries. A pack that passes while holding records
  nothing checked is a report.
- **The proof a reader is handed**: `trailryx_proof()` answers about the session that
  asked. A path by which one connection's verdict reaches another is a report, because
  a reader who trusts it takes an unproved answer as proved. That was live until 5
  August 2026, when one proof slot served every connection in the process;
  `crates/trailryx-sql/tests/it/wire.rs` is where a new case belongs.
- **The ingest gate**: an unauthenticated request that gets past
  `crates/trailryx-ingest/src/auth.rs`, or one that makes the server read a body
  before the gate has answered. The second is the subtler of the two and
  `crates/trailryx-ingest/tests/it/wire.rs` is where its cases live.
- **Denial of service on the ingest surface**: an input under a megabyte that costs
  disproportionate memory or time. The bounds are all in
  `crates/trailryx-ingest/src/config.rs` and `crates/trailryx-json/src/lib.rs`, each
  with the reason for its number next to it.

## What is deliberately weaker, and is not a finding

Stated here so nobody spends their time on it:

- **A cancelled destruction is not a defect in this store.** An operator with the
  custodian's credentials can undo a scheduled key deletion, and no software here
  can stop them. What the store must do is never claim the erasure finished while
  that is possible, and it does not. Making the window shorter, or irreversible, is
  a key-management policy decision and belongs in the custodian.
- **The AEAD and the key source shipped in-tree are stand-ins**, and say so:
  `Aead::is_validated()` returns false and `Vault::new` refuses them. A deployment
  is expected to supply a validated implementation behind that seam. Breaking
  `Sha384Ctr` is not a finding; a way to bypass the `is_validated` check is.
- **A published object read back by key rather than by version.** S3 Object Lock
  protects a version, so an actor with credentials can put a new version over the key
  and a reader that does not pin the version gets it. A path in this store that reads a
  published segment or manifest without its version token is a report.
- **An unauthenticated read of the trail over the Postgres port.** The facade's
  startup handler consults the deployment's `AuthProvider` for `Action::Query`, a
  routable bind with no provider refuses to start, and a poisoned provider denies for
  ever. A way past any of those is a report. Note that
  `datafusion_postgres::serve` does no authentication at all, which is why it is not
  used; a deployment that calls it directly has built its own hole.
- **The SQL read surface does not filter rows, per principal or per tenant.** This is
  the one on this list a deployer is most likely to assume the other way round, so it
  is stated at length. Authorisation on the Postgres port is a single decision at
  connect time: authenticate the credential, then `Action::Query` against a scope
  string fixed when the server was built. Past that door, **every authenticated client
  reads every record in every segment that server registered**, whatever the `tenant`
  field on those records says. Nothing on the read path takes a principal or a tenant:
  not `RecordTable::scan`, not the pushdown planner, not `records_as_of`,
  `causal_closure` or `journal`. A `WHERE tenant = ...` is a predicate the client
  chose and can leave out.

  **The deployment model is therefore one server per scope**, and separating two
  tenants means two servers, two ports and two sets of segments. The tests in
  `crates/trailryx-sql/src/server.rs` showing two gates with different scopes refusing
  each other's principals are two servers in one test; they are not one server keeping
  two tenants apart, and reading them as tenant isolation is the mistake this entry
  exists to prevent. A client reading another tenant's rows through one server is
  therefore not a report, it is this design. A way past the door itself is.
- **Raw journal access is a server-wide build flag, not a per-principal grant.**
  `Session::with_raw_access` decides once, for every client that will connect. The
  architecture asks for `Action::ReadMetadata` to be requested separately from the
  deployment's `AuthProvider`, and it is not: the only `authorize` call on this
  surface carries `Action::Query`. A deployment that wants raw access for one auditor
  and not for everybody else runs a second server for that auditor.
- **`trailryx_proof()` races within one session.** It reports the last answer on the
  session, and a second statement between a query and the proof that asks about it
  overwrites the slot, so a client pipelining statements or sharing one connection
  between two tasks can read a verdict about the wrong query **of its own**. Reading
  the proof immediately after the answer is what makes it true. Across connections
  there is no race at all and a case where there is one is a report, above.
- **A path that gets SQL past `trailryx_sql::gate`.** A statement kind the gate lets
  through that can name a filesystem path, or a way to reach `SessionContext::sql`
  without the gate, is arbitrary local file read on the store's host and is the most
  serious report this crate can receive. `crates/trailryx-sql/src/gate.rs` states what
  is allowed and why each one is.
- **The SQL facade has 297 transitive dependencies, and everything else has none.**
  `trailryx-sql` took DataFusion and the Postgres wire protocol on 30 July 2026. A
  vulnerability in one of those crates is a real report and `cargo audit` in CI is
  where it should surface, but it is a vulnerability in the facade and not in the
  store: the gate proves the core builds and passes its tests with the facade absent,
  and `trailryx-verify` still depends on nothing at all. A report that a facade
  dependency reaches the core is a report about the boundary, which is the more
  serious kind.
- **The HTTP listener has no TLS.** That is the honest configuration for a listener
  built with no dependencies, and it says so at startup. On a routable bind the
  credential is readable on the wire, so a routable bind belongs behind a terminating
  proxy.
- **The default in-tree `AuthProvider` is one shared secret.** `bearer::SharedSecret`
  authenticates a fleet, not an agent, and says so. The agent-token door
  (`agent_door::AgentTokenDoor`, opt-in with the `--agent-token-*` flags) authenticates
  each agent by its own vouchryx token and proof, and refuses a record that names any
  other agent. A way past either gate, or a record written under an agent other than
  the one whose token carried it, is a report; the fact that one secret is one
  identity is not.
- **The agent-token door has no revocation list and a per-process replay cache.** A
  token is good for its five minutes once issued, and a proof used at one process
  can be presented once more at another inside its sixty seconds. Both are stated
  limits, not reports; a proof accepted twice by one process is a report.
- **No gRPC.** OTLP over HTTP is the specification's default protocol. That is written
  in the list of what is unfinished in `docs/design.md`.
- **An RFC 3161 anchor is trusted by a pinned key, not by a certificate chain.** No
  path building, no revocation, no extended key usage, no validity windows. A way to
  make a token verify under a key that did not sign it is a report; the absence of
  chain validation is not.
- **The offline verifier reads a timestamp token and does not verify its signature.**
  It checks the token commits to the pack's root and says so. A token whose imprint is
  another root and which the verifier reports as anything but BROKEN is a report; the
  unchecked signature is stated in the verifier's own output.
- **Signing is done by an external signer.** This repository contains no signing
  code on purpose; the tests drive OpenSSL as a subprocess.

## Supported versions

Pre-1.0 and moving. Only `main` is supported. The record format is frozen and
versioned, so a pack written by an older commit still verifies.
