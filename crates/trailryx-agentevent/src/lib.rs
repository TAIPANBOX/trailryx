//! The estate's shared agent-event envelope, mapped into records.
//!
//! One JSON object per event, NDJSON when batched, `taipanbox.dev/agent-event`
//! v0.1, v0.2, v0.3 or v1.0 (see [`SCHEMAS`]). It is the format the other products in this estate already emit,
//! and the reason it needs no format change here is that the two were designed
//! against the same identity grammar: an `agent://<trust-domain>/<path>` URI, a
//! run, a delegation chain in `on_behalf_of`, and an event type. A record already
//! carries every one of those.
//!
//! This is a mapper and nothing else. It sits beside `trailryx_otlp::map_span`,
//! obeys the same two rules, and shares its shape deliberately so that a reviewer
//! can read them together.
//!
//! # Rule one: the plane boundary
//!
//! A member goes into a typed metadata field **only if it parses into one**.
//! Everything else goes to the payload plane: `data` is free-form by
//! specification and routinely carries prompts and personal data, `source` and
//! `prev_hash` have no typed home in a frozen record, and a member this version
//! has never seen is by definition something this version cannot classify. None
//! of them is dropped and none of them is promoted.
//!
//! # `delegation_proof` is typed metadata, and that took a format version
//!
//! SPEC 5.2's `delegation_proof` records that the `on_behalf_of` chain was
//! PROVED by an RFC 8693 token. It is TYPED here, beside the chain it
//! qualifies.
//!
//! It was in the payload plane until 2026-08-27, and that was a real defect:
//! the chain is typed and kept, a per-event key erases the payload plane, and
//! 5.2 reads a chain with no proof beside it as NOT proven. So a routine
//! erasure turned a proven chain into an unproven one, silently, in the store
//! whose whole claim is that nobody can quietly alter what it holds. 5.2 spends
//! a MUST on exactly that downgrade.
//!
//! Fixing it needed `RECORD_V2` and a format version, because `RECORD_V1` was
//! frozen. The migration is in the READER and nothing on disk was rewritten: a
//! store whose claim is tamper-evidence cannot rewrite its own history to add a
//! field, and one that did would be indistinguishable from the tampering the
//! chain exists to catch.
//!
//! A proof missing a member is not a weaker proof, it is an unreadable one. It
//! goes to the payload plane WHOLE and the typed field stays empty, which is
//! the same rule the chain itself follows one member up.
//!
//! # Rule two: strict at the ingest door
//!
//! Invariant 23. `trailryx-journal` reads identifiers back with the lax
//! constructor because it wrote them; anything arriving from outside is parsed
//! with the strict one. An envelope is outside, so `agent_id` goes through
//! [`trailryx_record::AgentId::parse_strict`] and every principal in
//! `on_behalf_of` through [`trailryx_record::PrincipalId::parse_strict`]. A
//! producer that sent `billing` where `agent://acme.example/billing` was meant is
//! refused here and would have been stored by the journal's own constructor.
//!
//! The trust domain is the operator's, never the wire's, which is the same rule
//! `trailryx_otlp::MapperConfig` enforces by construction. It cannot be enforced
//! that way here, because the identifier arrives whole rather than being built
//! from a name, so it is enforced by comparison: an `agent://` in somebody else's
//! trust domain is refused rather than recorded. One valid producer could
//! otherwise write records about every agent in the estate.
//!
//! The comparison runs after the type is read, not before, because
//! [`Rejection::ForeignTrustDomain`] holds a cursor on the premise that the same
//! bytes would map under a different domain, and that is only true of a type this
//! reading maps. A type refused by name is refused under every domain, and it is
//! counted as that. Every type this reading maps is compared exactly as before.
//!
//! # What is mapped, and what is refused by name
//!
//! An event type becomes a [`trailryx_record::EventType`] only where the record
//! vocabulary has a true home for it. The rest are refused and counted, for the
//! reason `map_span` gives about an unknown operation: **a wrong event type is
//! worse than a missing record, because it is believed.** The registry in
//! `agent-passport/SPEC.md` §6.2 grows within a source without a schema bump, so
//! this table is a reading of it on a date rather than a closed set, and
//! [`MAPPER_VERSION`] says which reading produced a record.
//!
//! Refused today, each because the record vocabulary has no honest home for it
//! rather than because nobody got to it: `mcp_drift`, `sustained_loop`,
//! `fanout_explosion`, `run_stalled`, `crypto_finding`, `crypto_drift`,
//! `policy_violation`,
//! `evidence_signed`, `eval_run`, `quality_score`, `quality_drift`, `slo_burn`,
//! `sim_run`, `sim_finding`, `blast_radius_measured`, `console_command`,
//! `policy_updated`, `taint_raised`, `delegation_issued`, `delegation_denied`,
//! `delegation_revoked`, `anomaly_triaged`, `anomaly_explained`,
//! `anomaly_accepted`, `anomaly_dismissed`, `budgets_set`, `forecast_frozen`,
//! `explainer_published`, `sprint_planned`, `agent_hired`, `agent_rebriefed`,
//! `agent_state_changed`, `agent_removed`, `agent_transferred`,
//! `generated_estate_replaced`, `option_refused`, `option_applied`,
//! `decision_requested`, `cadence_set`, `crew_ran`, `plan_asked`,
//! `anomaly_hinted`, `typed_answer`, `typed_unanswered`, `typed_refused`,
//! `calibration_drift`, `chain_broken`, `chain_unchained`, `chain_restarted`,
//! `witness_stream_rewritten`, `witness_stream_truncated`,
//! `witness_chain_restarted`, `witness_checkpoint_invalid`,
//! `witness_checkpoint_unsigned`, `witness_root_missing`,
//! `witness_root_equivocated`, `key_rotated`, `key_revoked` and
//! `agent_assertion_refused`.
//!
//! They are seven kinds and the sentence that used to cover them named one.
//! Most are a finding or an observation about infrastructure rather than a
//! decision an agent took (`run_stalled`, the control plane's finding that a
//! run stopped calling, registered 2026-09-18, is the newest of those: the
//! silence is the Cloud's observation, not something the agent did). The last three are the other kind: an operator acting
//! ON the stack, a console command, a policy rewritten through the
//! policy-as-code API, or a console's generated estate replaced with real
//! charges by a person (`generated_estate_replaced`, costcrew), each a decision
//! and simply not an agent's. This store's subject axis is `agent_id`, every
//! trail hangs off it, and all three arrive carrying a synthetic identity
//! naming an API or a console rather than an agent
//! (`agent://wardryx.internal/admin/policy-api` for `policy_updated`).
//! A record filed under that subject would put an administrator's action in
//! the trail of an agent that does not exist.
//!
//! `policy_updated` is the one worth pausing on, because refusing it is
//! genuinely uncomfortable and the discomfort is the useful part. "Somebody
//! changed the rules" is exactly the kind of thing an auditor asks about, and
//! this store's whole claim is that it holds what happened in a form nobody
//! can quietly alter. What makes the refusal right anyway is the same thing
//! that makes it uncomfortable: the change was not made by an agent and is not
//! about one, so recording it here would mean either inventing a subject or
//! filing it under a subject that names an API. The event is not lost. It is
//! on the shared bus with its own hash chain, and heraldyx mails on it. What
//! this store declines to do is claim it as part of some agent's history.
//!
//! It was neither mapped nor named here until 26 August 2026, which is a
//! different thing from being refused: an unnamed type is refused as
//! `UnknownType` and counted with every other unknown, so a reader could not
//! tell a decision from an omission. It was an omission. `estate-gates` C8
//! now compares the registry against these two lists and reports a registered
//! type that appears on neither.
//!
//! The twenty from costcrew are the fourth kind. Thirteen arrived when costcrew was
//! registered in SPEC 6.2 on 28 August 2026, three more, `option_refused`,
//! `option_applied` and `decision_requested`, followed it from
//! TAIPANBOX/costcrew#23, two more, `cadence_set` and `crew_ran`, followed it
//! from TAIPANBOX/costcrew#28, one more, `plan_asked`, followed it from
//! TAIPANBOX/costcrew#37, and one more, `anomaly_hinted`, followed it from
//! TAIPANBOX/costcrew#108. All are about a PRACTICE rather than a run: a
//! finding was triaged, an agent was hired, a sprint was planned, an option
//! was stamped, a cadence switch was flipped, a supervisor was asked to plan
//! with a model. That producer argues the refusal itself, in
//! `internal/stack/vocabulary.go`, and argues it the right way round: the
//! shared vocabulary is about a RUN, a budget checked, a policy decided, a
//! tool called, and inventing an equivalent for a roster change, a document
//! review, a console switch or a console's own call to a model would be a
//! false claim in a record somebody audits, a console-internal workflow step
//! with no AI Act record-keeping meaning of its own. An agent being hired is
//! not a policy decision. A sprint being planned is not a tool call.
//! `crew_ran` is the nearest of the twenty to a run this store would
//! recognise, a clock-driven pass over a roster of tasks, and it is still
//! refused on the same argument the others are: it names a sprint and a
//! cost, never one agent's own `run_id`, so filing it under any single agent
//! would assert a subject the event does not carry. `plan_asked` is the
//! nearest of the twenty to a tool call, one metered request through a
//! gateway, and it is refused on the same ground: the request and its price
//! are the console's own, made under the supervisor's per-task guard, and
//! the plan it returns is priced and offered, never run, by this event
//! alone. costcrew names the kinship itself: `decisionRequested` is written
//! as a `sprint_planned`-style event, on purpose.
//!
//! `anomaly_hinted` is the newest of the twenty, and it sits between this
//! kind and the fifth below. It is the console recording that it asked
//! typryx for a typed hint about an anomaly before an analyst works it, and
//! what came back: a class and its probability, or the reason there is none.
//! A hint decides nothing, moves no anomaly and is no agent's act. It is
//! written under the console's own detector identity with no `run_id`, so
//! there is no run to file it under, and whatever decision it might inform
//! reaches the bus later as the stamp that applies an option. It is the
//! fifth kind's argument seen from the asking side: an answer to a question
//! is not the decision, and the decision is recorded by whoever makes it.
//!
//! Two of that console's types are NOT here, and the difference is the whole
//! point of the split: it renames `anomaly_detected` to `spend_spike` and
//! `guard_passed` to `budget_threshold` on the way out, because those two ARE
//! the shared thing found the same way. Both are mapped below, and the original
//! travels in the payload under `costcrew_type` so a reader can still tell
//! which of that console's decisions produced the record.
//!
//! It also considered `budget_exhausted` and rejected it, which is a refusal
//! worth knowing about from this side: that type maps here to a DENIED verdict,
//! and the console denies nothing. Every `budget_threshold` it emits carries
//! `enforced: false`, stamped by the translation rather than by the caller, so
//! nothing it writes can put a refusal that never happened into this record.
//!
//! The last three are the third kind, and they are the hardest refusal in this
//! table because they are so nearly mappable. A delegation IS a decision, it IS
//! about an agent, and after TAIPANBOX/vouchryx#3 it names a real one: the
//! actor that received the authority. `Allowed`, `Denied` and `NotApplicable`
//! were each the obvious verdict for one of the three, and the mapping was
//! written before this paragraph was.
//!
//! What refuses them is one line of this reader's own contract, and it is
//! structural rather than a matter of taste: **a record names a run.** An RFC
//! 8693 exchange has none. A token is minted BEFORE a run, or between two of
//! them, so `run_id` is absent from every event vouchryx writes and there is no
//! honest value to supply. `NoRunId`'s own doc says why inventing one is worse
//! than refusing: it would put unrelated events in a single run.
//!
//! So the delegation trail lives on the bus with its own hash chain, and this
//! store declines to claim it as part of a run that did not exist yet. The
//! nearest thing this store CAN hold is what the agent then did with the
//! authority, which arrives as ordinary events carrying `on_behalf_of`, and
//! that chain is the join a reader wants: from a record here, back to the
//! delegation that permitted it, by jti and by chain rather than by run.
//!
//! Naming them costs a reading. They were unnamed until 26 August 2026 and were
//! therefore refused as `UnknownType` and counted with every other unknown,
//! which is the omission this passage above describes rather than a decision.
//!
//! The four from typryx are the fifth kind, registered in SPEC 6.2 on 25
//! September 2026 when that service joined the estate. Three are a service's
//! answer to a question an agent asked, a probability over named options, or
//! its refusal to give one; none is a decision the agent took. The decision,
//! if there is one, is made later by whatever reads the probability, and it
//! reaches this store as that reader's own event. They also fail the rule the
//! delegation paragraph above rests on, that a record names a run: a typed
//! question carries a run only when its caller passed one, so most would
//! arrive with no honest run to file them under. When the question travels
//! through the gateway's MCP broker the call is already recorded there as a
//! tool call against the agent that made it, and mapping the answer as well
//! would record one act twice. The fourth, `calibration_drift`, is a finding
//! about a template and a model over many answers, the first kind above.
//!
//! The three from `agent-conform` and the seven from `keyryx` are the sixth
//! kind. agent-conform's first two were registered in SPEC 6.2 when
//! `agent-conform watch-dir` was added and its third with the checkpoint
//! sidecar; keyryx's seven were registered on 18 October 2026, when its witness
//! began writing them. A verifier's or a witness's finding about a stream is not
//! a decision an agent took: `chain_broken` says a `prev_hash` in somebody's
//! event file does not match the line before it, `chain_unchained` says a file
//! carries events and not one `prev_hash`, so nobody can verify it, and
//! `chain_restarted` says a stream's chain began again at a line that does not
//! continue the one before it. keyryx's seven are the same kind of finding made
//! by an independent witness: three about a stream (`witness_stream_rewritten`,
//! `witness_stream_truncated`, `witness_chain_restarted`), two about its
//! checkpoint sidecar (`witness_checkpoint_invalid`,
//! `witness_checkpoint_unsigned`) and two about a root (`witness_root_missing`,
//! `witness_root_equivocated`). All ten are about a file on a box. None names a
//! run, and each carries the synthetic identity of its producer rather than an
//! agent (`agent://keyryx.internal/witness` for every witness finding, with
//! `data` naming the stream or tenant it concerns), which is the subject-axis
//! problem the paragraph on `policy_updated` describes. This store seals what
//! agents decided, and a chain the verifier could not follow, or a stream the
//! witness saw change, is a reason to look at the stream, not an entry in
//! anyone's history. Neither is lost. agent-conform's finding is on the shared
//! bus with its own hash chain, where the notifier and the console already read
//! it. keyryx writes its findings to its own stream on the bus,
//! `keyryx.ndjson`, and what the witness vouches for reaches this store by
//! another door: the signed attestations a pack carries for the root they name
//! (invariant 46).
//!
//! keyryx's custody writes the other two keyryx types, `key_rotated` and
//! `key_revoked`, into a stream of its own, `keyryx-custody.ndjson`, under
//! `agent://keyryx.internal/custody`. They are the operator kind, the kind of
//! `policy_updated`: somebody on the machine rotated or revoked a signing key
//! through custody's admin socket, a decision about the stack and not one an
//! agent took, filed under a synthetic identity naming custody rather than an
//! agent. They are refused by name for that reason. Neither is lost: both stay
//! on the bus, with their own hash chain, where the notifier mails about them,
//! and custody's use log holds each change.
//!
//! Both producers stamp `taipanbox.dev/agent-event/v1.0`, which [`SCHEMAS`] has
//! listed since reading 114. A line from either is therefore read, its subject
//! and its type are checked, and the ten are refused by type. Naming the ten
//! here records the decision about the types, and accepting v1.0 is what SPEC
//! 6.4.1 asks of a consumer. Before 114 a line from either was counted as
//! [`Rejection::UnknownSchema`] before its type was read, and that counter is
//! not a record of what those producers decided.
//!
//! `agent_assertion_refused` is the seventh kind, in SPEC 6.2's wardryx row as
//! read on 18 October 2026, and it is the one this vocabulary came nearest to
//! taking, because it already has a type for the question it answers. wardryx
//! refused a request whose key named an agent the key may not speak for, with a
//! 403 and no decision, and "was this identity questioned, and when" is what
//! `IdentityFinding` was cut for. It is refused because a record needs a subject
//! and a run, and this event offers each only where this reader may not take it.
//!
//! The envelope's subject is `agent://wardryx.internal/auth/agent-binding`, the
//! producer's own binding check, chosen so that the attempt is not attributed to
//! the agent it was made in the name of. A record under it is the subject-axis
//! problem `policy_updated` has, in a trust domain that is the producer's rather
//! than the operator's. The agent the request named, and the run it claimed, are
//! in `data` as `asserted_agent_id` and `asserted_run_id`, and moving them out of
//! `data` into the subject is the one move [`Rejection::ClaimedSubject`] exists to
//! refuse: the identifier was chosen by the key that was refused, the one party
//! with no standing to choose the subject of a record about its own refusal, and
//! the subject is the field this store can never take back. The envelope carries
//! no run at all, and `/v1/filter-tools` does not require one even in `data`.
//!
//! So a mapping would have to promote members of `data` into the metadata plane
//! or invent a run, and this reader does neither for any type. Either way out is
//! a decision rather than a reading: a producer that sends a subject and a run
//! this door can take as they are, or a rule that reads `data` for one type. The
//! event is not lost meanwhile: it is on the bus in wardryx's own hash chain.
//!
//! # Three that map onto a type already here
//!
//! `agent_risk` (idryx) reads as [`trailryx_record::EventType::IdentityFinding`]
//! and `tool_call_cancelled` and `tool_call_outcome` (tokenfuse) read as
//! [`trailryx_record::EventType::ToolCall`]. None is one more finding or one
//! more call, and the verdict says so: all three carry one, where
//! `identity_finding` and `tool_call` carry none. `call_id`, the level and the
//! outcome stay in the payload plane, so the join between a call and what
//! became of it is made there.
//!
//! All three need a run, as every record does. `agent-passport`'s example
//! `agent_risk` line carries no `run_id` and is counted as
//! [`Rejection::NoRunId`]; idryx stamps one on each line it writes, naming the
//! process that wrote it, which is the reading `run_id` already has for
//! `identity_finding`.
//!
//! idryx writes `agent_risk` to a stream of its own, `idryx-risk.ndjson`.
//! Nothing here derives a source from a file name: `trailryx-node events` reads
//! the file it is given, and `source` travels in the payload.
//!
//! # The two that got types of their own, and what that cost
//!
//! `alert_sent` is heraldyx saying it mailed a person about a run. It is not a
//! decision either, and it was refused here until 6 August 2026 for exactly that
//! reason. What made it different from the sixteen above is that it is not a
//! finding about infrastructure: it is an event in the run's own history, with a
//! subject, a time and an auditor's question attached to it ("when was this
//! escalated, and to whom"), and no other event type can answer that question
//! without saying something untrue about what happened. So the owner took the
//! other way out of the two this paragraph used to name, and the record
//! vocabulary grew an eleventh type,
//! [`trailryx_record::EventType::NotificationDispatched`].
//!
//! That paragraph also used to say the new type would be a format version under
//! invariant 7. It is not, and the difference was worth measuring rather than
//! assuming: invariant 7 forbids **redefining a field in place**, and an appended
//! discriminant redefines nothing. Every code ever written still decodes to the
//! name it was written as, and a build older than the eleventh code refuses it by
//! name instead of reading it as something else. The reasoning and the runs are in
//! the pull request that added it.
//!
//! `identity_finding` earned the twelfth type on 10 August 2026 on the same
//! argument, sharpened. None of the eleven was true of it either, and what
//! separated it from `crypto_finding` and `sim_finding`, which are still refused,
//! is that this store's subject axis is `agent_id`: a doubt about the identity
//! behind a trail conditions how an auditor reads every other record about that
//! subject, and no other type answers "was this identity questioned, and when"
//! without saying something untrue. The reasoning is on
//! [`trailryx_record::EventType::IdentityFinding`] itself.
//!
//! Extending the table further still means one of the same two things, and the
//! second is still refused here: a new event type, which is the owner's decision,
//! or mapping a finding onto a decision, which is not.
//!
//! # A measurement over a population is not an event in a run
//!
//! `slo_burn` is verdryx computing an error budget over one of four service level
//! indicators: a target, the observed ratio of good runs over eligible ones in a
//! window, a Wilson interval around it, how much budget is left and how fast it is
//! going. It is refused, and it is the entry on that list whose refusal has to be
//! argued rather than asserted, because the two types this vocabulary has grown
//! were both grown for a plane in this estate reporting about an agent, which is
//! what verdryx is doing here. "It came from another product's plane" stopped
//! being an answer on 6 August 2026.
//!
//! Neither was grown because a finding deserved a record. Each is an event in ONE
//! RUN'S OWN HISTORY, carrying a subject this store is built around, a time, and
//! an auditor's question no other type answers without saying something untrue. A
//! burn has neither half. It is computed after the fact, by a third party, over a
//! POPULATION of runs across a window, and the answer belongs to the population
//! rather than to any run in it. A record has to name one run and one subject, so
//! recording a burn would fasten a ratio measured over a fleet to whichever
//! `agent_id` and `run_id` the line happened to carry, and assert about that agent
//! something the measurement does not support. The producer says as much itself:
//! the event carries the identifier the ratio was grouped on, `agent_id` or
//! `key_id`, which is a grouping choice rather than a property of any one run.
//!
//! There is no adjacent type to fall back on, and each candidate says more than
//! happened. `BudgetCheck` is money and would assert that spend was metered, when
//! what was measured is a rate of good outcomes. `StoreEvent` is this store
//! speaking about itself, and a burn is arithmetic somebody else did.
//! `PolicyDecision` is the worst of the three, because it would read as an
//! enforcement and **nothing is enforced**: verdryx computes the budget and says
//! so, it writes no policy, demotes nobody, and what to do about a spent budget is
//! a person's decision taken somewhere this record plane does not reach. A record
//! implying otherwise would be this store asserting a consequence that does not
//! exist.
//!
//! One thing about the counter, since the refusals here are meant to be read.
//! Only two triggers reach the bus at all, `exhausted` and `fast_burn`. Severity
//! is fixed per type across this estate, so one type is one paging band, and a
//! slow burn (the budget will be gone by Friday) is deliberately not an alert: it
//! stays in verdryx's own report and its JSON, where a dashboard reads it. So a
//! run of this stream that turns away N lines of this type turned away N budgets
//! already gone or going fast rather than N windows computed, and a quiet
//! `unknown_type` counter is not the same fact as a healthy fleet.
//!
//! # Money held for a person, and released by one
//!
//! `call_retained` and `retained_closed` joined SPEC 6.2 on 12 October 2026 and
//! are mapped rather than refused (`@decided 2026-10-12`: both go on the bus, and
//! this store seals both). They are a pair. The gateway reports that a call's
//! answer never came back, so its run and unit reservations stay outstanding
//! until a person closes them; later a person closes one with evidence, an
//! observed cost or no charge, after a passkey assertion in the operator console.
//!
//! Both read as `BudgetCheck`, with every other money line tokenfuse writes, and
//! the verdict is what tells them apart: `Held` while nobody has decided what the
//! money was, `NotApplicable` once the hold is lifted, which is the verdict and
//! the band `taint_cleared` takes for lifting a policy constraint. Neither names
//! an error code, because nobody knows why the answer never came.
//!
//! What makes them mappable where `console_command` and `slo_burn` are not is the
//! subject axis. Both carry the real `agent_id` and `run_id` of the call that held
//! the money, so the record is filed under the agent whose run it is and nothing
//! is invented. The person who closed it is absent from the event by the
//! producer's design: the gateway verifies a token, not a person, and the
//! person's principal is in the console's own `console_command`, which this store
//! refuses. A reader who wants both joins them on the bus by `reservation_id`.
//!
//! Everything about the money stays in the payload plane: the reservation, the
//! amount held, the amount settled, the evidence kind, the model and above all
//! `evidence_ref`, a person's free text that can name anyone. `cost_micros` and
//! the basis stay empty on purpose, by the same rule as every other `data`
//! member: a reservation is not a cost, and a settled amount is a person's word
//! rather than a figure this store can stand behind.

pub mod time;

use std::collections::BTreeSet;
use std::fmt;

use trailryx_contracts::ingest::{Cursor, Ingest, MetaDraft, PayloadPart};
use trailryx_json::{Event, Limits, Reader};
use trailryx_record::{
    AgentId, Basis, ErrorCode, EventType, IssuerId, KeyThumbprint, MapperVersion, PayloadClass,
    PrincipalId, RunId, Severity, TenantId, Timestamp, TokenId, Untrusted, Verdict,
};

/// Which reading of the registry produced a record.
///
/// It moves when the table below does. The registry is documented as growing
/// within a source without a schema bump, so a record has to say which reading of
/// it was in force when the record was written, exactly as an OTLP-sourced record
/// says which reading of the GenAI conventions was.
///
/// 102 is the reading that maps `alert_sent`. Records written by 101 are not
/// wrong and are not migrated: they were produced by a reader that had no event
/// type for a dispatched notification, so a line it refused stayed a counted
/// refusal rather than becoming a record, and this field is how somebody reading
/// the store years from now can tell that apart from a run in which nothing was
/// dispatched.
///
/// 103 is the reading that maps `identity_finding` and refuses a claimed subject
/// by name. The same reasoning applies twice over here, because the cursor
/// commits past refused lines: every identity finding written before this
/// reading deployed stayed a counted refusal and will not be re-read. The trail
/// of identity findings starts at 103, and this field is what says so rather
/// than leaving a reader to conclude the identity plane was quiet.
///
/// 104 is the reading that maps `dependency_failed`, and it is the first entry in
/// the table that is about the box rather than about the agent. The 103 argument
/// applies again and it bites harder here, because of what the type is: a
/// dependency failure written before this reading deployed stayed a counted
/// refusal, the cursor committed past the line, and it will not be re-read. So the
/// trail of the estate's own outages starts at 104, and a reader who finds nothing
/// before it is looking at a reader that could not map them rather than at a period
/// in which nothing broke. That distinction is the whole reason this field exists,
/// and it matters more for an outage than for anything else in the table: silence
/// is what an outage looks like from the outside anyway.
///
/// 105 is the reading that maps `taint_shadow` and refuses `taint_raised` by
/// name. The 103 argument applies once more, and this time it cuts in a
/// direction worth stating: a shadow verdict written before this reading
/// deployed stayed a counted refusal, so the trail of actions the firewall
/// PERMITTED starts at 105. A reader who finds none before it is looking at a
/// reader that could not map them, not at a fleet in which no dangerous action
/// was ever let through. Anybody comparing a shadow week against an enforced
/// one across that boundary would otherwise conclude that enforcement had
/// stopped things nothing had ever permitted.
///
/// 111 is the reading that maps `breaker_shadow`. The 105 argument, one type
/// over: a shadow finding of the Breaker written before this reading was an
/// unknown type, refused and counted, so the trail of calls the budget would
/// have refused and the gateway let through starts at 111. Before it, a reader
/// comparing a shadow week against an enforced one had `breaker_tripped` on one
/// side and nothing on the other, which is not "nothing happened" but "nothing
/// could be written down".
///
/// 112 is the reading that maps `call_retained` and `retained_closed`, the
/// gateway's money held for a person and a person releasing it. The same
/// argument, about money this time: a retained call or a closure written before
/// this reading was an unknown type, refused and counted, and the cursor moved
/// past it, so the trail of money waiting on a person starts at 112. A reader
/// who finds no hold before it is looking at a reader that could not write one
/// down, not at a gateway that never lost an answer.
///
/// 113 is the reading that maps `dlp_shadow`, the DLP scanner's finding on a
/// prompt the gateway let through (agent-passport SPEC 6.2, 2026-10-14), the
/// `taint_shadow` and `breaker_shadow` reading for a third family. The same
/// argument once more: a shadow DLP finding written before this reading was an
/// unknown type, refused and counted, so the trail of prompts that carried a
/// secret or personal data to a provider starts at 113.
///
/// 114 is the reading that accepts `taipanbox.dev/agent-event/v1.0` (SPEC 6.4.1).
/// Nothing about the registry moved: the change is at the door. A line stamped
/// v1.0 was counted as [`Rejection::UnknownSchema`] before its type was read,
/// so every v1.0 line that maps under this reading is one an earlier reading
/// never wrote a record for. The trail of v1.0 events starts at 114, and a
/// reader who finds none before it is looking at a reader that could not read
/// the schema, not at producers that were silent. The lines that stay refused
/// do not change: the ten types the module doc names are refused by type under
/// this reading as they were counted before it.
///
/// 115 is the reading that maps `approval_expired` and `approval_withdrawn`,
/// registered under wardryx in SPEC 6.2 on 14 November 2026, when a hold gained
/// an end other than a person's decision. Both were unknown types before it,
/// refused and counted, so a hold that closed by its lifetime or by its own agent
/// left its `Held` record with no closing record until 115. `approval_expired`
/// reads as a timeout (`Failed`, `Timeout`) and `approval_withdrawn` as no
/// verdict (`NotApplicable`); neither is a denial.
///
/// 116 is the reading that maps two tokenfuse types registered in SPEC 6.2 in
/// November 2026: `rate_limited`, the gateway answering 429 because a key went
/// over its own requests-per-second or concurrency limit, and `price_fallback`,
/// a call priced from the fallback rates because its model is not in the price
/// book. Both were unknown types before it, refused and counted, so the trail of
/// calls refused for a key's rate and of calls priced by a fallback starts at
/// 116. A reader who finds none before it is looking at a reader that could not
/// write them down, not at a gateway that never limited or never guessed a price.
///
/// 117 is the reading that maps `agent_risk`, `tool_call_cancelled` and
/// `tool_call_outcome`, registered in SPEC 6.2 on 29 December 2026. All three
/// were unknown types before it, refused and counted, and the cursor moved past
/// them, so the trail of risk levels and of cancelled or unanswered tool calls
/// starts at 117. No record type or wire code was added: a build that reads
/// records from before this one reads these.
pub const MAPPER_VERSION: MapperVersion = MapperVersion(117);

/// The one subject agent-passport SPEC 6.2 reserves for a caller that named no
/// agent (2026-10-14), e.g. a key scan TokenFuse refused for its client key.
/// It is refused here as [`Rejection::NoAgent`], which is the fact: the line
/// names no agent, and the trust domain under `.invalid` is no tenant's, so it
/// must not read as [`Rejection::ForeignTrustDomain`], the refusal that holds a
/// cursor (invariant 42) and sends an operator to fix `--trust-domain`.
pub const UNIDENTIFIED_CALLER: &str = "agent://unidentified.invalid/caller";

/// The schema values this reader accepts.
///
/// v0.1 and v0.2 because the specification says a consumer MUST accept either
/// and an emitter on v0.1 is under no obligation to move. They differ only in
/// whether `source` is a closed enum, and `source` is not a field this mapper
/// decides anything from.
///
/// **v0.3 is here so a claim can be REFUSED BY NAME rather than by encoding.**
/// It is the version an observer stamps when `agent_id` carries a subject a
/// process asserted about itself (SPEC 3.3, 6.4), and accepting it is not a
/// MUST. Refusing it at [`Rejection::UnknownSchema`] would have been defensible
/// and was rejected: that counter is shared with typos, a future v0.4 and
/// foreign formats, so an operator reading it diagnoses producer drift, and the
/// one fact worth surfacing, that N processes claimed identities, would be
/// invisible.
///
/// Accepting a version is not a promise to record its traffic. It is the
/// statement that this reader knows what the version means, and this one now
/// does: see [`Rejection::ClaimedSubject`].
///
/// **v1.0 is here because SPEC 6.4.1 asks a consumer to accept it.** It is
/// v0.3's shape with the version string changed, so nothing about how a line is
/// read depends on which of these four stamped it. The refusal of a claimed
/// subject is therefore made on the subject and never on the version: it runs
/// after this gate for every value in the list, and a claim under v1.0 is
/// refused by name exactly as it is under v0.3. The gate is an exact match on
/// the whole string, so a version this list does not name, v1.1 included, is
/// still [`Rejection::UnknownSchema`].
pub const SCHEMAS: &[&str] = &[
    "taipanbox.dev/agent-event/v0.1",
    "taipanbox.dev/agent-event/v0.2",
    "taipanbox.dev/agent-event/v0.3",
    "taipanbox.dev/agent-event/v1.0",
];

/// What the operator asserts, because the wire cannot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeConfig {
    tenant: TenantId,
    trust_domain: String,
    /// `agent://<trust-domain>/`, built once so every line is compared against a
    /// value that was validated at startup rather than formatted per line.
    prefix: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    BadTrustDomain,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("trust domain does not form an agent identifier")
    }
}

impl std::error::Error for ConfigError {}

impl EnvelopeConfig {
    pub fn new(tenant: TenantId, trust_domain: &str) -> Result<Self, ConfigError> {
        // Validated by building one, so a misconfiguration fails when the
        // receiver starts rather than against live traffic.
        AgentId::parse_strict(format!("agent://{trust_domain}/probe"))
            .map_err(|_| ConfigError::BadTrustDomain)?;
        Ok(Self {
            tenant,
            trust_domain: trust_domain.to_owned(),
            prefix: format!("agent://{trust_domain}/"),
        })
    }

    pub fn tenant(&self) -> &TenantId {
        &self.tenant
    }

    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }
}

/// Why a line produced no record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    /// Not a JSON object, or not JSON at all.
    NotAnEnvelope,
    /// A `schema` this reader does not accept, or none at all.
    UnknownSchema,
    /// No `agent_id`, or one that is not an `agent://` URI. Strict, because this
    /// is the ingest door: invariant 23.
    NoAgent,
    /// An `agent://` in a trust domain this receiver does not serve.
    ForeignTrustDomain,
    /// An `agent_id` a PROCESS asserted about itself: `claimed:agent://...`,
    /// read out of AGENT_PASSPORT_ID by an observer (SPEC 3.3).
    ///
    /// **Refused because `agent_id` is the one field this store cannot take
    /// back.** It is mandatory, provable, committed into the immutable index
    /// roots and one of the nine unerasable fields, and its promise to hold no
    /// personal data is, in the schema's own words, contractual rather than
    /// technical: an operator asserts that the value space holds machine names,
    /// "not a natural person". Every party that authors an established
    /// identifier is under that contract. A claimed one is authored by the only
    /// party that is not: a process writes its own environment, and inside the
    /// permitted characters it can write a person's name, another
    /// organisation's agent, or an unbounded stream of fresh identifiers, every
    /// byte of which would land where erasure can never reach.
    ///
    /// There is no other home for it either. Fabricating a stand-in `agent_id`
    /// is what SPEC 6.1 forbids in as many words, and the payload plane cannot
    /// carry the subject because `agent_id` is not optional. `AgentId` is capped
    /// at 255 bytes while v0.3 allows 263, so a maximal claim cannot even be
    /// constructed as one: the type was never shaped for this.
    ///
    /// **The tenant comparison deliberately never runs on one.** Folding a
    /// foreign-domain claim into [`Rejection::ForeignTrustDomain`] would say a
    /// producer of ours is misconfigured and send somebody to check
    /// configuration, when the domain is whatever the process typed. And
    /// comparing the inner identifier would bound nothing: an attacker claims
    /// to be YOUR agent precisely when impersonating you.
    ///
    /// Nothing is lost silently. The finding stays in the producer's own
    /// journal, in Slack and in OTLP, and this counter says how many were turned
    /// away and why.
    ClaimedSubject,
    /// A `type` this reading of the registry does not map. Deliberately not
    /// mapped to something adjacent.
    UnknownType,
    /// No `run_id`, or one that is not a run identifier. A record names a run,
    /// and inventing one would put unrelated events in a single run.
    NoRunId,
    /// A `ts` that is not an RFC 3339 instant.
    BadTime,
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAnEnvelope => f.write_str("not an agent-event object"),
            Self::UnknownSchema => f.write_str("a schema this reader does not accept"),
            Self::NoAgent => f.write_str("no usable agent identifier"),
            Self::ForeignTrustDomain => f.write_str("an agent in another trust domain"),
            Self::ClaimedSubject => f.write_str(
                "a subject the process asserted about itself, not one the estate issued",
            ),
            Self::UnknownType => f.write_str("an event type this reading does not map"),
            Self::NoRunId => f.write_str("no run identifier"),
            Self::BadTime => f.write_str("no usable timestamp"),
        }
    }
}

/// What a stream cost, in records that do not exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Report {
    pub mapped: u32,
    pub not_an_envelope: u32,
    pub unknown_schema: u32,
    pub no_agent: u32,
    pub foreign_trust_domain: u32,
    pub claimed_subject: u32,
    pub unknown_type: u32,
    pub no_run_id: u32,
    pub bad_time: u32,
}

impl Report {
    pub fn note(&mut self, rejection: Rejection) {
        let slot = match rejection {
            Rejection::NotAnEnvelope => &mut self.not_an_envelope,
            Rejection::UnknownSchema => &mut self.unknown_schema,
            Rejection::NoAgent => &mut self.no_agent,
            Rejection::ForeignTrustDomain => &mut self.foreign_trust_domain,
            Rejection::ClaimedSubject => &mut self.claimed_subject,
            Rejection::UnknownType => &mut self.unknown_type,
            Rejection::NoRunId => &mut self.no_run_id,
            Rejection::BadTime => &mut self.bad_time,
        };
        *slot = slot.saturating_add(1);
    }

    /// Lines that arrived and produced nothing.
    ///
    /// All of them, unlike the OTLP mapper's, and the difference is the stream: a
    /// database span in an OTLP batch is traffic that was never ours, while every
    /// line here is addressed to this envelope by its own `schema` member.
    ///
    /// Every field is named, so a refusal reason added to [`Report`] does not
    /// compile until somebody decides whether it is lost.
    pub fn lost(&self) -> u32 {
        let Self {
            mapped: _,
            not_an_envelope,
            unknown_schema,
            no_agent,
            foreign_trust_domain,
            claimed_subject,
            unknown_type,
            no_run_id,
            bad_time,
        } = *self;
        [
            not_an_envelope,
            unknown_schema,
            no_agent,
            foreign_trust_domain,
            claimed_subject,
            unknown_type,
            no_run_id,
            bad_time,
        ]
        .into_iter()
        .fold(0, u32::saturating_add)
    }
}

/// What one event type means in the record vocabulary.
///
/// The severity is the registry's own band for that type, and it is a fallback
/// rather than an override: an envelope that carries `severity` is believed. It
/// exists because `severity` is optional in the schema and a record's is not, so
/// something has to answer, and the registry's documented band is an answer
/// somebody else wrote down rather than one invented here.
struct Mapping {
    event_type: EventType,
    verdict: Option<Verdict>,
    error: Option<ErrorCode>,
    severity: Severity,
}

/// The reading of `agent-passport/SPEC.md` §6.2 this version carries.
fn mapping_for(kind: &str) -> Option<Mapping> {
    let m = |event_type, verdict, error, severity| {
        Some(Mapping {
            event_type,
            verdict,
            error,
            severity,
        })
    };
    match kind {
        // Money. A threshold is a warning about a budget and not a refusal, and
        // it sits one band below the exhaustion it precedes for the same reason
        // the producer puts it there.
        "budget_exhausted" => m(
            EventType::BudgetCheck,
            Some(Verdict::Denied),
            Some(ErrorCode::BudgetExceeded),
            Severity::Critical,
        ),
        "unit_cap_exceeded" => m(
            EventType::BudgetCheck,
            Some(Verdict::Denied),
            Some(ErrorCode::BudgetExceeded),
            Severity::Error,
        ),
        "budget_threshold" => m(EventType::BudgetCheck, None, None, Severity::Warning),
        "spend_spike" => m(EventType::BudgetCheck, None, None, Severity::Warning),
        // A call whose outcome became unknown: handed to the provider and
        // ended before any answer came back, so neither settled nor released
        // (agent-passport SPEC 6.2, `call_retained`, 2026-10-12). The gateway
        // keeps the run and unit reservations outstanding until a person
        // closes them with evidence.
        //
        // `BudgetCheck`, with every other money line from this producer: the
        // budgets were consulted and an amount reserved against them, which
        // is what that type says and nothing more. `Held` is the verdict the
        // vocabulary already keeps for an outcome decided by nobody yet, and
        // the producer's own sentence is that the money waits for a person.
        //
        // No `ErrorCode`, because both candidates name a cause nobody knows.
        // The call ended because the caller left while the provider held the
        // request, or because the connection broke after it was sent, and the
        // gateway cannot tell which: `UpstreamError` would blame the provider
        // and `Timeout` would assert that a bound was hit. The fact is that
        // money is held, and the verdict says exactly that.
        //
        // The amount, the reservation, the unit and the model stay in `data`,
        // by the rule at the top of this file. `cost_micros` is the tempting
        // field and wrong twice over: a reservation is not a cost, and filling
        // it would be this store asserting a producer's member as a fact it
        // stands behind. `medium` is `Warning`, the band tokenfuse fixes.
        "call_retained" => m(
            EventType::BudgetCheck,
            Some(Verdict::Held),
            None,
            Severity::Warning,
        ),
        // A person closed a retained reservation with evidence, an observed
        // cost or no charge, after a passkey assertion in the operator console
        // (SPEC 6.2, `retained_closed`, 2026-10-12). The money-plane twin of
        // `taint_cleared` below, and read the same way for the same reason: a
        // control that was holding an amount stopped applying, on a person's
        // word. `NotApplicable`, because `Allowed` would assert that an action
        // was permitted when the call is long over, and `Denied` inverts it.
        // `BudgetCheck` beside the hold it releases, so a reader following one
        // reservation finds one kind of record and two verdicts.
        //
        // It maps where `console_command` is refused, and the line between the
        // two is the subject. The console's command carries the operator and a
        // console's synthetic identity; this carries the REAL `agent_id` of the
        // call that held the money and its real `run_id`, both from the
        // gateway's journal. Who closed it is not in this event at all, by the
        // producer's design: the gateway verifies a token, not a person.
        //
        // `evidence_ref` is a person's free text, at most 512 bytes and no
        // contract, and it is why the rule at the top of this file is not
        // negotiable here: it can name anyone, and the metadata plane is the
        // one erasure cannot reach. It travels in `data` with the settled
        // amount, the evidence kind, the revision and the operation, none of
        // which this mapper reads. `high` is `Error`, `taint_cleared`'s band.
        "retained_closed" => m(
            EventType::BudgetCheck,
            Some(Verdict::NotApplicable),
            None,
            Severity::Error,
        ),
        // Policy. `policy_allow` may assert `Allowed`, which the OTLP mapper
        // refuses to do, and the difference is the source: a span says a call
        // happened, while this event is a policy engine saying it allowed one.
        "policy_allow" => m(
            EventType::PolicyDecision,
            Some(Verdict::Allowed),
            None,
            Severity::Info,
        ),
        "policy_deny" => m(
            EventType::PolicyDecision,
            Some(Verdict::Denied),
            Some(ErrorCode::PolicyDenied),
            Severity::Error,
        ),
        "breaker_tripped" => m(
            EventType::PolicyDecision,
            Some(Verdict::Denied),
            Some(ErrorCode::PolicyDenied),
            Severity::Warning,
        ),
        // The gateway answered 429 because the calling key went over its own
        // limit, requests per second or concurrency (agent-passport SPEC 6.2,
        // `rate_limited`). The `breaker_tripped` reading, one control over: a
        // control the operator set refused the call before any provider saw it,
        // so `PolicyDecision` and `Denied`. The error code is `RateLimited`
        // rather than `PolicyDenied`, because the vocabulary has the exact word
        // and the OTLP door already uses it for a 429. Which key, which
        // principal, which limit and its value, the retry-after and how many
        // refusals went unreported since the last line all stay in `data`, by
        // the rule at the top of this file. `medium` is `Warning`, the band
        // tokenfuse fixes, the same as `breaker_tripped`.
        "rate_limited" => m(
            EventType::PolicyDecision,
            Some(Verdict::Denied),
            Some(ErrorCode::RateLimited),
            Severity::Warning,
        ),
        // The gateway priced a call from its fallback rates because the model
        // is not in its price book, once per model per process (SPEC 6.2,
        // `price_fallback`). Read with `budget_threshold` and `spend_spike`,
        // the other informational money lines from this producer: spend was
        // metered, so `BudgetCheck`, and nothing was decided or failed, so no
        // verdict and no error. The call went ahead; what is uncertain is the
        // amount, not the outcome. The model, the door and the rates used stay
        // in `data`. `low` is `Notice`, the band tokenfuse fixes.
        "price_fallback" => m(EventType::BudgetCheck, None, None, Severity::Notice),
        // The Breaker in shadow or warn mode: the run budget WOULD have refused
        // this call and the gateway forwarded it, because enforcement is off
        // (agent-passport SPEC 6.2, `breaker_shadow`, 2026-09-13). The same
        // reading `taint_shadow` gets below and for the same reason: a policy
        // plane was consulted and the action went through, so `Allowed` is the
        // fact and `Denied` would tell an auditor the opposite of what
        // happened. Same band as `breaker_tripped`, `medium`, which tokenfuse
        // fixes for both types: the money was spent, so it is not `Info`, and
        // the two are told apart by verdict and by the payload's `mode`, not
        // by volume. Which budget, how far over and in which mode travel in
        // the payload plane.
        "breaker_shadow" => m(
            EventType::PolicyDecision,
            Some(Verdict::Allowed),
            None,
            Severity::Warning,
        ),
        // The DLP scanner found a secret or personal data in a prompt and the
        // gateway let it through, as written (`shadow`) or redacted (`mask`)
        // (agent-passport SPEC 6.2, `dlp_shadow`, 2026-10-14). The
        // `taint_shadow` reading for the scanner: a control was consulted and
        // the call went through, so `Allowed` is the fact and `Denied` would
        // tell an auditor the prompt never left. The kinds and counts, the
        // mode and the unit stay in the payload plane; the producer never puts
        // a matched span in the event at all. `medium` is `Warning`, the band
        // tokenfuse fixes, one below `dlp_block`'s.
        "dlp_shadow" => m(
            EventType::PolicyDecision,
            Some(Verdict::Allowed),
            None,
            Severity::Warning,
        ),
        "dlp_block" | "taint_block" => m(
            EventType::PolicyDecision,
            Some(Verdict::Denied),
            Some(ErrorCode::PolicyDenied),
            Severity::Error,
        ),
        "identity_mismatch" => m(
            EventType::PolicyDecision,
            Some(Verdict::Denied),
            Some(ErrorCode::Unauthorized),
            Severity::Error,
        ),
        // Approvals. `Held` is in the record vocabulary already, for an erasure
        // a custodian promised and has not performed, and it means the same thing
        // here: decided by nobody yet.
        "approval_requested" => m(
            EventType::PolicyDecision,
            Some(Verdict::Held),
            None,
            Severity::Warning,
        ),
        "approval_granted" => m(
            EventType::PolicyDecision,
            Some(Verdict::Allowed),
            None,
            Severity::Info,
        ),
        "approval_denied" => m(
            EventType::PolicyDecision,
            Some(Verdict::Denied),
            Some(ErrorCode::PolicyDenied),
            Severity::Error,
        ),
        "approval_timeout" | "approval_unanswered" => m(
            EventType::PolicyDecision,
            Some(Verdict::Failed),
            Some(ErrorCode::Timeout),
            Severity::Error,
        ),
        // A hold wardryx closed because nobody decided it within its lifetime
        // (wardryx invariant 52): the same fact as a timeout, a decision that did
        // not arrive in time, at the registry's medium band. No token exists for it.
        "approval_expired" => m(
            EventType::PolicyDecision,
            Some(Verdict::Failed),
            Some(ErrorCode::Timeout),
            Severity::Warning,
        ),
        // A hold its own agent withdrew: nobody decided, and nothing failed. The
        // held call did not go ahead and no verdict was given, which is what
        // `NotApplicable` says, as it does for a retained reservation that closed.
        "approval_withdrawn" => m(
            EventType::PolicyDecision,
            Some(Verdict::NotApplicable),
            None,
            Severity::Info,
        ),
        "tool_call" => m(EventType::ToolCall, None, None, Severity::Info),
        "run_killed" => m(
            EventType::RunCompleted,
            Some(Verdict::Failed),
            Some(ErrorCode::PolicyDenied),
            Severity::Error,
        ),
        // Memory. All four are a memory being read or written, which is what the
        // record's own event type says, and none of them is an erasure: a
        // forgotten memory and a person exercising a right are different facts and
        // `EventType::Erasure` is the second one.
        "memory_written" | "memory_forgotten" | "reflection_run" | "contradiction_found" => {
            m(EventType::MemoryAccess, None, None, Severity::Info)
        }
        // An identity plane reporting a finding about an agent. No verdict and no
        // error: a finding decides nothing, and asserting a verdict would make
        // the record say the estate concluded something when what happened is
        // that a detector spoke.
        //
        // `Warning` is the fallback band only. The producer sends a severity on
        // every line and `severity_for` prefers it; this is what a later producer
        // of this type would get, and it agrees with the producer's own unknown
        // band, which is medium. A finding is by nature a signal, which is why it
        // is not `Info` the way a dispatched notification is: that one is a thing
        // that happened, this one is somebody saying look.
        "identity_finding" => m(EventType::IdentityFinding, None, None, Severity::Warning),
        // Idryx's one level for one agent, a summary of its own findings. It
        // shares their type, and `NotApplicable` is what tells the two apart
        // once the payload is erased: a level decides nothing and is not one
        // more finding. The level is in `data` and is not read, so a record
        // says a level was reported, and the envelope's severity is its band.
        "agent_risk" => m(
            EventType::IdentityFinding,
            Some(Verdict::NotApplicable),
            None,
            Severity::Warning,
        ),
        // The two records that follow a `tool_call`, about that same call. Both
        // carry a verdict and `tool_call` carries none, so a count of calls made
        // from metadata alone does not count one call twice.
        //
        // A cancellation is the caller asking the tool to stop and is no evidence
        // that it did: `NotApplicable`.
        "tool_call_cancelled" => m(
            EventType::ToolCall,
            Some(Verdict::NotApplicable),
            None,
            Severity::Notice,
        ),
        // The brokered call ended with no answer. `Failed` is about the call,
        // not the tool, which may have run; no `ErrorCode`, because `unknown`
        // and `abandoned` are in `data` and name no single cause.
        "tool_call_outcome" => m(
            EventType::ToolCall,
            Some(Verdict::Failed),
            None,
            Severity::Warning,
        ),
        // A notification left for a person. No verdict and no error, and both are
        // deliberate rather than unfinished: heraldyx's `data` carries an
        // `outcome` member reading "accepted" or "refused", and reading either
        // into a typed field would be this store asserting a producer's free-form
        // member as a decision it stands behind. `data` is not read here, by the
        // rule at the top of this file, and the recipients in `data.to` are the
        // reason that rule is not negotiable: they are personal data, and the
        // metadata plane is the one erasure cannot reach.
        //
        // Info rather than a warning band. A notification is a thing that
        // happened, not a signal about anything; the severity of what it was
        // about belongs to the event it was about, which is already in the store
        // under its own type.
        // Web egress. A governed fetch IS a tool call: `fetch_url` and `browse`
        // are tools an agent invoked, and the record vocabulary already has the
        // word for that. No verdict, because it happened.
        "web_fetch" => m(EventType::ToolCall, None, None, Severity::Notice),
        // A fetch this plane refused. `Denied` is true of every one of them,
        // and the ERROR CODE is deliberately absent, which is the same
        // reasoning `alert_sent` uses just below.
        //
        // `web_blocked` covers refusals of several different kinds: a policy
        // that said no, an address inside the deployment, a scheme that is not
        // http, a per-hour cap that was spent, and a policy plane that could
        // not be asked at all. `ErrorCode::PolicyDenied` would assert that a
        // policy denied it, which is false for the address case, where the
        // refusal happens before any policy runs and no policy language
        // contemplates the address anyway.
        //
        // The producer's `data.verdict` member tells the two apart. Reading it
        // into a typed field here would be this store asserting a producer's
        // free-form member as a decision it stands behind, which is exactly
        // what the rule at the top of this file forbids. The member is not
        // lost: it reaches the payload plane like every other unconsumed
        // member, where a reader can see it and this store claims nothing
        // about it.
        "web_blocked" => m(
            EventType::PolicyDecision,
            Some(Verdict::Denied),
            None,
            Severity::Error,
        ),
        "alert_sent" => m(
            EventType::NotificationDispatched,
            None,
            None,
            Severity::Info,
        ),
        // The box's own dependency died. Every other entry in this table is an
        // agent misbehaving or a plane refusing it; this one is tokenfuse saying
        // that its provider, or the policy plane it asks before every call, could
        // not be reached. Until 25 August 2026 that left a `502` on the wire and
        // nothing in any store, which is the gap the type was cut for.
        //
        // It needs no new record type, and that is the difference from
        // `alert_sent`. `EventType::ModelCall` is true of it and asserts nothing
        // beyond what happened: a call was made and it did not complete.
        // `Verdict::Failed` says the second half of that, and
        // `ErrorCode::UpstreamError` says what failed was somebody else's service
        // rather than ours. `trailryx_otlp::semconv` already falls back to exactly
        // that trio for the same real-world fact when a span reports an error it
        // cannot name more precisely, so the estate's two ingest doors agree about
        // an upstream failure rather than each inventing a reading of it. Adding a
        // twelfth event type for a fact the vocabulary already holds would make the
        // same failure look like two different things depending on which door it
        // came through, and invariant 36 would then have to carry a discriminant
        // that bought nothing.
        //
        // The three tempting alternatives are each worse, and each in the same way:
        // they say more than happened, which is the one thing this mapper may never
        // do. `PolicyDecision` would assert that a policy decided something, and the
        // entire content of the event is that nothing did. `BudgetCheck` would
        // assert that spend was metered or a budget consulted, and a call that never
        // reached a provider moved no money. `StoreEvent` is the store speaking
        // about itself, reserved for a gap, a re-sign or a recovery, and this is not
        // the store: it is a component upstream of the store reporting its own
        // weather, and borrowing that type would put somebody else's outage in the
        // one place a reader trusts to be ours.
        //
        // One arm covers both dependencies, and the policy plane is the case that
        // tempts a second one. When the dependency that failed is the policy plane
        // rather than the provider, a model call still happened, ungoverned, under
        // the default `failmode=open`, or was still stopped under `failmode=closed`;
        // either way the agent's call is what the event is about, and `ModelCall`
        // stays true of it. Splitting the arm would also require reading
        // `data.dependency`, which the rule at the top of this file forbids: a
        // producer's free-form member must not become a typed field this store
        // stands behind. So which dependency died, how far the call had got, what
        // the failure did to the call and the transport-error text all travel in the
        // payload plane, where a reader can see them and this store claims nothing
        // about them. Nothing is lost, and nothing is asserted.
        //
        // `Severity::Error` is the fallback band and not an override, the same way
        // every other band in this table is: `severity_for` prefers the producer's
        // value on every line that carries one, and tokenfuse fixes this type at
        // `high` inside its own code rather than letting a call site choose. `high`
        // is `Severity::Error`, so the two agree, and a line that arrived without the
        // optional member produces the same record shape as one that carried it. It
        // is set to the value they agree on deliberately rather than left at
        // whatever looked reasonable, because a fallback that disagreed with the one
        // producer of the type would mean two records of one outage reading at two
        // volumes, for a reason no reader of the store could recover. It is not the
        // `Critical` band `budget_exhausted` takes: a dependency that failed is
        // recoverable and usually already recovering, while a budget that is gone
        // stays gone until somebody acts.
        "dependency_failed" => m(
            EventType::ModelCall,
            Some(Verdict::Failed),
            Some(ErrorCode::UpstreamError),
            Severity::Error,
        ),
        // The agent firewall matched a deny rule and let the action through
        // anyway, because it is running in shadow. It maps for the reason
        // `policy_allow` maps and onto the same pair: a policy plane was
        // consulted about an agent's action, and the action went through.
        //
        // `Verdict::Allowed` and not `Denied`, and the temptation to write
        // `Denied` is the whole reason this arm is separate from the
        // `dlp_block | taint_block` one above. A deny RULE matched, so the
        // event reads like a refusal; nothing was refused. In shadow the
        // answer carrying the tool call reaches the client and the client
        // executes the tool. A record saying the action was denied would tell
        // an auditor the opposite of what happened, which is the one thing
        // this mapper may never do.
        //
        // No `ErrorCode`, for the same reason: nothing failed. The band is
        // `Warning`, which is where `medium` lands, and the difference from
        // `taint_block`'s `Error` is load-bearing rather than incidental: one
        // subsystem produces both, and folding them into one arm would make a
        // permitted action and a refused one read at one volume with no way
        // for a reader of the store to recover which had happened.
        //
        // Which rule matched, what it would have refused, what the run was
        // carrying and which tool it named all travel in the payload plane,
        // where a reader can see them and this store claims nothing about
        // them. As everywhere else here, `severity_for` prefers the producer's
        // own band on any line that carries one; this fallback is set to the
        // value tokenfuse fixes for the type so the two cannot disagree.
        "taint_shadow" => m(
            EventType::PolicyDecision,
            Some(Verdict::Allowed),
            None,
            Severity::Warning,
        ),
        // A human decided a constraint no longer applies to this run
        // (docs/07 B.4 gate 1). The firewall's model is monotonic, so a taint
        // label lasts the life of a run and this is the only way one comes off.
        //
        // `NotApplicable` is the only verdict that says what happened, and the
        // two temptations are wrong in the same direction, which is claiming
        // more than occurred. `Allowed` asserts an ACTION was permitted and no
        // action took place: a clearance is about the run's future, not about a
        // call. `Denied` inverts it outright. Read literally, `NotApplicable`
        // is exactly the fact: the constraint stopped applying.
        //
        // It MAPS, and the line it sits on the right side of is the one
        // `policy_updated` sits on the wrong side of. That is refused because
        // an operator rewriting policy through an admin API is not an agent, is
        // not about one, and arrives carrying a synthetic identity naming the
        // API. This carries a REAL `agent_id` and a real `run_id`: a decision
        // about one agent's own run, taken by a person, changing what that
        // agent may do next. The subject axis this store is built around is
        // satisfied without inventing anything, which is the whole of the
        // objection to the other one.
        //
        // WHO lifted it never reaches a typed field. `data.actor` is a
        // `user://` principal, which is to say a person, and the metadata plane
        // is the one erasure cannot reach; the producer already puts the run's
        // agent in `agent_id` and the person in `data`, and this mapper does not
        // undo that. `reason` is a human's sentence about a document and belongs
        // on the same side.
        //
        // `Severity::Error` is the fallback for `high`, the same band
        // `taint_block` takes, deliberately: an estate that records enforcement
        // loudly and exemption quietly has its weights backwards. What
        // separates a clearance from a refusal in this store is the verdict,
        // not the band.
        "taint_cleared" => m(
            EventType::PolicyDecision,
            Some(Verdict::NotApplicable),
            None,
            Severity::Error,
        ),
        _ => None,
    }
}

/// The five bands of the envelope onto the six of a record.
fn severity_for(raw: &str) -> Option<Severity> {
    Some(match raw {
        "info" => Severity::Info,
        "low" => Severity::Notice,
        "medium" => Severity::Warning,
        "high" => Severity::Error,
        "critical" => Severity::Critical,
        _ => return None,
    })
}

/// Members this mapper reads into a typed field, and therefore does not repeat in
/// the payload plane.
const CONSUMED: &[&str] = &[
    "delegation_proof",
    "schema",
    "ts",
    "type",
    "severity",
    "agent_id",
    "run_id",
    "on_behalf_of",
];

/// Map one NDJSON line into one ingest unit.
///
/// A pure function of the line, deliberately, and for the reason `map_span` gives
/// about the same shape: `recorded_at` is the store's own clock, assigned where
/// the record is written, and a mapper that stamped a time would be a mapper that
/// could get it wrong.
pub fn map_line(cfg: &EnvelopeConfig, line: &[u8], cursor: Cursor) -> Result<Ingest, Rejection> {
    let parsed = Parsed::read(line)?;

    if !parsed
        .schema
        .as_deref()
        .is_some_and(|s| SCHEMAS.contains(&s))
    {
        return Err(Rejection::UnknownSchema);
    }

    // The claim is tested on the RAW string, before anything tries to build an
    // AgentId out of it, and the order is the whole of it: `parse_strict`
    // refuses the claimed form as a bad shape, so without this branch a claim
    // would be counted as `NoAgent`, which is not true of it and would send an
    // operator looking for a producer that forgot a field.
    //
    // The wire form is pinned here verbatim rather than through a shared
    // validator, because the producer's is Go and this is Rust and nothing
    // crosses that boundary. The tests carry the same literal for that reason.
    // A `claimed:` wrapper around something that is not an identifier at all
    // is not a claim this door has to reason about; it is garbage, and
    // `NoAgent` is true of it.
    if let Some(raw) = parsed.agent_id.as_deref()
        && let Some(inner) = raw.strip_prefix("claimed:")
        && AgentId::parse_strict(inner).is_ok()
    {
        return Err(Rejection::ClaimedSubject);
    }

    // The reserved subject for a caller that named no agent is no agent, and is
    // counted as one before the trust-domain comparison could call it foreign.
    if parsed.agent_id.as_deref() == Some(UNIDENTIFIED_CALLER) {
        return Err(Rejection::NoAgent);
    }

    // Strict, because this is the ingest door and not the journal reading back
    // something it wrote. Invariant 23.
    let agent_id = parsed
        .agent_id
        .as_deref()
        .and_then(|raw| AgentId::parse_strict(raw).ok())
        .ok_or(Rejection::NoAgent)?;

    // The type before the domain, and the order is the claim
    // `ForeignTrustDomain` makes. That refusal holds a cursor (invariant 42)
    // because the same bytes map under a different `--trust-domain`, which is
    // true only of a type this reading maps. A type it refuses by name is
    // refused under every domain, so counting it as somebody else's tenant
    // would hold a position for lines no domain can record and tell the
    // operator to change a setting that is not wrong. wardryx files both of
    // its refused types under `wardryx.internal`, so in the other order every
    // line of either read as foreign. Nothing is recorded either way: the
    // comparison below still refuses every type this reading does map.
    let kind = parsed.kind.as_deref().ok_or(Rejection::UnknownType)?;
    let mapping = mapping_for(kind).ok_or(Rejection::UnknownType)?;

    if !agent_id.as_str().starts_with(&cfg.prefix) {
        return Err(Rejection::ForeignTrustDomain);
    }

    let run_id = parsed
        .run_id
        .as_deref()
        .and_then(|raw| RunId::parse(raw).ok())
        .ok_or(Rejection::NoRunId)?;

    let occurred_at = parsed
        .ts
        .as_deref()
        .and_then(time::parse_rfc3339)
        .ok_or(Rejection::BadTime)?;

    // Every principal or none. A chain with one link dropped is a different
    // chain, and a delegation chain is exactly the thing an auditor follows, so a
    // link this reader cannot parse takes the whole member to the payload plane
    // rather than shortening the chain in the metadata plane.
    let mut on_behalf_of = Vec::new();
    let mut chain_kept = true;
    for raw in &parsed.on_behalf_of {
        match PrincipalId::parse_strict(raw) {
            Ok(principal) => on_behalf_of.push(principal),
            Err(_) => {
                chain_kept = false;
                break;
            }
        }
    }
    if !chain_kept {
        on_behalf_of.clear();
    }

    let severity = parsed
        .severity
        .as_deref()
        .and_then(severity_for)
        .unwrap_or(mapping.severity);

    let meta = MetaDraft {
        mapper: MAPPER_VERSION,
        // The operator's, never the wire's: a producer that could name its own
        // tenant could write into somebody else's records.
        tenant: cfg.tenant.clone(),
        agent_id,
        run_id,
        // The envelope has no member for one. `run_id` names one execution and
        // nothing in this format links two of them, so the field stays empty
        // rather than being filled with something that would read as a delegation.
        parent_run_id: None,
        on_behalf_of,
        occurred_at: Untrusted::new(occurred_at),
        // The envelope carries one time, and it is when the event happened rather
        // than when a decision was taken. Claiming both from one value would make
        // a latency out of nothing.
        decided_at: None,
        event_type: mapping.event_type,
        severity,
        // Nothing in this envelope is a basis. `data` is free-form by
        // specification, so a policy version read out of it would be a policy
        // version this store asserted on a producer's behalf.
        basis: Basis {
            // SPEC 5.2, into TYPED metadata: it qualifies `on_behalf_of`, which
            // is typed and kept, and a proof in the erasable half would let a
            // routine erasure turn a proven chain into an unproven one.
            //
            // A member whose identifiers do not parse takes the whole proof to
            // the payload plane rather than a shortened one to metadata, which
            // is the same rule the chain itself follows one member up.
            delegation_proof: parsed
                .delegation_proof
                .as_ref()
                .and_then(|(jti, jkt, iss, exp)| {
                    Some(trailryx_record::DelegationProof {
                        jti: TokenId::parse(jti).ok()?,
                        jkt: KeyThumbprint::parse(jkt).ok()?,
                        iss: IssuerId::parse(iss).ok()?,
                        exp: Timestamp(*exp),
                    })
                }),
            ..Basis::default()
        },
        verdict: mapping.verdict,
        error: mapping.error,
        latency_micros: None,
        tokens_in: None,
        tokens_out: None,
        cost_micros: None,
    };

    Ok(Ingest {
        meta,
        payload: parsed.payload(chain_kept),
        // The envelope has no per-event name to correlate on. `prev_hash` names
        // the previous event in the producer's own chain and not this one, so it
        // cannot serve as this event's identity, and a correlation key that is
        // somebody else's identity is how a causal graph invents an edge.
        correlation: None,
        cursor,
    })
}

/// One line, read into strings, before anything is parsed into a typed field.
#[derive(Debug, Default)]
struct Parsed {
    schema: Option<String>,
    ts: Option<String>,
    kind: Option<String>,
    severity: Option<String>,
    agent_id: Option<String>,
    run_id: Option<String>,
    on_behalf_of: Vec<String>,
    /// SPEC 5.2's proof, as four raw strings. Parsed here and typed later, so
    /// a member of the wrong shape goes to the payload plane like any other
    /// rather than being repaired into a typed field.
    delegation_proof: Option<(String, String, String, u64)>,
    /// Everything bound for the payload plane, as `(member, rendered)`.
    rest: Vec<(String, String)>,
}

impl Parsed {
    fn read(line: &[u8]) -> Result<Self, Rejection> {
        let mut reader = Reader::new(line, Limits::default(), 0);
        match reader.value() {
            Ok(Event::ObjectStart) => {}
            _ => return Err(Rejection::NotAnEnvelope),
        }

        let mut out = Self::default();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        loop {
            let name = match reader.next_name() {
                Ok(Some(name)) => name.into_owned(),
                Ok(None) => break,
                Err(_) => return Err(Rejection::NotAnEnvelope),
            };

            // A member repeated is refused by the reader itself, so what arrives
            // here is a member this mapper has already handled only if the
            // grammar allowed it. Kept as a guard rather than an assumption.
            let first = seen.insert(name.clone());
            let slot = match name.as_str() {
                "schema" if first => Some(&mut out.schema),
                "ts" if first => Some(&mut out.ts),
                "type" if first => Some(&mut out.kind),
                "severity" if first => Some(&mut out.severity),
                "agent_id" if first => Some(&mut out.agent_id),
                "run_id" if first => Some(&mut out.run_id),
                _ => None,
            };

            if let Some(slot) = slot {
                match reader.value() {
                    Ok(Event::Str(text)) => *slot = Some(text.into_owned()),
                    // A member of the wrong JSON type is not repaired into the
                    // right one. The typed field stays empty and the value goes
                    // to the payload plane with everything else unrecognised.
                    Ok(other) => {
                        let rendered = canonical(&mut reader, other)?;
                        out.rest.push((name, rendered));
                    }
                    Err(_) => return Err(Rejection::NotAnEnvelope),
                }
                continue;
            }

            if name == "on_behalf_of" && first {
                match reader.value() {
                    Ok(Event::ArrayStart) => loop {
                        match reader.next_element() {
                            Ok(true) => match reader.value() {
                                Ok(Event::Str(text)) => out.on_behalf_of.push(text.into_owned()),
                                Ok(other) => {
                                    // A link that is not a string is a link that
                                    // cannot be parsed, and the whole chain is
                                    // then kept out of the metadata plane.
                                    out.on_behalf_of.push(canonical(&mut reader, other)?);
                                }
                                Err(_) => return Err(Rejection::NotAnEnvelope),
                            },
                            Ok(false) => break,
                            Err(_) => return Err(Rejection::NotAnEnvelope),
                        }
                    },
                    Ok(other) => {
                        let rendered = canonical(&mut reader, other)?;
                        out.rest.push((name, rendered));
                    }
                    Err(_) => return Err(Rejection::NotAnEnvelope),
                }
                continue;
            }

            if name == "delegation_proof" && first {
                // SPEC 5.2. Typed HERE rather than left in the payload plane,
                // because the chain it qualifies is typed and kept, the payload
                // plane is what a per-event key erases, and 5.2 reads a chain
                // with no proof beside it as NOT proven. A proof in the
                // erasable half means a routine erasure silently downgrades a
                // proven chain, which 5.2 spends a MUST on.
                //
                // All four members or none: a partial proof is not a weaker
                // proof, it is an unreadable one, and it goes to the payload
                // plane whole so a reader can still see what arrived.
                match reader.value() {
                    Ok(Event::ObjectStart) => {
                        let (mut jti, mut jkt, mut iss, mut exp) = (None, None, None, None);
                        loop {
                            match reader.next_name() {
                                Ok(Some(key)) => {
                                    let key = key.into_owned();
                                    match (key.as_str(), reader.value()) {
                                        ("jti", Ok(Event::Str(t))) => jti = Some(t.into_owned()),
                                        ("jkt", Ok(Event::Str(t))) => jkt = Some(t.into_owned()),
                                        ("iss", Ok(Event::Str(t))) => iss = Some(t.into_owned()),
                                        ("exp", Ok(Event::Number(n))) => {
                                            exp = std::str::from_utf8(n.raw())
                                                .ok()
                                                .and_then(|t| t.parse::<u64>().ok());
                                        }
                                        (_, Ok(other)) => {
                                            let _ = canonical(&mut reader, other)?;
                                        }
                                        (_, Err(_)) => return Err(Rejection::NotAnEnvelope),
                                    }
                                }
                                Ok(None) => break,
                                Err(_) => return Err(Rejection::NotAnEnvelope),
                            }
                        }
                        match (jti, jkt, iss, exp) {
                            (Some(jti), Some(jkt), Some(iss), Some(exp)) => {
                                out.delegation_proof = Some((jti, jkt, iss, exp));
                            }
                            _ => {
                                out.rest.push((name, "{}".to_string()));
                            }
                        }
                    }
                    Ok(other) => {
                        let rendered = canonical(&mut reader, other)?;
                        out.rest.push((name, rendered));
                    }
                    Err(_) => return Err(Rejection::NotAnEnvelope),
                }
                continue;
            }

            // Everything else, including `data`, `source`, `prev_hash` and any
            // member a later schema adds.
            let value = reader.value().map_err(|_| Rejection::NotAnEnvelope)?;
            let rendered = canonical(&mut reader, value)?;
            out.rest.push((name, rendered));
        }

        Ok(out)
    }

    /// The payload plane: everything this mapper did not put in a typed field.
    ///
    /// One part, `Diagnostic`, because nothing in this envelope is classified as
    /// content by the producer. `data` is where a prompt would be and the
    /// specification says only that it is free-form, so the store cannot say
    /// whether it holds a prompt, a completion or a document, and a class it
    /// guessed would be a class somebody makes a retention decision from.
    fn payload(&self, chain_kept: bool) -> Vec<PayloadPart> {
        let mut text = String::new();
        let mut lines: Vec<(&str, &str)> = self
            .rest
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        // Sorted, so the same event always renders the same bytes: this is
        // hashed, and a hash that depends on member order is not a hash.
        lines.sort_by(|a, b| a.0.cmp(b.0));
        for (key, value) in lines {
            push_line(&mut text, key, value);
        }
        if !chain_kept {
            for link in &self.on_behalf_of {
                push_line(&mut text, "on_behalf_of", link);
            }
        }
        if text.is_empty() {
            return Vec::new();
        }
        vec![PayloadPart::new(
            PayloadClass::Diagnostic,
            text.into_bytes(),
        )]
    }
}

/// A value, rendered so that two spellings of one event produce one string.
///
/// Deterministic because it is hashed, which is the reason
/// `trailryx_otlp::semconv::render` is deterministic: an object is unordered on
/// the wire and a producer's whitespace is its own business, so a payload whose
/// bytes depended on either would give two copies of one event two different
/// payload hashes. Keys are sorted, whitespace is dropped, and a number is
/// emitted as the digits the producer wrote, so nothing passes through a float on
/// the way through.
///
/// The recursion is bounded by the reader's own depth limit rather than by a
/// count kept here: the reader refuses a value deeper than
/// `trailryx_json::Limits::max_depth` before this function is ever handed one.
fn canonical(reader: &mut Reader<'_>, value: Event<'_>) -> Result<String, Rejection> {
    let mut out = String::new();
    render_into(reader, value, &mut out)?;
    Ok(out)
}

fn render_into(
    reader: &mut Reader<'_>,
    value: Event<'_>,
    out: &mut String,
) -> Result<(), Rejection> {
    match value {
        Event::Null => out.push_str("null"),
        Event::Bool(b) => out.push_str(if b { "true" } else { "false" }),
        Event::Number(n) => {
            out.push_str(std::str::from_utf8(n.raw()).map_err(|_| Rejection::NotAnEnvelope)?)
        }
        Event::Str(s) => quote(&s, out),
        Event::ArrayStart => {
            out.push('[');
            let mut first = true;
            loop {
                match reader.next_element() {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(_) => return Err(Rejection::NotAnEnvelope),
                }
                if !first {
                    out.push(',');
                }
                first = false;
                let element = reader.value().map_err(|_| Rejection::NotAnEnvelope)?;
                render_into(reader, element, out)?;
            }
            out.push(']');
        }
        Event::ObjectStart => {
            let mut members: Vec<(String, String)> = Vec::new();
            loop {
                match reader.next_name() {
                    Ok(Some(name)) => {
                        let member = reader.value().map_err(|_| Rejection::NotAnEnvelope)?;
                        let mut rendered = String::new();
                        render_into(reader, member, &mut rendered)?;
                        members.push((name.into_owned(), rendered));
                    }
                    Ok(None) => break,
                    Err(_) => return Err(Rejection::NotAnEnvelope),
                }
            }
            members.sort_by(|a, b| a.0.cmp(&b.0));
            out.push('{');
            for (i, (key, rendered)) in members.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                quote(key, out);
                out.push(':');
                out.push_str(rendered);
            }
            out.push('}');
        }
    }
    Ok(())
}

/// A string, with every control character that could act as a separator
/// downstream turned into something inert.
fn quote(text: &str, out: &mut String) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
}

/// One field of a tab-separated line, with every byte that could act as a
/// separator turned into something inert.
///
/// The same rule `trailryx_otlp::semconv` applies to an attribute, and it is
/// spelled again here rather than shared because these are two formats with two
/// vocabularies. What must not differ is the property, and that is a test rather
/// than a comment: a member whose name or value carries a tab or a newline cannot
/// forge a second line.
fn push_line(into: &mut String, key: &str, value: &str) {
    escape_field(into, key);
    into.push('\t');
    escape_field(into, value);
    into.push('\n');
}

fn escape_field(into: &mut String, field: &str) {
    for ch in field.chars() {
        match ch {
            '\\' => into.push_str("\\\\"),
            '\n' => into.push_str("\\n"),
            '\r' => into.push_str("\\r"),
            '\t' => into.push_str("\\t"),
            other => into.push(other),
        }
    }
}

/// The members this mapper reads into typed fields.
///
/// Exported so a test can assert the partition rather than restate it: a member
/// is consumed or it is in the payload, never both and never neither.
pub fn consumed_members() -> &'static [&'static str] {
    CONSUMED
}
