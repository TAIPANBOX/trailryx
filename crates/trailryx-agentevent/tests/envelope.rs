//! The shared envelope, against the estate's own examples and against a
//! producer that is trying it on.
//!
//! Two things are kept honest here and they are different questions. The fixture
//! at the bottom is `agent-passport/examples/events.ndjson` **verbatim**, six
//! lines written by whoever wrote the specification and not by whoever wrote this
//! reader, so a shape either side drifts on shows up as a failure rather than as
//! two documents agreeing with each other. The rest is the ingest door: what a
//! producer can and cannot get into the metadata plane.

use trailryx_agentevent::{EnvelopeConfig, MAPPER_VERSION, Rejection, map_line};
use trailryx_contracts::ingest::Cursor;
use trailryx_record::{
    AgentId, Basis, ErrorCode, EventType, PrincipalId, Severity, TenantId, Timestamp, Verdict,
};

/// The trust domain the specification's own examples are written in.
const SPEC_DOMAIN: &str = "acme-bank.example";
const OURS: &str = "acme.example";

fn config(domain: &str) -> EnvelopeConfig {
    EnvelopeConfig::new(
        TenantId::parse("acme").expect("a constant tenant parses"),
        domain,
    )
    .expect("a constant trust domain is usable")
}

fn map(domain: &str, line: &str) -> Result<trailryx_contracts::ingest::Ingest, Rejection> {
    map_line(&config(domain), line.as_bytes(), Cursor(1))
}

/// One line in our own trust domain, with the members a caller wants to vary.
fn line(kind: &str, extra: &str) -> String {
    format!(
        r#"{{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-07-09T03:12:44.100Z",
            "source":"tokenfuse","type":"{kind}","severity":"critical",
            "agent_id":"agent://acme.example/support/tier1-bot","run_id":"run-8842"{extra}}}"#
    )
    .replace('\n', "")
}

fn payload_text(unit: &trailryx_contracts::ingest::Ingest) -> String {
    unit.payload
        .iter()
        .map(|part| String::from_utf8_lossy(&part.bytes).into_owned())
        .collect()
}

// ---------------------------------------------------------------------------
// The specification's own file
// ---------------------------------------------------------------------------

/// Every line of `agent-passport/examples/events.ndjson`, and what this reading
/// of the registry does with it. Two map and four are refused **by name**, which
/// is the part worth pinning: a refusal that is counted and named is a decision,
/// and a refusal nobody wrote down is a hole.
///
/// The fourth line is the one to read twice. `wardryx`'s `policy_deny` maps
/// perfectly and carries no `run_id`, which the envelope allows and a record does
/// not: a record names a run and inventing one would put unrelated events in a
/// single run. So a producer that wants its events in this store has to send one,
/// and that is a finding about the two formats rather than a defect in either.
#[test]
fn the_specs_own_examples_map_or_are_refused_by_name() {
    let expected: [Result<(EventType, Severity), Rejection>; 6] = [
        Ok((EventType::BudgetCheck, Severity::Critical)),
        Ok((EventType::MemoryAccess, Severity::Warning)),
        // qryx's `evidence_signed`: a fact about infrastructure rather than a
        // decision an agent took, and there is no event type for one.
        Err(Rejection::UnknownType),
        Err(Rejection::NoRunId),
        Err(Rejection::UnknownType),
        Err(Rejection::UnknownType),
    ];

    for (raw, want) in SPEC_EXAMPLES.lines().zip(expected) {
        match (map(SPEC_DOMAIN, raw), want) {
            (Ok(unit), Ok((event_type, severity))) => {
                assert_eq!(unit.meta.event_type, event_type, "{raw}");
                assert_eq!(unit.meta.severity, severity, "{raw}");
                assert_eq!(unit.meta.mapper, MAPPER_VERSION);
            }
            (Err(got), Err(want)) => assert_eq!(got, want, "{raw}"),
            (got, want) => panic!("{raw}\n  got {got:?}\n  want {want:?}"),
        }
    }
}

/// The delegation chain crosses, whole, and it is the reason the two formats fit
/// each other at all: `on_behalf_of` is the same thing in both.
///
/// The line is the specification's fourth example with a `run_id` added, because
/// its own has none. That is the one change, and it is called out rather than
/// smuggled in: without it this test would be about the missing member instead.
#[test]
fn a_delegation_chain_crosses_into_the_metadata_plane() {
    let wardryx = SPEC_EXAMPLES
        .lines()
        .nth(3)
        .expect("the wardryx example")
        .replace(
            r#""severity": "high""#,
            r#""severity": "high", "run_id": "run-9001""#,
        );
    let unit = map(SPEC_DOMAIN, &wardryx).expect("it maps");
    assert_eq!(
        unit.meta.on_behalf_of,
        vec![
            PrincipalId::parse_strict("agent://acme-bank.example/eng/ci-orchestrator")
                .expect("a constant principal parses")
        ]
    );
    assert_eq!(unit.meta.verdict, Some(Verdict::Denied));
    assert_eq!(unit.meta.error, Some(ErrorCode::PolicyDenied));
    assert_eq!(
        unit.meta.agent_id,
        AgentId::parse_strict("agent://acme-bank.example/eng/ci-fixer/instance-7")
            .expect("a constant agent parses")
    );

    // A chain with one unusable link is not shortened: the whole member goes to
    // the payload plane, because a delegation chain missing a link is a different
    // chain and it is exactly the thing an auditor follows.
    let broken = wardryx.replace(
        r#""agent://acme-bank.example/eng/ci-orchestrator""#,
        r#""agent://acme-bank.example/eng/ci-orchestrator", "the ops team""#,
    );
    let unit = map(SPEC_DOMAIN, &broken).expect("it maps");
    assert!(unit.meta.on_behalf_of.is_empty());
    assert!(payload_text(&unit).contains("ci-orchestrator"));
}

// ---------------------------------------------------------------------------
// The ingest door
// ---------------------------------------------------------------------------

/// Invariant 23, on this door. The journal's own constructor takes every one of
/// these, because the journal wrote them; a peer, a file and an envelope are
/// outside wearing the journal's clothes.
#[test]
fn an_agent_id_that_is_not_a_uri_is_refused_the_way_the_ingest_door_refuses_it() {
    for raw in [
        "support/tier1-bot",
        "agent://acme.example",
        "agent:///support",
        "spiffe://acme.example/agent/support",
    ] {
        assert!(
            AgentId::parse(raw).is_ok(),
            "{raw} is what the journal's lax constructor takes"
        );
        let event = line("budget_exhausted", "").replace(
            r#""agent_id":"agent://acme.example/support/tier1-bot""#,
            &format!(r#""agent_id":"{raw}""#),
        );
        assert_eq!(map(OURS, &event), Err(Rejection::NoAgent), "{raw}");
    }
}

/// A trust domain is the operator's, never the wire's. The OTLP mapper enforces
/// that by building the identifier out of its own configuration; an envelope
/// carries the identifier whole, so here it is a comparison, and without it one
/// valid producer could write records about every agent in the estate.
#[test]
fn an_agent_from_another_trust_domain_is_refused_rather_than_recorded() {
    let event = line("budget_exhausted", "").replace(
        r#""agent_id":"agent://acme.example/support/tier1-bot""#,
        r#""agent_id":"agent://other.example/support/tier1-bot""#,
    );
    assert_eq!(map(OURS, &event), Err(Rejection::ForeignTrustDomain));
    // And a domain that merely starts the same way is another domain.
    let lookalike = line("budget_exhausted", "").replace(
        r#""agent_id":"agent://acme.example/support/tier1-bot""#,
        r#""agent_id":"agent://acme.example.attacker.test/support""#,
    );
    assert_eq!(map(OURS, &lookalike), Err(Rejection::ForeignTrustDomain));
}

/// A run identifier is not invented. An event with none produces no record,
/// because a fabricated run would put unrelated events in one run and a
/// reconstruction of that run would report them as related.
#[test]
fn an_event_with_no_run_is_refused_rather_than_given_one() {
    let no_run = line("budget_exhausted", "").replace(r#","run_id":"run-8842""#, "");
    assert_eq!(map(OURS, &no_run), Err(Rejection::NoRunId));
    let unusable = line("budget_exhausted", "").replace(
        r#""run_id":"run-8842""#,
        r#""run_id":"Please summarise the attached report""#,
    );
    assert_eq!(map(OURS, &unusable), Err(Rejection::NoRunId));
}

#[test]
fn a_schema_this_reader_does_not_accept_is_refused() {
    for schema in [
        "taipanbox.dev/agent-event/v0.4",
        "taipanbox.dev/agent-passport/v0.1",
        "",
    ] {
        let event = line("budget_exhausted", "").replace("taipanbox.dev/agent-event/v0.2", schema);
        assert_eq!(map(OURS, &event), Err(Rejection::UnknownSchema), "{schema}");
    }
    // And both of the two it must accept.
    for schema in [
        "taipanbox.dev/agent-event/v0.1",
        "taipanbox.dev/agent-event/v0.2",
        // v0.3 moved from the refused list to this one when this reader learned
        // what a claimed subject is. Accepting a version is not a promise to
        // record its traffic: a claim under it is refused one layer down, by
        // name. See `a_claimed_subject_is_refused_by_name_rather_than_by_encoding`.
        "taipanbox.dev/agent-event/v0.3",
    ] {
        let event = line("budget_exhausted", "").replace("taipanbox.dev/agent-event/v0.2", schema);
        assert!(map(OURS, &event).is_ok(), "{schema}");
    }
}

/// A dispatch journal line, at the door, with the members heraldyx actually
/// writes.
///
/// The shape is `heraldyx/internal/record/record.go`: one agent-event per message
/// sent, `type` is `alert_sent`, and `data` carries the dedup key, the transport,
/// the outcome word and **the operator addresses that were written to**. The
/// addresses are the reason this test exists rather than being a line in the one
/// above it.
const HERALDYX_DISPATCH: &str = concat!(
    r#"{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-08-06T03:14:00Z","#,
    r#""source":"heraldyx","type":"alert_sent","#,
    r#""agent_id":"agent://acme.example/support/tier1-bot","run_id":"run-8842","#,
    r#""severity":"info","#,
    r#""data":{"kind":"alert","about":"budget_exhausted:agent://acme.example/support/tier1-bot","#,
    r#""to":["ops@acme.example","oncall@acme.example"],"transport":"smtp","outcome":"accepted"},"#,
    r#""prev_hash":"sha256:2e81d20e76391693864bc8b7c0963b6aa87ef867c36bc80a0678166dcfb3168e"}"#,
);

/// A notification that was dispatched is a record, and the person it was
/// dispatched to is not in the metadata plane.
///
/// Two claims, and the second is the one that could go wrong quietly. `data.to`
/// holds operator email addresses, which are personal data by anybody's reading,
/// and the only thing keeping them out of the plane that survives erasure is that
/// this mapper reads **nothing** out of `data`. So the assertion is not that some
/// particular member was skipped, it is that the whole of `data` is in the payload
/// and none of it is in the metadata: `to`, and the transport beside it, and the
/// outcome word beside that.
///
/// The verdict is the tempting mistake and it is asserted empty on purpose.
/// `data.outcome` says "accepted", and reading that into `Verdict::Allowed` would
/// put a producer's free-form member into a typed field that an auditor reads as
/// a decision this store stands behind. A dispatch is not a decision with a
/// verdict; it is a thing that happened.
#[test]
fn a_dispatched_notification_is_a_record_and_the_operator_written_to_is_not() {
    let unit = map(OURS, HERALDYX_DISPATCH).expect("a dispatch journal line maps");
    assert_eq!(
        unit.meta.event_type.as_str(),
        "notification_dispatched",
        "a notification was dispatched to a human, which is not one of the ten decisions"
    );
    assert_eq!(unit.meta.severity, Severity::Info);
    assert_eq!(unit.meta.mapper, MAPPER_VERSION);
    assert_eq!(unit.meta.verdict, None, "a dispatch decides nothing");
    assert_eq!(unit.meta.error, None);
    assert_eq!(
        unit.meta.run_id.as_str(),
        "run-8842",
        "the run the notification was about, carried whole"
    );

    let metadata = format!("{:?}", unit.meta);
    let payload = payload_text(&unit);
    for from_data in [
        "ops@acme.example",
        "oncall@acme.example",
        "smtp",
        "accepted",
        "budget_exhausted",
    ] {
        assert!(
            !metadata.contains(from_data),
            "{from_data} came out of `data` and reached the metadata plane:\n{metadata}"
        );
        assert!(
            payload.contains(from_data),
            "{from_data} reached neither plane:\n{payload}"
        );
    }
}

/// The severity band, when the producer sends none.
///
/// heraldyx stamps `info` on every dispatch, so this is about the other producers
/// that will write this type later: a notification is a thing that happened and
/// not a warning about anything, so the fallback is the quietest band that is not
/// debug.
#[test]
fn a_dispatch_with_no_severity_is_information_rather_than_a_warning() {
    let no_severity = HERALDYX_DISPATCH.replace(r#""severity":"info","#, "");
    let unit = map(OURS, &no_severity).expect("a dispatch with no severity maps");
    assert_eq!(unit.meta.severity, Severity::Info);
}

/// A type this reading does not map is refused rather than mapped to something
/// adjacent, which is the rule `map_span` states for an unknown operation.
///
/// `slo_burn` is the one on this list worth naming, because it is where
/// "something adjacent" is easiest to reach for. verdryx computes an error
/// budget over a window of runs and emits this type when the budget is gone or
/// burning fast, and two record types sit one word away from it: `BudgetCheck`
/// would assert that spend was metered, which nothing here did, and `StoreEvent`
/// would put another product's arithmetic in the one type that means this store
/// speaking about itself. Both would also fix a statement about a POPULATION of
/// runs onto the single run the line names. The refusal is counted under
/// `unknown_type`, which is the whole difference between a decision and a hole.
#[test]
fn an_unmapped_type_is_refused_rather_than_mapped_to_something_adjacent() {
    for kind in [
        "mcp_drift",
        "crypto_finding",
        "console_command",
        "sim_run",
        "slo_burn",
        // The operator-action kind, which is refused for a different reason
        // from the findings above it: it is a decision, and simply not an
        // agent's. Here because it was neither mapped nor named until
        // 26 August 2026, so its refusal was an omission that looked exactly
        // like this assertion passing.
        "policy_updated",
    ] {
        assert_eq!(
            map(OURS, &line(kind, "")),
            Err(Rejection::UnknownType),
            "{kind}"
        );
    }
}

// ---------------------------------------------------------------------------
// The plane boundary
// ---------------------------------------------------------------------------

/// Every member lands in exactly one plane: never both, which would leave a copy
/// of content where erasure cannot reach it, and never neither, which is a silent
/// loss. The partition is asserted rather than described.
#[test]
fn every_member_lands_in_exactly_one_plane() {
    let event = line(
        "budget_exhausted",
        r#","data":{"budget_usd":2.0,"note":"for ivan.petrenko@example.com"},
           "prev_hash":"sha256:2e81d20e76391693864bc8b7c0963b6aa87ef867c36bc80a0678166dcfb3168e",
           "something_a_later_schema_added":[1,2,3]"#,
    )
    .replace('\n', "")
    .replace("           ", "");
    let unit = map(OURS, &event).expect("it maps");
    let payload = payload_text(&unit);

    // In the payload, because no typed field holds them.
    for member in [
        "source",
        "data",
        "prev_hash",
        "something_a_later_schema_added",
    ] {
        assert!(
            payload.contains(member),
            "{member} reached neither plane:\n{payload}"
        );
    }
    // And in the metadata plane, which means they are not repeated below.
    for member in trailryx_agentevent::consumed_members() {
        assert!(
            !payload.contains(&format!("{member}\t")),
            "{member} is in both planes:\n{payload}"
        );
    }
    assert_eq!(unit.meta.severity, Severity::Critical);
    assert_eq!(
        unit.meta.occurred_at.as_untrusted(),
        &Timestamp(1_783_566_764_100_000_000)
    );
}

/// The rule that decides every hard case, stated as the test invariant 5 states
/// it: prose does not reach the plane that survives erasure.
#[test]
fn no_prompt_text_reaches_the_metadata_plane() {
    let event = line(
        "policy_deny",
        r#","data":{"prompt":"settle the balance for Ivan Petrenko, born 1979"}"#,
    );
    let unit = map(OURS, &event).expect("it maps");
    let metadata = format!("{:?}", unit.meta);
    assert!(
        !metadata.contains("Ivan Petrenko"),
        "the metadata plane carries content:\n{metadata}"
    );
    assert!(payload_text(&unit).contains("Ivan Petrenko"));
}

/// A member's own name and value are the producer's free text, and these bytes
/// are hashed and committed to. A tab or a newline in either must not be able to
/// forge a line, or a field, that was never sent.
#[test]
fn a_member_cannot_forge_a_second_line_of_payload() {
    let event = line(
        "policy_deny",
        r#","data":"tokenfuse\ndata\tforged","weird\tkey":"x""#,
    );
    let unit = map(OURS, &event).expect("it maps");
    let payload = payload_text(&unit);
    let lines: Vec<&str> = payload.lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "three members reached the payload, so there are three lines:\n{payload}"
    );
    for rendered in &lines {
        assert_eq!(
            rendered.matches('\t').count(),
            1,
            "a member forged a second field: {rendered:?}"
        );
    }
    assert!(payload.contains("weird"), "{payload}");
}

// ---------------------------------------------------------------------------
// Two spellings, one meaning
// ---------------------------------------------------------------------------

/// The differential this format allows. There is one decoder rather than two, so
/// what has to be held is that the record does not depend on how the producer
/// happened to serialise the object: member order, whitespace and escaping are
/// choices a JSON writer makes freely, and two of them must not become two
/// different records.
#[test]
fn two_spellings_of_one_event_produce_one_record() {
    let compact = concat!(
        r#"{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-07-09T03:12:44.100Z","#,
        r#""source":"wardryx","type":"policy_deny","severity":"high","#,
        r#""agent_id":"agent://acme.example/eng/ci-fixer","run_id":"run-8842","#,
        r#""data":{"policy":"prod-deploy","reason":"café"}}"#
    );
    let reordered = concat!(
        "{\n  \"data\" : { \"reason\" : \"café\", \"policy\" : \"prod-deploy\" },\n",
        "  \"run_id\":\"run-8842\",  \"agent_id\" : \"agent://acme.example/eng/ci-fixer\",\n",
        "  \"severity\":\"high\", \"type\":\"policy_deny\", \"source\":\"wardryx\",\n",
        "  \"ts\":\"2026-07-09T03:12:44.100Z\",\n",
        "  \"schema\":\"taipanbox.dev/agent-event/v0.2\"\n}"
    );

    let a = map(OURS, compact).expect("the compact spelling maps");
    let b = map(OURS, reordered).expect("the reordered spelling maps");
    assert_eq!(a.meta, b.meta, "two spellings produced two records");
    // The payload is sorted by member, so the bytes match as well, which is what
    // makes the payload's hash a property of the event rather than of the writer.
    assert_eq!(
        payload_text(&a).lines().collect::<Vec<_>>(),
        payload_text(&b).lines().collect::<Vec<_>>()
    );
}

/// `severity` is optional in the schema and a record's is not, so something has
/// to answer. The answer is the registry's own band for that type, which is
/// somebody else's decision written down, rather than a value invented here.
#[test]
fn a_missing_severity_comes_from_the_registry_rather_than_from_nowhere() {
    let no_severity = line("approval_requested", "").replace(r#""severity":"critical","#, "");
    let unit = map(OURS, &no_severity).expect("it maps");
    assert_eq!(unit.meta.severity, Severity::Warning);
    assert_eq!(unit.meta.verdict, Some(Verdict::Held));
    // And a severity that is present is believed, whatever the registry says.
    let unit = map(OURS, &line("approval_requested", "")).expect("it maps");
    assert_eq!(unit.meta.severity, Severity::Critical);
}

/// A hold closes three ways (wardryx invariant 52), and the two that are not a
/// person's decision must not read as one. An expired hold is a decision that did
/// not arrive in time, the same record as a timeout; a withdrawn hold is no
/// verdict at all. Neither may read as `Denied`, which would put a refusal by a
/// person into the record that no person made, and a missing severity comes from
/// each type's own band in the registry.
#[test]
fn a_hold_closed_by_its_lifetime_or_its_agent_is_not_a_denial() {
    let expired = map(OURS, &line("approval_expired", "")).expect("approval_expired maps");
    assert_eq!(expired.meta.event_type, EventType::PolicyDecision);
    assert_eq!(expired.meta.verdict, Some(Verdict::Failed));
    assert_eq!(expired.meta.error, Some(ErrorCode::Timeout));
    assert_eq!(expired.meta.mapper, MAPPER_VERSION);

    let withdrawn = map(OURS, &line("approval_withdrawn", "")).expect("approval_withdrawn maps");
    assert_eq!(withdrawn.meta.event_type, EventType::PolicyDecision);
    assert_eq!(withdrawn.meta.verdict, Some(Verdict::NotApplicable));
    assert_eq!(withdrawn.meta.error, None);
    assert_eq!(withdrawn.meta.mapper, MAPPER_VERSION);

    for (kind, band) in [
        ("approval_expired", Severity::Warning),
        ("approval_withdrawn", Severity::Info),
    ] {
        let no_severity = line(kind, "").replace(r#""severity":"critical","#, "");
        let unit = map(OURS, &no_severity).expect("it maps");
        assert_eq!(unit.meta.severity, band, "{kind}");
        assert_ne!(unit.meta.verdict, Some(Verdict::Denied), "{kind}");
    }
}

#[test]
fn a_line_that_is_not_an_object_is_refused_rather_than_half_read() {
    for raw in [
        "",
        "not json",
        "[]",
        "\"a string\"",
        r#"{"schema":"taipanbox.dev/agent-event/v0.2""#,
        // A duplicate member is fatal to the reader this crate goes through, and
        // that is the point of going through it: which of two values wins is an
        // implementation detail, and a detail must not be baked into evidence.
        r#"{"schema":"taipanbox.dev/agent-event/v0.2","schema":"x"}"#,
    ] {
        assert_eq!(map(OURS, raw), Err(Rejection::NotAnEnvelope), "{raw:?}");
    }
}

/// `agent-passport/examples/events.ndjson`, verbatim, read on 6 August 2026.
///
/// Copied rather than read from the other repository at test time: a fixture that
/// reaches outside its own tree is a fixture that fails for reasons that have
/// nothing to do with the code. What it costs is that somebody has to come back
/// when the specification's examples change, and this comment is where they will
/// look.
const SPEC_EXAMPLES: &str = concat!(
    r#"{"schema": "taipanbox.dev/agent-event/v0.1", "ts": "2026-07-09T03:12:44.100Z", "source": "tokenfuse", "type": "budget_exhausted", "severity": "critical", "agent_id": "agent://acme-bank.example/support/tier1-bot", "run_id": "run-8842", "on_behalf_of": ["user://acme-bank.example/j.doe"], "data": {"budget_usd": 2.00, "spent_usd": 2.00, "action": "blocked_402"}, "prev_hash": "sha256:2e81d20e76391693864bc8b7c0963b6aa87ef867c36bc80a0678166dcfb3168e"}"#,
    "\n",
    r#"{"schema": "taipanbox.dev/agent-event/v0.1", "ts": "2026-07-09T03:15:02.500Z", "source": "engram", "type": "contradiction_found", "severity": "medium", "agent_id": "agent://acme-bank.example/support/tier1-bot", "run_id": "run-8843", "data": {"memory_id": "mem-3391", "conflicting_memory_id": "mem-2207", "topic": "customer_refund_policy"}}"#,
    "\n",
    r#"{"schema": "taipanbox.dev/agent-event/v0.1", "ts": "2026-07-09T03:21:11.900Z", "source": "qryx", "type": "evidence_signed", "severity": "info", "agent_id": "agent://acme-bank.example/support/tier1-bot", "data": {"evidence_id": "ev-55210", "algorithm": "ed25519", "subject": "agent://acme-bank.example/support/tier1-bot"}, "prev_hash": "sha256:18685d1af6bf73830978dfc5145c333129c0c82825a5605e7c05d03b361c56c8"}"#,
    "\n",
    r#"{"schema": "taipanbox.dev/agent-event/v0.2", "ts": "2026-07-09T03:25:47.200Z", "source": "wardryx", "type": "policy_deny", "severity": "high", "agent_id": "agent://acme-bank.example/eng/ci-fixer/instance-7", "on_behalf_of": ["agent://acme-bank.example/eng/ci-orchestrator"], "data": {"policy": "prod-deploy-requires-approval", "reason": "no approval on file for deploy:prod scope"}}"#,
    "\n",
    r#"{"schema": "taipanbox.dev/agent-event/v0.2", "ts": "2026-07-09T03:28:15.400Z", "source": "verdryx", "type": "quality_drift", "severity": "high", "agent_id": "agent://acme-bank.example/support/tier1-bot", "data": {"eval_suite": "refund-policy-qa", "baseline_score": 0.94, "current_score": 0.81, "delta": -0.13}}"#,
    "\n",
    r#"{"schema": "taipanbox.dev/agent-event/v0.2", "ts": "2026-07-09T03:31:52.700Z", "source": "mockryx", "type": "blast_radius_measured", "severity": "medium", "agent_id": "agent://acme-bank.example/eng/ci-fixer/instance-7", "on_behalf_of": ["agent://acme-bank.example/eng/ci-orchestrator"], "data": {"scenario": "prod-deploy-rehearsal", "blast_radius_score": 0.62, "affected_resources": 14}}"#,
);

// ---------------------------------------------------------------------------
// Web egress (scopyx), SPEC 6.2
// ---------------------------------------------------------------------------

/// A governed fetch is a tool call, and its severity comes from the registry
/// band rather than from anything this store invents.
#[test]
fn a_governed_fetch_becomes_a_tool_call_at_the_registry_band() {
    let event = line(
        "web_fetch",
        r#","data":{"origin":"https://vendor.example"}"#,
    )
    .replace(r#""source":"tokenfuse""#, r#""source":"scopyx""#)
    .replace(r#""severity":"critical""#, r#""severity":"low""#);
    let unit = map(OURS, &event).expect("a web_fetch maps");
    assert_eq!(unit.meta.event_type, EventType::ToolCall);
    assert_eq!(
        unit.meta.verdict, None,
        "it happened; there is nothing to decide"
    );
    assert_eq!(unit.meta.error, None);
    assert_eq!(
        unit.meta.severity,
        Severity::Notice,
        "`low` is Notice, per severity_for"
    );
}

/// A refused fetch is a denial, and it carries NO error code on purpose.
///
/// `web_blocked` covers a policy that said no, an address inside the
/// deployment, an unsupported scheme, a spent per-hour cap, and a policy plane
/// that could not be asked. `PolicyDenied` is false for the address case, where
/// the refusal happens before any policy runs, so the typed field stays empty
/// and the producer's own `verdict` member reaches the payload plane instead.
#[test]
fn a_refused_fetch_is_denied_without_this_store_naming_the_rule() {
    let event = line(
        "web_blocked",
        r#","data":{"origin":"http://169.254.169.254","verdict":"deny_address"}"#,
    )
    .replace(r#""source":"tokenfuse""#, r#""source":"scopyx""#)
    .replace(r#""severity":"critical""#, r#""severity":"high""#);
    let unit = map(OURS, &event).expect("a web_blocked maps");
    assert_eq!(unit.meta.event_type, EventType::PolicyDecision);
    assert_eq!(unit.meta.verdict, Some(Verdict::Denied));
    assert_eq!(
        unit.meta.error, None,
        "an address refusal is not a policy denial, and this store must not say it was"
    );
    assert_eq!(unit.meta.severity, Severity::Error, "`high` is Error");

    // The distinction is not lost, it is somewhere this store makes no claim
    // about it.
    assert!(
        payload_text(&unit).contains("deny_address"),
        "the producer's own verdict must reach the payload plane"
    );
}

/// Invariant 35, for the new source. A producer this store accepts by name is
/// still refused when it writes about an agent in somebody else's trust domain:
/// without the comparison, one valid producer could record every agent in the
/// estate under one receiver's tenant.
#[test]
fn a_scopyx_event_about_another_trust_domain_is_refused_rather_than_recorded() {
    let foreign = line("web_fetch", "")
        .replace(r#""source":"tokenfuse""#, r#""source":"scopyx""#)
        .replace(
            r#""agent_id":"agent://acme.example/support/tier1-bot""#,
            r#""agent_id":"agent://other.example/support/tier1-bot""#,
        );
    assert_eq!(map(OURS, &foreign), Err(Rejection::ForeignTrustDomain));

    // And a domain that merely starts the same way is another domain.
    let lookalike = line("web_blocked", "")
        .replace(r#""source":"tokenfuse""#, r#""source":"scopyx""#)
        .replace(
            r#""agent_id":"agent://acme.example/support/tier1-bot""#,
            r#""agent_id":"agent://acme.example.attacker.test/support""#,
        );
    assert_eq!(map(OURS, &lookalike), Err(Rejection::ForeignTrustDomain));
}

/// A URL never reaches a typed metadata field, because this mapper does not
/// read `data` and scopyx never wrote one there in the first place.
///
/// Both halves matter. The producer keeps the path and query out of the event,
/// and this store keeps `data` out of metadata; either alone would leave a URL
/// somewhere erasure cannot reach the day the other changed.
#[test]
fn a_fetched_url_stays_out_of_the_metadata_plane() {
    let event = line(
        "web_fetch",
        r#","data":{"origin":"https://crm.example","url_sha384":"sha384:abc"}"#,
    )
    .replace(r#""source":"tokenfuse""#, r#""source":"scopyx""#)
    .replace(r#""severity":"critical""#, r#""severity":"low""#);
    let unit = map(OURS, &event).expect("maps");

    let meta = format!("{:?}", unit.meta);
    for leaked in ["crm.example", "sha384:abc", "origin"] {
        assert!(
            !meta.contains(leaked),
            "the metadata plane carries {leaked:?}: {meta}"
        );
    }
}

// The identity plane: a finding becomes a record, a claim does not.
// ---------------------------------------------------------------------------

/// A finding from the identity plane maps, and it decides nothing.
///
/// No verdict and no error code, because a finding is a detector speaking and
/// not the estate concluding. The record fixes that at this time this producer
/// said this about this subject, which is the same standing
/// `notification_dispatched` takes about delivery.
#[test]
fn an_identity_finding_maps_and_asserts_no_verdict() {
    let event = line(
        "identity_finding",
        r#","data":{"detector":"unrouted_egress"}"#,
    )
    .replace("\"source\":\"tokenfuse\"", "\"source\":\"idryx\"");
    let unit = map(OURS, &event).expect("an identity finding must map");
    assert_eq!(unit.meta.event_type, EventType::IdentityFinding);
    assert_eq!(unit.meta.verdict, None, "a finding decides nothing");
    assert_eq!(unit.meta.error, None, "a finding names no error code");
    assert_eq!(unit.meta.mapper, MAPPER_VERSION);
}

/// Which detector fired never reaches the metadata plane.
///
/// The producer's detector names are its own vocabulary and change without
/// anybody else editing anything. Compiling them into a frozen format is what
/// this store refuses, so `data` travels to the payload plane whole and the
/// typed side carries the subject, the type and the time.
#[test]
fn the_detector_name_stays_in_the_payload_plane() {
    let event = line(
        "identity_finding",
        r#","data":{"detector":"claimed_agent_drift"}"#,
    )
    .replace("\"source\":\"tokenfuse\"", "\"source\":\"idryx\"");
    let unit = map(OURS, &event).expect("an identity finding must map");
    assert!(
        payload_text(&unit).contains("claimed_agent_drift"),
        "the detector must reach the payload plane, which is where an operator finds it"
    );
    let metadata = format!("{:?}", unit.meta);
    assert!(
        !metadata.contains("claimed_agent_drift"),
        "a producer's own vocabulary reached the metadata plane:\n{metadata}"
    );
}

/// A subject a process asserted about itself is refused BY NAME, and never
/// recorded.
///
/// `agent_id` is mandatory, provable, committed into the immutable index roots
/// and one of the nine unerasable fields, and its promise to hold no personal
/// data is contractual: an operator asserts the value space holds machine names.
/// Every party that authors an established identifier is under that contract,
/// and the party that authors a claimed one is not. A process writes its own
/// environment, so within the permitted characters it can write a person's name
/// into a field erasure can never reach.
#[test]
fn a_claimed_subject_is_refused_by_name_rather_than_by_encoding() {
    let claimed = line("identity_finding", "")
        .replace("\"source\":\"tokenfuse\"", "\"source\":\"idryx\"")
        .replace("agent-event/v0.2", "agent-event/v0.3")
        .replace(
            "\"agent_id\":\"agent://acme.example/support/tier1-bot\"",
            "\"agent_id\":\"claimed:agent://acme.example/support/tier1-bot\"",
        );
    assert_eq!(
        map(OURS, &claimed),
        Err(Rejection::ClaimedSubject),
        "a claim must be refused under its own name, not blended into another count"
    );
}

/// And the refusal is about the CLAIM, not about the domain.
///
/// A claimed subject naming another organisation's agent is still
/// `ClaimedSubject`. Counting it as a foreign trust domain would say a producer
/// of ours is misconfigured and send somebody to check configuration, when the
/// domain is whatever the process typed. The tenant comparison deliberately
/// never runs on one.
#[test]
fn a_claimed_subject_from_another_domain_is_still_a_claim_and_not_a_tenant_finding() {
    let claimed = line("identity_finding", "")
        .replace("\"source\":\"tokenfuse\"", "\"source\":\"idryx\"")
        .replace("agent-event/v0.2", "agent-event/v0.3")
        .replace(
            "\"agent_id\":\"agent://acme.example/support/tier1-bot\"",
            "\"agent_id\":\"claimed:agent://other-bank.example/support/tier1-bot\"",
        );
    assert_eq!(map(OURS, &claimed), Err(Rejection::ClaimedSubject));
}

/// A `claimed:` wrapper around something that is not an identifier is not a
/// claim this door has to reason about. It is garbage, and `NoAgent` is true of
/// it.
#[test]
fn a_claimed_wrapper_around_garbage_is_no_agent_rather_than_a_claim() {
    let junk = line("identity_finding", "")
        .replace("\"source\":\"tokenfuse\"", "\"source\":\"idryx\"")
        .replace("agent-event/v0.2", "agent-event/v0.3")
        .replace(
            "\"agent_id\":\"agent://acme.example/support/tier1-bot\"",
            "\"agent_id\":\"claimed:not-a-uri\"",
        );
    assert_eq!(map(OURS, &junk), Err(Rejection::NoAgent));
}

/// An ESTABLISHED subject under v0.3 still maps.
///
/// The producer is not supposed to stamp v0.3 on an established subject, and
/// that MUST NOT is the producer's rule. A consumer that refused the line would
/// be punishing a reader for a writer's mistake, and the event is safe and
/// honest to record either way.
#[test]
fn an_established_subject_under_v0_3_still_maps() {
    let event = line("identity_finding", "")
        .replace("\"source\":\"tokenfuse\"", "\"source\":\"idryx\"")
        .replace("agent-event/v0.2", "agent-event/v0.3");
    let unit = map(OURS, &event).expect("an established subject maps under any accepted version");
    assert_eq!(unit.meta.event_type, EventType::IdentityFinding);
}

// ---------------------------------------------------------------------------
// SPEC 6.4.1: v1.0 is v0.3's shape with the version string changed
// ---------------------------------------------------------------------------

/// The same line under another version string, and nothing else changed.
fn stamped(event: &str, version: &str) -> String {
    event.replace("agent-event/v0.2", &format!("agent-event/{version}"))
}

/// An established identity finding from idryx, in our own trust domain.
fn established_finding() -> String {
    line("identity_finding", "").replace("\"source\":\"tokenfuse\"", "\"source\":\"idryx\"")
}

/// The same finding with its subject claimed by the process that emitted it.
fn claimed_finding() -> String {
    established_finding().replace(
        "\"agent_id\":\"agent://acme.example/support/tier1-bot\"",
        "\"agent_id\":\"claimed:agent://acme.example/support/tier1-bot\"",
    )
}

/// SPEC 6.4.1 asks a consumer to accept v1.0, and v1.0 is v0.3's shape. A line
/// stamped v1.0 must therefore come out identical to the same line stamped v0.3:
/// same type, subject, run, severity, planes and mapper reading.
#[test]
fn v1_0_is_read_exactly_like_v0_3() {
    let base = line("budget_exhausted", "");
    let under_v03 = map(OURS, &stamped(&base, "v0.3")).expect("v0.3 maps");
    let under_v10 = map(OURS, &stamped(&base, "v1.0")).expect("v1.0 maps");
    assert_eq!(under_v03, under_v10);
}

/// The schema gate is an exact match. A prefix match would accept a v1.1 this
/// reader has never read, which is the failure the closed list exists to stop.
#[test]
fn a_version_beyond_the_accepted_ones_is_refused_by_schema() {
    let base = line("budget_exhausted", "");
    for version in ["v1.1", "v1.0.1", "v1", "v1.00", "v2.0", "v1.0 "] {
        assert_eq!(
            map(OURS, &stamped(&base, version)),
            Err(Rejection::UnknownSchema),
            "{version}"
        );
    }
}

/// The refusal is about the subject, so it must hold under every accepted
/// version, v1.0 included. v0.3 implied it before; nothing now depends on the
/// version to carry it.
#[test]
fn every_accepted_version_refuses_a_claimed_subject_by_name() {
    for version in ["v0.1", "v0.2", "v0.3", "v1.0"] {
        assert_eq!(
            map(OURS, &stamped(&claimed_finding(), version)),
            Err(Rejection::ClaimedSubject),
            "{version}"
        );
    }
}

/// SPEC 3.3: the prefix is not stripped. Stripping it and accepting the rest
/// would seal a process's own assertion as an established identity. So the bare
/// identifier under v1.0 is an ordinary subject, and the prefixed one is refused.
#[test]
fn under_v1_0_the_claim_prefix_is_not_stripped() {
    let bare = stamped(&established_finding(), "v1.0");
    assert!(
        map(OURS, &bare).is_ok(),
        "the bare subject under v1.0 must map"
    );
    assert_eq!(
        map(OURS, &stamped(&claimed_finding(), "v1.0")),
        Err(Rejection::ClaimedSubject)
    );
}

/// The three agent-conform chain findings, named as the module doc names them.
const AGENT_CONFORM_FINDINGS: [&str; 3] = ["chain_broken", "chain_unchained", "chain_restarted"];

/// A finding from agent-conform's chain verifier, with the producer's own
/// synthetic subject and `data` naming the file it read. Written from the module
/// doc's description, not copied from agent-conform's output.
fn conform_line(kind: &str) -> String {
    format!(
        r#"{{"schema":"taipanbox.dev/agent-event/v1.0","ts":"2026-10-18T09:14:02Z",
            "source":"agent-conform","type":"{kind}","severity":"high",
            "agent_id":"agent://agent-conform.internal/watch",
            "data":{{"file":"events.ndjson","line":12}}}}"#
    )
    .replace('\n', "")
}

/// Under v1.0 the ten types the module doc names are read now, and they must be
/// refused BY TYPE, under every domain. Refused as `UnknownSchema` they were
/// merely not read; now that they are read, sealing one as an agent's decision
/// would be the new failure. Both producers' lines carry a run and a domain
/// argument that must not rescue them.
#[test]
fn keyryx_and_agent_conform_types_under_v1_0_are_refused_by_type_and_not_sealed() {
    for kind in WITNESS_FINDINGS {
        let line = keyryx_line("taipanbox.dev/agent-event/v1.0", kind, "");
        for domain in ["keyryx.internal", OURS] {
            assert_refused_by_type(domain, kind, &line);
        }
    }
    for kind in AGENT_CONFORM_FINDINGS {
        let line = conform_line(kind);
        for domain in ["agent-conform.internal", OURS] {
            assert_refused_by_type(domain, kind, &line);
        }
    }
}

fn assert_refused_by_type(domain: &str, kind: &str, line: &str) {
    match map(domain, line) {
        Err(Rejection::UnknownType) => {}
        other => panic!(
            "{kind} under {domain} answered {:?}, expected UnknownType",
            other.map(|unit| unit.meta.event_type)
        ),
    }
}

// ---------------------------------------------------------------------------
// SPEC 6.4.1 against the producers' own lines, not restamped fixtures
// ---------------------------------------------------------------------------

/// wardryx's checkpoint vectors, verbatim, as the supervisor supplied them for
/// TR-D from agent-passport `examples/checkpoint-vectors.json`. That file is in
/// another repository and was not re-read here: these two lines are what this
/// test is about, and if they are wrong the fixture is what needs correcting.
const WARDRYX_CHECKPOINT_VECTORS: &str = concat!(
    r#"{"agent_id":"agent://acme-bank.example/support/tier1-bot","data":{"policy_id":"pol-refunds","policy_version":3},"schema":"taipanbox.dev/agent-event/v1.0","severity":"info","source":"wardryx","ts":"2026-10-18T09:00:00.000Z","type":"policy_allow"}"#,
    "\n",
    r#"{"agent_id":"agent://acme-bank.example/support/tier1-bot","data":{"policy_id":"pol-refunds","policy_version":3},"prev_hash":"sha256:c7218ef9daae89503aa8bd0ac7e4508089225d4c77605bb16fccd3816826752c","schema":"taipanbox.dev/agent-event/v1.0","severity":"info","source":"wardryx","ts":"2026-10-18T09:00:02.000Z","type":"policy_allow"}"#,
    "\n",
);

/// The member this test adds to the wardryx lines, on purpose and by name. The
/// lines as written carry no `run_id`, and a record names a run, so the second
/// test adds one and no other change. Without this constant the second test
/// would be about a missing member instead of about the decision it is for.
const RUN_ADDED: &str = r#","run_id":"run-checkpoint-1"}"#;

/// The two wardryx lines exactly as wardryx wrote them.
///
/// They are refused for want of a run, and not for their schema and not for
/// their subject: the reader refuses a line with no run identifier as
/// `NoRunId`, and it does not invent one. The subject is ours and the type is
/// one this reading maps, so the refusal is the one missing member and nothing
/// else.
#[test]
fn wardryx_checkpoint_vectors_as_written_are_refused_for_want_of_a_run() {
    for raw in WARDRYX_CHECKPOINT_VECTORS.lines() {
        assert_eq!(map(SPEC_DOMAIN, raw), Err(Rejection::NoRunId), "{raw}");
    }
}

/// The same two lines with a run added. Both are policy decisions: the subject
/// is an established agent of this trust domain, the type is `policy_allow`,
/// which maps to an allowed `PolicyDecision` at `info`.
///
/// The second line's `prev_hash` is not a typed member, so it stays in the
/// payload plane (invariant 5). It is asserted in the payload and absent from
/// the metadata, which is the plane rule seen on a real producer's line.
#[test]
fn wardryx_checkpoint_vectors_with_a_run_are_allowed_policy_decisions_under_v1_0() {
    for raw in WARDRYX_CHECKPOINT_VECTORS.lines() {
        let with_run = raw.replace(
            r#""type":"policy_allow"}"#,
            &format!(r#""type":"policy_allow"{RUN_ADDED}"#),
        );
        assert_ne!(with_run, raw, "the run was not added to {raw}");
        let unit = map(SPEC_DOMAIN, &with_run)
            .unwrap_or_else(|refused| panic!("{raw}\n  refused for {refused:?}"));
        assert_eq!(unit.meta.event_type, EventType::PolicyDecision);
        assert_eq!(unit.meta.verdict, Some(Verdict::Allowed));
        assert_eq!(unit.meta.severity, Severity::Info);
        assert_eq!(
            unit.meta.agent_id.as_str(),
            "agent://acme-bank.example/support/tier1-bot"
        );
    }
    let second = WARDRYX_CHECKPOINT_VECTORS
        .lines()
        .nth(1)
        .expect("two lines");
    let unit = map(
        SPEC_DOMAIN,
        &second.replace(
            r#""type":"policy_allow"}"#,
            &format!(r#""type":"policy_allow"{RUN_ADDED}"#),
        ),
    )
    .expect("the second line maps once it has a run");
    assert!(
        payload_text(&unit)
            .contains("c7218ef9daae89503aa8bd0ac7e4508089225d4c77605bb16fccd3816826752c")
    );
    assert!(!format!("{:?}", unit.meta).contains("c7218ef9daae"));
}

/// The same wardryx lines with the subject claimed by the process that wrote
/// them. A real producer's line under v1.0 is refused by name exactly as a
/// fixture is, and the refusal does not wait for the run to be missing or
/// present.
#[test]
fn a_claimed_real_wardryx_line_under_v1_0_is_refused_by_name_with_or_without_a_run() {
    for raw in WARDRYX_CHECKPOINT_VECTORS.lines() {
        let claimed = raw.replace(r#""agent_id":"agent://"#, r#""agent_id":"claimed:agent://"#);
        assert_ne!(claimed, raw);
        assert_eq!(
            map(SPEC_DOMAIN, &claimed),
            Err(Rejection::ClaimedSubject),
            "{claimed}"
        );
        let claimed_with_run = claimed.replace(
            r#""type":"policy_allow"}"#,
            &format!(r#""type":"policy_allow"{RUN_ADDED}"#),
        );
        assert_eq!(
            map(SPEC_DOMAIN, &claimed_with_run),
            Err(Rejection::ClaimedSubject),
            "{claimed_with_run}"
        );
    }
}

/// One line for each type the module doc names as refused by type, as agent-conform
/// and keyryx stamp it under v1.0. The subjects are the ones the supervisor
/// supplied. `data` and `severity` are not the producers' own: the brief gave
/// `severity` for the two agent-conform types and none for the keyryx ones, so
/// those are written `info`, and nothing in the refusal depends on either.
///
/// Refused BY TYPE: `UnknownType`, never `UnknownSchema` (the schema is v1.0,
/// which is accepted) and never sealed as an agent's decision. Each is tried
/// with and without a run, and under the operator's domain, because the type
/// decides before the run and before the domain does.
#[test]
fn real_agent_conform_and_keyryx_lines_under_v1_0_are_refused_by_type() {
    let lines = [
        (
            "agent-conform",
            "agent://agent-conform.internal/verifier",
            "chain_broken",
            "high",
        ),
        (
            "agent-conform",
            "agent://agent-conform.internal/verifier",
            "chain_unchained",
            "low",
        ),
        (
            "keyryx",
            "agent://keyryx.internal/custody",
            "key_rotated",
            "info",
        ),
        (
            "keyryx",
            "agent://keyryx.internal/custody",
            "key_revoked",
            "info",
        ),
    ]
    .into_iter()
    .chain(
        WITNESS_FINDINGS
            .into_iter()
            .map(|kind| ("keyryx", "agent://keyryx.internal/witness", kind, "high")),
    );

    for (source, subject, kind, severity) in lines {
        let line = format!(
            r#"{{"agent_id":"{subject}","data":{{"fixture":"TR-D"}},"schema":"taipanbox.dev/agent-event/v1.0","severity":"{severity}","source":"{source}","ts":"2026-10-19T09:00:00.000Z","type":"{kind}"}}"#
        );
        let with_run = line.replace(r#""type":"#, r#""run_id":"run-invented-1","type":"#);
        for raw in [line.as_str(), with_run.as_str()] {
            assert_refused_by_type(SPEC_DOMAIN, kind, raw);
        }
    }
}

// ---------------------------------------------------------------------------
// The box's own dependency (tokenfuse), SPEC 6.2
// ---------------------------------------------------------------------------

/// tokenfuse's line for a provider it could not reach, with the members the
/// producer actually writes.
///
/// The shape is the contract of 25 August 2026: `type` is `dependency_failed`,
/// `severity` is fixed at `high` inside tokenfuse rather than chosen per call
/// site, and `data` carries which of the box's own dependencies died
/// (`provider` or `policy_plane`), how far the call had got, what the failure did
/// to the call, and a capped piece of transport-error text.
///
/// Every one of those four is in `data`, which is where they belong and where
/// this mapper is forbidden from reading. `detail` is why that is not a
/// formality: a transport error quotes the request, so a host, a path and
/// occasionally a query string ride in it, and the metadata plane is the one
/// erasure cannot reach.
const TOKENFUSE_PROVIDER_OUTAGE: &str = concat!(
    r#"{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-08-25T09:41:07Z","#,
    r#""source":"tokenfuse","type":"dependency_failed","severity":"high","#,
    r#""agent_id":"agent://acme.example/support/tier1-bot","run_id":"run-8842","#,
    r#""data":{"dependency":"provider","stage":"send","effect":"call_failed","#,
    r#""detail":"connection refused: api.vendor.example:443"}}"#,
);

/// The same type when the dependency that died is the policy plane, and the
/// default failmode let the call through ungoverned.
const TOKENFUSE_POLICY_PLANE_UNREACHABLE: &str = concat!(
    r#"{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-08-25T09:41:09Z","#,
    r#""source":"tokenfuse","type":"dependency_failed","severity":"high","#,
    r#""agent_id":"agent://acme.example/support/tier1-bot","run_id":"run-8842","#,
    r#""data":{"dependency":"policy_plane","stage":"decide","effect":"allowed_ungoverned","#,
    r#""detail":"tcp connect timed out after 250ms"}}"#,
);

/// A dependency of the box itself died, and the record says a call was made and
/// failed upstream. That is the whole claim, and it is the true one.
///
/// This is the first type in the registry that is not about the agent at all.
/// Every other one here is an agent misbehaving or a plane refusing it; this one
/// is the gateway saying its own provider was unreachable. Until now that left a
/// `502` on the wire and nothing in any store: the gateway returned the error
/// cleanly, and no plane recorded that the upstream had failed.
///
/// `ModelCall` + `Failed` + `UpstreamError` is what
/// `trailryx_otlp::semconv` already writes for the same real-world fact, so the
/// two doors agree about it rather than each inventing a reading, and no new
/// record type is needed: this is an existing fact arriving through a second
/// door.
#[test]
fn a_failed_dependency_is_a_model_call_that_failed_upstream() {
    let unit = map(OURS, TOKENFUSE_PROVIDER_OUTAGE).expect("a dependency failure must map");
    assert_eq!(unit.meta.event_type, EventType::ModelCall);
    assert_eq!(
        unit.meta.verdict,
        Some(Verdict::Failed),
        "the call was attempted and did not complete"
    );
    assert_eq!(
        unit.meta.error,
        Some(ErrorCode::UpstreamError),
        "what failed was somebody else's service, which is what that code names"
    );
    assert_eq!(unit.meta.severity, Severity::Error, "`high` is Error");
    assert_eq!(unit.meta.mapper, MAPPER_VERSION);
    assert_eq!(
        unit.meta.run_id.as_str(),
        "run-8842",
        "the run whose call died, carried whole"
    );
}

/// The policy plane is a dependency too, and it maps through the same arm.
///
/// This is the case that would tempt a second arm, and a second arm would be
/// wrong twice over. `PolicyDecision` would assert that a policy decided
/// something, and the whole content of the event is that no policy was reachable
/// to decide anything: under `failmode=open` the call went through ungoverned,
/// and under `failmode=closed` it was refused without any rule having been
/// consulted. A model call still happened or was still stopped, so `ModelCall`
/// stays true of both.
///
/// The mapper does not read `data`, so it could not tell the two apart even if
/// it wanted to, and that is the design rather than a shortcut: which dependency
/// died and what the failure did to the call are facts a reader gets from the
/// payload plane, where this store makes no claim about them.
#[test]
fn an_unreachable_policy_plane_maps_the_same_way_as_an_unreachable_provider() {
    let open = map(OURS, TOKENFUSE_POLICY_PLANE_UNREACHABLE).expect("it must map");
    assert_eq!(open.meta.event_type, EventType::ModelCall);
    assert_eq!(open.meta.verdict, Some(Verdict::Failed));
    assert_eq!(open.meta.error, Some(ErrorCode::UpstreamError));

    // The same event under `failmode=closed`. Only the effect changes: the stage
    // stays `decide`, because the dependency that could not be reached is the one
    // consulted there, and a refusal that never reached a provider did not happen
    // at `send`.
    let closed = TOKENFUSE_POLICY_PLANE_UNREACHABLE.replace("allowed_ungoverned", "denied_unasked");
    let closed = map(OURS, &closed).expect("it must map");
    assert_eq!(
        (
            closed.meta.event_type,
            closed.meta.verdict,
            closed.meta.error
        ),
        (open.meta.event_type, open.meta.verdict, open.meta.error),
        "the failmode is the operator's configuration, not a different fact about the store"
    );

    // And the provider case, so that all three readings of `data` land on one
    // typed reading rather than three.
    let provider = map(OURS, TOKENFUSE_PROVIDER_OUTAGE).expect("it must map");
    assert_eq!(open.meta.event_type, provider.meta.event_type);
    assert_eq!(open.meta.verdict, provider.meta.verdict);
    assert_eq!(open.meta.error, provider.meta.error);
}

/// Which dependency died reaches the payload plane and no typed field, and the
/// partition is asserted rather than described.
///
/// Two halves. The first is the ordinary plane boundary: `dependency`, `stage`,
/// `effect` and `detail` are members of `data`, this mapper reads nothing out of
/// `data`, so all four are in the payload and none is in the metadata. The
/// second is the one that would go wrong quietly, and it is a claim about the
/// mapper rather than about this line: none of the four may ever appear in
/// [`trailryx_agentevent::consumed_members`], because a member listed there is a
/// member some typed field has taken, and the only typed fields that could take
/// these are the ones this arm deliberately leaves alone.
#[test]
fn which_dependency_failed_travels_in_the_payload_plane_and_never_in_a_typed_field() {
    let unit = map(OURS, TOKENFUSE_PROVIDER_OUTAGE).expect("a dependency failure must map");
    let payload = payload_text(&unit);
    let metadata = format!("{:?}", unit.meta);

    for from_data in [
        "dependency",
        "provider",
        "stage",
        "send",
        "effect",
        "call_failed",
        "detail",
        "connection refused",
        "api.vendor.example",
    ] {
        assert!(
            payload.contains(from_data),
            "{from_data} reached neither plane:\n{payload}"
        );
        assert!(
            !metadata.contains(from_data),
            "{from_data} came out of `data` and reached the metadata plane:\n{metadata}"
        );
    }

    for member in trailryx_agentevent::consumed_members() {
        assert!(
            !["dependency", "stage", "effect", "detail"].contains(member),
            "{member} is read into a typed field, which is this store asserting a \
             producer's free-form member as a fact it stands behind"
        );
    }
}

/// The band the arm falls back to, and the band the producer sends, are the same
/// band, and this test is what says so.
///
/// `severity_for` prefers the producer's value on every line that carries one,
/// and tokenfuse fixes this type at `high` in its own code rather than letting a
/// call site choose, so the fallback in the table is reached only by some later
/// producer of this type that sends nothing. `high` is `Severity::Error` and the
/// fallback is `Severity::Error`, so a line with the member and a line without it
/// produce one record shape rather than two, and nobody has to know which of the
/// two paths a given record came down.
#[test]
fn a_dependency_failure_with_no_severity_lands_in_the_band_the_producer_stamps() {
    let no_severity = TOKENFUSE_PROVIDER_OUTAGE.replace(r#""severity":"high","#, "");
    let unit = map(OURS, &no_severity).expect("a dependency failure with no severity must map");
    assert_eq!(unit.meta.severity, Severity::Error);

    let stamped = map(OURS, TOKENFUSE_PROVIDER_OUTAGE).expect("it must map");
    assert_eq!(
        unit.meta.severity, stamped.meta.severity,
        "the fallback and the producer's own band must agree, or one record in a \
         run would read louder than its neighbour for no reason a reader can see"
    );
}

// ---------------------------------------------------------------------------
// The agent firewall (tokenfuse), SPEC 6.2, added 26 August 2026
// ---------------------------------------------------------------------------

/// A rule matched and the firewall let the action through anyway, because it is
/// running in shadow.
///
/// The shape is the contract of 26 August 2026. `severity` is fixed at `medium`
/// inside tokenfuse rather than chosen per call site, and `data` carries the
/// stage, the mode, the rule by name, the labels the run was carrying, the
/// capabilities it asked for, the subset that was denied, and the tools it
/// named. All seven are in `data`, which is where they belong and where this
/// mapper is forbidden from reading.
const TOKENFUSE_TAINT_SHADOW: &str = concat!(
    r#"{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-08-26T07:46:31Z","#,
    r#""source":"tokenfuse","type":"taint_shadow","severity":"medium","#,
    r#""agent_id":"agent://acme.example/sre/rca-copilot","run_id":"run-web-1","#,
    r#""data":{"stage":"model_tool_call","mode":"shadow","rule":"no-exec-after-untrusted","#,
    r#""labels":["web"],"requested":["exec"],"denied":["exec"],"tools":["run_shell"]}}"#,
);

/// The Breaker in shadow mode: the run budget would have refused this call and
/// the gateway forwarded it. `data` is `breaker_tripped`'s plus `mode`.
const TOKENFUSE_BREAKER_SHADOW: &str = concat!(
    r#"{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-09-13T09:24:11Z","#,
    r#""source":"tokenfuse","type":"breaker_shadow","severity":"medium","#,
    r#""agent_id":"agent://acme.example/sre/rca-copilot","run_id":"run-web-1","#,
    r#""data":{"reason":"budget_exceeded","budget_usd":0.02,"spent_usd":0.021,"#,
    r#""policy_id":"default","detail":"per-run budget exceeded","unit":null,"mode":"shadow"}}"#,
);

/// The refusal the same budget makes in enforce mode, for the test that holds
/// the two apart.
const TOKENFUSE_BREAKER_TRIPPED: &str = concat!(
    r#"{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-09-13T09:24:11Z","#,
    r#""source":"tokenfuse","type":"breaker_tripped","severity":"medium","#,
    r#""agent_id":"agent://acme.example/sre/rca-copilot","run_id":"run-web-1","#,
    r#""data":{"reason":"budget_exceeded","budget_usd":0.02,"spent_usd":0.021,"#,
    r#""policy_id":"default","detail":"per-run budget exceeded","unit":null}}"#,
);

/// The same firewall noticing that a run has become untrusted. Refused, and the
/// test below is about why.
const TOKENFUSE_TAINT_RAISED: &str = concat!(
    r#"{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-08-26T07:46:31Z","#,
    r#""source":"tokenfuse","type":"taint_raised","severity":"low","#,
    r#""agent_id":"agent://acme.example/sre/rca-copilot","run_id":"run-web-1","#,
    r#""data":{"stage":"request_history","added":["web"],"from_tools":["web_search"],"#,
    r#""carrying":["web"]}}"#,
);

/// A rule matched, and the action was ALLOWED. That is the whole claim.
///
/// It maps for the reason `policy_allow` maps and to the same pair: a policy
/// plane was consulted about an agent's action and the action went through. The
/// tempting reading is `Denied`, because a deny rule matched, and it would be
/// false about the world: in shadow the answer reaches the client and the client
/// runs the tool. A record saying the action was denied would tell an auditor
/// the opposite of what happened, which is exactly the failure this mapper's
/// first rule is about.
///
/// That the mode was shadow, which rule matched and what it would have refused
/// are in the payload plane, where a reader can see them and this store claims
/// nothing about them.
#[test]
fn a_shadowed_would_block_is_a_policy_decision_that_allowed_the_action() {
    let unit = map(OURS, TOKENFUSE_TAINT_SHADOW).expect("a shadow verdict must map");
    assert_eq!(unit.meta.event_type, EventType::PolicyDecision);
    assert_eq!(
        unit.meta.verdict,
        Some(Verdict::Allowed),
        "shadow permits the action; the client executes the tool"
    );
    assert_eq!(
        unit.meta.error, None,
        "nothing failed and nothing was refused"
    );
    assert_eq!(unit.meta.severity, Severity::Warning, "`medium` is Warning");
    assert_eq!(unit.meta.mapper, MAPPER_VERSION);
    assert_eq!(unit.meta.run_id.as_str(), "run-web-1");
}

/// The Breaker's shadow finding maps the way the firewall's does, and for the
/// same reason: the call went through. A record saying the run was refused
/// would be false about the money, which was spent.
#[test]
fn a_shadowed_budget_refusal_is_a_policy_decision_that_allowed_the_call() {
    let unit = map(OURS, TOKENFUSE_BREAKER_SHADOW).expect("a breaker shadow finding must map");
    assert_eq!(unit.meta.event_type, EventType::PolicyDecision);
    assert_eq!(
        unit.meta.verdict,
        Some(Verdict::Allowed),
        "shadow forwards the call; the provider answers and the money is spent"
    );
    assert_eq!(unit.meta.error, None, "nothing was refused");
    assert_eq!(unit.meta.severity, Severity::Warning, "`medium` is Warning");
    assert_eq!(unit.meta.mapper, MAPPER_VERSION);
    assert_eq!(unit.meta.run_id.as_str(), "run-web-1");
}

/// The DLP scanner in shadow mode: personal data found in a prompt that went
/// through (agent-passport SPEC 6.2, `dlp_shadow`, 2026-10-14). Kinds and
/// counts only; the producer never puts a matched span in the event.
const TOKENFUSE_DLP_SHADOW: &str = concat!(
    r#"{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-10-14T13:40:13Z","#,
    r#""source":"tokenfuse","type":"dlp_shadow","severity":"medium","#,
    r#""agent_id":"agent://acme.example/lab/pii-prompt","run_id":"run-pii-1","#,
    r#""data":{"summary":"2 pii finding(s): pii_card, pii_email","#,
    r#""counts":{"pii_card":1,"pii_email":1},"mode":"shadow","unit":"lab"}}"#,
);

/// The DLP finding on a prompt the gateway let through maps the way the
/// firewall's and the Breaker's shadow findings do: the call went through.
#[test]
fn a_shadow_dlp_finding_is_a_policy_decision_that_allowed_the_call() {
    let unit = map(OURS, TOKENFUSE_DLP_SHADOW).expect("a dlp shadow finding must map");
    assert_eq!(unit.meta.event_type, EventType::PolicyDecision);
    assert_eq!(
        unit.meta.verdict,
        Some(Verdict::Allowed),
        "the prompt reached the provider; a record saying it was refused would be false"
    );
    assert_eq!(unit.meta.error, None, "nothing was refused");
    assert_eq!(unit.meta.severity, Severity::Warning, "`medium` is Warning");
    assert_eq!(unit.meta.mapper, MAPPER_VERSION);
    assert_eq!(unit.meta.run_id.as_str(), "run-pii-1");
    let payload = payload_text(&unit);
    assert!(
        payload.contains("pii_email") && payload.contains("\"mode\":\"shadow\""),
        "kinds, counts and mode travel in the payload plane: {payload}"
    );
}

/// The reserved subject for a caller that named no agent (SPEC 6.2,
/// 2026-10-14) is no agent: it is refused as `NoAgent`, never as a foreign
/// trust domain, which would hold the cursor and send an operator to fix a
/// configuration that is not wrong (invariant 42).
#[test]
fn the_reserved_unidentified_caller_is_no_agent_rather_than_a_foreign_domain() {
    let refused_key = concat!(
        r#"{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-10-14T13:00:00Z","#,
        r#""source":"tokenfuse","type":"identity_mismatch","severity":"high","#,
        r#""agent_id":"agent://unidentified.invalid/caller","run_id":"run-scan","#,
        r#""data":{"reason":"unknown_key","key_fingerprint":"sha256:0123456789abcdef","#,
        r#""agent_id":null,"unreported_since_last":0}}"#,
    );
    for domain in [OURS, SPEC_DOMAIN] {
        assert_eq!(
            map(domain, refused_key).map(|_| ()),
            Err(Rejection::NoAgent),
            "under {domain}"
        );
    }
}

/// Same band, different verdict: `breaker_tripped` and `breaker_shadow` are
/// both `medium` at the producer, so volume does not tell them apart here and
/// the verdict has to. A reader counting refusals reads `Denied`; one sizing a
/// budget before enforcing reads `Allowed` with a `breaker_shadow` payload.
#[test]
fn a_shadowed_budget_refusal_and_a_real_one_differ_by_verdict_not_volume() {
    let shadowed = map(OURS, TOKENFUSE_BREAKER_SHADOW).unwrap();
    let tripped = map(OURS, TOKENFUSE_BREAKER_TRIPPED).unwrap();
    assert_eq!(shadowed.meta.severity, tripped.meta.severity);
    assert_eq!(shadowed.meta.verdict, Some(Verdict::Allowed));
    assert_eq!(tripped.meta.verdict, Some(Verdict::Denied));
    assert_eq!(shadowed.meta.error, None);
    assert_eq!(tripped.meta.error, Some(ErrorCode::PolicyDenied));
}

/// The band the producer set is the band the record takes, and the two differ
/// here on purpose.
///
/// `taint_block` arrives at `high` and becomes `Error`; this arrives at `medium`
/// and becomes `Warning`. A mapper that folded the shadow case into the block
/// arm would have made a permitted action and a refused one read at one volume,
/// and no reader of the store could have recovered which had happened.
#[test]
fn a_shadowed_action_and_a_blocked_one_do_not_read_at_the_same_volume() {
    let shadowed = map(OURS, TOKENFUSE_TAINT_SHADOW).expect("must map");
    let blocked = TOKENFUSE_TAINT_SHADOW
        .replace(r#""type":"taint_shadow""#, r#""type":"taint_block""#)
        .replace(r#""severity":"medium""#, r#""severity":"high""#)
        .replace(r#""mode":"shadow""#, r#""mode":"enforce""#);
    let blocked = map(OURS, &blocked).expect("must map");

    assert_eq!(shadowed.meta.severity, Severity::Warning);
    assert_eq!(blocked.meta.severity, Severity::Error);
    assert_eq!(shadowed.meta.verdict, Some(Verdict::Allowed));
    assert_eq!(
        blocked.meta.verdict,
        Some(Verdict::Denied),
        "the same subsystem, two facts, and the record keeps them apart"
    );
}

/// A run becoming untrusted is refused by name, and the refusal is the
/// uncomfortable one in this file.
///
/// It is uncomfortable because the acquisition is the CAUSE of every refusal
/// this store DOES record: taint accumulates monotonically, so a reader holding
/// a `taint_block` sees "context was [web, file]" and cannot learn from this
/// store where the web came from. Refusing it means the trail keeps the verdict
/// without its reason.
///
/// It is right anyway, and for the reason `sustained_loop` is refused, which is
/// the closest thing in the registry: an observation about a run's STATE is not
/// an event in it. Nothing was decided, no policy was consulted, no budget
/// moved, no memory was touched, and the agent did not act. `ToolCall` is the
/// one that looks available and is the trap: the tool that carried the label in
/// ran on an EARLIER turn and is already in the history, so a record stamped at
/// the moment the gateway noticed would place a tool invocation at a time it did
/// not happen. That is saying more than happened, which this mapper may never
/// do.
///
/// The event is not lost. It is on the shared bus with its own hash chain, and
/// `tokenfuse firewall --events` reads exactly these lines back. What this store
/// declines to do is claim an observation as an act.
#[test]
fn a_run_becoming_untrusted_is_refused_rather_than_filed_as_an_act() {
    let err = map(OURS, TOKENFUSE_TAINT_RAISED)
        .expect_err("an observation about a run's state has no home in the vocabulary");
    assert!(
        matches!(err, Rejection::UnknownType),
        "refused BY NAME and counted, not dropped in silence: {err:?}"
    );
}

/// tokenfuse's line for a human taking a taint label off a run
/// (docs/07 B.4 gate 1), with the members the producer actually writes.
const TOKENFUSE_TAINT_CLEARED: &str = concat!(
    r#"{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-08-26T10:52:04Z","#,
    r#""source":"tokenfuse","type":"taint_cleared","severity":"high","#,
    r#""agent_id":"agent://acme.example/sre/rca-copilot","run_id":"run-web-1","#,
    r#""data":{"labels":["web"],"actor":"user://acme.example/s.dawson","#,
    r#""reason":"read the page myself, it is our own status board","#,
    r#""authenticated":true,"still_inherited":[]}}"#,
);

/// A human decided a constraint no longer applies to this run. That is the
/// whole claim, and `NotApplicable` is the only verdict that makes it.
///
/// The temptations are both worse and both in the same direction, which is
/// saying more than happened. `Allowed` asserts that an ACTION was permitted,
/// and no action occurred: a clearance is about the run's future, not about a
/// call. `Denied` inverts it outright. `NotApplicable` is what the vocabulary
/// has for a decision whose outcome is neither, and read literally it is exactly
/// right here: the constraint no longer applies.
///
/// It maps rather than being refused, and the distinction from `policy_updated`
/// one row up is the one that decides it. That is refused because an operator
/// rewriting policy through an admin API is not an agent and is not about one,
/// and it arrives carrying a synthetic identity naming the API. This carries a
/// REAL `agent_id` and a real `run_id`: it is a decision about one agent's own
/// run, taken by a person, and it changes what that agent may do next. The
/// subject axis this store is built around is satisfied without inventing
/// anything.
#[test]
fn a_lifted_control_is_a_policy_decision_that_no_longer_applies() {
    let unit = map(OURS, TOKENFUSE_TAINT_CLEARED).expect("a clearance must map");
    assert_eq!(unit.meta.event_type, EventType::PolicyDecision);
    assert_eq!(
        unit.meta.verdict,
        Some(Verdict::NotApplicable),
        "a constraint stopped applying; nothing was allowed and nothing refused"
    );
    assert_eq!(unit.meta.error, None);
    assert_eq!(unit.meta.severity, Severity::Error, "`high` is Error");
    assert_eq!(unit.meta.mapper, MAPPER_VERSION);
    assert_eq!(unit.meta.run_id.as_str(), "run-web-1");
}

/// Who lifted it reaches the payload plane and no typed field.
///
/// `actor` is a `user://` principal, which is to say a PERSON, and this store's
/// metadata plane is the one erasure cannot reach. The producer already keeps
/// them apart, putting the run's agent in `agent_id` and the person in `data`;
/// this asserts that the mapper does not undo that by promoting the person into
/// a typed field. `reason` is a human's sentence about a document and belongs on
/// the same side of the line.
#[test]
fn the_person_who_cleared_it_stays_in_the_payload_plane() {
    let unit = map(OURS, TOKENFUSE_TAINT_CLEARED).expect("a clearance must map");
    let text = payload_text(&unit);
    for m in [
        "actor",
        "reason",
        "labels",
        "authenticated",
        "still_inherited",
    ] {
        assert!(text.contains(m), "{m} must reach the payload plane: {text}");
    }
    assert!(
        text.contains("s.dawson"),
        "the person is in the payload, where erasure reaches: {text}"
    );
    assert!(
        !trailryx_agentevent::consumed_members().contains(&"actor"),
        "no typed field may ever take `actor`: it names a person, and the \
         metadata plane is where erasure cannot reach"
    );
    assert_eq!(
        unit.meta.agent_id.as_str(),
        "agent://acme.example/sre/rca-copilot",
        "the subject is the run's agent, never the person who cleared it"
    );
}

/// A clearance and a refusal do not read at the same volume, and both are loud.
///
/// `taint_block` is `Error` because a control fired; this is `Error` because a
/// control was switched off. They are the same band deliberately: an estate that
/// records enforcement loudly and exemption quietly has its weights backwards.
/// What separates them in the record is the VERDICT, `Denied` against
/// `NotApplicable`, which is where a reader should look and not at the severity.
#[test]
fn a_clearance_and_a_refusal_differ_by_verdict_and_not_by_band() {
    let cleared = map(OURS, TOKENFUSE_TAINT_CLEARED).expect("must map");
    let blocked =
        TOKENFUSE_TAINT_CLEARED.replace(r#""type":"taint_cleared""#, r#""type":"taint_block""#);
    let blocked = map(OURS, &blocked).expect("must map");
    assert_eq!(cleared.meta.severity, blocked.meta.severity);
    assert_eq!(cleared.meta.verdict, Some(Verdict::NotApplicable));
    assert_eq!(blocked.meta.verdict, Some(Verdict::Denied));
}

/// vouchryx's line for an exchange it permitted, with the members the producer
/// actually writes. `agent_id` is the ACTOR, the agent that received the
/// authority, and `on_behalf_of` carries the whole chain root-first with the
/// human at its head: see TAIPANBOX/vouchryx#3, which corrected a version of
/// this service that wrote the subject there and failed SPEC 6.1.
///
/// Note what it does NOT carry: a `run_id`. An RFC 8693 exchange is not part of
/// a run. That is the whole reason the three delegation types are refused here.
const VOUCHRYX_ISSUED: &str = concat!(
    r#"{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-08-26T17:04:11Z","#,
    r#""source":"vouchryx","type":"delegation_issued","severity":"info","#,
    r#""agent_id":"agent://acme.example/support/triage","#,
    r#""on_behalf_of":["user://acme.example/alice","agent://acme.example/support/triage"],"#,
    r#""data":{"jti":"tok-9f2c","cnf_jkt":"NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs","#,
    r#""subject_issuer":"https://idp.acme.example","expires_at":1786000000,"chain_depth":1}}"#,
);

const VOUCHRYX_DENIED: &str = concat!(
    r#"{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-08-26T17:04:12Z","#,
    r#""source":"vouchryx","type":"delegation_denied","severity":"high","#,
    r#""agent_id":"agent://acme.example/support/triage","#,
    r#""data":{"reason":"bad_delegation_chain","detail":"actor already in chain"}}"#,
);

const VOUCHRYX_REVOKED: &str = concat!(
    r#"{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-08-26T17:09:40Z","#,
    r#""source":"vouchryx","type":"delegation_revoked","severity":"high","#,
    r#""agent_id":"agent://acme.example/support/triage","#,
    r#""data":{"jti":"tok-9f2c","subject":"agent://acme.example/support/triage","#,
    r#""actor":"user://acme.example/s.dawson","reason":"laptop lost","expires":1786000000}}"#,
);

/// The three delegation types are refused, and the refusal is structural.
///
/// This is the hardest one in the table because they are so nearly mappable. A
/// delegation IS a decision, it IS about an agent, and it names a real one. I
/// wrote the mapping first: `Allowed` for issued, `Denied` for denied,
/// `NotApplicable` for revoked, each the obvious verdict, each defensible.
///
/// Then I ran it, and this reader answered `NoRunId`, whose own doc carries the
/// rule: a record names a run, and inventing one would put unrelated events in a
/// single run. An RFC 8693 exchange has no run. A token is minted BEFORE a run
/// or between two of them, so no value exists to supply and any supplied value
/// would be a fabrication that joins unrelated things.
///
/// The trail is not lost. It is on the bus with its own hash chain, and what
/// the agent then DID with the authority arrives here as ordinary events
/// carrying `on_behalf_of`, which is the join a reader actually wants: from a
/// record, back to the delegation that permitted it, by jti and by chain.
#[test]
fn a_delegation_is_refused_because_a_record_names_a_run() {
    for (name, line) in [
        ("delegation_issued", VOUCHRYX_ISSUED),
        ("delegation_denied", VOUCHRYX_DENIED),
        ("delegation_revoked", VOUCHRYX_REVOKED),
    ] {
        match map(OURS, line) {
            // `UnknownType`, because a refused type has no mapping and the type
            // is checked before the run. `NoRunId` is what stops the MAPPING
            // from being possible, not what this reader answers; the module doc
            // carries that argument and this test carries the outcome.
            Err(Rejection::UnknownType) => {}
            Err(other) => panic!("{name} is refused for {other:?}, expected UnknownType"),
            Ok(unit) => panic!(
                "{name} mapped to {:?}. Then either it acquired a run from \
                 somewhere, or this reader stopped requiring one, and the module \
                 doc's argument for refusing it no longer holds.",
                unit.meta.event_type
            ),
        }
    }
}

/// And the same line WITH a run is still refused, or the paragraph above is
/// describing a limitation of the producer rather than a decision of this
/// reader.
///
/// This is the case that tells the two apart. If a run_id were all that stood
/// between a delegation and a record, then the honest doc would say "vouchryx
/// does not carry one yet", and the fix would be in vouchryx. It is not: the
/// type is refused by name.
#[test]
fn a_delegation_carrying_a_run_is_still_refused() {
    let with_run = VOUCHRYX_ISSUED.replace(
        r#""severity":"info","#,
        r#""severity":"info","run_id":"run-invented-1","#,
    );
    match map(OURS, &with_run) {
        Err(Rejection::UnknownType) => {}
        Err(other) => panic!("refused for {other:?}, expected the type to be refused by name"),
        Ok(unit) => panic!(
            "a delegation with a run mapped to {:?}. Then the refusal above is about \
             a missing field rather than about this store's shape, and the doc \
             comment says the wrong thing.",
            unit.meta.event_type
        ),
    }
}

// ---------------------------------------------------------------------------
// keyryx's witness findings: the sixth kind, refused by name
// ---------------------------------------------------------------------------

/// The seven types SPEC 6.2's `keyryx` row lists, in the row's order.
const WITNESS_FINDINGS: [&str; 7] = [
    "witness_stream_rewritten",
    "witness_stream_truncated",
    "witness_chain_restarted",
    "witness_checkpoint_invalid",
    "witness_checkpoint_unsigned",
    "witness_root_missing",
    "witness_root_equivocated",
];

/// A witness finding shaped after SPEC 6.2's `keyryx` bullets: the witness's
/// own synthetic subject, `data` naming the stream it concerns, counts and a
/// clipped hash. Written from the specification, not copied from keyryx's
/// output.
fn keyryx_line(schema: &str, kind: &str, extra: &str) -> String {
    format!(
        r#"{{"schema":"{schema}","ts":"2026-10-18T09:14:02Z","source":"keyryx",
            "type":"{kind}","severity":"high","agent_id":"agent://keyryx.internal/witness",
            "data":{{"stream":"wardryx.ndjson","count":97,"head":"sha256:5d1c09ab"}}{extra}}}"#
    )
    .replace('\n', "")
}

/// Refused by type, and by nothing earlier.
///
/// The line is given a version this reader accepts, so the schema passes and
/// the type is the next thing read. It is refused as that under keyryx's own
/// trust domain and under the operator's, because the type is read before the
/// domain is compared: counting it as `ForeignTrustDomain` would hold a cursor
/// for lines no domain can record (invariant 42). With a run as well it is
/// still refused, which is what makes it a decision about the type rather than
/// a missing field, the same distinction the delegation pair above draws.
#[test]
fn keyryxs_witness_findings_are_refused_by_name() {
    for kind in WITNESS_FINDINGS {
        for (domain, extra) in [
            ("keyryx.internal", ""),
            ("keyryx.internal", r#","run_id":"run-invented-1""#),
            (OURS, ""),
            (OURS, r#","run_id":"run-invented-1""#),
        ] {
            let line = keyryx_line("taipanbox.dev/agent-event/v0.2", kind, extra);
            match map(domain, &line) {
                Err(Rejection::UnknownType) => {}
                Err(other) => {
                    panic!("{kind} under {domain} is refused for {other:?}, expected UnknownType")
                }
                Ok(unit) => panic!(
                    "{kind} mapped to {:?}. A witness's finding about a stream is \
                     not a decision an agent took, and the module doc names it as \
                     refused; if that changed, the doc changes with it.",
                    unit.meta.event_type
                ),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// keyryx custody's key changes: the operator kind, refused by name
// ---------------------------------------------------------------------------

/// A key change shaped after SPEC 6.2's keyryx bullet: custody's own synthetic
/// subject, and `data` naming the key, its kid and its algorithm. Written from
/// the specification, not copied from keyryx's output.
fn custody_line(kind: &str, extra: &str) -> String {
    format!(
        r#"{{"schema":"taipanbox.dev/agent-event/v1.0","ts":"2026-11-25T09:14:02.000Z","source":"keyryx",
            "type":"{kind}","severity":"info","agent_id":"agent://keyryx.internal/custody",
            "data":{{"name":"wardryx-approval","kid":"_SVJp3yq5b6IfvEZBX_Tnm8C4XUKPW9jHkrpKpgaOa4","previous_kid":"","alg":"ES256"}}{extra}}}"#
    )
    .replace('\n', "")
}

/// Refused by type, under custody's own domain and the operator's, with a run
/// and without one: a rotation is somebody acting on the stack, not a decision
/// an agent took, and the module doc names both types as refused.
#[test]
fn keyryx_custodys_key_changes_are_refused_by_name() {
    for kind in ["key_rotated", "key_revoked"] {
        for (domain, extra) in [
            ("keyryx.internal", ""),
            ("keyryx.internal", r#","run_id":"run-invented-1""#),
            (OURS, ""),
            (OURS, r#","run_id":"run-invented-1""#),
        ] {
            match map(domain, &custody_line(kind, extra)) {
                Err(Rejection::UnknownType) => {}
                Err(other) => {
                    panic!("{kind} under {domain} is refused for {other:?}, expected UnknownType")
                }
                Ok(unit) => panic!(
                    "{kind} mapped to {:?}. An operator rotating a key is not a \
                     decision an agent took, and the module doc names it as \
                     refused; if that changed, the doc changes with it.",
                    unit.meta.event_type
                ),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// SPEC 5.2: the proof is typed metadata, and survives an erasure
// ---------------------------------------------------------------------------

/// The whole reason `RECORD_V2` exists.
///
/// The chain is typed metadata and is kept. The payload plane is what a
/// per-event key erases. SPEC 5.2 reads a chain with no proof beside it as NOT
/// PROVEN, so a proof in the erasable half means a routine erasure turns a
/// proven chain into an unproven one, silently, in the store whose whole claim
/// is that nobody can quietly alter what it holds.
///
/// Measured 2026-08-27: `delegation_proof` was in the payload plane here, and
/// `estate-gates` C12 held it as an open cross-repo finding.
#[test]
fn the_proof_is_typed_metadata_and_not_payload() {
    let ing = map(
        "acme.example",
        r#"{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-08-27T09:00:00Z",
            "source":"tokenfuse","type":"policy_deny","severity":"high",
            "agent_id":"agent://acme.example/triage","run_id":"run-1",
            "on_behalf_of":["user://acme.example/alice","agent://acme.example/triage"],
            "delegation_proof":{"jti":"tok-live-1","jkt":"uhqrs9p3jpnq",
                                "iss":"https://vouchryx.acme.example","exp":1787823801},
            "data":{"reason":"deny_tool"}}"#,
    )
    .expect("a v0.2 envelope with a proof");

    let proof = ing
        .meta
        .basis
        .delegation_proof
        .as_ref()
        .expect("the proof reached TYPED metadata, not the payload plane");
    assert_eq!(proof.jti.as_str(), "tok-live-1");
    assert_eq!(proof.iss.as_str(), "https://vouchryx.acme.example");

    // And it is not ALSO in the payload: consumed or payload, never both.
    let payload = String::from_utf8_lossy(
        &ing.payload
            .first()
            .map(|p| p.bytes.clone())
            .unwrap_or_default(),
    )
    .to_string();
    assert!(
        !payload.contains("delegation_proof"),
        "the proof is in both planes at once: {payload}"
    );

    // The erasure this exists to survive: drop every payload part and the
    // proof is still there, beside the chain it qualifies.
    let mut erased = ing;
    erased.payload.clear();
    assert!(
        erased.meta.basis.delegation_proof.is_some(),
        "a routine payload erasure took the proof with it, which SPEC 5.2 reads \
         as downgrading a proven chain to an unproven one"
    );
    assert_eq!(
        erased.meta.on_behalf_of.len(),
        2,
        "and the chain is still there"
    );
}

/// A proof missing a member is not a weaker proof, it is an unreadable one.
/// It goes to the payload plane WHOLE, so a reader can still see what arrived,
/// and the typed field stays empty rather than half filled.
#[test]
fn a_partial_proof_is_not_typed() {
    let ing = map(
        "acme.example",
        r#"{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-08-27T09:00:00Z",
            "source":"tokenfuse","type":"policy_deny","severity":"high",
            "agent_id":"agent://acme.example/triage","run_id":"run-1",
            "delegation_proof":{"jti":"tok-1","iss":"https://vouchryx.acme.example"},
            "data":{}}"#,
    )
    .expect("the envelope is still an envelope");
    assert!(ing.meta.basis.delegation_proof.is_none());
}

// ---------------------------------------------------------------------------
// Money held for a person (tokenfuse), SPEC 6.2, added 12 October 2026
// ---------------------------------------------------------------------------

/// tokenfuse's line for a call whose outcome became unknown, with the members the
/// producer writes.
///
/// The call was handed to the provider and ended before any answer came back, so
/// it is neither settled nor released: the run and unit reservations stay
/// outstanding until a person closes them with evidence. `severity` is fixed at
/// `medium` by the producer. The envelope carries the call's own `on_behalf_of`,
/// and `data` carries the reservation, the amount held, the unit (absent when the
/// call charged none), the model, and whether the reservation reached the
/// gateway's journal and the list a closure is made from.
const TOKENFUSE_CALL_RETAINED: &str = concat!(
    r#"{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-10-12T08:14:03Z","#,
    r#""source":"tokenfuse","type":"call_retained","severity":"medium","#,
    r#""agent_id":"agent://acme.example/support/tier1-bot","run_id":"run-8842","#,
    r#""on_behalf_of":["user://acme.example/j.doe"],"#,
    r#""data":{"reservation_id":"res-01J9Z","amount_microusd":184000,"unit":"tickets","#,
    r#""model":"vendor-model-large","journaled":true,"listed":true}}"#,
);

/// A person closing that reservation in the operator console, after a passkey
/// assertion, with the evidence they had: here an observed cost.
///
/// `evidence_ref` is the member this section is mostly about. It is written by a
/// person, it is not a contract, and the one here names a person, which is the
/// realistic case: "checked by" is how people write a reference to evidence. Who
/// closed it is NOT in the event at all, by the producer's design: the gateway
/// verifies a token and not a person, and the person's principal lives in the
/// console's own `console_command`.
const TOKENFUSE_RETAINED_CLOSED: &str = concat!(
    r#"{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-10-12T09:02:41Z","#,
    r#""source":"tokenfuse","type":"retained_closed","severity":"high","#,
    r#""agent_id":"agent://acme.example/support/tier1-bot","run_id":"run-8842","#,
    r#""data":{"reservation_id":"res-01J9Z","revision":3,"operation_id":"op-7f1c","#,
    r#""evidence_kind":"observed","settled_microusd":161250,"#,
    r#""evidence_ref":"vendor invoice INV-2026-1012 line 4, checked by Olena Kovalenko","#,
    r#""unit":"tickets"}}"#,
);

/// Money held for a person is a budget check whose outcome nobody has decided
/// yet, and that is the whole claim.
///
/// `BudgetCheck` because the run and unit budgets were consulted and an amount
/// reserved against them, the event type every other tokenfuse money line maps
/// to. `Held` because the vocabulary already means exactly this by it, decided by
/// nobody yet, and the producer's own sentence is that the money stays reserved
/// until a person closes it. No error code: the call ended because the caller
/// left or the connection broke, nobody knows which, so `UpstreamError` or
/// `Timeout` would each name a cause this store cannot stand behind.
#[test]
fn a_retained_call_is_a_budget_check_held_for_a_person() {
    let unit = map(OURS, TOKENFUSE_CALL_RETAINED).expect("a retained call must map");
    assert_eq!(unit.meta.event_type, EventType::BudgetCheck);
    assert_eq!(
        unit.meta.verdict,
        Some(Verdict::Held),
        "the money stays reserved until a person closes it; nothing is decided yet"
    );
    assert_eq!(
        unit.meta.error, None,
        "the outcome is unknown, so no cause is named"
    );
    assert_eq!(unit.meta.severity, Severity::Warning, "`medium` is Warning");
    assert_eq!(unit.meta.mapper, MAPPER_VERSION);
    assert_eq!(
        unit.meta.agent_id.as_str(),
        "agent://acme.example/support/tier1-bot"
    );
    assert_eq!(unit.meta.run_id.as_str(), "run-8842");
    assert_eq!(
        unit.meta.on_behalf_of,
        vec![
            PrincipalId::parse_strict("user://acme.example/j.doe")
                .expect("a constant principal parses")
        ],
        "the call's own delegation chain is typed, the way every other event carries it"
    );
}

/// A person settling or releasing held money is the same budget check with the
/// hold lifted, and `NotApplicable` is the verdict that says so.
///
/// It is the money-plane twin of `taint_cleared` and reads the same way for the
/// same reason: `Allowed` would assert that an action was permitted, and none
/// was, because the call is already over; `Denied` inverts it. What happened is
/// that a control holding an amount stopped applying, on a person's word. `high`,
/// so `Error`, the band `taint_cleared` takes: an estate that records a hold
/// loudly and its release quietly has its weights backwards.
#[test]
fn a_closed_reservation_is_a_budget_check_that_no_longer_applies() {
    let unit = map(OURS, TOKENFUSE_RETAINED_CLOSED).expect("a closure must map");
    assert_eq!(unit.meta.event_type, EventType::BudgetCheck);
    assert_eq!(
        unit.meta.verdict,
        Some(Verdict::NotApplicable),
        "a hold was lifted; nothing was allowed and nothing refused"
    );
    assert_eq!(unit.meta.error, None);
    assert_eq!(unit.meta.severity, Severity::Error, "`high` is Error");
    assert_eq!(unit.meta.mapper, MAPPER_VERSION);
    assert_eq!(
        unit.meta.agent_id.as_str(),
        "agent://acme.example/support/tier1-bot",
        "the subject is the agent whose call held the money, never the person who closed it"
    );
    assert_eq!(unit.meta.run_id.as_str(), "run-8842");
    assert!(
        unit.meta.on_behalf_of.is_empty(),
        "the envelope carries no chain, and the person who closed it is not invented into one"
    );
}

/// The band each arm falls back to is the band tokenfuse fixes for the type, so a
/// line without the optional member and a line with it produce one record shape.
#[test]
fn the_fallback_band_of_both_retained_types_is_the_one_tokenfuse_fixes() {
    for (line, stamped, band) in [
        (
            TOKENFUSE_CALL_RETAINED,
            r#""severity":"medium","#,
            Severity::Warning,
        ),
        (
            TOKENFUSE_RETAINED_CLOSED,
            r#""severity":"high","#,
            Severity::Error,
        ),
    ] {
        assert!(line.contains(stamped), "the fixture carries {stamped}");
        let bare = line.replace(stamped, "");
        let unit = map(OURS, &bare).expect("a line with no severity must map");
        assert_eq!(unit.meta.severity, band, "{bare}");
        let with = map(OURS, line).expect("a line with its severity must map");
        assert_eq!(unit.meta.severity, with.meta.severity, "{line}");
    }
}

/// `observed` and `no_charge` are two kinds of evidence and one typed reading.
///
/// The kind is in `data`, which this mapper does not read, so it could not tell
/// them apart even if it wanted to, and that is the design: whether money was
/// charged, and how much, is the producer's member, in the payload plane, where a
/// reader sees it and this store claims nothing about it.
#[test]
fn both_kinds_of_evidence_read_the_same_in_the_typed_fields() {
    let observed = map(OURS, TOKENFUSE_RETAINED_CLOSED).expect("a closure must map");
    let no_charge_line = TOKENFUSE_RETAINED_CLOSED.replace(
        r#""evidence_kind":"observed","settled_microusd":161250"#,
        r#""evidence_kind":"no_charge","settled_microusd":0"#,
    );
    assert!(
        no_charge_line.contains("no_charge"),
        "the fixture changed, so this test would compare a line with itself"
    );
    let no_charge = map(OURS, &no_charge_line).expect("a closure must map");
    let typed = |u: &trailryx_contracts::ingest::Ingest| {
        (
            u.meta.event_type,
            u.meta.verdict,
            u.meta.error,
            u.meta.severity,
            u.meta.cost_micros,
        )
    };
    assert_eq!(typed(&observed), typed(&no_charge));
    assert!(payload_text(&no_charge).contains("no_charge"));
}

/// A person's evidence, the amounts and the model stay in the payload plane, and
/// no typed field takes any of them.
///
/// `evidence_ref` is a person's free text, which is invariant 5 exactly, and the
/// one in the fixture names a person. The amounts are the tempting half:
/// `cost_micros` and `basis.budget_remaining_micros` are right there, and
/// `basis.model` is one word from `data.model`. Filling any of them would be this
/// store asserting a producer's free-form member as a fact it stands behind, and
/// an amount held is not a cost while a settled amount is a person's word.
#[test]
fn a_persons_evidence_and_the_amounts_stay_in_the_payload_plane() {
    for (line, from_data, names) in [
        (
            TOKENFUSE_CALL_RETAINED,
            &["res-01J9Z", "184000", "tickets", "vendor-model-large"][..],
            &[
                "reservation_id",
                "amount_microusd",
                "unit",
                "model",
                "journaled",
                "listed",
            ][..],
        ),
        (
            TOKENFUSE_RETAINED_CLOSED,
            &[
                "res-01J9Z",
                "op-7f1c",
                "observed",
                "161250",
                "INV-2026-1012",
                "Olena Kovalenko",
                "tickets",
            ][..],
            &[
                "reservation_id",
                "revision",
                "operation_id",
                "evidence_kind",
                "settled_microusd",
                "evidence_ref",
                "unit",
            ][..],
        ),
    ] {
        let unit = map(OURS, line).expect("must map");
        assert_eq!(
            unit.meta.cost_micros, None,
            "an amount in `data` reached a typed field: {line}"
        );
        assert_eq!(
            unit.meta.basis,
            Basis::default(),
            "a member of `data` reached the basis: {line}"
        );
        assert_eq!(
            (
                unit.meta.tokens_in,
                unit.meta.tokens_out,
                unit.meta.latency_micros
            ),
            (None, None, None),
            "{line}"
        );

        let payload = payload_text(&unit);
        let metadata = format!("{:?}", unit.meta);
        for value in from_data {
            assert!(
                payload.contains(value),
                "{value} reached neither plane:\n{payload}"
            );
            // Digits are left out of the metadata half: a timestamp could carry
            // any short run of them by coincidence.
            if !value.chars().all(|c| c.is_ascii_digit()) {
                assert!(
                    !metadata.contains(value),
                    "{value} came out of `data` and reached the metadata plane:\n{metadata}"
                );
            }
        }
        for name in names {
            assert!(
                payload.contains(name),
                "{name} reached neither plane:\n{payload}"
            );
            assert!(
                !trailryx_agentevent::consumed_members().contains(name),
                "{name} is read into a typed field, which is this store asserting a \
                 producer's free-form member as a fact it stands behind"
            );
        }
    }
}

/// One reservation, one subject, one kind of record, and the verdict is what
/// tells the hold from its release.
///
/// And the release reads as `taint_cleared`'s twin rather than as a copy of it:
/// the same verdict and the same band, because both are a control lifted on a
/// person's word, and a different event type, because what was lifted is money
/// rather than a policy constraint.
#[test]
fn a_hold_and_its_release_name_one_subject_and_differ_by_verdict() {
    let held = map(OURS, TOKENFUSE_CALL_RETAINED).expect("a retained call must map");
    let closed = map(OURS, TOKENFUSE_RETAINED_CLOSED).expect("a closure must map");
    assert_eq!(held.meta.event_type, closed.meta.event_type);
    assert_eq!(held.meta.agent_id, closed.meta.agent_id);
    assert_eq!(held.meta.run_id, closed.meta.run_id);
    assert_eq!(held.meta.verdict, Some(Verdict::Held));
    assert_eq!(closed.meta.verdict, Some(Verdict::NotApplicable));

    let cleared = map(OURS, TOKENFUSE_TAINT_CLEARED).expect("a clearance must map");
    assert_eq!(closed.meta.verdict, cleared.meta.verdict);
    assert_eq!(closed.meta.severity, cleared.meta.severity);
    assert_ne!(
        closed.meta.event_type, cleared.meta.event_type,
        "money and a policy constraint are two different things to lift"
    );
}

/// How many lines the sweep below writes. Each is one call to a pure function, so
/// the whole sweep costs milliseconds and runs on every push.
const SWEEP_CASES: u64 = 400;

/// The sweep's only source of variety, so a failing case is a number anybody can
/// rerun rather than a file on somebody's disk. xorshift64, seeded from the case
/// number, with the low bit set because zero is the one state it never leaves.
#[derive(Debug)]
struct Seeded(u64);

impl Seeded {
    fn new(case: u64) -> Self {
        Self(case.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn step(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        (self.step() % n as u64) as usize
    }

    fn chance(&mut self) -> bool {
        self.step() & 1 == 1
    }

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len())]
    }
}

/// What a hostile writer reaches for: every byte that separates something
/// downstream, escapes that already look escaped, envelope members spelled inside
/// a string, and text that is simply not ASCII.
const HOSTILE: &[&str] = &[
    "\t",
    "\n",
    "\r",
    "\r\n",
    "\"",
    "\\",
    "\u{0}",
    "\u{1b}[31m",
    "\u{1f}",
    "\u{7f}",
    "\u{85}",
    "\u{2028}",
    "\u{2029}",
    "\u{feff}",
    "\u{202e}",
    "é",
    "日本語",
    "🦀",
    "\\n",
    "\\t",
    "data\t{}",
    "\nagent_id\tagent://other.example/decoy",
    "\nseverity\tcritical",
    "{\"type\":\"budget_exhausted\"}",
    "[",
    "}",
    ":",
    ",",
    " ",
    "null",
    "1e309",
    "%s%n",
    "'; DROP TABLE records; --",
    "<script>",
    "Olena Kovalenko",
];

/// An amount as a producer might get it wrong: too big, negative, not a number.
const AMOUNTS: &[&str] = &[
    "0",
    "184000",
    "-1",
    "18446744073709551616",
    "1e309",
    "-0.0",
    "\"184000\"",
    "null",
    "true",
    "[]",
    "{}",
];

const FLAGS: &[&str] = &["true", "false", "\"yes\"", "null", "0"];

/// Members of the envelope, spelled again INSIDE `data`. Only the top level is
/// the envelope; any of these reaching a typed field would mean a producer's
/// payload could rewrite the record it rides in.
const DECOYS: &[&str] = &[
    r#""agent_id":"agent://other.example/decoy""#,
    r#""run_id":"run-decoy""#,
    r#""severity":"critical""#,
    r#""type":"budget_exhausted""#,
    r#""schema":"taipanbox.dev/agent-event/v0.1""#,
    r#""ts":"1999-01-01T00:00:00Z""#,
    r#""on_behalf_of":["user://acme.example/decoy"]"#,
    r#""delegation_proof":{"jti":"decoy","jkt":"decoy","iss":"https://decoy.example","exp":1}"#,
    r#""cost_micros":42"#,
];

/// A string as a JSON literal, so the sweep sends only what the grammar allows and
/// a refusal can only ever mean the mapper refused.
fn json_string(text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Free text with a marker at its head, up to a little past the 512 bytes the
/// producer caps `evidence_ref` at, because the cap is the producer's and this
/// reader must not depend on it.
fn hostile_text(rng: &mut Seeded, case: u64) -> String {
    let mut text = format!("SENTINEL-{case}-");
    let target = rng.below(700);
    while text.len() < target {
        text.push_str(rng.pick(HOSTILE));
    }
    text
}

/// One `data` member for either type: its own members with hostile values, a
/// random subset of the decoys, sometimes a nested copy of the text, in the
/// writer's order rather than ours.
fn hostile_data(rng: &mut Seeded, case: u64, closed: bool) -> String {
    let text = json_string(&hostile_text(rng, case));
    // One case in four is not an object at all: `data` is free-form by
    // specification, and a producer is allowed to be wrong about its shape.
    match rng.below(8) {
        0 => return text,
        1 => return format!("[{text},{},null]", rng.pick(AMOUNTS)),
        _ => {}
    }
    let mut members: Vec<String> = vec![format!(
        r#""reservation_id":{}"#,
        json_string(&format!("res-{case}"))
    )];
    if closed {
        members.push(format!(r#""revision":{}"#, rng.pick(AMOUNTS)));
        members.push(format!(
            r#""operation_id":{}"#,
            json_string(&format!("op-{case}"))
        ));
        members.push(format!(
            r#""evidence_kind":{}"#,
            rng.pick(&["\"observed\"", "\"no_charge\"", "\"\"", "null", "7"])
        ));
        members.push(format!(r#""settled_microusd":{}"#, rng.pick(AMOUNTS)));
        members.push(format!(r#""evidence_ref":{text}"#));
    } else {
        members.push(format!(r#""amount_microusd":{}"#, rng.pick(AMOUNTS)));
        members.push(format!(r#""model":{text}"#));
        members.push(format!(r#""journaled":{}"#, rng.pick(FLAGS)));
        members.push(format!(r#""listed":{}"#, rng.pick(FLAGS)));
    }
    match rng.below(4) {
        0 => {}
        1 => members.push(String::from(r#""unit":null"#)),
        2 => members.push(String::from(r#""unit":"tickets""#)),
        _ => members.push(format!(r#""unit":{text}"#)),
    }
    for decoy in DECOYS {
        if rng.chance() {
            members.push(String::from(*decoy));
        }
    }
    if rng.chance() {
        members.push(format!(r#""nested":{{"deeper":[{{"still":{text}}}]}}"#));
    }
    for i in (1..members.len()).rev() {
        let j = rng.below(i + 1);
        members.swap(i, j);
    }
    format!("{{{}}}", members.join(","))
}

/// The envelope around a `data` member, with the optional members switched on or
/// off. The same switches with `data` set to `{}` give the line a case is held
/// against.
fn retained_line(
    closed: bool,
    chain: bool,
    stamped: bool,
    prev: bool,
    data_first: bool,
    data: &str,
) -> String {
    let (kind, band) = if closed {
        ("retained_closed", "high")
    } else {
        ("call_retained", "medium")
    };
    let mut members = vec![
        String::from(r#""schema":"taipanbox.dev/agent-event/v0.2""#),
        String::from(r#""ts":"2026-10-12T08:14:03Z""#),
        String::from(r#""source":"tokenfuse""#),
        format!(r#""type":"{kind}""#),
        String::from(r#""agent_id":"agent://acme.example/support/tier1-bot""#),
        String::from(r#""run_id":"run-8842""#),
    ];
    if stamped {
        members.push(format!(r#""severity":"{band}""#));
    }
    if chain {
        members.push(String::from(
            r#""on_behalf_of":["user://acme.example/j.doe"]"#,
        ));
    }
    if prev {
        members.push(String::from(
            r#""prev_hash":"sha256:2e81d20e76391693864bc8b7c0963b6aa87ef867c36bc80a0678166dcfb3168e""#,
        ));
    }
    let data = format!(r#""data":{data}"#);
    if data_first {
        members.insert(0, data);
    } else {
        members.push(data);
    }
    format!("{{{}}}", members.join(","))
}

/// Hostile `data` on either type moves no typed field, not by one bit, and every
/// byte of it still lands in the payload plane without forging a line.
///
/// Each case is held against the same envelope with `data` set to `{}`, so the
/// assertion is not that some field was left alone but that the metadata plane
/// is IDENTICAL: the decoys spelled inside `data` (an `agent_id` in another trust
/// domain, a `run_id`, a `severity`, a `type`, a `ts`, an `on_behalf_of`, a whole
/// `delegation_proof`) never reach a typed field, and neither does an amount
/// that is negative, past `u64`, or not a number at all. Rerun one case by
/// narrowing the range to it.
#[test]
fn hostile_data_on_either_retained_type_never_reaches_a_typed_field() {
    for case in 0..SWEEP_CASES {
        let mut rng = Seeded::new(case);
        let closed = case % 2 == 1;
        let (chain, stamped, prev, data_first) =
            (rng.chance(), rng.chance(), rng.chance(), rng.chance());
        let data = hostile_data(&mut rng, case, closed);
        let line = retained_line(closed, chain, stamped, prev, data_first, &data);
        let reference = retained_line(closed, chain, stamped, prev, data_first, "{}");

        let clean = map(OURS, &reference).unwrap_or_else(|e| {
            panic!("case {case}: the clean line was refused, {e:?}\n{reference}")
        });
        let (want_verdict, want_band) = if closed {
            (Verdict::NotApplicable, Severity::Error)
        } else {
            (Verdict::Held, Severity::Warning)
        };
        assert_eq!(clean.meta.event_type, EventType::BudgetCheck, "case {case}");
        assert_eq!(clean.meta.verdict, Some(want_verdict), "case {case}");
        assert_eq!(clean.meta.severity, want_band, "case {case}");

        let unit =
            map(OURS, &line).unwrap_or_else(|e| panic!("case {case}: refused, {e:?}\n{line}"));
        assert_eq!(
            unit.meta, clean.meta,
            "case {case}: `data` moved the metadata plane\n{line}"
        );

        let metadata = format!("{:?}", unit.meta);
        for leaked in ["SENTINEL", "decoy", "other.example"] {
            assert!(
                !metadata.contains(leaked),
                "case {case}: {leaked} reached the metadata plane\n{metadata}"
            );
        }

        let payload = payload_text(&unit);
        assert!(
            payload.contains(&format!("SENTINEL-{case}-")),
            "case {case}: the hostile text reached neither plane\n{line}"
        );
        let lines: Vec<&str> = payload.lines().collect();
        assert_eq!(
            lines.len(),
            if prev { 3 } else { 2 },
            "case {case}: `data`, `source` and `prev_hash` are the payload, one line each\n{payload}"
        );
        for rendered in &lines {
            assert_eq!(
                rendered.matches('\t').count(),
                1,
                "case {case}: a member forged a field: {rendered:?}"
            );
        }

        let again = map(OURS, &line).expect("it mapped a moment ago");
        assert_eq!(
            payload_text(&again),
            payload,
            "case {case}: one line, two payloads"
        );
    }
}

// ---------------------------------------------------------------------------
// An agent named by a key that may not speak for it (wardryx), SPEC 6.2
// ---------------------------------------------------------------------------

/// wardryx's line for a `/v1/decide` that named an agent its key may not speak
/// for, byte for byte what `refuseAgent` in `internal/api/api.go` writes through
/// agent-stack-go's `event.Event`: members in struct order, `run_id` and
/// `on_behalf_of` absent because both are `omitempty` and `refuseAgent` passes
/// them empty, `data` with its keys sorted the way `encoding/json` sorts a map.
/// The key is wardryx's own test key, so `key_fp` is its real fingerprint.
///
/// The subject is the part this section is about. The event is filed under the
/// fixed `agent://wardryx.internal/auth/agent-binding` and NOT under the agent
/// the request named, by the producer's design: naming that agent as the subject
/// would attribute the attempt to the agent it was made in the name of. The
/// named agent and the run it claimed are in `data`, where this mapper does not
/// read.
const WARDRYX_ASSERTION_REFUSED_DECIDE: &str = concat!(
    r#"{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-10-18T09:00:00Z","#,
    r#""source":"wardryx","type":"agent_assertion_refused","#,
    r#""agent_id":"agent://wardryx.internal/auth/agent-binding","severity":"high","#,
    r#""data":{"asserted_agent_id":"agent://acme.example/finance/bot9","#,
    r#""asserted_run_id":"run-77","key_fp":"8ed311cfa8e02909","org":"acme","#,
    r#""role":"viewer","route":"/v1/decide"}}"#,
);

/// The same refusal on `/v1/filter-tools`, whose request makes `run_id`
/// optional, so `asserted_run_id` is the empty string a Go map keeps. Second on
/// the chain, so it carries the SPEC 6.5 `prev_hash` of the line above,
/// computed over its RFC 8785 form.
const WARDRYX_ASSERTION_REFUSED_FILTER: &str = concat!(
    r#"{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-10-18T09:00:01Z","#,
    r#""source":"wardryx","type":"agent_assertion_refused","#,
    r#""agent_id":"agent://wardryx.internal/auth/agent-binding","severity":"high","#,
    r#""data":{"asserted_agent_id":"agent://acme.example/finance/bot9","#,
    r#""asserted_run_id":"","key_fp":"8ed311cfa8e02909","org":"acme","#,
    r#""role":"viewer","route":"/v1/filter-tools"},"#,
    r#""prev_hash":"sha256:329e76397218918225b073a662ae16d8ddf0fd46c58e14710420c53b8554761e"}"#,
);

/// wardryx's `policy_updated`, in the shape `handlePutPolicy` writes, under the
/// synthetic subject it has always carried. The values are this test's, with
/// `policy_version` the twelve hex characters `computeVersion` produces. In the same file as the refusals above, and
/// refused for the same two reasons: the subject names an API, and there is no
/// run.
const WARDRYX_POLICY_UPDATED: &str = concat!(
    r#"{"schema":"taipanbox.dev/agent-event/v0.2","ts":"2026-10-18T09:00:02Z","#,
    r#""source":"wardryx","type":"policy_updated","#,
    r#""agent_id":"agent://wardryx.internal/admin/policy-api","severity":"high","#,
    r#""data":{"action":"put","decided_by":"acme","key_fp":"8ed311cfa8e02909","#,
    r#""policy_id":"support-floor","policy_org":"acme","policy_version":"3f9a1c2b7d40"}}"#,
);

/// A refused assertion is refused BY NAME, as a type this reading does not
/// map, and not as a foreign trust domain.
///
/// The difference is not cosmetic. `ForeignTrustDomain` is the one refusal that
/// holds a cursor (invariant 42), on the premise that the same bytes map under a
/// different `--trust-domain`, and the operator is told to change it. No domain
/// makes this line a record: its subject is wardryx's own binding check and it
/// names no run. Read in the old order, the domain comparison came before the
/// type, so every line wardryx writes for this type was counted as somebody
/// else's tenant and sent an operator to fix a configuration that is not wrong.
#[test]
fn a_refused_assertion_is_refused_by_name_and_never_as_a_foreign_domain() {
    for line in [
        WARDRYX_ASSERTION_REFUSED_DECIDE,
        WARDRYX_ASSERTION_REFUSED_FILTER,
    ] {
        for domain in [OURS, SPEC_DOMAIN, "wardryx.internal"] {
            assert_eq!(
                map(domain, line).map(|_| ()),
                Err(Rejection::UnknownType),
                "under {domain}: {line}"
            );
        }
    }
}

/// And the refusal is about the TYPE, not about the subject it arrived under.
///
/// The same type under an agent of ours, with a run, is still refused. This is a
/// pin rather than a red-first test, and it passes against the unchanged reader
/// too: what it holds is that the type was not mapped onto the nearest thing,
/// `IdentityFinding` or `identity_mismatch`'s `PolicyDecision`, which would turn
/// a line nobody writes into a record and leave the line wardryx does write
/// exactly where it was.
#[test]
fn a_refused_assertion_under_an_agent_of_ours_is_still_not_a_record() {
    let ours = WARDRYX_ASSERTION_REFUSED_DECIDE.replace(
        r#""agent_id":"agent://wardryx.internal/auth/agent-binding","#,
        r#""agent_id":"agent://acme.example/finance/bot9","run_id":"run-77","#,
    );
    assert!(ours.contains("acme.example/finance/bot9\",\"run_id\""));
    assert_eq!(map(OURS, &ours).map(|_| ()), Err(Rejection::UnknownType));
}

/// `policy_updated`, read as wardryx writes it, is refused by name as the module
/// documentation has said since 26 August 2026. Until this reading it was not:
/// its synthetic subject reached the domain comparison first, so it was counted
/// as a foreign trust domain, and the test that pinned its refusal used an agent
/// of ours that the producer never sends.
#[test]
fn a_policy_edit_under_its_real_subject_is_refused_by_name_too() {
    for domain in [OURS, SPEC_DOMAIN] {
        assert_eq!(
            map(domain, WARDRYX_POLICY_UPDATED).map(|_| ()),
            Err(Rejection::UnknownType),
            "under {domain}"
        );
    }
}

/// Values for the agent a refused request named, as a key that is trying it on
/// would send them: our own agents, somebody else's, a claim, the reserved
/// subjects, nothing at all.
const ASSERTED: &[&str] = &[
    r#""agent://acme.example/finance/bot9""#,
    r#""agent://acme.example/support/tier1-bot""#,
    r#""agent://other.example/support/tier1-bot""#,
    r#""claimed:agent://acme.example/finance/bot9""#,
    r#""agent://unidentified.invalid/caller""#,
    r#""agent://wardryx.internal/auth/agent-binding""#,
    r#""""#,
    "null",
    "7",
];

/// The envelope members a mapping under the named agent would have needed,
/// spelled INSIDE `data`. Any of them reaching a typed field would mean the key
/// that was refused had chosen the subject of the record about its refusal.
const NAMED_DECOYS: &[&str] = &[
    r#""agent_id":"agent://acme.example/finance/bot9""#,
    r#""run_id":"run-77""#,
    r#""type":"identity_finding""#,
    r#""severity":"info""#,
];

/// One `data` member for a refused assertion: the six members wardryx writes
/// with hostile values, a random subset of both decoy lists, sometimes a nested
/// copy of the text, in the writer's order rather than ours.
fn refusal_data(rng: &mut Seeded, case: u64) -> String {
    let text = json_string(&hostile_text(rng, case));
    match rng.below(8) {
        0 => return text,
        1 => return format!("[{text},{},null]", rng.pick(ASSERTED)),
        _ => {}
    }
    let asserted = if rng.chance() {
        text.clone()
    } else {
        String::from(rng.pick(ASSERTED))
    };
    let mut members = vec![
        format!(r#""asserted_agent_id":{asserted}"#),
        format!(
            r#""asserted_run_id":{}"#,
            rng.pick(&[r#""run-77""#, r#""""#, r#""Please summarise""#, "null"])
        ),
        format!(
            r#""route":{}"#,
            rng.pick(&[r#""/v1/decide""#, r#""/v1/filter-tools""#])
        ),
        format!(r#""org":{text}"#),
        format!(
            r#""role":{}"#,
            rng.pick(&[r#""viewer""#, r#""pep""#, r#""admin""#, r#""""#])
        ),
        format!(r#""key_fp":{}"#, json_string(&format!("{case:016x}"))),
    ];
    // At most one of a decoy and its named twin: a member repeated is fatal to
    // the reader, and a case refused as `NotAnEnvelope` would test nothing.
    for decoy in DECOYS {
        let key = &decoy[..decoy.find(':').expect("a decoy is a member")];
        let twin = NAMED_DECOYS.iter().find(|named| named.starts_with(key));
        match (rng.below(3), twin) {
            (0, _) => {}
            (1, Some(named)) => members.push(String::from(*named)),
            _ => members.push(String::from(*decoy)),
        }
    }
    if rng.chance() {
        members.push(format!(r#""nested":{{"deeper":[{{"still":{text}}}]}}"#));
    }
    for i in (1..members.len()).rev() {
        let j = rng.below(i + 1);
        members.swap(i, j);
    }
    format!("{{{}}}", members.join(","))
}

/// A wardryx line around a `data` member, with `type` and subject given and the
/// optional members switched on or off.
fn wardryx_line(
    kind: &str,
    subject: &str,
    run: Option<&str>,
    stamped: bool,
    prev: bool,
    data_first: bool,
    data: &str,
) -> String {
    let mut members = vec![
        String::from(r#""schema":"taipanbox.dev/agent-event/v0.2""#),
        String::from(r#""ts":"2026-10-18T09:00:00Z""#),
        String::from(r#""source":"wardryx""#),
        format!(r#""type":"{kind}""#),
        format!(r#""agent_id":"{subject}""#),
    ];
    if let Some(run) = run {
        members.push(format!(r#""run_id":"{run}""#));
    }
    if stamped {
        members.push(String::from(r#""severity":"high""#));
    }
    if prev {
        members.push(String::from(
            r#""prev_hash":"sha256:329e76397218918225b073a662ae16d8ddf0fd46c58e14710420c53b8554761e""#,
        ));
    }
    let data = format!(r#""data":{data}"#);
    if data_first {
        members.insert(0, data);
    } else {
        members.push(data);
    }
    format!("{{{}}}", members.join(","))
}

/// Hostile `data` on a refused assertion never turns it into a record, under any
/// trust domain, and never into a different refusal.
///
/// The named agent is the member this sweep is mostly about. It is written by the
/// key that was refused, which is the one party with no standing to choose the
/// subject of a record about its own refusal, and the subject is the field this
/// store can never take back. So every value a key could send for it, ours,
/// foreign, claimed or junk, and every envelope member spelled again inside
/// `data`, must leave the line refused by name.
///
/// Each case also carries a CONTROL: the same envelope and the same `data` as an
/// `identity_finding` under an agent of ours with a run. It must map, which
/// proves the case is a well-formed line refused for its type and nothing else,
/// and its metadata must be identical to the control with `data` set to `{}`,
/// which is "nothing in `data` reaches a typed field" held for the identity
/// finding this line would have become.
#[test]
fn hostile_data_on_a_refused_assertion_never_makes_it_a_record() {
    for case in 0..SWEEP_CASES {
        let mut rng = Seeded::new(case);
        let (stamped, prev, data_first) = (rng.chance(), rng.chance(), rng.chance());
        let data = refusal_data(&mut rng, case);
        let line = wardryx_line(
            "agent_assertion_refused",
            "agent://wardryx.internal/auth/agent-binding",
            None,
            stamped,
            prev,
            data_first,
            &data,
        );
        for domain in [OURS, SPEC_DOMAIN, "wardryx.internal"] {
            assert_eq!(
                map(domain, &line).map(|_| ()),
                Err(Rejection::UnknownType),
                "case {case} under {domain}\n{line}"
            );
        }

        let control = |data: &str| {
            wardryx_line(
                "identity_finding",
                "agent://acme.example/finance/bot9",
                Some("run-77"),
                stamped,
                prev,
                data_first,
                data,
            )
        };
        let clean = map(OURS, &control("{}"))
            .unwrap_or_else(|e| panic!("case {case}: the clean control was refused, {e:?}"));
        let unit = map(OURS, &control(&data))
            .unwrap_or_else(|e| panic!("case {case}: the control was refused, {e:?}\n{data}"));
        assert_eq!(
            unit.meta.event_type,
            EventType::IdentityFinding,
            "case {case}"
        );
        assert_eq!(
            unit.meta, clean.meta,
            "case {case}: `data` moved the metadata plane\n{data}"
        );
        let metadata = format!("{:?}", unit.meta);
        for leaked in ["SENTINEL", "decoy", "other.example"] {
            assert!(
                !metadata.contains(leaked),
                "case {case}: {leaked} reached the metadata plane\n{metadata}"
            );
        }
        assert!(
            payload_text(&unit).contains(&format!("SENTINEL-{case}-")),
            "case {case}: the hostile text reached neither plane\n{data}"
        );
    }
}

/// A key over its own rate limit is refused at the gateway, as a spent budget
/// is, and the record says which control: `RateLimited`, not `PolicyDenied`.
/// A missing severity takes the registry's `medium`.
#[test]
fn a_call_refused_for_its_keys_rate_reads_as_a_rate_limited_denial() {
    let data = r#","data":{"key_id":"k-7","principal":"key:k-7","limit":"rps","limit_value":5,"retry_after_secs":1,"unreported_since_last":3}"#;
    let unit = map(OURS, &line("rate_limited", data)).expect("rate_limited maps");
    assert_eq!(unit.meta.event_type, EventType::PolicyDecision);
    assert_eq!(unit.meta.verdict, Some(Verdict::Denied));
    assert_eq!(unit.meta.error, Some(ErrorCode::RateLimited));
    assert_eq!(unit.meta.mapper, MAPPER_VERSION);
    assert!(payload_text(&unit).contains("retry_after_secs"));

    let no_severity = line("rate_limited", data).replace(r#""severity":"critical","#, "");
    let unit = map(OURS, &no_severity).expect("it maps");
    assert_eq!(unit.meta.severity, Severity::Warning);
}

/// A call priced from the fallback rates is spend metered with an uncertain
/// amount: a budget line with no verdict and no error, at the registry's `low`.
#[test]
fn a_call_priced_from_the_fallback_rates_is_a_budget_line_with_no_verdict() {
    let data = r#","data":{"model":"claude-opus-9","door":"anthropic","fallback_rates":{"input_per_mtok":15.0,"output_per_mtok":75.0}}"#;
    let unit = map(OURS, &line("price_fallback", data)).expect("price_fallback maps");
    assert_eq!(unit.meta.event_type, EventType::BudgetCheck);
    assert_eq!(unit.meta.verdict, None);
    assert_eq!(unit.meta.error, None);
    assert_eq!(unit.meta.mapper, MAPPER_VERSION);
    assert!(payload_text(&unit).contains("fallback_rates"));

    let no_severity = line("price_fallback", data).replace(r#""severity":"critical","#, "");
    let unit = map(OURS, &no_severity).expect("it maps");
    assert_eq!(unit.meta.severity, Severity::Notice);
}

/// The producer's five bands, each onto the record's own, and a band nobody
/// defined falls back to the registry's rather than being guessed at.
#[test]
fn each_severity_band_lands_on_its_own_level_and_an_unknown_one_falls_back() {
    let with = |band: &str| {
        let raw = line("budget_exhausted", "").replace(
            r#""severity":"critical""#,
            &format!(r#""severity":"{band}""#),
        );
        map(OURS, &raw).map(|unit| unit.meta.severity)
    };
    assert_eq!(with("info"), Ok(Severity::Info));
    assert_eq!(with("low"), Ok(Severity::Notice));
    assert_eq!(with("medium"), Ok(Severity::Warning));
    assert_eq!(with("high"), Ok(Severity::Error));
    assert_eq!(with("critical"), Ok(Severity::Critical));

    let unbanded = map(
        OURS,
        &line("budget_exhausted", "").replace(r#""severity":"critical","#, ""),
    )
    .map(|unit| unit.meta.severity);
    assert!(
        unbanded.is_ok(),
        "a line with no severity is still a record"
    );
    assert_eq!(
        with("urgent"),
        unbanded,
        "a band the schema does not define is read as no band"
    );
    assert_eq!(with("CRITICAL"), unbanded, "bands are compared exactly");
}

#[test]
fn every_rejection_says_why_in_words_no_other_rejection_uses() {
    let all = [
        Rejection::NotAnEnvelope,
        Rejection::UnknownSchema,
        Rejection::NoAgent,
        Rejection::ForeignTrustDomain,
        Rejection::ClaimedSubject,
        Rejection::UnknownType,
        Rejection::NoRunId,
        Rejection::BadTime,
    ];
    let said: std::collections::BTreeSet<String> = all.iter().map(|r| r.to_string()).collect();
    assert_eq!(
        said.len(),
        all.len(),
        "two rejections read the same: {said:?}"
    );
    assert!(said.iter().all(|s| !s.is_empty()));
}

#[test]
fn a_report_counts_each_rejection_in_its_own_slot_and_never_wraps() {
    use trailryx_agentevent::Report;

    let mut report = Report::default();
    for rejection in [
        Rejection::NotAnEnvelope,
        Rejection::UnknownSchema,
        Rejection::UnknownSchema,
        Rejection::NoAgent,
        Rejection::ForeignTrustDomain,
        Rejection::ClaimedSubject,
        Rejection::UnknownType,
        Rejection::NoRunId,
        Rejection::BadTime,
    ] {
        report.note(rejection);
    }
    assert_eq!(
        report,
        Report {
            mapped: 0,
            not_an_envelope: 1,
            unknown_schema: 2,
            no_agent: 1,
            foreign_trust_domain: 1,
            claimed_subject: 1,
            unknown_type: 1,
            no_run_id: 1,
            bad_time: 1,
        }
    );

    let mut full = Report {
        bad_time: u32::MAX,
        ..Report::default()
    };
    full.note(Rejection::BadTime);
    assert_eq!(
        full.bad_time,
        u32::MAX,
        "a counter at its ceiling stays there"
    );
    full.note(Rejection::NoRunId);
    assert_eq!(
        full.lost(),
        u32::MAX,
        "the sum saturates rather than wrapping"
    );
}

#[test]
fn lost_sums_the_lines_that_produced_nothing_and_not_the_ones_that_mapped() {
    use trailryx_agentevent::Report;

    let report = Report {
        mapped: 100,
        not_an_envelope: 1,
        unknown_schema: 2,
        no_agent: 3,
        foreign_trust_domain: 4,
        unknown_type: 5,
        no_run_id: 6,
        bad_time: 7,
        ..Report::default()
    };
    assert_eq!(report.lost(), 28);
}

/// Every refusal is a line that produced nothing, so each one, noted once,
/// adds exactly one to `lost()`. The test above built its report with
/// `..Report::default()` and so never set `claimed_subject`, which is how
/// `lost()` came to leave it out and `trailryx-node events` to print fewer
/// refused lines than it had just listed by name.
#[test]
fn every_rejection_noted_once_is_one_lost_line() {
    use trailryx_agentevent::{Rejection, Report};

    let all = [
        Rejection::NotAnEnvelope,
        Rejection::UnknownSchema,
        Rejection::NoAgent,
        Rejection::ForeignTrustDomain,
        Rejection::ClaimedSubject,
        Rejection::UnknownType,
        Rejection::NoRunId,
        Rejection::BadTime,
    ];
    let mut total = Report::default();
    for rejection in all {
        let mut one = Report::default();
        one.note(rejection);
        assert_eq!(one.lost(), 1, "{rejection:?} was not counted as lost");
        total.note(rejection);
    }
    assert_eq!(total.lost(), all.len() as u32);

    let only_claims = Report {
        mapped: 5,
        claimed_subject: 3,
        ..Report::default()
    };
    assert_eq!(only_claims.lost(), 3);
}

// ---------------------------------------------------------------------------
// One level per agent (idryx) and what became of a tool call (tokenfuse),
// SPEC 6.2, added 29 December 2026
// ---------------------------------------------------------------------------

/// The three lines agent-passport added to `examples/events.ndjson`, verbatim.
const SPEC_RISK_EXAMPLE: &str = r#"{"schema": "taipanbox.dev/agent-event/v1.0", "ts": "2026-12-29T09:00:00.000Z", "source": "idryx", "type": "agent_risk", "severity": "low", "agent_id": "agent://acme-bank.example/support/tier1-bot", "data": {"schema": "idryx.risk/v1", "level": "unknown", "previous": "baseline", "reasons": ["not_observed:spend_firewall"], "compound": [], "at_least": false, "not_read": ["egress"], "declared_out": ["skills"], "refresh": false}}"#;
const SPEC_CANCELLED_EXAMPLE: &str = r#"{"schema": "taipanbox.dev/agent-event/v1.0", "ts": "2026-12-29T09:01:00.000Z", "source": "tokenfuse", "type": "tool_call_cancelled", "severity": "low", "agent_id": "agent://acme-bank.example/support/tier1-bot", "run_id": "run-9002", "data": {"call_id": "tc-01JG7Q2M", "tool": "payments.refund", "upstream": "https://mcp.acme-bank.example/payments", "may_have_run": true}}"#;
const SPEC_OUTCOME_EXAMPLE: &str = r#"{"schema": "taipanbox.dev/agent-event/v1.0", "ts": "2026-12-29T09:01:00.400Z", "source": "tokenfuse", "type": "tool_call_outcome", "severity": "medium", "agent_id": "agent://acme-bank.example/support/tier1-bot", "run_id": "run-9002", "data": {"call_id": "tc-01JG7Q2M", "tool": "payments.refund", "upstream": "https://mcp.acme-bank.example/payments", "outcome": "abandoned", "may_have_run": true}}"#;

/// The three, mapped under one roof: event type, verdict and the registry's band.
const FOLLOWING_TYPES: [(&str, EventType, Verdict, Severity); 3] = [
    (
        "agent_risk",
        EventType::IdentityFinding,
        Verdict::NotApplicable,
        Severity::Warning,
    ),
    (
        "tool_call_cancelled",
        EventType::ToolCall,
        Verdict::NotApplicable,
        Severity::Notice,
    ),
    (
        "tool_call_outcome",
        EventType::ToolCall,
        Verdict::Failed,
        Severity::Warning,
    ),
];

/// A level is a summary of an identity plane's findings, so it reads as
/// `identity_finding` does, with one difference in the metadata plane that
/// survives erasure: a finding carries no verdict and a level carries
/// `NotApplicable`, so the two can be told apart with the payload gone.
#[test]
fn an_agent_risk_level_is_an_identity_record_that_is_not_a_finding() {
    for (level, wire, severity) in [
        ("critical", "critical", Severity::Critical),
        ("high", "high", Severity::Error),
        ("elevated", "medium", Severity::Warning),
        ("unknown", "low", Severity::Notice),
        ("baseline", "info", Severity::Info),
    ] {
        let data = format!(
            r#","data":{{"schema":"idryx.risk/v1","level":"{level}","reasons":["egress_drift:high"]}}"#
        );
        let raw = line("agent_risk", &data).replace(
            r#""severity":"critical""#,
            &format!(r#""severity":"{wire}""#),
        );
        let unit = map(OURS, &raw);
        let got = unit.as_ref().map(|u| {
            (
                u.meta.event_type,
                u.meta.verdict,
                u.meta.error,
                u.meta.severity,
            )
        });
        assert_eq!(
            got,
            Ok((
                EventType::IdentityFinding,
                Some(Verdict::NotApplicable),
                None,
                severity
            )),
            "{level}"
        );
        let unit = unit.expect("asserted above");
        assert_eq!(unit.meta.mapper, MAPPER_VERSION);
        assert!(
            payload_text(&unit).contains(level),
            "{level} is not in the payload"
        );
    }
}

/// `data` is not read for these three any more than for any other type, so an
/// unknown level, an unknown outcome, a missing `call_id` or an oversized string
/// changes nothing in the metadata plane and reaches the payload as written.
#[test]
fn nothing_in_data_moves_the_record_of_the_three_new_types() {
    let long = "x".repeat(100_000);
    let datas = [
        r#"{"level":"purple"}"#.to_owned(),
        r#"{}"#.to_owned(),
        r#"{"call_id":null,"tool":7,"outcome":"exploded","may_have_run":"no"}"#.to_owned(),
        r#"{"tool":"payments.refund"}"#.to_owned(),
        format!(r#"{{"call_id":"{long}","level":"{long}"}}"#),
        r#""a string where an object belongs""#.to_owned(),
    ];
    for (kind, event_type, verdict, _) in FOLLOWING_TYPES {
        let control = map(OURS, &line(kind, r#","data":{}"#)).map(|u| u.meta);
        for data in &datas {
            let unit = map(OURS, &line(kind, &format!(r#","data":{data}"#)));
            assert_eq!(
                unit.as_ref().map(|u| (u.meta.event_type, u.meta.verdict)),
                Ok((event_type, Some(verdict))),
                "{kind} {data:.80}"
            );
            let unit = unit.expect("asserted above");
            assert_eq!(
                Ok(unit.meta.clone()),
                control,
                "{kind}: data moved the metadata"
            );
            assert!(
                payload_text(&unit).contains("data\t"),
                "{kind}: data was dropped"
            );
        }
    }
}

/// `tool_call` carries no verdict and its two follow-ups carry one, so counting
/// calls from metadata alone never counts one call twice or three times.
#[test]
fn a_record_that_follows_a_tool_call_never_reads_as_a_second_call() {
    let id = r#","data":{"call_id":"tc-1","tool":"payments.refund"}"#;
    let call = map(OURS, &line("tool_call", id)).map(|u| (u.meta.event_type, u.meta.verdict));
    assert_eq!(call, Ok((EventType::ToolCall, None)));
    for (kind, verdict) in [
        ("tool_call_cancelled", Verdict::NotApplicable),
        ("tool_call_outcome", Verdict::Failed),
    ] {
        let unit = map(OURS, &line(kind, id));
        assert_eq!(
            unit.as_ref()
                .map(|u| (u.meta.event_type, u.meta.verdict, u.meta.error)),
            Ok((EventType::ToolCall, Some(verdict), None)),
            "{kind}"
        );
        assert!(payload_text(&unit.expect("asserted above")).contains("tc-1"));
    }
}

#[test]
fn a_new_type_with_no_severity_takes_the_registry_band() {
    for (kind, _, _, severity) in FOLLOWING_TYPES {
        let raw = line(kind, "").replace(r#""severity":"critical","#, "");
        assert!(!raw.contains("severity"));
        assert_eq!(
            map(OURS, &raw).map(|u| u.meta.severity),
            Ok(severity),
            "{kind}"
        );
    }
}

/// The door's rules for a known type hold for these three: a record needs a
/// subject the estate issued, in this trust domain, a run and a time.
#[test]
fn a_new_type_missing_what_a_record_needs_is_refused_by_name() {
    for (kind, _, _, _) in FOLLOWING_TYPES {
        let good = line(kind, "");
        let cases = [
            (
                good.replace(r#","run_id":"run-8842""#, ""),
                Rejection::NoRunId,
            ),
            (
                good.replace("agent://acme.example/support/tier1-bot", "tier1-bot"),
                Rejection::NoAgent,
            ),
            (
                good.replace("agent://acme.example", "claimed:agent://acme.example"),
                Rejection::ClaimedSubject,
            ),
            (
                good.replace("agent://acme.example", "agent://other.example"),
                Rejection::ForeignTrustDomain,
            ),
            (
                good.replace("2026-07-09T03:12:44.100Z", "today"),
                Rejection::BadTime,
            ),
        ];
        for (raw, want) in cases {
            assert_ne!(raw, good, "{kind}: the case changed nothing");
            assert_eq!(map(OURS, &raw).map(|_| ()), Err(want), "{kind} {raw}");
        }
    }
}

/// The specification's own three lines. The level there carries no `run_id`,
/// which the envelope allows and a record does not, so it is refused by that
/// name, as `policy_deny` without a run is above.
#[test]
fn the_specs_risk_and_tool_call_examples_map_or_are_refused_by_name() {
    assert_eq!(
        map(SPEC_DOMAIN, SPEC_RISK_EXAMPLE).map(|_| ()),
        Err(Rejection::NoRunId)
    );
    let with_run =
        SPEC_RISK_EXAMPLE.replace(r#""data": {"#, r#""run_id": "idryx-1798534800", "data": {"#);
    assert_eq!(
        map(SPEC_DOMAIN, &with_run).map(|u| u.meta.event_type),
        Ok(EventType::IdentityFinding)
    );
    for raw in [SPEC_CANCELLED_EXAMPLE, SPEC_OUTCOME_EXAMPLE] {
        assert_eq!(
            map(SPEC_DOMAIN, raw).map(|u| u.meta.event_type),
            Ok(EventType::ToolCall),
            "{raw}"
        );
    }
}

#[test]
fn a_trust_domain_that_cannot_form_an_agent_identifier_is_refused_at_start() {
    use trailryx_agentevent::ConfigError;

    let tenant = TenantId::parse("acme").expect("a constant tenant parses");
    for bad in ["", "two words"] {
        assert_eq!(
            EnvelopeConfig::new(tenant.clone(), bad).err(),
            Some(ConfigError::BadTrustDomain),
            "{bad:?} was accepted as a trust domain"
        );
    }
    assert_eq!(
        ConfigError::BadTrustDomain.to_string(),
        "trust domain does not form an agent identifier"
    );
    let good = config(OURS);
    assert_eq!(good.trust_domain(), OURS);
    assert_eq!(good.tenant().as_str(), "acme");
}
