//! The span TokenFuse sends for one settled call, in both of its name modes.
//!
//! `TOKENFUSE_OTLP_SEMCONV` is `transition` (the earlier GenAI names with the
//! current ones beside them) or `latest` (the current names only). The fixtures
//! are the request bodies the TokenFuse binary posted to a collector, byte for
//! byte; `fixtures/README.md` says from which commit and how. Both must land on
//! the agent `gen_ai.agent.id` names, and an id from another trust domain names
//! no agent, as for every other source (invariant 35).
//!
//! Scenarios in `features/tokenfuse-spans-in-both-modes.feature`.

use trailryx_contracts::contracts::Source;
use trailryx_contracts::ingest::Ingest;
use trailryx_otlp::MapperConfig;
use trailryx_otlp::jsonl::JsonlSource;
use trailryx_record::{EventType, TenantId, Timestamp};

const TRANSITION: &[u8] = include_bytes!("fixtures/tokenfuse-transition.json");
const LATEST: &[u8] = include_bytes!("fixtures/tokenfuse-latest.json");

const NOW: Timestamp = Timestamp(1_700_000_000_400_000_000);

/// The agent the captured call was made as.
const AGENT: &str = "agent://acme.example/support/triage";
/// The trace both captured calls belong to: TokenFuse derives it from the run.
const TRACE: &str = "85dc49a34ef69a17b03eb81ba2843c43";

/// The one record a captured export becomes in a store of `trust_domain`.
/// `mode` is the word the body itself carries, so a swapped fixture is seen.
fn one_record(body: &[u8], mode: &str, trust_domain: &str) -> Ingest {
    let text = String::from_utf8_lossy(body);
    assert!(
        text.contains(&format!(r#"{{"stringValue":"{mode}"}}"#)),
        "the fixture is not a {mode} span"
    );
    let cfg = MapperConfig::new(TenantId::parse("acme").unwrap(), trust_domain).unwrap();
    let mut src = JsonlSource::replay(cfg);
    let mut chunk = body.to_vec();
    chunk.push(b'\n');
    assert_eq!(src.accept_chunk(&chunk, NOW), 1, "{mode}: no record");
    assert_eq!(src.finish(NOW), 0);
    assert_eq!(src.line_report().malformed_lines, 0, "{mode}");
    assert!(!src.has_unreported_anomaly(), "{mode}: something was lost");
    let mut items = src.poll(10).unwrap();
    assert_eq!(items.len(), 1, "{mode}");
    items.remove(0)
}

fn payload_text(ingest: &Ingest) -> String {
    ingest
        .payload
        .iter()
        .map(|p| String::from_utf8_lossy(&p.bytes).into_owned())
        .collect::<Vec<_>>()
        .join("\n")
}

/// The call is read whole and filed under the agent its span names.
fn is_the_call_of_the_named_agent(body: &[u8], mode: &str) {
    let item = one_record(body, mode, "acme.example");
    let meta = &item.meta;
    assert_eq!(meta.agent_id.as_str(), AGENT, "{mode}: another agent");
    assert_eq!(meta.event_type, EventType::ModelCall, "{mode}");
    assert_eq!(meta.run_id.as_str(), TRACE, "{mode}");
    assert_eq!(meta.tokens_in, Some(1_000), "{mode}");
    assert_eq!(meta.tokens_out, Some(500), "{mode}");
    assert_eq!(
        meta.basis.model.as_ref().map(|m| m.as_str()),
        Some("claude-haiku-5-5"),
        "{mode}"
    );
    let payload = payload_text(&item);
    assert!(
        !payload.contains(AGENT),
        "{mode}: the id that named the agent was not consumed: {payload}"
    );
}

/// Under another trust domain the same id names nobody: the record goes to the
/// service, and the id is kept, as written, in the payload plane.
fn a_foreign_agent_id_names_no_agent(body: &[u8], mode: &str) {
    let item = one_record(body, mode, "other.example");
    assert_eq!(
        item.meta.agent_id.as_str(),
        "agent://other.example/tokenfuse",
        "{mode}: a span claimed another domain"
    );
    assert!(
        payload_text(&item).contains(AGENT),
        "{mode}: the refused id was dropped"
    );
}

#[test]
fn a_tokenfuse_transition_span_is_filed_under_the_agent_it_names() {
    is_the_call_of_the_named_agent(TRANSITION, "transition");
}

#[test]
fn a_tokenfuse_latest_span_is_filed_under_the_agent_it_names() {
    is_the_call_of_the_named_agent(LATEST, "latest");
}

#[test]
fn a_tokenfuse_transition_span_of_another_trust_domain_names_no_agent() {
    a_foreign_agent_id_names_no_agent(TRANSITION, "transition");
}

#[test]
fn a_tokenfuse_latest_span_of_another_trust_domain_names_no_agent() {
    a_foreign_agent_id_names_no_agent(LATEST, "latest");
}
