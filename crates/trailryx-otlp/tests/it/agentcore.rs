//! A Strands agent on Amazon Bedrock AgentCore Runtime, as its spans arrive.
//!
//! The shapes come from one run of such an agent on 2026-12-10: Strands
//! 1.69.0, bedrock-agentcore 1.30.0, Amazon Nova through Converse, its
//! OpenTelemetry exporter pointed at a trailryx node. Four AgentCore sessions,
//! two agent cycles each. The trail verified and was wrong in two ways: every
//! record named `agent://acme.example/agent://acme.example/agents/...`, because
//! the agent put its full id in `gen_ai.agent.id` and the mapper prefixed it
//! again, and the four sessions were one run, because the run was the trace id
//! and all four shared one. The fixtures are sanitised: the trace id is the one
//! the run recorded, the session ids are rewritten, and no prompt is kept.
//!
//! Invariant 56 in CLAUDE.md; scenarios in
//! `features/agentcore-one-agent-one-session-one-run.feature`.

use crate::common;

use common::*;
use trailryx_contracts::contracts::Source;
use trailryx_contracts::ingest::Ingest;
use trailryx_otlp::jsonl::JsonlSource;
use trailryx_otlp::{MapperConfig, OtlpSource};
use trailryx_record::{AgentId, EventType, PayloadClass, TenantId, Timestamp};

const NOW: Timestamp = Timestamp(1_700_000_000_400_000_000);

/// The agent id the run's agent set on every span, its trust domain ours.
const AGENT_URI: &str = "agent://acme.example/agents/agentcore-strands";

/// The trace id all four sessions of the run shared.
const SHARED_TRACE: [u8; 16] = [
    0x8c, 0x56, 0x17, 0x3a, 0x6c, 0x02, 0x55, 0xd7, 0xa0, 0xb0, 0x3a, 0x22, 0xbb, 0x39, 0xeb, 0x88,
];
const SHARED_TRACE_HEX: &str = "8c56173a6c0255d7a0b03a22bb39eb88";

fn source() -> OtlpSource {
    OtlpSource::new(MapperConfig::new(TenantId::parse("acme").unwrap(), "acme.example").unwrap())
}

/// The resource the Strands exporter attached.
fn strands_resource() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("service.name", any_string("strands-agents")),
        ("telemetry.sdk.language", any_string("python")),
    ]
}

/// One session of the run as Strands exports it: the root `invoke_agent`, one
/// model call and one tool call under a cycle span. `extra` is applied to
/// every span, the way Strands applies `trace_attributes`.
fn strands_session(trace: [u8; 16], first_span: u8, extra: &[(&str, &str)]) -> Vec<SpanBuilder> {
    let with = |mut b: SpanBuilder| {
        for (k, v) in extra {
            b = b.str_attr(k, v);
        }
        b
    };
    let root = vec![first_span; 8];
    let cycle = vec![first_span + 1; 8];
    vec![
        with(
            SpanBuilder::new("chat")
                .trace_id(trace.to_vec())
                .span_id(vec![first_span + 2; 8])
                .parent(cycle.clone())
                .str_attr("gen_ai.operation.name", "chat")
                .str_attr("gen_ai.system", "strands-agents")
                .int_attr("gen_ai.usage.input_tokens", 1_014)
                .int_attr("gen_ai.usage.output_tokens", 18),
        ),
        with(
            SpanBuilder::new("execute_tool lookup_order_status")
                .trace_id(trace.to_vec())
                .span_id(vec![first_span + 3; 8])
                .parent(cycle.clone())
                .str_attr("gen_ai.operation.name", "execute_tool")
                .str_attr("gen_ai.tool.name", "lookup_order_status"),
        ),
        with(
            SpanBuilder::new("invoke_agent Strands Agents")
                .trace_id(trace.to_vec())
                .span_id(root)
                .str_attr("gen_ai.operation.name", "invoke_agent")
                .str_attr("gen_ai.system", "strands-agents")
                // What Strands writes, and not an agent id: uppercase and a space.
                .str_attr("gen_ai.agent.name", "Strands Agents"),
        ),
    ]
}

fn the_run_shape(session: &str) -> Vec<SpanBuilder> {
    strands_session(
        SHARED_TRACE,
        0x10,
        &[("gen_ai.agent.id", AGENT_URI), ("session.id", session)],
    )
}

fn mapped(spans: &[SpanBuilder]) -> Vec<Ingest> {
    let mut src = source();
    src.accept(
        &request(&strands_resource(), "strands.telemetry.tracer", spans),
        NOW,
    );
    src.poll(100).unwrap()
}

fn payload_text(ingest: &Ingest) -> String {
    ingest
        .payload
        .iter()
        .map(|p| String::from_utf8_lossy(&p.bytes).into_owned())
        .collect::<Vec<_>>()
        .join("\n")
}

fn diagnostic(ingest: &Ingest) -> String {
    ingest
        .payload
        .iter()
        .filter(|p| p.class == PayloadClass::Diagnostic)
        .map(|p| String::from_utf8_lossy(&p.bytes).into_owned())
        .collect()
}

/// A span naming the agent by `value` in `gen_ai.agent.id`, from a service
/// called `fallback-svc`, so a refused value is visible as that service.
fn agent_named(value: &str) -> AgentId {
    let span = SpanBuilder::new("chat")
        .str_attr("gen_ai.operation.name", "chat")
        .str_attr("gen_ai.agent.id", value);
    let mut src = source();
    src.accept(&request(&service("fallback-svc"), "scope", &[span]), NOW);
    let items = src.poll(10).unwrap();
    assert_eq!(items.len(), 1, "{value:?} produced no record");
    items[0].meta.agent_id.clone()
}

// ---------------------------------------------------------------------------
// One agent, one canonical id
// ---------------------------------------------------------------------------

#[test]
fn an_agent_id_that_already_is_an_agent_uri_is_not_prefixed_again() {
    let items = mapped(&the_run_shape("agentcore-session-0001-aaaaaaaaaaaaaaaa"));
    assert_eq!(items.len(), 3);
    for item in &items {
        assert_eq!(
            item.meta.agent_id.as_str(),
            AGENT_URI,
            "{:?} is filed under another agent",
            item.meta.event_type
        );
    }
}

#[test]
fn the_same_agent_by_name_and_by_uri_is_one_agent() {
    assert_eq!(agent_named("agents/agentcore-strands").as_str(), AGENT_URI);
    assert_eq!(agent_named(AGENT_URI).as_str(), AGENT_URI);
}

#[test]
fn an_agent_uri_from_another_trust_domain_is_not_taken_and_not_nested() {
    // Invariant 35 at this door: a span may not claim another domain, and
    // nesting the foreign URI under ours names an agent nobody has.
    let id = agent_named("agent://other.example/agents/x");
    assert_eq!(id.as_str(), "agent://acme.example/fallback-svc");
}

#[test]
fn odd_agent_id_forms_never_nest_a_scheme() {
    // Each value names no agent and falls through to the service. In version 3
    // every one of them became an id with two schemes, or an empty-looking one.
    for odd in [
        "agent://acme.example/agent://acme.example/agents/x",
        "agent://acme.example",
        "agent://acme.example/",
        "agent:///agents/x",
        "agents/agent://acme.example/x",
        "user://acme.example/alice",
        "https://evil.example/agents/x",
        "agent://acme.example/agents/user://acme.example/x",
    ] {
        let id = agent_named(odd);
        assert_eq!(
            id.as_str(),
            "agent://acme.example/fallback-svc",
            "{odd:?} was taken as {id}"
        );
    }
}

#[test]
fn a_refused_agent_value_reaches_the_payload_rather_than_vanishing() {
    let span = SpanBuilder::new("chat")
        .str_attr("gen_ai.operation.name", "chat")
        .str_attr("gen_ai.agent.id", "agent://other.example/agents/x");
    let mut src = source();
    src.accept(&request(&service("fallback-svc"), "scope", &[span]), NOW);
    let items = src.poll(10).unwrap();
    assert!(
        diagnostic(&items[0]).contains("agent://other.example/agents/x"),
        "{}",
        diagnostic(&items[0])
    );
}

#[test]
fn a_service_name_that_is_an_agent_uri_is_not_prefixed_again() {
    let span = SpanBuilder::new("chat").str_attr("gen_ai.operation.name", "chat");
    let mut src = source();
    src.accept(&request(&service(AGENT_URI), "scope", &[span]), NOW);
    let items = src.poll(10).unwrap();
    assert_eq!(items[0].meta.agent_id.as_str(), AGENT_URI);
}

/// xorshift64*, so the sweep needs no dependency and every seed replays.
fn next(state: &mut u64) -> u64 {
    *state ^= *state >> 12;
    *state ^= *state << 25;
    *state ^= *state >> 27;
    state.wrapping_mul(0x2545_f491_4f6c_dd1d)
}

#[test]
fn hostile_agent_names_never_produce_an_id_with_two_schemes() {
    // Values built from the pieces that make a scheme, a domain and a path,
    // 200 seeds of 40 values each. Whatever is taken, from the span or the
    // service, carries exactly one `://` and lies in our domain.
    const PIECES: &[&str] = &[
        "agent://",
        "agent:",
        "://",
        ":",
        "/",
        "//",
        "acme.example",
        "other.example",
        "agents",
        "x",
        "user://",
        "https://",
        ".",
        "-",
        "_",
        "a1",
        "",
    ];
    for seed in 1..=200u64 {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        for _ in 0..40 {
            let len = (next(&mut state) % 6) as usize;
            let value: String = (0..len)
                .map(|_| PIECES[(next(&mut state) % PIECES.len() as u64) as usize])
                .collect();
            let as_service = next(&mut state).is_multiple_of(2);
            let span = SpanBuilder::new("chat").str_attr("gen_ai.operation.name", "chat");
            let span = if as_service {
                span
            } else {
                span.str_attr("gen_ai.agent.id", &value)
            };
            let resource = if as_service {
                service(&value)
            } else {
                service("fallback-svc")
            };
            let mut src = source();
            src.accept(&request(&resource, "scope", &[span]), NOW);
            let items = src.poll(10).unwrap();
            assert_eq!(items.len(), 1, "seed {seed}: {value:?}");
            let id = items[0].meta.agent_id.as_str();
            assert_eq!(
                id.matches("://").count(),
                1,
                "seed {seed}: {value:?} became {id}"
            );
            assert!(
                id.starts_with("agent://acme.example/"),
                "seed {seed}: {value:?} became {id}"
            );
        }
    }
}

#[test]
fn at_the_agent_token_door_an_agent_uri_on_the_span_is_the_caller() {
    // The caller's token names the agent by its URI and the span names it the
    // same way. In version 3 the span's name was nested, so the door refused
    // the agent's own spans as somebody else's.
    let caller = AgentId::parse_strict(AGENT_URI).unwrap();
    let mut src = source();
    let produced = src.accept_as(
        &request(
            &strands_resource(),
            "strands.telemetry.tracer",
            &the_run_shape("agentcore-session-0001-aaaaaaaaaaaaaaaa"),
        ),
        NOW,
        Some(&caller),
    );
    assert_eq!(produced, 3);
    assert_eq!(src.report().not_the_caller, 0);
}

// ---------------------------------------------------------------------------
// One session, one run
// ---------------------------------------------------------------------------

const SESSIONS: [&str; 4] = [
    "agentcore-session-0001-aaaaaaaaaaaaaaaa",
    "agentcore-session-0002-bbbbbbbbbbbbbbbb",
    "agentcore-session-0003-cccccccccccccccc",
    "agentcore-session-0004-dddddddddddddddd",
];

#[test]
fn separate_agentcore_sessions_in_one_trace_are_separate_runs() {
    let mut src = source();
    for (n, session) in SESSIONS.iter().enumerate() {
        let spans = strands_session(
            SHARED_TRACE,
            0x10 + (n as u8) * 0x10,
            &[("gen_ai.agent.id", AGENT_URI), ("session.id", session)],
        );
        src.accept(
            &request(&strands_resource(), "strands.telemetry.tracer", &spans),
            NOW,
        );
    }
    let items = src.poll(100).unwrap();
    assert_eq!(items.len(), 12);
    for (n, session) in SESSIONS.iter().enumerate() {
        let run: Vec<&Ingest> = items
            .iter()
            .filter(|i| i.meta.run_id.as_str() == *session)
            .collect();
        assert_eq!(run.len(), 3, "session {n} is not its own run of three");
        assert_eq!(
            run.iter()
                .filter(|i| i.meta.event_type == EventType::RequestReceived)
                .count(),
            1,
            "session {n} does not start with its own request"
        );
    }
}

#[test]
fn a_usable_session_is_in_metadata_and_not_also_in_the_payload() {
    // Every attribute lands in exactly one plane: a session taken as the run
    // is consumed, so a copy of it in the payload would be the second plane.
    let items = mapped(&the_run_shape(SESSIONS[0]));
    for item in &items {
        assert_eq!(item.meta.run_id.as_str(), SESSIONS[0]);
        assert!(
            !payload_text(item).contains("session.id"),
            "{}",
            payload_text(item)
        );
    }
}

#[test]
fn a_placeholder_session_never_becomes_a_run_and_is_said_out_loud() {
    // What the run's agent wrote when its context had no session id. Each
    // value keeps the trace as the run, keeps the value in the payload, and is
    // counted, so the anomaly record says the grouping was lost.
    for placeholder in [
        "none",
        "None",
        "NONE",
        "",
        " ",
        "null",
        "nil",
        "undefined",
        "unknown",
        "n/a",
        "-",
        "0",
        "default",
    ] {
        let mut src = source();
        src.accept(
            &request(
                &strands_resource(),
                "strands.telemetry.tracer",
                &the_run_shape(placeholder),
            ),
            NOW,
        );
        let items = src.poll(100).unwrap();
        assert_eq!(items.len(), 3, "{placeholder:?}");
        for item in &items {
            assert_eq!(
                item.meta.run_id.as_str(),
                SHARED_TRACE_HEX,
                "{placeholder:?} became a run"
            );
            assert!(
                diagnostic(item).contains("session.id"),
                "{placeholder:?} vanished: {}",
                diagnostic(item)
            );
        }
        assert!(
            src.has_unreported_anomaly(),
            "{placeholder:?} was not counted"
        );
        let note = src.anomaly_event(NOW).expect("an anomaly record");
        assert!(
            diagnostic(&note).contains("unusable_session_id\t3"),
            "{placeholder:?}: {}",
            diagnostic(&note)
        );
    }
}

#[test]
fn a_session_that_is_not_a_run_token_is_not_repaired_into_one() {
    let too_long = "s".repeat(65);
    for odd in [
        "Session-1",
        "session 1",
        "session/1",
        "otlp-anomalies-2",
        "jsonl-anomalies-1",
        too_long.as_str(),
    ] {
        let items = mapped(&the_run_shape(odd));
        for item in &items {
            assert_eq!(
                item.meta.run_id.as_str(),
                SHARED_TRACE_HEX,
                "{odd:?} became a run"
            );
        }
    }
}

#[test]
fn two_different_session_ids_on_one_span_name_no_session() {
    let spans = strands_session(
        SHARED_TRACE,
        0x10,
        &[
            ("gen_ai.agent.id", AGENT_URI),
            ("session.id", SESSIONS[0]),
            ("session.id", SESSIONS[1]),
        ],
    );
    for item in &mapped(&spans) {
        assert_eq!(item.meta.run_id.as_str(), SHARED_TRACE_HEX);
    }
}

#[test]
fn a_session_that_is_not_a_string_names_no_session() {
    let spans: Vec<SpanBuilder> = strands_session(SHARED_TRACE, 0x10, &[])
        .into_iter()
        .map(|s| s.int_attr("session.id", 42))
        .collect();
    let mut src = source();
    src.accept(&request(&strands_resource(), "strands", &spans), NOW);
    for item in &src.poll(100).unwrap() {
        assert_eq!(item.meta.run_id.as_str(), SHARED_TRACE_HEX);
    }
    assert!(src.has_unreported_anomaly());
}

#[test]
fn a_span_without_a_session_keeps_its_trace_as_its_run() {
    // Every source that never heard of sessions writes what it always wrote,
    // and nothing is counted.
    let spans = strands_session(SHARED_TRACE, 0x10, &[("gen_ai.agent.id", AGENT_URI)]);
    let mut src = source();
    src.accept(&request(&strands_resource(), "strands", &spans), NOW);
    for item in &src.poll(100).unwrap() {
        assert_eq!(item.meta.run_id.as_str(), SHARED_TRACE_HEX);
    }
    assert!(!src.has_unreported_anomaly());
}

#[test]
fn the_jsonl_door_reads_the_agent_and_the_session_the_same_way() {
    // A file of the same spans is the same records: the mapper is shared, and
    // so is the counting of a session it would not take.
    let span = |session: &str| {
        jsonenc::SpanBuilder::new("chat")
            .trace_id(SHARED_TRACE.to_vec())
            .str_attr("gen_ai.operation.name", "chat")
            .str_attr("gen_ai.agent.id", AGENT_URI)
            .str_attr("session.id", session)
    };
    let mut line = jsonenc::request(
        &jsonenc::service("strands-agents"),
        "strands.telemetry.tracer",
        "1.69.0",
        &[span(SESSIONS[0]), span("none")],
    );
    line.push('\n');
    let cfg = MapperConfig::new(TenantId::parse("acme").unwrap(), "acme.example").unwrap();
    let mut src = JsonlSource::tail(cfg);
    src.accept_chunk(line.as_bytes(), NOW);
    let items = src.poll(10).unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].meta.agent_id.as_str(), AGENT_URI);
    assert_eq!(items[0].meta.run_id.as_str(), SESSIONS[0]);
    assert_eq!(items[1].meta.run_id.as_str(), SHARED_TRACE_HEX);
    assert!(
        src.has_unreported_anomaly(),
        "the placeholder was not counted"
    );
}
