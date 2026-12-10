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
//! the run recorded, the session ids are rewritten, and no prompt is kept. A
//! copy of them is kept beside the run's evidence.
//!
//! A run is `<trace id>-<session qualifier>` when the span names a usable
//! session, so the trace stays in every record and a session is found by
//! recomputing its qualifier. The qualifier is recomputed here from the recipe,
//! not imported, so a change to the recipe is a change these tests see.
//!
//! Invariant 56 in CLAUDE.md; scenarios in
//! `features/agentcore-one-agent-one-session-one-run.feature`.

use crate::common;

use common::*;
use trailryx_contracts::contracts::Source;
use trailryx_contracts::ingest::Ingest;
use trailryx_crypto::Sha384;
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
        "agent:/acme.example/x",
        "agents/x:y",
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
            let path = id
                .strip_prefix("agent://acme.example/")
                .unwrap_or_else(|| panic!("seed {seed}: {value:?} became {id}"));
            assert!(
                path.split('/')
                    .all(|seg| !seg.is_empty() && !seg.contains(':')),
                "seed {seed}: {value:?} became {id}, whose path is not canonical"
            );
        }
    }
}

#[test]
fn an_agent_path_has_one_spelling_and_odd_slashes_name_no_agent() {
    // `agents/x/`, `/agents/x` and `agents//x` would each be a second id for
    // the agent `agents/x`, and nothing would say the two were one. None is
    // repaired: each falls through to the service, and the canonical spelling,
    // by name or by URI, is the one id.
    for odd in [
        "agents/agentcore-strands/",
        "/agents/agentcore-strands",
        "agents//agentcore-strands",
        "agent://acme.example/agents/agentcore-strands/",
        "agent://acme.example//agents/agentcore-strands",
        "agent://acme.example/agents//agentcore-strands",
    ] {
        let id = agent_named(odd);
        assert_eq!(
            id.as_str(),
            "agent://acme.example/fallback-svc",
            "{odd:?} was taken as {id}"
        );
    }
    assert_eq!(agent_named("agents/agentcore-strands").as_str(), AGENT_URI);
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
// One session, one run per invocation, and the trace kept
// ---------------------------------------------------------------------------

const SESSIONS: [&str; 4] = [
    "agentcore-session-0001-aaaaaaaaaaaaaaaa",
    "agentcore-session-0002-bbbbbbbbbbbbbbbb",
    "agentcore-session-0003-cccccccccccccccc",
    "agentcore-session-0004-dddddddddddddddd",
];

/// The qualifier a session adds to its runs, from the recipe in the README:
/// the first eight bytes of SHA-384 over the tag, a zero byte and the session.
fn qualifier(session: &str) -> String {
    let mut preimage = b"trailryx.otlp.session.v1".to_vec();
    preimage.push(0);
    preimage.extend_from_slice(session.as_bytes());
    let digest = Sha384::digest(&preimage);
    digest.0[..8].iter().map(|b| format!("{b:02x}")).collect()
}

fn hex(trace: [u8; 16]) -> String {
    trace.iter().map(|b| format!("{b:02x}")).collect()
}

fn run_of(trace_hex: &str, session: &str) -> String {
    format!("{trace_hex}-{}", qualifier(session))
}

#[test]
fn the_session_qualifier_is_the_published_recipe() {
    // A change detector, pinned from an independent SHA-384 (Python's hashlib),
    // so the recipe in the README and the code cannot drift apart unseen.
    assert_eq!(qualifier(SESSIONS[0]), "9b26786f40e46341");
    assert_eq!(qualifier("none"), "e0a8c86b4af150fc");
}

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
        let expected = run_of(SHARED_TRACE_HEX, session);
        let run: Vec<&Ingest> = items
            .iter()
            .filter(|i| i.meta.run_id.as_str() == expected)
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
fn every_invocation_of_one_session_is_its_own_run_and_keeps_its_trace() {
    // AgentCore keeps a session for up to eight hours and each invocation in it
    // is its own trace. Each invocation is its own run, its trace is in every
    // record it wrote, and all of them carry the one session's qualifier, so a
    // reader holding the session id finds every invocation of it.
    let traces: [[u8; 16]; 3] = [[0x11; 16], [0x22; 16], [0x33; 16]];
    let mut src = source();
    for (n, trace) in traces.iter().enumerate() {
        let spans = strands_session(
            *trace,
            0x10 + (n as u8) * 0x10,
            &[("gen_ai.agent.id", AGENT_URI), ("session.id", SESSIONS[0])],
        );
        src.accept(
            &request(&strands_resource(), "strands.telemetry.tracer", &spans),
            NOW,
        );
    }
    let items = src.poll(100).unwrap();
    assert_eq!(items.len(), 9);
    let suffix = format!("-{}", qualifier(SESSIONS[0]));
    for trace in &traces {
        let expected = run_of(&hex(*trace), SESSIONS[0]);
        let run: Vec<&Ingest> = items
            .iter()
            .filter(|i| i.meta.run_id.as_str() == expected)
            .collect();
        assert_eq!(
            run.len(),
            3,
            "the invocation in trace {} is not one run",
            hex(*trace)
        );
    }
    for item in &items {
        let run = item.meta.run_id.as_str();
        assert!(run.ends_with(&suffix), "{run} lost the session");
        let trace = run.strip_suffix(&suffix).unwrap();
        assert!(
            traces.iter().any(|t| hex(*t) == trace),
            "{run} does not carry the trace it came from"
        );
    }
}

#[test]
fn an_agentcore_session_id_of_any_shape_agentcore_mints_is_taken() {
    // AgentCore's session ids are 33 to 256 characters of `[a-zA-Z0-9-_]`,
    // mixed case. Two that differ only in case are two sessions.
    let long = format!("{}{}", "Ab-_9".repeat(51), "z");
    assert_eq!(long.len(), 256);
    let upper = "Session-0001-AAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let lower = "session-0001-aaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    for session in [upper, lower, long.as_str()] {
        for item in &mapped(&the_run_shape(session)) {
            assert_eq!(
                item.meta.run_id.as_str(),
                run_of(SHARED_TRACE_HEX, session),
                "{session:?} was not taken"
            );
        }
    }
    assert_ne!(qualifier(upper), qualifier(lower));
}

#[test]
fn the_session_stays_in_the_payload_as_it_was_written() {
    // The run carries a digest of the session, so the session itself is kept,
    // byte for byte, in the payload plane: nothing a reader may need is lost to
    // the digest.
    let session = "Session-0001-AAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    for item in &mapped(&the_run_shape(session)) {
        assert!(
            payload_text(item).contains(session),
            "{}",
            payload_text(item)
        );
        assert!(!item.meta.run_id.as_str().contains("session"));
    }
}

#[test]
fn a_placeholder_session_never_becomes_a_run_and_is_said_out_loud() {
    // What the run's agent wrote when its context had no session id. Each
    // value keeps the bare trace as the run, keeps the value in the payload,
    // and is counted, so the anomaly record says the grouping was lost.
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
        "na",
        "-",
        "0",
        "default",
        "true",
        "false",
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
fn a_session_that_is_not_a_plain_identifier_is_not_repaired_into_one() {
    let too_long = "s".repeat(257);
    for odd in [
        "session 1",
        "session\t1",
        "sessión-1",
        "\u{7f}session-1",
        too_long.as_str(),
    ] {
        let mut src = source();
        src.accept(
            &request(&strands_resource(), "strands", &the_run_shape(odd)),
            NOW,
        );
        for item in &src.poll(100).unwrap() {
            assert_eq!(
                item.meta.run_id.as_str(),
                SHARED_TRACE_HEX,
                "{odd:?} became a run"
            );
        }
        assert!(src.has_unreported_anomaly(), "{odd:?} was not counted");
    }
}

#[test]
fn a_sender_cannot_choose_its_run_id_through_the_session() {
    // The run is always derived from the trace, so a session spelled like a run
    // the store mints for itself, or like a bare trace, names a run that begins
    // with this span's own trace and nothing else.
    for chosen in [
        "otlp-anomalies-2",
        "jsonl-anomalies-1",
        "node-0001",
        "erasure-0001",
        SHARED_TRACE_HEX,
    ] {
        for item in &mapped(&the_run_shape(chosen)) {
            let run = item.meta.run_id.as_str();
            assert_eq!(run, run_of(SHARED_TRACE_HEX, chosen), "{chosen:?}");
            assert_ne!(run, chosen);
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
    assert_eq!(
        items[0].meta.run_id.as_str(),
        run_of(SHARED_TRACE_HEX, SESSIONS[0])
    );
    assert_eq!(items[1].meta.run_id.as_str(), SHARED_TRACE_HEX);
    assert!(
        src.has_unreported_anomaly(),
        "the placeholder was not counted"
    );
}

// ---------------------------------------------------------------------------
// The review's four follow-ups (mapper version 5)
// ---------------------------------------------------------------------------

/// One Strands session in which only the root carries `session.id`, as when the
/// model and tool spans come from a library outside the runtime's baggage.
fn partly_sessioned(trace: [u8; 16], first_span: u8, session: &str) -> Vec<SpanBuilder> {
    let mut spans = strands_session(trace, first_span, &[("gen_ai.agent.id", AGENT_URI)]);
    let root = spans.pop().expect("the root is last");
    spans.push(root.str_attr("session.id", session));
    spans
}

fn anomaly_text(src: &mut OtlpSource) -> String {
    src.anomaly_event(NOW)
        .map(|note| diagnostic(&note))
        .unwrap_or_default()
}

#[test]
fn spans_without_a_session_take_the_one_session_their_trace_names() {
    // The root names the session and its model and tool spans do not. All
    // three are one run, the session's, and nothing is reported, because
    // nothing was lost.
    let mut src = source();
    src.accept(
        &request(
            &strands_resource(),
            "strands.telemetry.tracer",
            &partly_sessioned(SHARED_TRACE, 0x10, SESSIONS[0]),
        ),
        NOW,
    );
    let items = src.poll(100).unwrap();
    assert_eq!(items.len(), 3);
    let expected = run_of(SHARED_TRACE_HEX, SESSIONS[0]);
    for item in &items {
        assert_eq!(
            item.meta.run_id.as_str(),
            expected,
            "{:?} split off its session's run",
            item.meta.event_type
        );
    }
    // The two that were lent say so; the root, which named it, does not.
    let note = format!("session_lent_by_export\t{}", qualifier(SESSIONS[0]));
    assert!(
        diagnostic(&items[0]).contains(&note),
        "{}",
        diagnostic(&items[0])
    );
    assert!(
        diagnostic(&items[1]).contains(&note),
        "{}",
        diagnostic(&items[1])
    );
    assert!(!diagnostic(&items[2]).contains("session_lent"));
    assert!(
        !src.has_unreported_anomaly(),
        "a lent session is not an anomaly: {}",
        anomaly_text(&mut src)
    );
}

#[test]
fn a_session_named_in_an_earlier_batch_is_not_lent_and_the_split_is_counted() {
    // Lending reaches no further than the export that carries the span, so the
    // model and tool spans of a later batch keep the bare trace, and the split
    // is counted because an earlier batch named the session.
    let spans = partly_sessioned(SHARED_TRACE, 0x10, SESSIONS[0]);
    let mut src = source();
    src.accept(
        &request(&strands_resource(), "strands.telemetry.tracer", &spans[2..]),
        NOW,
    );
    src.accept(
        &request(&strands_resource(), "strands.telemetry.tracer", &spans[..2]),
        NOW,
    );
    let items = src.poll(100).unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(
        items[0].meta.run_id.as_str(),
        run_of(SHARED_TRACE_HEX, SESSIONS[0])
    );
    assert_eq!(items[1].meta.run_id.as_str(), SHARED_TRACE_HEX);
    assert_eq!(items[2].meta.run_id.as_str(), SHARED_TRACE_HEX);
    let text = anomaly_text(&mut src);
    assert!(text.contains("split_session_run\t2"), "{text}");
}

#[test]
fn a_batch_redelivered_after_a_restart_is_filed_where_the_first_delivery_put_it() {
    // At-least-once delivery: after a restart the exporter sends a batch again.
    // A run that depended on what the first process remembered would differ the
    // second time; a run decided by the batch alone is the same.
    let spans = partly_sessioned(SHARED_TRACE, 0x10, SESSIONS[0]);
    let first_batch = request(&strands_resource(), "strands.telemetry.tracer", &spans[2..]);
    let second_batch = request(&strands_resource(), "strands.telemetry.tracer", &spans[..2]);
    let runs = |items: Vec<Ingest>| -> Vec<String> {
        items
            .iter()
            .map(|i| i.meta.run_id.as_str().to_owned())
            .collect()
    };

    let mut before = source();
    before.accept(&first_batch, NOW);
    before.poll(100).unwrap();
    before.accept(&second_batch, NOW);
    let first = runs(before.poll(100).unwrap());

    let mut after_restart = source();
    after_restart.accept(&second_batch, NOW);
    let again = runs(after_restart.poll(100).unwrap());
    assert_eq!(first, again, "a redelivery filed the batch somewhere else");

    // And a batch holding the whole invocation is filed the same way by both.
    let whole = request(&strands_resource(), "strands.telemetry.tracer", &spans);
    let mut one = source();
    one.accept(&first_batch, NOW);
    one.accept(&whole, NOW);
    let seen_after_its_root = runs(one.poll(100).unwrap()).split_off(1);
    let mut fresh = source();
    fresh.accept(&whole, NOW);
    assert_eq!(seen_after_its_root, runs(fresh.poll(100).unwrap()));
}

#[test]
fn a_session_named_only_in_a_later_batch_is_counted_as_a_split() {
    // The children end first and are exported before their root, so they are
    // mapped before anything has named the session: they keep the bare trace.
    // That split cannot be undone in records already written, so it is counted
    // the moment the session appears.
    let spans = partly_sessioned(SHARED_TRACE, 0x10, SESSIONS[0]);
    let mut src = source();
    src.accept(
        &request(&strands_resource(), "strands.telemetry.tracer", &spans[..2]),
        NOW,
    );
    src.accept(
        &request(&strands_resource(), "strands.telemetry.tracer", &spans[2..]),
        NOW,
    );
    let items = src.poll(100).unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(items[0].meta.run_id.as_str(), SHARED_TRACE_HEX);
    assert_eq!(items[1].meta.run_id.as_str(), SHARED_TRACE_HEX);
    assert_eq!(
        items[2].meta.run_id.as_str(),
        run_of(SHARED_TRACE_HEX, SESSIONS[0])
    );
    assert!(src.has_unreported_anomaly(), "the split was not counted");
    let text = anomaly_text(&mut src);
    assert!(text.contains("split_session_run\t2"), "{text}");
}

#[test]
fn a_span_without_a_session_in_a_trace_of_several_sessions_takes_none_and_is_counted() {
    // The run's own shape: four sessions on one trace id. A span that names no
    // session cannot be given one of the four without a guess, so it keeps the
    // bare trace and the split is counted.
    let mut spans = Vec::new();
    for (n, session) in SESSIONS.iter().enumerate() {
        spans.extend(strands_session(
            SHARED_TRACE,
            0x10 + (n as u8) * 0x10,
            &[("gen_ai.agent.id", AGENT_URI), ("session.id", session)],
        ));
    }
    spans.push(
        SpanBuilder::new("chat")
            .trace_id(SHARED_TRACE.to_vec())
            .span_id(vec![0x77; 8])
            .str_attr("gen_ai.operation.name", "chat")
            .str_attr("gen_ai.agent.id", AGENT_URI),
    );
    let mut src = source();
    src.accept(
        &request(&strands_resource(), "strands.telemetry.tracer", &spans),
        NOW,
    );
    let items = src.poll(100).unwrap();
    assert_eq!(items.len(), 13);
    assert_eq!(items[12].meta.run_id.as_str(), SHARED_TRACE_HEX);
    let text = anomaly_text(&mut src);
    assert!(text.contains("split_session_run\t1"), "{text}");
}

#[test]
fn a_lent_session_contradicted_by_a_later_one_is_counted() {
    // A span was given the one session its trace named, and a later batch
    // shows the trace holds a second. The record already written may be in the
    // wrong run, and the count says so.
    let mut src = source();
    src.accept(
        &request(
            &strands_resource(),
            "strands.telemetry.tracer",
            &partly_sessioned(SHARED_TRACE, 0x10, SESSIONS[0]),
        ),
        NOW,
    );
    assert!(!src.has_unreported_anomaly());
    src.accept(
        &request(
            &strands_resource(),
            "strands.telemetry.tracer",
            &the_run_shape(SESSIONS[1]),
        ),
        NOW,
    );
    let text = anomaly_text(&mut src);
    assert!(text.contains("split_session_run\t2"), "{text}");
}

#[test]
fn a_refused_session_is_not_lent_the_one_its_trace_names() {
    // A span whose own session.id was refused kept the bare trace and was
    // counted as unusable; lending it the trace's session would hide that the
    // emitter wrote something unreadable, so it is not lent.
    let mut spans = the_run_shape(SESSIONS[0]);
    spans.push(
        SpanBuilder::new("chat")
            .trace_id(SHARED_TRACE.to_vec())
            .span_id(vec![0x77; 8])
            .str_attr("gen_ai.operation.name", "chat")
            .str_attr("gen_ai.agent.id", AGENT_URI)
            .str_attr("session.id", "none"),
    );
    let mut src = source();
    src.accept(
        &request(&strands_resource(), "strands.telemetry.tracer", &spans),
        NOW,
    );
    let items = src.poll(100).unwrap();
    assert_eq!(items.len(), 4);
    assert_eq!(items[3].meta.run_id.as_str(), SHARED_TRACE_HEX);
    // Nor does its payload claim a loan it did not get.
    assert!(
        !diagnostic(&items[3]).contains("session_lent"),
        "{}",
        diagnostic(&items[3])
    );
    let text = anomaly_text(&mut src);
    assert!(text.contains("unusable_session_id\t1"), "{text}");
    assert!(text.contains("split_session_run\t0"), "{text}");
}

#[test]
fn a_session_is_not_lent_to_another_service_in_the_same_trace() {
    // A trace id crosses services in traceparent; a session named by one
    // service is not lent to another's spans, and no split is counted for a
    // service that never named one. Both services arrive in ONE export, the
    // only place a loan can happen: two encoded requests concatenated are one
    // request whose resource_spans are both of theirs, as protobuf merges a
    // repeated field.
    let other = SpanBuilder::new("chat")
        .trace_id(SHARED_TRACE.to_vec())
        .span_id(vec![0x77; 8])
        .str_attr("gen_ai.operation.name", "chat");
    let mut one_export = request(
        &strands_resource(),
        "strands.telemetry.tracer",
        &the_run_shape(SESSIONS[0]),
    );
    one_export.extend_from_slice(&request(&service("billing-svc"), "scope", &[other]));
    let mut src = source();
    src.accept(&one_export, NOW);
    let items = src.poll(100).unwrap();
    assert_eq!(items.len(), 4);
    assert_eq!(items[3].meta.run_id.as_str(), SHARED_TRACE_HEX);
    assert!(!src.has_unreported_anomaly(), "{}", anomaly_text(&mut src));
}

#[test]
fn the_jsonl_door_lends_and_counts_the_session_the_same_way() {
    let span = |id: u8, session: Option<&str>| {
        let b = jsonenc::SpanBuilder::new("chat")
            .trace_id(SHARED_TRACE.to_vec())
            .span_id(vec![id; 8])
            .str_attr("gen_ai.operation.name", "chat")
            .str_attr("gen_ai.agent.id", AGENT_URI);
        match session {
            Some(s) => b.str_attr("session.id", s),
            None => b,
        }
    };
    let line = |spans: &[jsonenc::SpanBuilder]| {
        let mut l = jsonenc::request(
            &jsonenc::service("strands-agents"),
            "strands.telemetry.tracer",
            "1.69.0",
            spans,
        );
        l.push('\n');
        l
    };
    let cfg = MapperConfig::new(TenantId::parse("acme").unwrap(), "acme.example").unwrap();
    let mut src = JsonlSource::tail(cfg);
    // One line: a sessionless span beside the session's own is lent it.
    src.accept_chunk(
        line(&[span(1, None), span(2, Some(SESSIONS[0]))]).as_bytes(),
        NOW,
    );
    // The next line carries a span with no session: a line is an export, and a
    // loan never reaches across exports, so it keeps the bare trace.
    src.accept_chunk(line(&[span(4, None)]).as_bytes(), NOW);
    // The next line names a second session, which contradicts the loan.
    src.accept_chunk(line(&[span(3, Some(SESSIONS[1]))]).as_bytes(), NOW);
    let items = src.poll(10).unwrap();
    assert_eq!(items.len(), 4);
    assert_eq!(
        items[0].meta.run_id.as_str(),
        run_of(SHARED_TRACE_HEX, SESSIONS[0])
    );
    assert_eq!(items[2].meta.run_id.as_str(), SHARED_TRACE_HEX);
    assert!(
        src.has_unreported_anomaly(),
        "the contradicted loan was not counted"
    );
    let note = src.anomaly_event(NOW).expect("an anomaly record");
    let text = diagnostic(&note);
    assert!(text.contains("split_session_run\t2"), "{text}");
}

#[test]
fn dot_segments_name_no_agent() {
    // `agents/../x` and `agents/./x` are two more spellings of somebody's id,
    // and `..` alone is a path, not a name. None is taken; each falls through
    // to the service, as every other non-canonical form does.
    for odd in [
        "agents/../agentcore-strands",
        "agents/./agentcore-strands",
        "./agents/agentcore-strands",
        "agents/agentcore-strands/.",
        "agents/agentcore-strands/..",
        "..",
        ".",
        "agent://acme.example/agents/../agentcore-strands",
        "agent://acme.example/./agents/agentcore-strands",
        "agent://acme.example/..",
    ] {
        let id = agent_named(odd);
        assert_eq!(
            id.as_str(),
            "agent://acme.example/fallback-svc",
            "{odd:?} was taken as {id}"
        );
    }
    // A dot inside a segment is still a character of a name.
    assert_eq!(
        agent_named("agents/agentcore.strands").as_str(),
        "agent://acme.example/agents/agentcore.strands"
    );
    assert_eq!(
        agent_named("agents/..x").as_str(),
        "agent://acme.example/agents/..x"
    );
}

/// A Strands event-loop cycle span: the parent of one cycle's model call and
/// tool calls, carrying no model, no tool and no usage of its own.
fn cycle_span(operation: &str) -> SpanBuilder {
    SpanBuilder::new(operation)
        .trace_id(SHARED_TRACE.to_vec())
        .span_id(vec![0x11; 8])
        .parent(vec![0x10; 8])
        .str_attr("gen_ai.operation.name", operation)
        .str_attr("event_loop.cycle_id", "6f1c2c3e-cycle")
        .str_attr("gen_ai.agent.id", AGENT_URI)
        .str_attr("session.id", SESSIONS[0])
}

#[test]
fn a_strands_event_loop_cycle_is_a_grouping_span_and_not_a_loss() {
    // The run wrote one cycle span per agent cycle, eight in all, and each was
    // an unknown operation in the anomaly record. A cycle decides nothing: the
    // model call and the tool calls inside it are spans of their own and are
    // recorded. So it is no record and no loss, and it is still counted, apart
    // from the losses, so the spans that came in are all accounted for.
    for operation in ["execute_event_loop_cycle", "execute_agent_loop_cycle"] {
        let mut spans = the_run_shape(SESSIONS[0]);
        spans.push(cycle_span(operation));
        let mut src = source();
        src.accept(
            &request(&strands_resource(), "strands.telemetry.tracer", &spans),
            NOW,
        );
        let items = src.poll(100).unwrap();
        assert_eq!(items.len(), 3, "{operation} became a record");
        assert_eq!(
            src.report().unknown_operation,
            0,
            "{operation} is still an unknown operation"
        );
        assert!(
            !src.has_unreported_anomaly(),
            "{operation} is still an anomaly: {}",
            anomaly_text(&mut src)
        );
    }
}

fn parent_of(ingest: &Ingest) -> Option<Vec<u8>> {
    let correlation = ingest.correlation.as_ref()?;
    Some(correlation.parent.as_ref()?.as_bytes().to_vec())
}

#[test]
fn a_span_grouped_by_a_cycle_names_the_cycles_parent() {
    // The cycle writes no record, so an edge to it would resolve to nothing and
    // the store would count a lost edge for every model and tool call. Within
    // the export that carries the cycle, its children name the agent span the
    // cycle sat in; a child exported without its cycle keeps the edge it wrote.
    let root = vec![0x10; 8];
    let cycle = vec![0x11; 8];
    let mut spans = the_run_shape(SESSIONS[0]);
    spans.push(cycle_span("execute_event_loop_cycle"));
    let items = mapped(&spans);
    assert_eq!(items.len(), 3);
    assert_eq!(parent_of(&items[0]), Some(root.clone()), "the chat span");
    assert_eq!(parent_of(&items[1]), Some(root), "the tool span");
    assert_eq!(parent_of(&items[2]), None, "the root has no parent");

    let apart = mapped(&the_run_shape(SESSIONS[0]));
    assert_eq!(parent_of(&apart[0]), Some(cycle.clone()));
    assert_eq!(parent_of(&apart[1]), Some(cycle));
}

#[test]
fn a_grouping_span_is_counted_where_an_operator_sees_the_file_counters() {
    let line = {
        let mut l = jsonenc::request(
            &jsonenc::service("strands-agents"),
            "strands.telemetry.tracer",
            "1.69.0",
            &[jsonenc::SpanBuilder::new("execute_event_loop_cycle")
                .trace_id(SHARED_TRACE.to_vec())
                .str_attr("gen_ai.operation.name", "execute_event_loop_cycle")],
        );
        l.push('\n');
        l
    };
    let cfg = MapperConfig::new(TenantId::parse("acme").unwrap(), "acme.example").unwrap();
    let mut src = JsonlSource::tail(cfg);
    src.accept_chunk(line.as_bytes(), NOW);
    assert!(src.poll(10).unwrap().is_empty());
    assert!(!src.has_unreported_anomaly(), "a cycle is not a loss");
    let counted: Vec<(String, u64)> = src
        .counters()
        .list()
        .iter()
        .map(|c| (c.name.to_owned(), c.value))
        .filter(|(_, v)| *v > 0)
        .collect();
    assert!(
        counted.contains(&("grouping_spans".to_owned(), 1)),
        "{counted:?}"
    );
}

#[test]
fn an_operation_nobody_defined_is_still_an_unknown_operation() {
    // The grouping class is two names wide, not a prefix: an operation this
    // mapper does not know is refused and counted as a loss, as before.
    for operation in ["execute_event_loop", "execute_event_loop_cycle_v2", "cycle"] {
        let mut src = source();
        src.accept(
            &request(
                &strands_resource(),
                "strands.telemetry.tracer",
                &[cycle_span(operation)],
            ),
            NOW,
        );
        assert!(src.poll(10).unwrap().is_empty());
        assert_eq!(src.report().unknown_operation, 1, "{operation}");
        assert!(src.has_unreported_anomaly(), "{operation}");
    }
}

// ---------------------------------------------------------------------------
// The same paths through exports shaped as AgentCore and Strands write them
// ---------------------------------------------------------------------------

const CYCLES: &str = include_str!("fixtures/agentcore-strands-cycles.jsonl");
const PARTLY: &str = include_str!("fixtures/agentcore-strands-partly-sessioned.jsonl");

fn replayed(file: &str) -> (Vec<Ingest>, JsonlSource) {
    let cfg = MapperConfig::new(TenantId::parse("acme").unwrap(), "acme.example").unwrap();
    let mut src = JsonlSource::replay(cfg);
    src.accept_chunk(file.as_bytes(), NOW);
    let items = src.poll(1000).unwrap();
    (items, src)
}

fn counter(src: &JsonlSource, name: &str) -> u64 {
    src.counters()
        .list()
        .iter()
        .find(|c| c.name == name)
        .map(|c| c.value)
        .unwrap_or_else(|| panic!("no counter {name}"))
}

#[test]
fn an_agentcore_export_with_strands_cycle_spans_is_four_runs_and_no_loss() {
    // Four invocations, four sessions, one trace id, two cycles each: sixteen
    // records in four runs of four, eight cycle spans accounted for as grouping,
    // and nothing in the anomaly record.
    let (items, mut src) = replayed(CYCLES);
    assert_eq!(items.len(), 16);
    let trace = "8c56173a6c0255d7a0b03a22bb39eb88";
    for session in SESSIONS {
        let run = run_of(trace, session);
        let mine: Vec<&Ingest> = items
            .iter()
            .filter(|i| i.meta.run_id.as_str() == run)
            .collect();
        assert_eq!(mine.len(), 4, "{session}");
        let kinds: Vec<EventType> = mine.iter().map(|i| i.meta.event_type).collect();
        assert_eq!(
            kinds.iter().filter(|k| **k == EventType::ModelCall).count(),
            2,
            "{session}: {kinds:?}"
        );
        assert!(kinds.contains(&EventType::ToolCall), "{session}");
        assert!(kinds.contains(&EventType::RequestReceived), "{session}");
    }
    for item in &items {
        assert_eq!(item.meta.agent_id.as_str(), AGENT_URI);
    }
    // Every edge lands on a span that is a record: none points at a cycle.
    let recorded: Vec<Vec<u8>> = items
        .iter()
        .filter_map(|i| Some(i.correlation.as_ref()?.id.as_bytes().to_vec()))
        .collect();
    for item in &items {
        if let Some(parent) = parent_of(item) {
            assert!(recorded.contains(&parent), "an edge to a cycle span");
        }
    }
    assert_eq!(counter(&src, "grouping_spans"), 8);
    assert_eq!(counter(&src, "unknown_operation"), 0);
    assert!(
        !src.has_unreported_anomaly(),
        "{}",
        src.anomaly_event(NOW)
            .map(|n| diagnostic(&n))
            .unwrap_or_default()
    );
}

#[test]
fn an_agentcore_export_whose_model_calls_carry_no_session_lends_within_the_export() {
    // Line 1: the botocore model calls of invocation 1 sit in the same export as
    // the spans that name its session, so all four records are its run. Lines 2
    // and 3: invocation 2's model calls were exported before the spans naming its
    // session, so they keep the bare trace and the split is counted.
    let (items, mut src) = replayed(PARTLY);
    assert_eq!(items.len(), 8);
    let first = run_of("5a1d0c3e9b2f4a6e8d7c6b5a49382716", SESSIONS[0]);
    for item in &items[..4] {
        assert_eq!(item.meta.run_id.as_str(), first);
    }
    let lent = items[..4]
        .iter()
        .filter(|i| diagnostic(i).contains("session_lent_by_export"))
        .count();
    assert_eq!(
        lent, 2,
        "the two botocore model calls were lent the session"
    );
    let second_trace = "6b2e1d4fac304b7f9e8d7c6b5a493827";
    assert_eq!(items[4].meta.run_id.as_str(), second_trace);
    assert_eq!(items[5].meta.run_id.as_str(), second_trace);
    let second = run_of(second_trace, SESSIONS[1]);
    for item in &items[6..] {
        assert_eq!(item.meta.run_id.as_str(), second);
    }
    assert_eq!(counter(&src, "split_session_run"), 2);
    assert_eq!(counter(&src, "grouping_spans"), 4);
    let note = src.anomaly_event(NOW).expect("the split is an anomaly");
    assert!(diagnostic(&note).contains("split_session_run\t2"));
}
