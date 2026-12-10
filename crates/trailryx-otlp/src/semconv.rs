//! The OpenTelemetry GenAI semantic-convention mapper.
//!
//! # What this buys, and what it does not
//!
//! An agent instrumented with a stock OpenTelemetry SDK writes here without a
//! line of change in it. That is the whole point of stage 6 and it is worth
//! having. It is also worth being precise about what arrives, because the
//! honest answer sells the product better than the flattering one.
//!
//! A span says a model was called, how long it took and what it cost. It does
//! **not** say on what grounds the call was allowed: no policy version, no
//! budget state, no memory reference. Those fields exist in
//! [`trailryx_record::Basis`] because they are what an auditor asks about, and
//! OTLP has no attribute for any of them. So an OTLP-sourced record has a
//! partial basis, always, and the gap is not a defect in this mapper: it is the
//! difference between telemetry and evidence, and it is the reason the store
//! has an envelope of its own.
//!
//! # The rule that decides every hard case
//!
//! An attribute goes into a typed metadata field only if it parses into one.
//! Everything else goes to the payload plane. Not "mostly", not "unless it
//! looks harmless": a mapper that does not recognise something must never
//! decide it is safe, because unrecognised OpenTelemetry attributes routinely
//! contain prompts and personal data.
//!
//! The consequence is stated as an invariant and tested as one: **every
//! attribute lands in exactly one plane.** Never both, which would leave a copy
//! of content in metadata that erasure cannot reach; never neither, which would
//! be a silent loss.
//!
//! # Nothing is repaired
//!
//! A value that does not fit its field is not coerced, lowercased or rounded.
//! It stays where it can do no harm, in the payload, and the typed field stays
//! empty. Repairing an identifier would merge two agents; rounding a number
//! would change what was recorded. Both are worse than an absent field.
//!
//! # Source
//!
//! Attribute names follow the OpenTelemetry GenAI semantic conventions, which
//! moved to their own repository in semconv v1.42.0 (12 June 2026) and remain
//! Development status: the `gen_ai.*` names can still change. That is why
//! [`MAPPER_VERSION`] is recorded on every record. When the conventions move,
//! old records keep saying which reading produced them, and nobody has to guess
//! whether a 2026 record used `gen_ai.system` or `gen_ai.provider.name`.

use crate::otlp::{Attr, Span, StatusCode, Value};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt;
use trailryx_contracts::ingest::{Correlation, Cursor, Ingest, MetaDraft, PayloadPart, SourceKey};
use trailryx_crypto::Sha384;
use trailryx_record::{
    AgentId, Basis, ErrorCode, EventType, MapperVersion, ModelId, PayloadClass, RunId, Severity,
    TenantId, Timestamp, ToolName, Untrusted, Verdict,
};

/// Which reading of the conventions produced a record.
///
/// Bumped whenever a mapping decision changes, never silently. The value lives
/// on the record so a future reader can tell what a field meant when it was
/// written, which matters most for conventions that are still moving.
///
/// Version 2 stopped treating an all-zero `span_id` or `parent_span_id` as a
/// name. OTLP defines those as invalid and emitters do write them out rather than
/// omitting the field, so version 1 manufactured causal edges from them and
/// reclassified unrelated roots as delegations. A record stamped 1 may carry an
/// edge that was never named.
///
/// Version 3 lets a span that names no agent take the agent its trace names
/// (see [`TraceAgents`]). Version 2 filed such a span under the resource's
/// `service.name`, so one run of one agent appeared under two agent ids when an
/// SDK put `gen_ai.agent.name` on some spans and not on the root (issue #80). A
/// record stamped 2 whose agent came from `service.name` may name the service
/// rather than the agent the rest of its run names.
///
/// Version 4 changed two readings at once, both found by one run of a Strands
/// agent on Amazon Bedrock AgentCore Runtime (2026-12-10). An agent attribute
/// whose value is already an `agent://` URI is taken whole when its trust domain
/// is ours, where version 3 prefixed it again and wrote
/// `agent://<domain>/agent://<domain>/...`; one in another domain, or any value
/// whose path is not canonical (an empty segment, a trailing slash, a character
/// outside `[a-z0-9._-]`, which is how a second scheme would nest), names no
/// agent. And a usable `session.id`
/// qualifies the run, where version 3 used the bare trace id and never read the
/// session, so four AgentCore sessions that shared one trace id were filed as
/// one run. A record stamped 3 may carry a nested agent id, and its run may hold
/// several sessions; a record stamped 4 whose span named a session has the run
/// `<trace id>-<session qualifier>` (see [`session_qualifier`]).
///
/// Version 5 closed three readings version 4 left open, all from the review of
/// that change. A span that names no session takes the one session its export
/// names in its trace, service and caller (see [`TraceSessions`]), where
/// version 4 left it on the bare trace, so one invocation whose model and tool
/// spans came from a library outside the runtime's baggage was split across two
/// runs and nothing counted it; a split that cannot be avoided is now counted as
/// `split_session_run`. A path segment of `.` or `..` names no agent, where
/// version 4 took `agents/../x` as a further spelling of somebody's id. And a
/// Strands event-loop cycle span is a grouping span ([`GROUPING`]): no record and
/// no loss, where version 4 counted each one as an unknown operation, and a span
/// it groups names the cycle's own parent instead ([`GroupingParents`]). A record
/// stamped 4 whose span named no session may sit under the bare trace while its
/// siblings sit under `<trace id>-<qualifier>`, and a record stamped 4 may name
/// an agent through a dot segment.
pub const MAPPER_VERSION: MapperVersion = MapperVersion(5);

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// What the operator asserts, because the wire cannot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapperConfig {
    tenant: TenantId,
    trust_domain: String,
    default_agent: AgentId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    BadTrustDomain,
    BadDefaultAgent,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadTrustDomain => write!(f, "trust domain is not a valid identifier segment"),
            Self::BadDefaultAgent => write!(f, "default agent is not a valid agent URI"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl MapperConfig {
    /// Both the tenant and the trust domain are configuration, never wire data.
    ///
    /// A source that could name its own tenant could write into somebody
    /// else's records, and a source that could name its own trust domain could
    /// impersonate any agent in the estate. Neither is a field a receiver reads
    /// from the network, which is why neither is a parameter of [`map_span`].
    ///
    /// Validated here so a misconfiguration fails when the receiver starts, not
    /// at three in the morning against live traffic.
    pub fn new(tenant: TenantId, trust_domain: &str) -> Result<Self, ConfigError> {
        let default_agent = AgentId::parse_strict(format!("agent://{trust_domain}/unattributed"))
            .map_err(|_| ConfigError::BadTrustDomain)?;
        Ok(Self {
            tenant,
            trust_domain: trust_domain.to_owned(),
            default_agent,
        })
    }

    /// Where spans go when nothing in them names an agent we can index.
    ///
    /// Setting this is what turns "some spans are rejected" into "no spans are
    /// lost". A deployment that leaves it at the default still records
    /// everything; it just attributes it to one bucket, visibly.
    pub fn with_default_agent(mut self, agent: AgentId) -> Self {
        self.default_agent = agent;
        self
    }

    pub fn tenant(&self) -> &TenantId {
        &self.tenant
    }

    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }
}

// ---------------------------------------------------------------------------
// Outcomes
// ---------------------------------------------------------------------------

/// Why a span produced no record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    /// No `gen_ai.operation.name`. An ordinary HTTP or database span, which
    /// this store has no business turning into an agent decision record.
    NotGenAi,
    /// A GenAI span naming an operation this mapper version does not know.
    /// Deliberately not mapped to something adjacent: a wrong event type is
    /// worse than a missing record, because it is believed.
    UnknownOperation,
    /// No trace id, so nothing to call the run.
    NoRunId,
    /// Nothing in the span or its resource parses as an agent identifier, and
    /// the deployment set no default.
    NoAgent,
    /// The span names an agent other than the one whose own verified token
    /// carried the batch. Never produced by [`map_span`], which does not know
    /// who is calling: [`crate::OtlpSource::accept_as`] does, and refuses here.
    NotTheCaller,
    /// A framework's grouping span, named in [`GROUPING`]: it decides nothing,
    /// and the model calls and tool calls it groups are spans of their own and
    /// are recorded. Not a loss, so not in [`Report::lost`], and still counted,
    /// so every span that arrived is accounted for.
    Grouping,
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotGenAi => write!(f, "not a GenAI span"),
            Self::UnknownOperation => write!(f, "unknown gen_ai.operation.name"),
            Self::NoRunId => write!(f, "no trace id"),
            Self::NoAgent => write!(f, "no usable agent identifier"),
            Self::NotTheCaller => write!(f, "names an agent other than the caller"),
            Self::Grouping => write!(
                f,
                "a framework's grouping span, with no decision of its own"
            ),
        }
    }
}

/// What a batch cost, in records that do not exist.
///
/// Kept as counts rather than logged and forgotten: an operator who cannot see
/// what was dropped will assume nothing was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Report {
    pub mapped: u32,
    pub not_genai: u32,
    pub unknown_operation: u32,
    pub no_run_id: u32,
    pub no_agent: u32,
    /// Spans refused because they named an agent other than the authenticated
    /// caller. A loss like the three above it, and written down twice: here,
    /// with every other loss, and as a record under the caller's own name.
    pub not_the_caller: u32,
    /// Spans whose own clock disagreed with ours by more than
    /// [`trailryx_record::CLOCK_SKEW_THRESHOLD_NANOS`].
    ///
    /// Not a loss: the record is written either way, with both times. It is an
    /// anomaly, and one worth surfacing, because a fleet whose clocks have
    /// drifted produces an audit trail whose ordering cannot be defended.
    pub excessive_skew: u32,
    /// Mapped spans that carried a `session.id` this mapper would not read: a
    /// placeholder such as `none`, a value that is not a plain identifier, or
    /// two different values (see [`session_of`]). Not a loss: the record is
    /// written, under its bare trace id. It is an anomaly because the emitter
    /// meant to tell its sessions apart and they were not, which is how four
    /// sessions sharing one trace id became one run.
    pub unusable_session: u32,
    /// Mapped spans of one trace, service and caller that ended up under a run
    /// other than their session's (see [`TraceSessions`]): a span with no
    /// session in an export naming several, a span whose session was named in an
    /// earlier or a later export, and a span lent a session that another export
    /// contradicts. Not a loss of records: every one is written. It is the loss
    /// of the grouping the emitter asked for, which is why it is an anomaly.
    pub split_session: u32,
    /// Spans that were a framework's grouping span ([`Rejection::Grouping`]).
    /// Neither a record nor a loss.
    pub grouping: u32,
}

impl Report {
    pub fn note(&mut self, rejection: Rejection) {
        let slot = match rejection {
            Rejection::NotGenAi => &mut self.not_genai,
            Rejection::UnknownOperation => &mut self.unknown_operation,
            Rejection::NoRunId => &mut self.no_run_id,
            Rejection::NoAgent => &mut self.no_agent,
            Rejection::NotTheCaller => &mut self.not_the_caller,
            Rejection::Grouping => &mut self.grouping,
        };
        *slot = slot.saturating_add(1);
    }

    /// Count spans [`TraceSessions`] found split off their session's run.
    pub fn note_split(&mut self, spans: u32) {
        self.split_session = self.split_session.saturating_add(spans);
    }

    /// Count a mapped span whose `session.id` was present and not taken.
    ///
    /// Called by every source after a span is mapped, so the reading that
    /// decided the run and the reading that is counted are the same function.
    pub fn note_session(&mut self, span: &Span) {
        if session_of(span) == Session::Unusable {
            self.unusable_session = self.unusable_session.saturating_add(1);
        }
    }

    /// Spans that arrived and produced nothing.
    ///
    /// `not_genai` is excluded: a database span in the same stream is not a
    /// loss, it is traffic that was never ours.
    pub fn lost(&self) -> u32 {
        self.unknown_operation
            .saturating_add(self.no_run_id)
            .saturating_add(self.no_agent)
            .saturating_add(self.not_the_caller)
    }
}

// ---------------------------------------------------------------------------
// The convention
// ---------------------------------------------------------------------------

const OPERATION: &str = "gen_ai.operation.name";

/// Operations that group other spans and decide nothing themselves.
///
/// Neither is a well-known `gen_ai.operation.name` of the OpenTelemetry GenAI
/// conventions. Strands Agents writes one per cycle of its agent loop, under the
/// agent's `invoke_agent` span and above that cycle's `chat` and `execute_tool`
/// spans, with a cycle id and no model, tool or token usage of its own: the
/// Python SDK as `execute_event_loop_cycle` (measured, eight of them in one run
/// on Amazon Bedrock AgentCore Runtime on 2026-12-10), and the Strands trace
/// documentation as `execute_agent_loop_cycle`. Mapping either to an event type
/// would record a decision twice or invent one, so it is refused as
/// [`Rejection::Grouping`] and counted, not as a loss. Exact names, not a prefix:
/// anything else this mapper does not know stays an unknown operation.
pub const GROUPING: &[&str] = &["execute_event_loop_cycle", "execute_agent_loop_cycle"];

/// Attributes whose values are content, and the class each one is.
///
/// This table is the plane boundary in its most literal form. Anything named
/// here is content by definition and never reaches the metadata plane, however
/// harmless a particular value looks.
const CONTENT: &[(&str, PayloadClass)] = &[
    ("gen_ai.input.messages", PayloadClass::Prompt),
    ("gen_ai.system_instructions", PayloadClass::Prompt),
    ("gen_ai.prompt.variable", PayloadClass::Prompt),
    ("gen_ai.output.messages", PayloadClass::Completion),
    ("gen_ai.tool.call.arguments", PayloadClass::ToolArguments),
    ("gen_ai.tool.definitions", PayloadClass::ToolArguments),
    ("gen_ai.tool.call.result", PayloadClass::ToolResult),
    ("gen_ai.retrieval.documents", PayloadClass::Document),
    ("gen_ai.memory.records", PayloadClass::Document),
    ("gen_ai.retrieval.query.text", PayloadClass::Prompt),
    ("gen_ai.memory.query.text", PayloadClass::Prompt),
];

fn event_type_for(operation: &str, has_parent: bool) -> Option<EventType> {
    Some(match operation {
        // Inference, in all the shapes the conventions give it.
        "chat" | "generate_content" | "text_completion" | "embeddings" => EventType::ModelCall,
        "execute_tool" => EventType::ToolCall,
        // An agent invoked from nothing is a request arriving. The same
        // operation nested inside another span is one agent handing work to
        // another, which is the delegation an auditor follows.
        "invoke_agent" | "invoke_workflow" | "create_agent" | "plan" => {
            if has_parent {
                EventType::Delegation
            } else {
                EventType::RequestReceived
            }
        }
        // Reading or writing a knowledge store, whatever it is called.
        // Retrieval belongs here rather than in a category of its own: what
        // matters to an auditor is that the agent consulted something outside
        // itself before deciding.
        "retrieval"
        | "search_memory"
        | "create_memory"
        | "update_memory"
        | "upsert_memory"
        | "delete_memory"
        | "create_memory_store"
        | "delete_memory_store" => EventType::MemoryAccess,
        _ => return None,
    })
}

/// `error.type` is a free-text field in practice: SDKs put exception class
/// names in it. Only the shapes we recognise become codes; the string itself
/// goes to the payload plane with everything else unrecognised.
///
/// Separators are stripped before matching, because the same condition arrives
/// as `RateLimitError`, `rate_limit_exceeded` and `RATE-LIMITED` depending on
/// whose library is talking. Matching the letters and not the punctuation is
/// the difference between a code and an `UpstreamError` shrug.
fn error_code_for(raw: &str) -> ErrorCode {
    let flat: String = raw
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let has = |needle: &str| flat.contains(needle);

    if has("timeout") || has("timedout") || has("deadlineexceeded") {
        ErrorCode::Timeout
    } else if has("429") || has("ratelimit") || has("toomanyrequests") {
        ErrorCode::RateLimited
    } else if has("401")
        || has("403")
        || has("unauthor")
        || has("authenticat")
        || has("forbidden")
        || has("permissiondenied")
    {
        ErrorCode::Unauthorized
    } else if has("quota") || has("budget") || has("insufficient") {
        ErrorCode::BudgetExceeded
    } else if has("400") || has("invalidrequest") || has("validation") {
        ErrorCode::Malformed
    } else {
        ErrorCode::UpstreamError
    }
}

// ---------------------------------------------------------------------------
// The mapping
// ---------------------------------------------------------------------------

/// Map one span into one ingest unit.
///
/// One span in, at most one record out. Nothing is synthesised: a root span
/// does not also produce a "run completed" record, because inventing records is
/// how a store stops being evidence.
///
/// A pure function of the span, deliberately. It does not take `recorded_at`
/// and could not use one: that timestamp is the store's own, assigned when the
/// record is written, and the gap between it and the emitter's clock is
/// assessed where both are known. A mapper that stamped a time would be a
/// mapper that could get it wrong.
///
/// `trace_agent` is the one agent the span's trace names elsewhere, from
/// [`TraceAgents::agent_for`], or `None`. It is used only when the span names no
/// agent of its own, and it ranks above the resource's `service.name`.
///
/// `trace_session` is the qualifier of the one session the span's export names
/// in its trace, from [`TraceSessions::session_for`], or `None`. It is used only
/// when the span carries no `session.id` at all: a span whose own value was
/// refused keeps the bare trace, and is counted as unusable.
pub fn map_span(
    cfg: &MapperConfig,
    resource: &[Attr],
    scope_name: &str,
    span: &Span,
    trace_agent: Option<&AgentId>,
    trace_session: Option<&str>,
    cursor: Cursor,
) -> Result<Ingest, Rejection> {
    let operation = span
        .attr(OPERATION)
        .and_then(Value::as_str)
        .ok_or(Rejection::NotGenAi)?
        .to_owned();
    if GROUPING.contains(&operation.as_str()) {
        return Err(Rejection::Grouping);
    }
    let event_type = event_type_for(&operation, span.has_parent()).ok_or(
        // The operation is named and we do not know it. Refusing costs one
        // record; guessing costs the credibility of every record like it.
        Rejection::UnknownOperation,
    )?;

    // A valid trace id is still required: OTLP calls a span without one
    // invalid, and a session does not repair that.
    let trace_run = run_id_from(&span.trace_id).ok_or(Rejection::NoRunId)?;

    // Keys consumed by a typed field or a classified payload part. What is left
    // over at the end is, by definition, what this version did not understand.
    let mut consumed: BTreeSet<&str> = BTreeSet::new();
    consumed.insert(OPERATION);

    // The run is the trace, qualified by the session when the span names one
    // this mapper can read. The trace id stays in the run either way, so a
    // record can always be found from its trace and every invocation of one
    // session stays a run of its own. The session itself is never consumed:
    // like a prompt beside `prompt_hash`, the value reaches the payload plane
    // as written and only a digest of it is metadata. An unreadable value is
    // counted by the source.
    // A span with no session of its own takes the one its export names in its
    // trace, so one invocation is one run even when only some of its spans carry
    // the session.
    let own = session_of(span);
    let lent = match own {
        Session::Absent => trace_session,
        Session::Named(_) | Session::Unusable => None,
    };
    let qualifier = match own {
        Session::Named(qualifier) => Some(qualifier),
        Session::Absent => lent.map(str::to_owned),
        Session::Unusable => None,
    };
    let run_id = match qualifier {
        Some(qualifier) => {
            RunId::parse(format!("{trace_run}-{qualifier}")).map_err(|_| Rejection::NoRunId)?
        }
        None => trace_run,
    };

    let agent_id = agent_from(cfg, resource, span, trace_agent, &mut consumed);

    let basis = basis_from(span, &mut consumed);
    let (verdict, error) = outcome_from(span, &mut consumed);
    let (tokens_in, tokens_out) = tokens_from(span, &mut consumed);

    let meta = MetaDraft {
        mapper: MAPPER_VERSION,
        tenant: cfg.tenant.clone(),
        agent_id,
        run_id,
        // OTLP has no notion of one run being the child of another. A trace is
        // a trace, and a session qualifies the run (see `session_of`) rather
        // than spawning it: this field is a causal hop for the store's traversal,
        // and a session is no run with records of its own to hop to.
        // `gen_ai.conversation.id` is not this either: a conversation
        // outlives a run and contains many. Left empty rather than filled with
        // something that would read as a delegation and is not one.
        parent_run_id: None,
        // Nor does OTLP carry a delegation chain, so there is no principal to
        // record and no chain to verify.
        on_behalf_of: Vec::new(),
        occurred_at: Untrusted::new(Timestamp(span.start_time_unix_nano)),
        decided_at: end_time(span).map(Untrusted::new),
        event_type,
        severity: if span.status_code == StatusCode::Error {
            Severity::Error
        } else {
            Severity::Info
        },
        basis,
        verdict,
        error,
        latency_micros: latency_micros(span),
        tokens_in,
        tokens_out,
        // No convention carries money. Cost is computed from tokens and a price
        // list, and a price list is not telemetry.
        cost_micros: None,
    };

    let mut payload = payload_from(span, scope_name, &consumed);
    // A lent session is no attribute of this span, so it is written down beside
    // the span's own: the record says its run's qualifier came from its export.
    if let Some(qualifier) = lent {
        payload.push(PayloadPart::new(
            PayloadClass::Diagnostic,
            format!("session_lent_by_export\t{qualifier}\n").into_bytes(),
        ));
    }

    Ok(Ingest {
        meta,
        payload,
        correlation: correlation_from(span),
        cursor,
    })
}

/// A trace id, lowercase hex, as the run identifier.
///
/// Hex rather than the raw bytes because a run id is indexed and compared as a
/// token, and because the same value in a log line and in a record should be
/// recognisably the same value.
fn run_id_from(trace_id: &[u8]) -> Option<RunId> {
    if trace_id.is_empty() || trace_id.iter().all(|b| *b == 0) {
        return None;
    }
    let mut hex = String::with_capacity(trace_id.len() * 2);
    for byte in trace_id {
        hex.push(char::from_digit((byte >> 4) as u32, 16)?);
        hex.push(char::from_digit((byte & 0x0f) as u32, 16)?);
    }
    RunId::parse(hex).ok()
}

/// The first candidate that parses as an agent identifier, else the default.
///
/// Order matters: an explicit agent id beats a human-readable agent name, which
/// beats the one agent the rest of the span's trace names, which beats the
/// service that emitted the span. A candidate that does not parse is **not**
/// repaired into one, and the attribute it came from stays unconsumed, so its
/// value reaches the payload plane instead of being dropped. The trace's agent
/// consumes nothing: it is not an attribute of this span.
fn agent_from(
    cfg: &MapperConfig,
    resource: &[Attr],
    span: &Span,
    trace_agent: Option<&AgentId>,
    consumed: &mut BTreeSet<&'static str>,
) -> AgentId {
    if let Some((key, id)) = own_agent(cfg, span) {
        consumed.insert(key);
        return id;
    }
    if let Some(id) = trace_agent {
        return id.clone();
    }
    if let Some(name) = resource
        .iter()
        .find(|a| a.key == "service.name")
        .and_then(|a| a.value.as_str())
        && let Some(id) = agent_named(cfg, name)
    {
        return id;
    }
    cfg.default_agent.clone()
}

/// The agent a span names itself, and the attribute that named it.
fn own_agent(cfg: &MapperConfig, span: &Span) -> Option<(&'static str, AgentId)> {
    for key in ["gen_ai.agent.id", "gen_ai.agent.name"] {
        if let Some(name) = span.attr(key).and_then(Value::as_str)
            && let Some(id) = agent_named(cfg, name)
        {
            return Some((key, id));
        }
    }
    None
}

/// The one canonical identifier a name stands for under our trust domain.
///
/// A bare name is placed under the domain, as it always was. A value that is
/// already an `agent://` URI is taken whole when its domain is ours, so a name
/// and the URI it stands for are one agent and never
/// `agent://<domain>/agent://<domain>/...`, which is what version 3 wrote for a
/// Strands agent that put its full id in `gen_ai.agent.id`. A URI in another
/// domain names no agent: a span may not claim another domain (invariant 35),
/// and nesting it under ours would file it under an agent nobody has. And the
/// path has one spelling: segments of `[a-z0-9._-]`, none empty and none `.` or
/// `..`, so `agents/x/`, `agents//x`, `/agents/x`, `agents/./x` and
/// `agents/y/../x` are not more names for `agents/x`, and a second scheme
/// (`user://`, `https://`, `agent:` inside a path) cannot nest.
/// Nothing is repaired: a refused value stays unconsumed and reaches the payload
/// plane.
fn agent_named(cfg: &MapperConfig, name: &str) -> Option<AgentId> {
    let path = match name.strip_prefix(AGENT_SCHEME) {
        Some(rest) => {
            let (domain, path) = rest.split_once('/')?;
            if domain != cfg.trust_domain {
                return None;
            }
            path
        }
        None => name,
    };
    let canonical = path.split('/').all(|segment| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment.chars().all(segment_char)
    });
    if !canonical {
        return None;
    }
    AgentId::parse_strict(format!("{AGENT_SCHEME}{}/{path}", cfg.trust_domain)).ok()
}

/// The characters of one path segment, as the Agent Passport spec allows them.
fn segment_char(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-')
}

const AGENT_SCHEME: &str = "agent://";

/// The attribute a session arrives in. AgentCore Runtime stamps it on every
/// span it exports through ADOT, and an agent outside ADOT sets it itself.
const SESSION: &str = "session.id";

/// What an SDK writes into `session.id` when it has no session. Compared after
/// lowercasing, and only to refuse: nothing here is a session. A value with a
/// space around it is refused by the printable-ASCII check anyway.
const NOT_A_SESSION: &[&str] = &[
    "",
    "none",
    "null",
    "nil",
    "undefined",
    "unknown",
    "n/a",
    "na",
    "-",
    "0",
    "default",
    "false",
    "true",
];

/// The longest session this mapper reads: AgentCore's `runtimeSessionId` is 33
/// to 256 characters of `[a-zA-Z0-9-_]`, and nothing longer is an identifier.
pub const SESSION_MAX_BYTES: usize = 256;

/// The domain-separation tag of [`session_qualifier`], versioned so that a
/// different derivation is a different tag and never the same run by accident.
pub const SESSION_QUALIFIER_TAG: &[u8] = b"trailryx.otlp.session.v1";

/// What a span's `session.id` says about its run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Session {
    /// No `session.id`: the trace is the run, as it always was.
    Absent,
    /// A session, as its [`session_qualifier`].
    Named(String),
    /// Present and not read: a placeholder, a value that is not a plain
    /// identifier, or two different values. The bare trace is the run, and
    /// [`Report::unusable_session`] counts it.
    Unusable,
}

/// The 16 lowercase hex characters a session adds to its runs.
///
/// The first eight bytes of SHA-384 over [`SESSION_QUALIFIER_TAG`], a zero
/// byte and the session exactly as the span carried it. A digest rather than
/// the value, for three reasons: a run id is at most 64 bytes of `[a-z0-9._-]`
/// while AgentCore's session ids reach 256 characters and mixed case, so the
/// value cannot be carried losslessly and lowercasing it would merge sessions;
/// the run stays derived from the trace, so a sender cannot choose a run id
/// that collides with one the store mints for itself; and anybody holding the
/// session id can recompute the qualifier and find its runs. The value itself
/// is in the payload plane, lossless.
///
/// It is grouping, not a commitment and not a pseudonym. There is no key in it,
/// so anybody who can read the metadata plane and guess a session can confirm
/// the guess: an id AgentCore mints (a UUID or longer) is beyond enumeration, a
/// short id a caller chose itself (`user-42`) is not, and its qualifier outlives
/// `forget` exactly as a `prompt_hash` outlives the prompt. That is the same
/// property `prompt_hash` has, chosen for the same reason: a keyed digest would
/// let only the key holder find a session's runs from the session id AWS shows
/// them, and a key lost or rotated would split every session in two. A
/// deployment whose session ids name people mints random ones instead.
pub fn session_qualifier(session: &str) -> String {
    let mut preimage = Vec::with_capacity(SESSION_QUALIFIER_TAG.len() + 1 + session.len());
    preimage.extend_from_slice(SESSION_QUALIFIER_TAG);
    preimage.push(0);
    preimage.extend_from_slice(session.as_bytes());
    let digest = Sha384::digest(&preimage);
    let mut hex = String::with_capacity(16);
    for byte in &digest.0[..8] {
        hex.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        hex.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    hex
}

/// Read a span's session.
///
/// A session is an identifier the agent's runtime mints for one isolated
/// session (AgentCore's `runtimeSessionId`), and it qualifies the run so that
/// separate sessions are separate runs even when the caller propagates one
/// trace id across them, while every invocation of one session, each its own
/// trace, stays a run of its own. Read only when it is one string, the same on
/// every repeat, not a placeholder, at most [`SESSION_MAX_BYTES`] and printable
/// ASCII without spaces. Nothing is repaired.
pub fn session_of(span: &Span) -> Session {
    let mut values = span.attributes.iter().filter(|a| a.key == SESSION);
    let Some(first) = values.next() else {
        return Session::Absent;
    };
    if values.any(|a| a.value != first.value) {
        return Session::Unusable;
    }
    let Some(raw) = first.value.as_str() else {
        return Session::Unusable;
    };
    if NOT_A_SESSION.contains(&raw.to_ascii_lowercase().as_str())
        || raw.len() > SESSION_MAX_BYTES
        || !raw.bytes().all(|b| b.is_ascii_graphic())
    {
        return Session::Unusable;
    }
    Session::Named(session_qualifier(raw))
}

/// How many traces [`TraceAgents`] remembers before it forgets the oldest.
pub const TRACE_AGENTS_REMEMBERED: usize = 4096;

/// The agent each recent trace names, so a span that names none can take it.
///
/// An SDK can put `gen_ai.agent.name` on the model and `invoke_agent` spans and
/// not on the root span of the same run (issue #80, measured with Google ADK
/// 2.7.0). Mapped one span at a time, the root fell through to the resource's
/// `service.name`, and when that was spelled differently from the agent name the
/// one run was filed under two agent ids. A reader asking for the agent then
/// missed the request that started each run.
///
/// A source learns every span of a batch before it maps any of them, so a root
/// that arrives in the same batch as a named child takes the child's agent, and
/// it keeps what it learned across batches, so a root exported after its
/// children (the usual order, since a root ends last) takes it too.
///
/// What is lent, and to whom, is the narrow reading on purpose:
/// - Only within one trace AND one emitting service (the resource's
///   `service.name`) AND, at the agent-token door, one caller. A trace id
///   travels across services in `traceparent`, so a trace can hold the spans of
///   several agents on several services; lending across them would file one
///   service's unnamed spans under another service's agent, and at the door
///   would turn one caller's span into a refusal of another's.
/// - Only a trace that names exactly ONE agent within that scope lends it. Two
///   names (a supervisor and a sub-agent) leave an unnamed span ambiguous, so it
///   keeps `service.name`, as before.
/// - A span that arrives in an earlier batch than every named span of its trace
///   has nothing to take yet and keeps `service.name`.
/// - The memory is bounded and in process: the oldest of
///   [`TRACE_AGENTS_REMEMBERED`] scopes is forgotten first, and a restart starts
///   empty.
#[derive(Debug, Default)]
pub struct TraceAgents {
    named: HashMap<Vec<u8>, Named>,
    order: VecDeque<Vec<u8>>,
}

/// What a scope names: one value, or more than one.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Named<T = AgentId> {
    One(T),
    Several,
}

impl TraceAgents {
    pub fn new() -> Self {
        Self::default()
    }

    /// Note the agent `span` names, if it names one. `caller` is the agent the
    /// transport proved is sending, or `None` at the fleet door.
    pub fn learn(
        &mut self,
        cfg: &MapperConfig,
        resource: &[Attr],
        span: &Span,
        caller: Option<&AgentId>,
    ) {
        let Some((_, id)) = own_agent(cfg, span) else {
            return;
        };
        let Some(key) = scope_key(resource, span, caller) else {
            return;
        };
        if let Some(entry) = self.named.get_mut(&key) {
            if matches!(entry, Named::One(known) if *known != id) {
                *entry = Named::Several;
            }
            return;
        }
        if self.order.len() >= TRACE_AGENTS_REMEMBERED
            && let Some(oldest) = self.order.pop_front()
        {
            self.named.remove(&oldest);
        }
        self.order.push_back(key.clone());
        self.named.insert(key, Named::One(id));
    }

    /// The one agent named in `span`'s trace, from the same service and caller,
    /// or `None` when that scope names none or several.
    pub fn agent_for(
        &self,
        resource: &[Attr],
        span: &Span,
        caller: Option<&AgentId>,
    ) -> Option<&AgentId> {
        match self.named.get(&scope_key(resource, span, caller)?) {
            Some(Named::One(id)) => Some(id),
            _ => None,
        }
    }
}

/// Trace id, `service.name` and caller, each length-prefixed so no two
/// different triples share a key. `None` for a span with no usable trace id.
fn scope_key(resource: &[Attr], span: &Span, caller: Option<&AgentId>) -> Option<Vec<u8>> {
    if span.trace_id.is_empty() || span.trace_id.iter().all(|b| *b == 0) {
        return None;
    }
    let service = resource
        .iter()
        .find(|a| a.key == "service.name")
        .and_then(|a| a.value.as_str())
        .unwrap_or("");
    let caller = caller.map(AgentId::as_str).unwrap_or("");
    let mut key = Vec::new();
    for part in [
        span.trace_id.as_slice(),
        service.as_bytes(),
        caller.as_bytes(),
    ] {
        key.extend_from_slice(&(part.len() as u64).to_be_bytes());
        key.extend_from_slice(part);
    }
    Some(key)
}

/// The session an export names, so a span in it that names none can take it.
///
/// AgentCore Runtime stamps `session.id` on every span its ADOT instrumentation
/// exports, and the session reaches other spans only through OpenTelemetry
/// baggage; a library that does not read baggage writes model or tool spans with
/// no session, in the same trace, from the same service. Version 4 left those on
/// the bare trace while their siblings sat under `<trace id>-<qualifier>`, so one
/// invocation was two runs and nothing said so.
///
/// The rule, in the scope [`TraceAgents`] uses (one trace, one `service.name`,
/// one caller):
/// - A span with no `session.id` takes the session when its own export (one OTLP
///   request, one JSONL line) names exactly one in its scope, and the record
///   says so in its payload. A span whose own value was refused does not: it is
///   counted as unusable and keeps the bare trace.
/// - Lending never reaches across exports. A record's run is therefore a function
///   of the export that carried it and of nothing remembered, so an at-least-once
///   redelivery after a restart files every record exactly where the first
///   delivery did.
/// - Where a span keeps the bare trace although its scope names a session, it is
///   counted as split: its export names several, an earlier export named one, or
///   a later export names one (counted when it does). A span lent a session is
///   counted as split when another export names a second.
///
/// What is remembered across exports is used for counting and for nothing else.
/// A record already written is never moved: the count is what says the grouping
/// was lost. The memory is bounded like [`TraceAgents`]', the oldest of
/// [`TRACE_AGENTS_REMEMBERED`] scopes forgotten first and empty after a restart,
/// so a split whose other half arrives after a restart or an eviction is not
/// counted. Every trace whose spans carry no session takes a place in it too,
/// because a later export may still name one, so a busy fleet without sessions
/// shortens how long a split can wait to be seen; it never changes a run.
/// When a second session arrives, every loan of the first is counted, although
/// some of those records may well be in the right run: the count is an upper
/// bound, never an undercount.
#[derive(Debug, Default)]
pub struct TraceSessions {
    /// What the export being mapped names, per scope; the only thing lent from.
    export: HashMap<Vec<u8>, Named<String>>,
    scopes: HashMap<Vec<u8>, ScopeSessions>,
    order: VecDeque<Vec<u8>>,
}

#[derive(Debug, Default)]
struct ScopeSessions {
    /// Every session this scope has named, across exports.
    named: Option<Named<String>>,
    /// Records of this scope kept on the bare trace before any session was named.
    bare: u32,
    /// Records of this scope lent the one session it has named.
    lent: u32,
}

impl TraceSessions {
    pub fn new() -> Self {
        Self::default()
    }

    /// Start an export: forget what the previous one named, keep the counts.
    pub fn begin_export(&mut self) {
        self.export.clear();
    }

    /// Note the session `span` names, if it names a usable one. Returns how many
    /// records already written this reveals as split off their session's run.
    pub fn learn(&mut self, resource: &[Attr], span: &Span, caller: Option<&AgentId>) -> u32 {
        let Session::Named(qualifier) = session_of(span) else {
            return 0;
        };
        let Some(key) = scope_key(resource, span, caller) else {
            return 0;
        };
        let in_export = self.export.get(&key).cloned();
        self.export.insert(key.clone(), with(in_export, &qualifier));

        let scope = self.scope(key);
        // The first session reveals the records kept bare before it; a second
        // reveals the records lent the first.
        let revealed = match &scope.named {
            None => std::mem::take(&mut scope.bare),
            Some(Named::One(known)) if *known != qualifier => std::mem::take(&mut scope.lent),
            Some(_) => 0,
        };
        scope.named = Some(with(scope.named.take(), &qualifier));
        revealed
    }

    /// The qualifier of the one session `span`'s scope names in the export being
    /// mapped, if it names exactly one. [`map_span`] alone decides whether to use
    /// it, and uses it only for a span with no `session.id` at all.
    pub fn session_for(
        &self,
        resource: &[Attr],
        span: &Span,
        caller: Option<&AgentId>,
    ) -> Option<&str> {
        match self.export.get(&scope_key(resource, span, caller)?)? {
            Named::One(qualifier) => Some(qualifier),
            Named::Several => None,
        }
    }

    /// Note that a record of `span` was kept. Returns 1 when it is split off its
    /// session's run now, 0 otherwise (a later [`Self::learn`] may still say so).
    pub fn mapped(&mut self, resource: &[Attr], span: &Span, caller: Option<&AgentId>) -> u32 {
        if session_of(span) != Session::Absent {
            return 0;
        }
        let Some(key) = scope_key(resource, span, caller) else {
            return 0;
        };
        let in_export = self.export.get(&key).cloned();
        let scope = self.scope(key);
        match (in_export, &scope.named) {
            // Lent, and nothing elsewhere contradicts the loan yet.
            (Some(Named::One(_)), Some(Named::One(_))) => {
                scope.lent = scope.lent.saturating_add(1);
                0
            }
            // Nothing anywhere names a session yet: a later export may.
            (None, None) => {
                scope.bare = scope.bare.saturating_add(1);
                0
            }
            // Lent while another export already names a second session, kept
            // bare in an export naming several, or kept bare though an earlier
            // export named one.
            _ => 1,
        }
    }

    fn scope(&mut self, key: Vec<u8>) -> &mut ScopeSessions {
        if !self.scopes.contains_key(&key) {
            if self.order.len() >= TRACE_AGENTS_REMEMBERED
                && let Some(oldest) = self.order.pop_front()
            {
                self.scopes.remove(&oldest);
            }
            self.order.push_back(key.clone());
        }
        self.scopes.entry(key).or_default()
    }
}

/// What a scope names once it has also named `qualifier`.
fn with(named: Option<Named<String>>, qualifier: &str) -> Named<String> {
    match named {
        None => Named::One(qualifier.to_owned()),
        Some(Named::One(known)) if known == qualifier => Named::One(known),
        Some(_) => Named::Several,
    }
}

/// How many grouping spans in a row [`GroupingParents::reparent`] looks through.
const GROUPING_DEPTH: usize = 16;

/// The parent each grouping span of an export names, so a span it groups names
/// that parent instead of a span that writes no record.
///
/// A Strands cycle span is the parent of its cycle's `chat` and `execute_tool`
/// spans and writes no record ([`GROUPING`]), so an edge to it would resolve to
/// nothing and the store would write a lost edge for every model and tool call.
/// The cycle is looked through: the child names the cycle's own parent, the
/// agent's `invoke_agent` span, which is the causal relation the cycle sat
/// inside. Only within one export, for the reason [`TraceSessions`] lends only
/// within one, so a record's edges do not depend on what a process remembers; a
/// child exported apart from its cycle keeps the edge to the cycle and the store
/// counts it lost, as before. Keyed by span id alone, as the store's own
/// correlation is.
#[derive(Debug, Default)]
pub struct GroupingParents {
    parents: HashMap<Vec<u8>, Option<Vec<u8>>>,
}

impl GroupingParents {
    pub fn new() -> Self {
        Self::default()
    }

    /// Start an export: forget the grouping spans of the previous one.
    pub fn begin_export(&mut self) {
        self.parents.clear();
    }

    /// Note `span` if it is a grouping span with an id of its own.
    pub fn learn(&mut self, span: &Span) {
        let grouping = span
            .attr(OPERATION)
            .and_then(Value::as_str)
            .is_some_and(|operation| GROUPING.contains(&operation));
        if !grouping {
            return;
        }
        if let Some(id) = span.own_id() {
            let parent = span.has_parent().then(|| span.parent_span_id.clone());
            self.parents.insert(id.to_vec(), parent);
        }
    }

    /// Point `ingest`'s parent past any grouping span of this export it names.
    pub fn reparent(&self, ingest: &mut Ingest) {
        let Some(correlation) = ingest.correlation.as_mut() else {
            return;
        };
        for _ in 0..GROUPING_DEPTH {
            let Some(parent) = &correlation.parent else {
                return;
            };
            let Some(up) = self.parents.get(parent.as_bytes()) else {
                return;
            };
            correlation.parent = up.as_deref().and_then(SourceKey::new);
        }
    }
}

fn basis_from(span: &Span, consumed: &mut BTreeSet<&'static str>) -> Basis {
    let mut basis = Basis::default();

    for key in ["gen_ai.request.model", "gen_ai.response.model"] {
        if let Some(raw) = span.attr(key).and_then(Value::as_str)
            && let Ok(model) = ModelId::parse(raw)
        {
            basis.model = Some(model);
            consumed.insert(key);
            break;
        }
    }

    if let Some(t) = span
        .attr("gen_ai.request.temperature")
        .and_then(Value::as_f64)
    {
        let milli = t * 1000.0;
        // Out of range is left empty rather than clamped. A clamped temperature
        // reads as a fact about the call and would not be one.
        if milli.is_finite() && milli >= 0.0 && milli <= f64::from(u16::MAX) {
            basis.temperature_milli = Some(milli.round() as u16);
            consumed.insert("gen_ai.request.temperature");
        }
    }

    if let Some(max) = span
        .attr("gen_ai.request.max_tokens")
        .and_then(Value::as_i64)
        && let Ok(max) = u32::try_from(max)
    {
        basis.max_tokens = Some(max);
        consumed.insert("gen_ai.request.max_tokens");
    }

    // The prompt by hash, never the prompt. The content itself is already bound
    // for the payload plane; this is what survives its erasure, and it is what
    // lets two records be shown to be about the same prompt afterwards.
    //
    // `Value::Empty` is refused, and that is the point of the check. It means the
    // field arrived carrying nothing: an emitter wrote `{}`, or the value was over
    // `Limits::max_value_bytes` and the decoder dropped it. Hashing that gave every
    // such record `SHA-384("null")`, measured and identical across unrelated
    // prompts, in a metadata field that survives erasure and is committed into a
    // published Merkle root. An auditor comparing two of those hashes would
    // conclude the records were about the same prompt. We never saw the content, so
    // we do not commit to a hash of it. An empty string or an empty array is a
    // different matter and still hashed: those are what the emitter said.
    if let Some(value) = span.attr("gen_ai.input.messages")
        && !holds_nothing(value)
    {
        basis.prompt_hash = Some(Sha384::digest(render(value).as_bytes()));
    }

    // Names only. Everything else about a tool definition is content and is
    // already classified as such above.
    if let Some(Value::Array(items)) = span.attr("gen_ai.tool.definitions") {
        for item in items {
            if let Value::Map(fields) = item
                && let Some(name) = fields
                    .iter()
                    .find(|f| f.key == "name")
                    .and_then(|f| f.value.as_str())
                && let Ok(tool) = ToolName::parse(name)
                && !basis.tool_manifest.contains(&tool)
            {
                basis.tool_manifest.push(tool);
            }
        }
    }

    basis
}

/// What the span says about how it ended.
///
/// A successful span does **not** become `Verdict::Allowed`. Nothing in OTLP
/// says a policy allowed anything, and an auditor reading `allowed` would
/// reasonably believe one did. Only failure is asserted, because only failure
/// is what the status actually reports.
fn outcome_from(
    span: &Span,
    consumed: &mut BTreeSet<&'static str>,
) -> (Option<Verdict>, Option<ErrorCode>) {
    if span.status_code != StatusCode::Error {
        return (None, None);
    }
    let code = span
        .attr("error.type")
        .and_then(Value::as_str)
        .map(error_code_for)
        .unwrap_or(ErrorCode::UpstreamError);
    // The attribute is classified, not consumed: `error.type` carries exception
    // class names and provider messages, so the raw string still belongs in the
    // payload plane even though a code was derived from it.
    let _ = consumed;
    (Some(Verdict::Failed), Some(code))
}

fn tokens_from(span: &Span, consumed: &mut BTreeSet<&'static str>) -> (Option<u32>, Option<u32>) {
    let mut read = |key: &'static str| {
        let value = span.attr(key).and_then(Value::as_i64)?;
        let value = u32::try_from(value).ok()?;
        consumed.insert(key);
        Some(value)
    };
    (
        read("gen_ai.usage.input_tokens"),
        read("gen_ai.usage.output_tokens"),
    )
}

fn end_time(span: &Span) -> Option<Timestamp> {
    (span.end_time_unix_nano != 0).then_some(Timestamp(span.end_time_unix_nano))
}

fn latency_micros(span: &Span) -> Option<u64> {
    if span.start_time_unix_nano == 0 {
        return None;
    }
    // A span that ends before it starts is a broken clock, not a negative
    // duration. `checked_sub` rather than a comparison guard: the guarded form
    // reads correctly and is not, because the value of a `then_some` is
    // computed before the condition is looked at.
    span.end_time_unix_nano
        .checked_sub(span.start_time_unix_nano)
        .map(|nanos| nanos / 1_000)
}

fn correlation_from(span: &Span) -> Option<Correlation> {
    // An invalid id is not a name. `run_id_from` has always applied this rule to
    // the trace id and these two fields did not, so eight zero bytes were a
    // perfectly good correlation key: unrelated spans that wrote the invalid
    // parent id as zeros were handed a parent they never named, and were
    // reclassified as delegations because of it.
    Some(Correlation {
        id: SourceKey::new(span.own_id()?)?,
        parent: span
            .has_parent()
            .then(|| SourceKey::new(&span.parent_span_id))
            .flatten(),
    })
}

/// Everything that is content, classified, plus everything left over.
///
/// The leftover part is what makes the invariant hold: an attribute this
/// version has never seen is not dropped and not promoted, it is written down
/// on the encrypted side where it can be read later by somebody entitled to and
/// erased along with everything else about that person.
fn payload_from(span: &Span, scope_name: &str, consumed: &BTreeSet<&str>) -> Vec<PayloadPart> {
    let mut parts = Vec::new();

    // Every occurrence, not the first. OTLP does not forbid a repeated attribute
    // key and emitters do produce them, and a repeat of a content key is content
    // as much as the first one is: it cannot go to the leftover text below, which
    // is `Diagnostic`, without changing what class the store thinks it is.
    for (key, class) in CONTENT {
        for attr in span.attributes.iter().filter(|a| a.key == *key) {
            parts.push(PayloadPart::new(
                *class,
                format!("{key}\n{}", render(&attr.value)).into_bytes(),
            ));
        }
    }

    let mut rest = String::new();
    // Structural free text: a span name is templated from attributes and a
    // status message quotes provider errors. Both read as harmless and both
    // have been seen to carry inputs.
    push_line(&mut rest, "span.name", &span.name);
    push_line(&mut rest, "otel.scope.name", scope_name);
    if !span.status_message.is_empty() {
        push_line(&mut rest, "span.status.message", &span.status_message);
    }

    let content_keys: BTreeSet<&str> = CONTENT.iter().map(|(k, _)| *k).collect();
    // Only the FIRST occurrence of a recognised key is accounted for elsewhere,
    // because `Span::attr` finds the first and the typed extraction above read
    // exactly that one. Filtering the key rather than the occurrence lost every
    // later value to neither plane: not to metadata, which holds one, and not to
    // the payload, which skipped them all. Measured on a span carrying
    // `gen_ai.request.model` twice, the second model name appeared nowhere at all.
    //
    // A repeat of a metadata key is a value nothing mapped, which is precisely
    // what the leftover text is for. A repeat of a content key went into a content
    // part of its own above and is skipped here, because the leftover part is
    // `Diagnostic` and content may not be reclassified on its way through.
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut leftovers: Vec<&Attr> = Vec::new();
    for attr in &span.attributes {
        let key = attr.key.as_str();
        let first = seen.insert(key);
        let accounted = if first {
            consumed.contains(key) || content_keys.contains(key)
        } else {
            content_keys.contains(key)
        };
        if !accounted {
            leftovers.push(attr);
        }
    }
    // Sorted, so the same span always renders the same bytes: the payload is
    // hashed, and a hash that depends on map iteration order is not a hash. Stable,
    // so two values under one key keep the order the emitter sent them in, which is
    // the only order that means anything.
    leftovers.sort_by(|a, b| a.key.cmp(&b.key));
    for attr in leftovers {
        push_line(&mut rest, &attr.key, &render(&attr.value));
    }

    for (i, event) in span.events.iter().enumerate() {
        push_line(&mut rest, &format!("event.{i}.name"), &event.name);
        let mut attrs: Vec<&Attr> = event.attributes.iter().collect();
        attrs.sort_by(|a, b| a.key.cmp(&b.key));
        for attr in attrs {
            push_line(
                &mut rest,
                &format!("event.{i}.{}", attr.key),
                &render(&attr.value),
            );
        }
    }

    parts.push(PayloadPart::unmapped(rest.into_bytes()));
    parts
}

fn push_line(into: &mut String, key: &str, value: &str) {
    // Both sides, and the key was the one that was missed. Newlines and tabs make
    // a field indistinguishable from the next one, which is how an emitter forges
    // an entry that was never sent, and an attribute key is as much the emitter's
    // free text as its value is: `{"key":"a\nb\tc","value":..}` is a legal
    // attribute. These bytes are hashed and the record commits to the hash, so a
    // forged line is a forged payload.
    escape_field(into, key);
    into.push('\t');
    escape_field(into, value);
    into.push('\n');
}

/// One field of a tab-separated line, with every byte that could act as a
/// separator turned into something inert.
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

/// Whether any part of this value arrived carrying nothing.
///
/// Recursive, and the recursion is the point. Refusing a top-level `Value::Empty`
/// closed half of this: a skeptic measured the collision still live one level
/// down, in the shape the GenAI conventions actually use, because
/// `gen_ai.input.messages` is an array of maps and it is a *part* of it that a
/// value bound drops. Two different prompts whose oversize part was dropped
/// render identically and hash identically, in a metadata field that survives
/// erasure and is committed into a published root.
///
/// Conservative on purpose. An emitter that genuinely sends an empty `AnyValue`
/// inside its messages also gets no hash, and that is the right way round: the
/// field's whole claim is that two records carrying one hash were about one
/// prompt, so under-claiming costs a comparison and over-claiming asserts
/// something false about a person's data.
fn holds_nothing(value: &Value) -> bool {
    match value {
        Value::Empty => true,
        Value::Array(items) => items.iter().any(holds_nothing),
        Value::Map(fields) => fields.iter().any(|f| holds_nothing(&f.value)),
        _ => false,
    }
}

/// A deterministic rendering of an OTLP value.
///
/// Deterministic because it is hashed. Two decodes of the same bytes must give
/// the same string, or `prompt_hash` means nothing and two copies of one record
/// stop being comparable.
pub fn render(value: &Value) -> String {
    let mut out = String::new();
    render_into(value, &mut out);
    out
}

fn render_into(value: &Value, out: &mut String) {
    match value {
        Value::Empty => out.push_str("null"),
        Value::Str(s) => {
            out.push('"');
            for ch in s.chars() {
                // Every control character that could act as a separator
                // downstream, not just the newline. A rendered value has to be
                // inert wherever it is later embedded.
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
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Int(i) => out.push_str(&i.to_string()),
        // Shortest representation that reads back to the same bits, so the
        // rendering is stable across platforms.
        Value::Double(d) => out.push_str(&format!("{d:?}")),
        Value::Bytes(b) => {
            out.push_str("0x");
            for byte in b {
                out.push(char::from_digit((byte >> 4) as u32, 16).unwrap_or('0'));
                out.push(char::from_digit((byte & 0x0f) as u32, 16).unwrap_or('0'));
            }
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                render_into(item, out);
            }
            out.push(']');
        }
        Value::Map(fields) => {
            // Sorted by key: a map is unordered on the wire, and an unordered
            // input must not produce an order-dependent hash.
            let mut sorted: Vec<&Attr> = fields.iter().collect();
            sorted.sort_by(|a, b| a.key.cmp(&b.key));
            out.push('{');
            for (i, field) in sorted.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                render_into(&Value::Str(field.key.clone()), out);
                out.push(':');
                render_into(&field.value, out);
            }
            out.push('}');
        }
    }
}

#[cfg(test)]
mod error_codes {
    use super::*;

    #[test]
    fn the_shapes_real_sdks_actually_emit() {
        // Written from what the libraries name their exceptions, not from what
        // a specification says they should.
        for (raw, expected) in [
            ("RateLimitError", ErrorCode::RateLimited),
            ("rate_limit_exceeded", ErrorCode::RateLimited),
            ("429", ErrorCode::RateLimited),
            ("APITimeoutError", ErrorCode::Timeout),
            ("DEADLINE_EXCEEDED", ErrorCode::Timeout),
            ("AuthenticationError", ErrorCode::Unauthorized),
            ("PermissionDeniedError", ErrorCode::Unauthorized),
            ("insufficient_quota", ErrorCode::BudgetExceeded),
            (
                "BadRequestError: invalid_request_error",
                ErrorCode::Malformed,
            ),
            ("SomethingNobodyHasSeen", ErrorCode::UpstreamError),
        ] {
            assert_eq!(error_code_for(raw), expected, "{raw}");
        }
    }
}
