# How an agent on Amazon Bedrock AgentCore Runtime is filed, from one run of a
# Strands agent on 2026-12-10 whose trail verified and was wrong twice: the agent id
# came out with the domain prefix twice, and four separate sessions became one run.
# @decided 2026-12-10: an agent id that already is an agent:// URI is never prefixed
# again, and separate sessions are separate runs; a placeholder session never becomes
# a run key. The shape that meets it keeps the trace: a run is the trace id followed by
# a qualifier derived from the session, so every invocation of one session is its own
# run and all of them carry the session's qualifier.
# Each scenario is bound to the test that holds it by a `# bound:` line;
# scripts/feature-bindings.sh requires exactly one binding per scenario and a test
# that exists.

Feature: One agent has one id, and one session is one run

  Scenario: An agent id that is already an agent URI is not prefixed again
    Given a Strands agent whose spans carry gen_ai.agent.id agent://acme.example/agents/agentcore-strands
    When its spans are mapped under the trust domain acme.example
    Then every record is filed under agent://acme.example/agents/agentcore-strands
    # bound: an_agent_id_that_already_is_an_agent_uri_is_not_prefixed_again

  Scenario: A bare name and the URI it stands for are one agent
    Given one span naming agents/agentcore-strands and another naming its full URI
    When both are mapped
    Then both are filed under the same agent id
    # bound: the_same_agent_by_name_and_by_uri_is_one_agent

  Scenario: An agent URI from another trust domain is not taken
    Given a span naming agent://other.example/agents/x
    When it is mapped under the trust domain acme.example
    Then it is filed under its service, never under a nested id
    # bound: an_agent_uri_from_another_trust_domain_is_not_taken_and_not_nested

  Scenario: Odd agent id forms never produce an id with two schemes
    Given values such as a doubled prefix, a URI with no path, a user URI or an https URL
    When each is offered as the agent id
    Then none is taken, and the span falls back to its service
    # bound: odd_agent_id_forms_never_nest_a_scheme

  Scenario: A refused agent value is kept rather than dropped
    Given a span naming an agent in another trust domain
    When it is mapped
    Then the value it offered is in the payload plane
    # bound: a_refused_agent_value_reaches_the_payload_rather_than_vanishing

  Scenario: A service name that is an agent URI is not prefixed again
    Given a span that names no agent from a service named agent://acme.example/agents/agentcore-strands
    When it is mapped
    Then it is filed under that URI as it is
    # bound: a_service_name_that_is_an_agent_uri_is_not_prefixed_again

  Scenario: An agent path has one spelling
    Given values such as agents/agentcore-strands/, /agents/agentcore-strands or agents//agentcore-strands
    When each is offered as the agent id
    Then none is taken, and only the canonical spelling names the agent
    # bound: an_agent_path_has_one_spelling_and_odd_slashes_name_no_agent

  Scenario: Hostile agent names are swept across seeds
    Given 200 seeds of values built from schemes, domains, colons and slashes
    When each is offered as the agent id or the service name
    Then every record's agent id has exactly one scheme, lies in our domain and has a canonical path
    # bound: hostile_agent_names_never_produce_an_id_with_two_schemes

  Scenario: At the agent-token door an agent URI on the span matches its own caller
    Given a caller whose token names agent://acme.example/agents/agentcore-strands
    When it sends spans naming itself by that URI
    Then all of them are kept and none is refused as somebody else's
    # bound: at_the_agent_token_door_an_agent_uri_on_the_span_is_the_caller

  Scenario: The session qualifier is the published recipe
    Given a session id
    When its qualifier is computed from the recipe the README publishes
    Then it is the value an independent SHA-384 gives
    # bound: the_session_qualifier_is_the_published_recipe

  Scenario: Separate AgentCore sessions in one trace are separate runs
    Given four AgentCore sessions whose spans share one trace id
    And each span carries its own session.id
    When the spans are mapped
    Then each session is a run of its own, starting with its own request
    # bound: separate_agentcore_sessions_in_one_trace_are_separate_runs

  Scenario: Every invocation of one session is its own run and keeps its trace
    Given three invocations of one AgentCore session, each its own trace
    When the spans are mapped
    Then each invocation is a run of its own, every record carries its trace id, and all of them carry the session's qualifier
    # bound: every_invocation_of_one_session_is_its_own_run_and_keeps_its_trace

  Scenario: Any session id AgentCore mints is taken
    Given session ids in mixed case and up to 256 characters
    When they are mapped
    Then each is taken, and two ids that differ only in case are two sessions
    # bound: an_agentcore_session_id_of_any_shape_agentcore_mints_is_taken

  Scenario: The session stays in the payload as it was written
    Given a span whose session.id qualifies its run
    When it is mapped
    Then the session id is in the payload plane, byte for byte
    # bound: the_session_stays_in_the_payload_as_it_was_written

  Scenario: A placeholder session never becomes a run and is reported
    Given spans whose session.id is none, null, true, empty or another placeholder
    When they are mapped
    Then the bare trace id is the run, the value stays in the payload, and an anomaly record counts it
    # bound: a_placeholder_session_never_becomes_a_run_and_is_said_out_loud

  Scenario: A session that is not a plain identifier is not repaired into one
    Given a session.id with a space, a control character, a non-ASCII letter or over 256 bytes
    When it is mapped
    Then the bare trace id is the run and the value is counted
    # bound: a_session_that_is_not_a_plain_identifier_is_not_repaired_into_one

  Scenario: A sender cannot choose its run id through the session
    Given a session.id spelled like a run the store mints for itself or like a bare trace id
    When it is mapped
    Then the run still begins with the span's own trace id
    # bound: a_sender_cannot_choose_its_run_id_through_the_session

  Scenario: Two different session ids on one span name no session
    Given a span carrying two different session.id values
    When it is mapped
    Then the bare trace id is the run
    # bound: two_different_session_ids_on_one_span_name_no_session

  Scenario: A session that is not a string names no session
    Given a span whose session.id is a number
    When it is mapped
    Then the bare trace id is the run and the value is counted
    # bound: a_session_that_is_not_a_string_names_no_session

  Scenario: A span without a session keeps its trace as its run
    Given spans that carry no session.id
    When they are mapped
    Then the bare trace id is the run and nothing is reported
    # bound: a_span_without_a_session_keeps_its_trace_as_its_run

  Scenario: A file of the same spans reads the agent and the session the same way
    Given the same spans written as OTLP/JSON lines
    When the file is read
    Then the agent and the run are what the socket would give, and a placeholder is counted
    # bound: the_jsonl_door_reads_the_agent_and_the_session_the_same_way
