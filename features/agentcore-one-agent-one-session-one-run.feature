# How an agent on Amazon Bedrock AgentCore Runtime is filed, from one run of a
# Strands agent on 2026-12-10 whose trail verified and was wrong twice: the agent id
# came out with the domain prefix twice, and four separate sessions became one run.
# @decided 2026-12-10: an agent id that already is an agent:// URI is never prefixed
# again, and separate sessions are separate runs; a placeholder session never becomes
# a run key. Each scenario is bound to the test that holds it by a `# bound:` line;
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

  Scenario: Hostile agent names are swept across seeds
    Given 200 seeds of values built from schemes, domains, colons and slashes
    When each is offered as the agent id or the service name
    Then every record's agent id has exactly one scheme and lies in our domain
    # bound: hostile_agent_names_never_produce_an_id_with_two_schemes

  Scenario: At the agent-token door an agent URI on the span matches its own caller
    Given a caller whose token names agent://acme.example/agents/agentcore-strands
    When it sends spans naming itself by that URI
    Then all of them are kept and none is refused as somebody else's
    # bound: at_the_agent_token_door_an_agent_uri_on_the_span_is_the_caller

  Scenario: Separate AgentCore sessions in one trace are separate runs
    Given four AgentCore sessions whose spans share one trace id
    And each span carries its own session.id
    When the spans are mapped
    Then each session is a run of its own, starting with its own request
    # bound: separate_agentcore_sessions_in_one_trace_are_separate_runs

  Scenario: A session taken as the run is in one plane only
    Given a span whose session.id is taken as its run
    When it is mapped
    Then the session is in the metadata plane and not also in the payload
    # bound: a_usable_session_is_in_metadata_and_not_also_in_the_payload

  Scenario: A placeholder session never becomes a run and is reported
    Given spans whose session.id is none, null, empty or another placeholder
    When they are mapped
    Then the trace id is the run, the value stays in the payload, and an anomaly record counts it
    # bound: a_placeholder_session_never_becomes_a_run_and_is_said_out_loud

  Scenario: A session that is not a run token is not repaired into one
    Given a session.id with an uppercase letter, a space, a slash, over 64 bytes, or spelled like the store's own anomaly runs
    When it is mapped
    Then the trace id is the run
    # bound: a_session_that_is_not_a_run_token_is_not_repaired_into_one

  Scenario: Two different session ids on one span name no session
    Given a span carrying two different session.id values
    When it is mapped
    Then the trace id is the run
    # bound: two_different_session_ids_on_one_span_name_no_session

  Scenario: A span without a session keeps its trace as its run
    Given spans that carry no session.id
    When they are mapped
    Then the trace id is the run and nothing is reported
    # bound: a_span_without_a_session_keeps_its_trace_as_its_run

  Scenario: A file of the same spans reads the agent and the session the same way
    Given the same spans written as OTLP/JSON lines
    When the file is read
    Then the agent and the run are what the socket would give, and a placeholder is counted
    # bound: the_jsonl_door_reads_the_agent_and_the_session_the_same_way
